# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""Response schemas for the localhost API.

These are the wire contract the console (and any other client) sees — deliberately
separate from the internal SQLite rows and channel-config models so storage/runtime
changes don't leak into the API. Message *list* responses carry metadata only, and so does the
single-message open; the raw body (PHI) appears only in :class:`MessageBody`, from its own audited
per-message fetch (BACKLOG #2345).

A model that carries a PHI *property* subclasses :class:`~messagefoundry.api.phi_gate.PhiGatedModel`
and declares it in ``phi_gated_properties``: the property is then withheld from JSON until
:func:`~messagefoundry.api.field_authz.redact_unauthorized` releases what the caller may see, so a
route that forgets that call denies rather than exposes (BACKLOG #1045). Which permission unlocks
which property stays in :mod:`messagefoundry.api.field_authz`; the two are pinned to each other by
``tests/test_field_authz_fail_closed.py``.

A model the API parses out of a REQUEST BODY subclasses
:class:`~messagefoundry.api.request_model.RequestModel`, which refuses unknown keys; a response
model stays on ``BaseModel`` (or ``PhiGatedModel``) so a client reading a newer engine tolerates a
field it has not learned yet. That module states the split and why it is directional -- read it
before moving a class between the two bases.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any, ClassVar, Literal

from pydantic import BaseModel, Field, StrictInt, model_validator

from messagefoundry.api.phi_gate import PhiGatedModel
from messagefoundry.api.request_model import RequestModel
from messagefoundry.api.validation import (
    ALERT_SUSPEND_MINUTES_MAX,
    MAX_EXPORT_IDS,
    MAX_MAP_ENTRIES,
    ConnectionName,
    ControlIdFilter,
    DisplayLabel,
    EmailAddress,
    FilesystemPath,
    IdempotencyKey,
    LogLevelName,
    MessageTypeFilter,
    ResourceId,
    SearchText,
    StatusFilter,
)
from messagefoundry.config.ai_policy import (
    AiDataScope,
    AiMode,
    SecurityEnforcement,
)

if TYPE_CHECKING:
    from messagefoundry.remotedebug import RemoteDebugPosture
    from messagefoundry.startupcode import StartupPosture


class ChannelInfo(BaseModel):
    id: str
    name: str
    enabled: bool
    running: bool
    source_type: str
    destinations: list[str]


class MessageSummary(PhiGatedModel):
    # Withheld from JSON until released (BACKLOG #1045). MessageDetail INHERITS this declaration,
    # which is deliberate: a future subclass of a PHI-bearing model is gated by default.
    phi_gated_properties: ClassVar[frozenset[str]] = frozenset({"summary", "error", "metadata"})

    id: str
    channel_id: str
    received_at: float
    source_type: str | None
    control_id: str | None
    message_type: str | None
    status: str
    error: str | None
    event: str | None = None  # latest processing event (received/delivered/failed/dead/replayed)
    summary: str | None = None  # ingest-derived: MRN/name (+ order/accession for ORM/ORU)
    metadata: str | None = None  # code/operator-attached values (mechanism TBD)


class MessageList(BaseModel):
    total: int
    limit: int
    offset: int
    messages: list[MessageSummary]


class MessageSearchResults(BaseModel):
    """Result of a scan-and-decrypt content search (ADR 0046 #51). ``messages`` are the matched message
    summaries (metadata only — same shape + PHI redaction as ``MessageList``, never a decrypted body).
    ``scanned`` is how many candidate rows were decrypted; ``matched`` the number that matched (==
    ``len(messages)`` before the result cap); ``truncated`` is True when the scan stopped at the
    ``scan_limit`` ceiling before exhausting the candidate set — the "narrow your filters" signal."""

    messages: list[MessageSummary]
    scanned: int
    matched: int
    truncated: bool
    limit: int
    scan_limit: int


class MessageSearchRequest(RequestModel):
    """The POST body for content search and for export's search-mode selection (BACKLOG #1184).

    ASVS 14.2.1 asks that sensitive data reach the server in the body or the headers and never in the
    URL. ``content`` and ``field_value`` are whatever an operator typed to find a patient, so they are
    PHI-shaped, and a query string is copied verbatim into the engine's access log, the reverse proxy's
    log and browser history -- none of which the log redactor can reach. They therefore live HERE and
    nowhere else. The rest of the criteria travel with them: a model split across a body and a query
    string is the arrangement that lets the next PHI-shaped field land on the URL by default.

    ``field_path`` is the one criterion that also stays on the GET. It is a structural locator
    (``PID-3``), not a value, which is why the search audit records it verbatim while never recording
    the needle -- so a presence-test search keeps a plain, bookmarkable URL.

    ``scan_limit`` is ``None`` for "the engine default": the ceiling constants live in
    :mod:`messagefoundry.store.content_search`, and importing them here would drag the engine into
    every process that imports these models (ADR 0088 keeps the apiclient engine-free), so the route
    resolves the default and enforces the ceiling instead of the field doing it.

    ``field_path`` carries a length bound only, and deliberately so: its grammar is
    :func:`messagefoundry.parsing.peek.parse_path`, applied eagerly by
    :func:`messagefoundry.store.content_search.make_spec` at every acceptance point, so a malformed
    path is already a 4xx. A pattern here would be a second definition of a rule that has one.
    """

    content: SearchText | None = None
    field_path: str | None = Field(default=None, max_length=32)
    field_value: SearchText | None = None
    target: Literal["raw", "summary", "both"] = "both"
    channel_id: ConnectionName | None = None
    status: StatusFilter | None = None
    message_type: MessageTypeFilter | None = None
    control_id: ControlIdFilter | None = None
    # StrictInt: a lax int would take JSON ``true`` as 1 and ``"7"`` as 7 (BACKLOG #6700).
    limit: StrictInt = Field(default=50, ge=1, le=500)
    scan_limit: StrictInt | None = Field(default=None, ge=1)


class MessageExportRequest(MessageSearchRequest):
    """The POST body for ``/messages/export`` (BACKLOG #1184). Adds the explicit ``ids`` selection (the
    console's *save-selected*) beside the inherited search criteria (*save-all*), and raises ``limit``
    to the export route's own ceiling."""

    ids: list[ResourceId] = Field(default_factory=list, max_length=MAX_EXPORT_IDS)
    limit: StrictInt = Field(default=1000, ge=1, le=100_000)


class UploadedMessageSearchRequest(RequestModel):
    """The POST body for browsing an uploaded file's split messages (BACKLOG #1184). The uploaded-log
    browse takes no channel/status filter and pages with ``offset``, so it is a sibling of
    :class:`MessageSearchRequest` rather than a subclass of it."""

    content: SearchText | None = None
    field_path: str | None = Field(default=None, max_length=32)
    field_value: SearchText | None = None
    target: Literal["raw", "summary", "both"] = "both"
    message_type: MessageTypeFilter | None = None
    control_id: ControlIdFilter | None = None
    limit: StrictInt = Field(default=50, ge=1, le=500)
    offset: StrictInt = Field(default=0, ge=0)


class OutboxInfo(PhiGatedModel):
    phi_gated_properties: ClassVar[frozenset[str]] = frozenset({"last_error"})

    id: str
    destination_name: str
    status: str
    attempts: int
    next_attempt_at: float
    last_error: str | None


class EventInfo(PhiGatedModel):
    phi_gated_properties: ClassVar[frozenset[str]] = frozenset({"detail"})

    ts: float
    event: str
    destination: str | None
    detail: str | None


class AttachmentInfo(BaseModel):
    """Metadata for one very-large document detached from a message into the content-addressed
    attachment substrate (#149, ADR 0105 Phase 3b). **Metadata only — never the document bytes**: ``id``
    is the sha256 content address (the store's ``attachment.id``), ``content_type`` the declared MIME/ED
    type, ``total_bytes`` the reconstructed document size. The bytes are pulled on demand from the
    audited, PHI-gated ``GET /messages/{message_id}/attachments/{id}`` download endpoint."""

    id: str  # sha256 content address (attachment.id)
    content_type: str
    total_bytes: int


class MessageDetail(MessageSummary):
    """One opened message: its metadata, delivery rows and audit trail, and NOT its body.

    The raw body left this model for :class:`MessageBody` (BACKLOG #2345, ASVS 14.2.6). Under the
    strict reading that item adopts, opening a message is not the act of viewing its body, so the body
    has its own audited fetch. The field was removed rather than made optional: an optional ``raw``
    would still put a body-shaped slot on the open, and a later route could fill it without anyone
    noticing the audit no longer says which act read the body."""

    outbox: list[OutboxInfo]
    events: list[EventInfo]
    # Very-large documents detached from this message at ingress (#149, ADR 0105 Phase 3b). Metadata
    # only (id/content_type/total_bytes) — the bytes ride the audited per-attachment download endpoint.
    # Defaulted so an older client (or a message with no detached document) deserializes unchanged.
    attachments: list[AttachmentInfo] = Field(default_factory=list)


#: Which HTTP client says it is asking for a message body (BACKLOG #2345): the ``surface`` query
#: parameter of ``GET /messages/{message_id}/raw``. Caller-declared, so it tells the surfaces apart in
#: the audit trail and is never an authorization input. ``api`` is the default for a caller that named
#: nothing.
BodySurface = Literal["harness", "apiclient", "api"]

#: What a ``message_body_view`` audit row records as ``surface``: a :data:`BodySurface`, or
#: ``console``. The ENGINE writes ``console`` itself, when the web console calls the handler
#: in-process from a ``/ui`` route; it is not in :data:`BodySurface`, so no HTTP caller can claim it.
AuditedBodySurface = Literal["console", "harness", "apiclient", "api"]


class MessageBody(BaseModel):
    """One message's raw body, served by ``GET /messages/{message_id}/raw`` (BACKLOG #2345).

    ``raw`` is the whole stored body, PL-1 PHI. It rides that route's ``messages:view_raw`` gate as a
    whole, the same way :class:`OutboundPayloadInfo` does, rather than a per-property gate. Every
    fetch writes a ``message_body_view`` audit row carrying ``surface``."""

    message_id: str
    raw: str


class CapturedResponseInfo(PhiGatedModel):
    """One captured request/response reply (ADR 0013). ``outcome``/``detail`` are visible with the
    message-read permission; ``body`` is PHI and populated only when the caller also holds both
    ``messages:view_raw`` and ``messages:view_summary`` (``None`` otherwise, and ``None`` once
    retention has purged it; vault BACKLOG #1187)."""

    phi_gated_properties: ClassVar[frozenset[str]] = frozenset({"detail"})

    destination_name: str
    response_seq: int
    outcome: str
    detail: str | None
    captured_at: float
    body: str | None = None


class MessageResponses(BaseModel):
    """The captured-reply history for one message (ADR 0013), ordered by destination then seq."""

    message_id: str
    responses: list[CapturedResponseInfo]


class OutboundPayloadInfo(BaseModel):
    """One outbound delivery's **transformed payload** (#14 parity tool). ``payload`` is the PHI body
    MEFOR routed/transformed for ``destination_name``; it is returned in full only to a caller holding
    ``MESSAGES_VIEW_RAW`` and ``MESSAGES_VIEW_SUMMARY``, and every access is audited. (Distinct from :class:`OutboxInfo`, which is
    the body-free delivery *metadata* shown in the message-detail view.)"""

    destination_name: str
    status: str
    payload: str


class OutboundPayloads(BaseModel):
    """The transformed outbound payloads for one message — one entry per destination (#14). Populated
    on both simulate/shadow and live runs (the transformed payload is retained on the done outbound
    row in either mode), enabling the ``tee compare`` parity check against Corepoint's output."""

    message_id: str
    payloads: list[OutboundPayloadInfo]


class ReplayResult(BaseModel):
    message_id: str
    requeued: int


class ResendRequest(RequestModel):
    """Resend a stored message's transformed body to an ALTERNATE outbound (ADR 0090, BACKLOG #123).

    ``to`` is the alternate outbound connection; ``source`` (optional) names which delivered
    destination's stored body to copy when the origin fanned out to several (omit when there was one).
    ``idempotency_key`` makes a retry a no-op — a *new* key is a genuine second resend. Values carry
    the connection-name rule (BACKLOG #1108), so an over-long or structurally impossible name is
    refused before it can reach a store query (ASVS 1.3.3, 2.1.1)."""

    to: ConnectionName  # the alternate outbound connection
    idempotency_key: IdempotencyKey
    source: ConnectionName | None = None  # source delivery to copy the body from


class ResendResult(BaseModel):
    """The outcome of a resend. ``status`` is ``"resent"`` (a new delivery was queued to ``to`` at the
    lane tail) or ``"duplicate"`` (the ``idempotency_key`` was already used — no new delivery). Carries
    ids only, never a body."""

    message_id: str
    status: str  # "resent" | "duplicate"
    to: str
    source: str
    outbox_id: str | None = None


class EditResendRequest(RequestModel):
    """Edit a stored message and resubmit the edited body (ADR 0090 §9, BACKLOG #153).

    The edit is CLIENT-SIDE + EPHEMERAL: the console holds the editable copy until this POST — nothing
    edited is stored as a server-side draft. ``raw`` is the operator's edited body (PHI — bounded, and
    NEVER echoed in a 4xx: a validation failure is stripped by the ``RequestValidationError`` handler).
    ``reroute`` (default) re-ingresses ``raw`` as a fresh correlated ``RECEIVED`` message on the ORIGIN
    channel — the normal router→transform→outbound pipeline. ``to`` (optional power-path) instead
    delivers the edited body DIRECTLY to that alternate outbound (reusing #123's resend seam); when set
    it overrides ``reroute``. ``idempotency_key`` makes a retry a no-op — a *new* key is a genuine second
    resubmit. The ORIGINAL message stays byte-identical either way."""

    # ``raw`` is a MESSAGE BODY — the data plane. It keeps a size bound and no alphabet rule: an HL7
    # v2 body is separated by carriage returns and may carry any encoding the sender used, so the
    # control-plane printable rule (BACKLOG #1108) must not reach it.
    raw: str = Field(min_length=1, max_length=16_000_000)  # the edited body (PHI — never echoed)
    idempotency_key: IdempotencyKey
    reroute: bool = True
    to: ConnectionName | None = None  # optional direct alternate outbound (power-path)


class EditResendResult(BaseModel):
    """The outcome of an edit-and-resubmit (ADR 0090 §9). ``status`` is ``"resubmitted"`` (re-route:
    a new correlated child was ingressed) / ``"resent"`` (direct: a new outbound row) / ``"duplicate"``
    (the ``idempotency_key`` was already used — no new work). ``new_message_id`` is the correlated child
    (re-route) and ``outbox_id``/``to`` the direct delivery. Carries ids only, never a body."""

    message_id: str  # the ORIGIN (unchanged)
    status: str  # "resubmitted" | "resent" | "duplicate"
    reroute: bool
    new_message_id: str | None = None  # the re-ingressed correlated child (re-route path)
    to: str | None = None  # the alternate outbound (direct path)
    outbox_id: str | None = None  # the direct delivery's queue row


class PurgeResult(BaseModel):
    cancelled: int


class DeadLetterRow(PhiGatedModel):
    """One dead-lettered delivery (a message→destination that exhausted its retries)."""

    phi_gated_properties: ClassVar[frozenset[str]] = frozenset({"summary", "last_error"})

    outbox_id: str
    message_id: str
    channel_id: str
    destination_name: str
    attempts: int
    last_error: str | None
    failed_at: float  # when the delivery was dead-lettered (outbox.updated_at)
    control_id: str | None
    message_type: str | None
    received_at: float
    summary: str | None = None  # PHI-bearing (MRN/name); display is audited


class DeadLetterTarget(BaseModel):
    """One ``(inbound, outbound)`` pair a dead-letter replay would re-queue rows for."""

    channel_id: str
    destination_name: str


class DeadLetterList(BaseModel):
    """One page of dead deliveries, plus the two facts a bulk-replay control needs that no page of
    rows can supply (BACKLOG #1743 step 2). This docstring is the one statement of what they mean.

    ``replay_targets`` is every distinct pair a replay would re-queue rows for, over the WHOLE
    filtered set inside the caller's channel scope, not over ``dead_letters``. So a channel whose
    dead rows sit past this page still appears, and a row whose body retention erased does not.
    ``replayable_in_scope`` says whether any such pair exists across the caller's whole scope with
    the ``channel_id`` and ``destination_name`` filters dropped. Both are REQUIRED, so a second
    construction site cannot omit them and silently render no controls."""

    total: int
    limit: int
    offset: int
    dead_letters: list[DeadLetterRow]
    replay_targets: list[DeadLetterTarget]
    replayable_in_scope: bool


class ConnectionEventInfo(PhiGatedModel):
    """One connection/transport event (Corepoint-style log, #46): the connection name, transport,
    direction, event kind, peer IP, and a scrubbed reason. Read via the ``monitoring:read``-gated
    ``GET /events`` / ``GET /connections/{name}/events`` routes.

    Not PHI-free. ``reason`` is free text, scrubbed at the source and again at the store, and
    ``docs/PHI.md`` section 2 gives its column a protection level. Read the level there. So
    ``reason`` is gated on ``messages:view_summary`` and masked until a per-event reveal (BACKLOG
    #2443); every other field stays readable under ``monitoring:read``."""

    phi_gated_properties: ClassVar[frozenset[str]] = frozenset({"reason"})

    id: int
    ts: float
    connection: str
    transport: str
    direction: str  # 'inbound' | 'outbound'
    kind: str
    peer_host: str | None = None
    message_id: str | None = None
    reason: str | None = None


class ConnectionEventList(BaseModel):
    """One page of the event log and the total it sits in (BACKLOG #2438). ``total`` counts every
    event under the same filters and channel scope, so ``offset`` and ``limit`` place this page.
    ``GET /events`` returns it, and the console's ``/ui/events`` page reads it.

    ``before_id`` is the snapshot the page was read under: only events whose ``id`` is below it.
    A reader passes it back with the next ``offset``. The log is ordered by ``ts``, but ``id`` grows
    on insert, so the pin also holds when a burst flush lands an older ``ts`` among rows already
    paged. An id is safe to hand out here, unlike on the audit trail: every event row already
    carries its own."""

    total: int
    limit: int
    offset: int
    before_id: int | None
    events: list[ConnectionEventInfo]


class AlertInstanceInfo(PhiGatedModel):
    """One resolvable operator-alert instance (ADR 0044, #56): the alert type, connection label,
    severity, lifecycle status (open/acknowledged/resolved), the first/last-seen window + occurrence
    count, a scrubbed reason, and the ack/resolve audit fields. Read via the
    ``monitoring:diagnose``-gated ``GET /alerts/active`` route.

    Not PHI-free. ``reason`` is scrubbed free text, and ``docs/PHI.md`` section 2 gives its column a
    protection level. Read the level there. So ``reason`` is gated on ``messages:view_summary`` and
    masked until a per-alert reveal (BACKLOG #2443); the alert's type, state and window stay
    readable."""

    phi_gated_properties: ClassVar[frozenset[str]] = frozenset({"reason"})

    id: int
    event_type: str
    connection: str
    severity: str
    status: str  # 'open' | 'acknowledged' | 'resolved'
    first_seen: float
    last_seen: float
    count: int
    reason: str | None = None
    acked_by: str | None = None
    acked_at: float | None = None
    resolved_at: float | None = None
    # #143 — windowed NOTIFICATION-mute end-epoch (None/past = not suspended). Notification-only: a
    # suspended instance stays open/counted (it is still returned by GET /alerts/active).
    suspended_until: float | None = None


class AlertSuspendRequest(RequestModel):
    """Body for ``POST /alerts/{id}/suspend`` (#143) — the length of the NOTIFICATION-mute window. The
    window end is ``now + minutes·60``; the instance keeps firing into state (stays open/counted) — only
    re-alerts are silenced for the window. ``POST /alerts/{id}/resume`` takes no body."""

    # Bounded so an operator can't set an unbounded / absurd window: any positive number of minutes,
    # up to 30 days. The ceiling is named in `api.validation` because the /ui suspend form quotes it
    # back to the operator when it refuses a window (BACKLOG #1744).
    minutes: float = Field(gt=0, le=ALERT_SUSPEND_MINUTES_MAX)


class AlertInstanceList(BaseModel):
    """The active (open + acknowledged) operator-alert instances, newest ``last_seen`` first (ADR 0044),
    plus the store-computed aggregate over **every** such instance in the caller's scope."""

    #: This page of instances — at most ``limit`` of them.
    alerts: list[AlertInstanceInfo]
    #: Active instances in scope, counted in the store and NOT bounded by ``limit`` (BACKLOG #1564).
    #:
    #: **``total`` is a SECOND read, not a count of** ``alerts``, so the two are separate snapshots and
    #: ``len(alerts) <= total`` is NOT guaranteed: a concurrent ack or resolve between them can leave a
    #: full page beside a smaller total. Do not render "len(alerts) of total" off this pair without
    #: clamping — the sibling listings that use that phrasing count and page in one query, and this one
    #: does not. The nav alert bell is unaffected: it reads ``total`` alone and no rows at all.
    total: int
    #: The worst severity among all ``total`` of them, or ``None`` when there are none. Ranked in the
    #: store; ``store.AlertSummary`` carries why neither field may be derived from ``alerts``.
    worst_severity: str | None


class DeadLetterReplayRequest(RequestModel):
    # Connection names; they carry the connection-name rule so a value that could not name a
    # connection never reaches the store query (ASVS 1.3.3, 2.1.1 — BACKLOG #1108). The pattern
    # bounds length at 256 as well, so this keeps main's bound and adds the character rule.
    channel_id: ConnectionName | None = None  # scope replay to one inbound (None = all)
    destination_name: ConnectionName | None = None  # scope to one outbound (None = all)


class DeadLetterReplayResult(BaseModel):
    requeued: int


class PendingApprovalResponse(BaseModel):
    """Returned (HTTP 202) when a high-value action is held for dual-control approval (ASVS 2.3.5)
    instead of executing inline. A distinct second approver must release it via ``/approvals``."""

    approval_id: str
    operation: str
    status: str = "pending_approval"
    detail: str


#: Why the gate refuses a pending request's approve whoever approves it (vault BACKLOG #3192).
#: ``PendingApprovalInfo`` says what each value means.
ReleaseBlocked = Literal[
    "no_requester_id",
    "operation_unavailable",
    "not_gated",
    "params_unreadable",
    "params_no_requester",
    "params_no_fingerprint",
    "requester_not_authorized",
    "seal_failed",
]


class PendingApprovalInfo(BaseModel):
    """One open request in the approver's queue: ``pending`` (awaiting a second approver, unexpired)
    or ``interrupted`` (released, effects unknown, awaiting a resolve; BACKLOG #1562). For an
    interrupted row, ``approver`` released it.

    ``params`` are the parameters the hold captured, which a release re-runs (BACKLOG #2458), so an
    approver sees what it releases. They are operation metadata, never a message body; ``None``
    means the stored row could not be read as a JSON object, or, on a ``seal_failed`` row (below),
    that they are withheld.

    ``caller_is_requester`` is True when the caller raised this request, compared on the immutable
    user id as the self-approval refusal is (BACKLOG #2460, #1540). The engine refuses that caller's
    approve and resolve whatever this says; it lets a page stop offering them.

    ``release_blocked`` names why the engine refuses a ``pending`` request's approve whoever the
    approver is, or is ``None`` (vault BACKLOG #3192). Each value is a 409 the gate raises, in the
    order it raises them: ``no_requester_id`` (the row predates requester-id attribution),
    ``operation_unavailable`` (no such operation is registered), ``not_gated`` (dual control no
    longer gates the operation: ``[approvals].enabled`` is off, or the operation has left
    ``[approvals].operations``, read from the settings at listing time; the approve's 409 writes
    ``approval.no_longer_gated``), ``params_unreadable`` (the stored parameters cannot be read; the
    approve's 409 writes ``approval.params_unreadable``), ``params_no_requester`` (the operation's
    executor needs the requester's name, as at least a held purge's and reload's do, and these
    parameters carry none; vault BACKLOG #3217), ``params_no_fingerprint`` (the operation binds
    its release to a config digest the hold captured, as a held reload does, and these parameters
    carry none, or one not of the form the engine writes, so the release could only refuse every
    config; vault BACKLOG #3192), and
    ``requester_not_authorized``, which the gate raises after the dwell floor: the requester no longer holds the authority the operation needs, read when the queue is
    listed (BACKLOG #3189). A held reload or purge whose requester has since been channel-scoped is
    one. The listing writes no ``approval.stale_requester`` row; only an approve refused on it
    does. A listing that shows this value writes one ``approval.standing_shown`` row, naming the
    caller and these requests (vault BACKLOG #3747). The read can still report a requester account whose integrity seal fails, as any read
    of that account does. ``None`` does not promise a release. At least the self-approval
    refusal, the expiry, the dwell floor, a change to the requester's standing after the listing, a
    standing the listing could not read, a seal that fails after the listing and the operation's own refusals, such as a
    held reload whose config directory changed since the hold, are met only at release. It lets a page offer only the reject. It is ``None`` on
    an ``interrupted`` row.

    ``seal_failed`` (BACKLOG #3639; owner ruling 2026-10-26) marks a ``pending`` row that failed
    its integrity seal, for at least these causes: it was changed outside the engine, sealed under a
    store key this engine does not hold, or written before the store held a key. It is refused before every value above and is not released while it fails,
    and the reject closes it (BACKLOG #3638). Its ``params`` are ALWAYS ``None``, withheld rather than
    unreadable, ``approver`` and ``decided_at`` are ``None``, and its other values are shown as stored, unverified; ``caller_is_requester`` is
    False on it. ``ApprovalGate._seal_failed_entry`` is the source of record."""

    id: str
    operation: str
    label: str
    params: dict[str, Any] | None = None
    requester: str
    requested_at: float
    expires_at: float | None = None
    status: Literal["pending", "interrupted"] = "pending"
    approver: str | None = None
    decided_at: float | None = None
    caller_is_requester: bool = False
    release_blocked: ReleaseBlocked | None = None


class ApprovalList(BaseModel):
    approvals: list[PendingApprovalInfo]


#: What an operator may record for an ``interrupted`` release. One alias, so the JSON body, the
#: console's resolve path and its buttons cannot disagree (BACKLOG #2460).
ResolveOutcome = Literal["effects_applied", "effects_not_applied"]


class ApprovalResolveRequest(RequestModel):
    """What an operator found an ``interrupted`` release did (BACKLOG #1562 part B). The operation is
    never re-run, whichever is chosen."""

    outcome: ResolveOutcome


class ApprovalResolveResult(BaseModel):
    """The outcome of resolving an ``interrupted`` request. ``approved_by`` released it;
    ``resolved_by`` recorded what happened."""

    operation: str
    requested_by: str
    approved_by: str | None = None
    resolved_by: str
    outcome: ResolveOutcome
    status: Literal["resolved_applied", "resolved_not_applied"]


class ApprovalDecisionResult(BaseModel):
    """The outcome of approving or rejecting a pending request. On approval, ``result`` carries the
    executed operation's summary (e.g. ``{"requeued": 3}``)."""

    operation: str
    requested_by: str
    approved_by: str | None = None
    rejected_by: str | None = None
    result: dict[str, Any] | None = None


class ReloadRequest(RequestModel):
    # Directory of code-first config modules to load + apply. Optional: omitted/None reloads the
    # server's startup --config dir. Any value must lie within an allowed reload root (the
    # startup dir or [api].config_reload_roots) — the loader executes Python from it. Length-bounded
    # (ASVS 1.3.3); the allow-list confinement remains the real control (pipeline/path_confine.py).
    config_dir: FilesystemPath | None = None
    # dry_run: validate the graph against THIS environment (loads + build-checks connectors, which
    # resolves env() values for the target) and report the result WITHOUT swapping the live graph.
    # The promote pre-flight: catch a missing env value / bad spec before it goes live.
    dry_run: bool = False


class ReloadResult(BaseModel):
    """Summary of the graph that is now live after a reload — or, for a dry run, the graph that
    *would* go live (``dry_run=True``; ``running`` then reflects the still-current graph).

    ``degraded`` reports the third outcome (ASVS 2.3.3, BACKLOG #1111): the graph SWAPPED and a
    follow-on step did not complete, so ``failures`` names each one. A 200 with ``degraded`` True
    is not a clean reload — the new graph is live and an operator has a step to finish by hand.
    Reporting outright failure there would describe an engine that does not exist; reporting plain
    success would hide the step. The step labels are stable and PHI-free
    (``config_fingerprint``, ``reference_sync``, ``cluster_propagate``, ``outbound_close``, and
    ``audit`` when the ``config_reload`` audit row failed after the swap, BACKLOG #1940).

    ``restart_required`` names each settings trust anchor whose consumer loaded its bytes at start
    (for example ``[auth].ad_tls_ca_cert_file``) and whose file has changed on disk since. The
    reload checked the new file and passed it, but no reload rebuilds the consumer that loaded the
    old one, so the engine keeps trusting the old CA until it restarts (BACKLOG #2185, #3015).
    ``None`` means **not checked**: a dry run skips the settings preflight, so it cannot say.

    An empty list is narrower than "no restart needed": ``docs/SECURITY.md``, *What a reload's
    ``restart_required`` list covers*, says what it leaves out."""

    inbound: int
    outbound: int
    routers: int
    handlers: int
    running: bool
    dry_run: bool = False
    degraded: bool = False
    failures: list[str] = []
    restart_required: list[str] | None = None


class ConfigProvenance(BaseModel):
    """Provenance of the config graph the engine currently has loaded (ADR 0041 D1): the content
    ``fingerprint`` and best-effort git ``git_head`` captured at load, plus whether the on-disk config
    has since **drifted** from it. Read-only and non-secret — a one-way content hash and a commit sha,
    never resolved ``env()`` / ``MEFOR_VALUE_*`` values. ``loaded`` is False before any graph is loaded
    (or if the fingerprint could not be computed); ``drift`` still answers then, as its comment says."""

    loaded: bool
    fingerprint: str | None = None  # content hash of the loaded bundle (scheme mefor-cfg-fp:v3)
    git_head: str | None = None  # commit sha at load, when the config dir is a git work tree
    files: int | None = None  # number of files folded into the fingerprint
    #: The on-disk config now differs from what was loaded, or the two digests left out different
    #: files. ``None`` when a graph is running and either digest could not be taken, so nothing was
    #: compared: that is not clean, and ``loaded`` is false when it is the loaded digest (vault
    #: BACKLOG #3765). ``False`` when no graph is running.
    drift: bool | None = False
    #: How many files and folders the loaded digest or the on-disk digest left out as unreadable
    #: (vault BACKLOG #3765). Where both left out the same ones, ``drift`` says nothing about them.
    #: Where they differ, ``drift`` is true even on unchanged bytes, so a lock alone reads as drift.
    #: A count, not their names: this route answers a channel-scoped caller, and a config module is
    #: named for its connection. The ``config_loaded`` audit row names what the loaded digest left
    #: out.
    left_out_files: int = 0
    #: The refusal ``POST /config/reload`` gives THIS caller whatever it proves, or ``None`` when no
    #: such refusal applies (BACKLOG #3189). Today that is :data:`RELOAD_REFUSED_CHANNEL_SCOPED`
    #: for a channel-scoped caller. It is computed by the engine's own rule, so a page can stop
    #: offering a reload the engine will refuse, after the caller has spent a step-up, without
    #: re-deriving that rule. ``None`` does not promise a reload: at least ``config:deploy``, the
    #: step-up and the reload's own refusals are still met when it runs. REQUIRED, so no reading
    #: can leave it unstated.
    reload_refused: str | None


#: The 403 detail ``POST /config/reload`` gives a channel-scoped caller (BACKLOG #3189), and
#: ``ConfigProvenance.reload_refused`` for one.
RELOAD_REFUSED_CHANNEL_SCOPED = "channel-scoped users cannot reload the configuration"


class ConnectionRow(PhiGatedModel):
    """One endpoint (a channel's source, or one of its destinations) for the connections
    dashboard. Fields are role-dependent: source rows carry read/inbound-errored/idle and the
    listen peer/port; destination rows carry queue/written/dead/backlog/delivered-age and the
    remote peer/port. Unused fields are None so the UI can render blanks.

    Not PHI-free. ``error`` is live free text that ``docs/PHI.md`` section 2 rates, and the route
    needs only ``monitoring:read``. So ``error`` is gated on ``messages:view_summary`` and masked
    until a per-connection reveal (BACKLOG #2443); every other field, the ``errored`` count and
    the ``status`` word included, stays readable under ``monitoring:read``.

    On a count, ``0`` means "measured as zero" and ``None`` means "not measured on this row". ``None``
    never stands in for a zero (BACKLOG #1817). A count is ``None`` in at least these cases: the field
    does not apply to this row's role, or the row is a standalone destination row (its outbound has no
    edge row here) and the outbound has live traffic from an inbound this node does not run. A
    standalone row whose outbound has no such traffic reports ``0``. A standalone row never reports
    ``idle_seconds`` or ``delivered_age_seconds``, and on one ``backlog_seconds`` is ``0.0`` beside a
    measured zero and ``None`` beside ``None`` counts. On an edge row, ``backlog_seconds`` ``None``
    means queued with nothing draining, which can be a stall."""

    phi_gated_properties: ClassVar[frozenset[str]] = frozenset({"error"})

    role: str  # "source" | "destination"
    channel_id: str
    channel_name: str
    destination: str | None  # destination name; None for the source row
    name: str  # display name
    status: str  # "running" | "stopping" (outbound: operator-paused, an in-flight head still draining) | "stopped" (outbound: paused AND quiesced, OR the graph is not running at all, #1568/#1814, OR held down by a recorded STOP, such as a credential fault, until something re-arms the lane, not only an operator (RegistryRunner.outbound_stop_held), #5701 — so purge-eligibility is the separate ``paused`` field, never this word) | "failed" (start failed, ADR 0031) | "filtered" (DR run-profile parked it below [dr].priority_threshold, #61 ADR 0048) | "draining" | "not_deployed" (present in the graph but deployed=false, #233 ADR 0111 — never wired, deploying it is a config change; distinct from "stopped", which SHOULD be running) | "log_halted" (outbound: the engine cannot write its application log and has fail-closed, so NO lane delivers, #122 ADR 0189 — process-wide and NOT an operator pause; the fix is the disk, not this row's start button)
    direction: str  # "in" (source) | "out" (destination)
    method: str  # connection method/protocol, e.g. MLLP / File / TCP / REST
    peer: str | None  # MLLP host or file directory
    port: int | None
    queue_depth: int | None  # destination only: pending + inflight now
    # Seconds since the last receipt (source) or the last delivery (destination); None = none yet.
    idle_seconds: float | None
    alerts_active: int  # count of OPEN alert instances for this connection (ADR 0044, #56)
    errored: int | None  # source: inbound errors; destination: dead-lettered
    read: int | None  # source only: inbound received
    written: int | None  # destination only: delivered
    backlog_seconds: float | None  # destination only; None = unknown/stalled
    delivered_age_seconds: float | None  # destination only; age of oldest queued item
    simulated: bool | None = None  # destination only; True = egress-suppressed shadow lane (#15)
    # Destination-only operator-pause flag (connection controls). True = the outbound is operator-paused
    # AND fully quiesced (delivery stopped, zero in-flight), so its queue may be purged. Deliberately
    # INDEPENDENT of the collapsed display ``status`` above: a failed/filtered-but-paused outbound shows
    # status "failed"/"filtered" yet stays purge-eligible (``paused`` True). ``False`` for source rows and
    # for a running or still-"stopping" (not-yet-quiesced) outbound.
    paused: bool = False
    # Set when status == "failed" (why it failed to start, ADR 0031) or "filtered" (why the DR
    # run-profile parked it, #61 ADR 0048). Live free text that docs/PHI.md section 2 rates, which is
    # why GET /connections is served no-store (BACKLOG #1185). Gated and masked (BACKLOG #2443):
    # null without messages:view_summary, "****" with it, whole only on the reveal=<name> act.
    error: str | None = None
    # Destination-only, sharded deployments only (ADR 0073): the engine shard that owns claiming/
    # delivery for this outbound lane. None when unsharded (every lane is local) or for source rows.
    # Lets an operator watching a backlog on one shard's view see WHICH shard is responsible for
    # draining it (controls/purge for a non-owned lane 409 with the same owner).
    owner_shard: str | None = None
    # #131, BACKLOG #2623: the operator "object of interest" flag for the Flagged Objects filter.
    # Read from the store, and no engine path reads it. The console's filter does, which is the
    # reach ADR 0007's 2026-10-31 amendment records. None means the read failed, so the flag is
    # unknown, not unset, and a client must take it that way. Console-settable via
    # POST /connections/{name}/flag. Defaults to None so a row built without it says unknown, and
    # offers no toggle, rather than claiming a read that never ran.
    flagged: bool | None = None
    # #136 (ADR 0065 amendment): destination-only per-message "Waiting for Reply" display state — True
    # while this outbound's live connector is awaiting an MLLP ACK past its waiting_display_delay. DISPLAY
    # ONLY (no delivery effect); False for source rows, non-ACK-waiting connectors, and no-ack mode.
    # Additive + defaulted so an older client deserializes /connections unchanged.
    waiting_for_reply: bool = False


class ConnectionFlagRequest(RequestModel):
    """Body for ``POST /connections/{name}/flag`` (#131, BACKLOG #2623). ``direction`` disambiguates
    a name declared as both an inbound and an outbound."""

    flagged: bool
    direction: Literal["inbound", "outbound"]


class StatsResetTarget(RequestModel):
    """One connections-dashboard endpoint to reset, matching a row's (role, channel_id, destination).
    For ``source`` rows ``destination`` is ignored; for ``destination`` rows it is required."""

    role: Literal["source", "destination"]
    channel_id: ConnectionName
    destination: ConnectionName | None = None


class StatsResetRequest(RequestModel):
    """Reset the dashboard's cumulative counters for ``targets``, or for every connection (``all``)."""

    all: bool = False
    targets: list[StatsResetTarget] = Field(default_factory=list, max_length=MAX_MAP_ENTRIES)


class StatsResetResult(BaseModel):
    reset: int  # number of connection endpoints whose dashboard counters were reset


class StatsResponse(BaseModel):
    outbox_by_status: dict[str, int]
    # NOT-DONE rows (pending|inflight) across every stage (ingress + routed + outbound + response) — a
    # whole-pipeline drain gauge, vs outbox_by_status which sees only the outbound stage. Defaults to 0
    # so a client reading an older engine (no field) degrades gracefully.
    in_pipeline: int = 0
    # B11 connection-scale observability (read-only, additive): cumulative count of EMPTY claims — a
    # stage worker (router/transform/delivery) that claimed its lane and found it empty (a wasted DB
    # round-trip). Split into idle-poll re-SELECTs vs the per-commit wake-fanout (thundering herd); the
    # connection-scale report plots the herd slope (empty_claims_wake_fanout) distinctly from the
    # idle-poll floor. All default 0, so a client reading an older engine degrades gracefully and an
    # engine the harness never measures is byte-identical.
    empty_claims: int = 0
    empty_claims_idle_poll: int = 0
    empty_claims_wake_fanout: int = 0
    # BACKLOG #1270: claim ROUND-TRIPS the store aborted on a lock timeout. The operator-visible half
    # of that item: without it, a lane that has stopped claiming reads from outside exactly like an
    # idle system with no work. The split above classifies why the WORKER was awake and is
    # structurally blind to why the STORE returned nothing; this is the store-side axis.
    #
    # PER ATTEMPT, NOT PER LANE, AND IT NAMES NO LANE. Deliberately outside the empty_claims_* family
    # because it is a DIFFERENT UNIT: those three count lanes, this counts round-trips, and one
    # aborted 256-lane chunk adds 256 there and 1 here. Dividing one by the other is meaningless. The
    # claim's transaction rolled back before a row was read, so "at least one row this claim needed
    # was held" is the whole of what the store knows — which lane, and how many, are not knowable.
    # (#1270's first attempt shipped a per-lane field, name and log line that asserted otherwise.)
    #
    # ZERO IS NOT A CLEAN BILL, for two independent reasons. It is POOLED-MODE ONLY — the per-lane
    # workers never call claim_fifo_heads, so a per-lane engine reports zero forever. And only the
    # SQL Server 1222 yield produces the event at all: Postgres claims with FOR UPDATE SKIP LOCKED,
    # which does not abort, and SQLite's single-writer lock makes the case unobservable. Zero
    # therefore means NOT ESTABLISHED; do not render it as "no contention" — that is the empty-scan-
    # versus-clean-scan conflation this repo keeps meeting.
    claim_lock_timeouts: int = 0
    # BACKLOG #1270, the OTHER empty route: LANE claims that came back EMPTY because the store skipped
    # a due head it could not lock, so the lane waits for its next claim. Counts LANES,
    # like empty_claims_*. Zero is NOT ESTABLISHED either; see ClaimedHeads.head_skipped for why.
    claim_head_skips: int = 0
    # B11 wall #1 (executor saturation): the default ThreadPoolExecutor's submit-queue depth + in-flight
    # ("busy") count — observable ONLY when the connection-scale harness installs its default-sized boot
    # shim (loop.set_default_executor); ``None`` on a normal engine (no shim), so production /stats is
    # byte-identical. The router/transform workers run route_only/transform_one via asyncio.to_thread on
    # that shared pool, so queue_depth > 0 means the pool is saturated (the wall).
    executor_queue_depth: int | None = None
    executor_busy: int | None = None
    # A1 live cost counters (read-only, additive): cumulative physical transactions committed
    # (``committed_txns`` — the 3+2H+2N-per-message cost-model currency, ADR 0051) and raw/payload body
    # strings durably written (``body_copies`` — the 2+H+N-per-message amplification) since store open.
    # Both default 0 so a client reading an older engine (no field) degrades gracefully; the Postgres
    # backend reports 0 (counting is wired on SQLite + SQL Server).
    committed_txns: int = 0
    body_copies: int = 0
    # ADR 0157 C3: terminal queue resolves rejected by the H1 leader-epoch fence (Postgres and SQL
    # Server; 0 on SQLite). Non-zero == a superseded ex-leader was stopped mid-write. MUST be
    # declared here, because
    # this model takes Pydantic's default extra='ignore', so an undeclared kwarg is dropped SILENTLY
    # and /stats would never grow the field.
    fenced_writes: int = 0
    # #122 (ADR 0189): OUTBOUND rows the pooled claim gate refused while the delivery tier was halted.
    # The runner property of the same name owns the reading rule; the two things an operator must not
    # infer from this number are that a small count is a defect (the latch is set before the lanes are
    # paused, so a claim in flight across that window lands here legitimately) and that zero is a clean
    # bill (POOLED ONLY — a per_lane engine reports zero forever).
    halted_claim_gate_hits: int = 0


class MetricsHistorySample(BaseModel):
    """One point-in-time metrics sample for the console trend charts (BACKLOG #76, ADR 0065 amendment).
    ``ts`` is epoch seconds; ``outbox_by_status`` is the outbound-row count by status at that instant.
    Aggregate counts only — **never** a message field or body (no PHI)."""

    ts: float
    outbox_by_status: dict[str, int] = Field(default_factory=dict)


class MetricsHistoryResponse(BaseModel):
    """A bounded, in-memory ring of :class:`MetricsHistorySample` for the console trend charts (#76).
    Oldest-first; fed by the existing ~1s ``/ws/stats`` sampler (no durable table — ``store_schema``
    stays false — and no PHI). ``capacity`` is the ring's maximum retained sample count."""

    samples: list[MetricsHistorySample] = Field(default_factory=list)
    capacity: int = 0


class GraphNode(BaseModel):
    """One node in the by-name data-flow graph (BACKLOG #76, ADR 0065 amendment). ``kind`` is one of
    ``inbound``/``router``/``handler``/``outbound``; ``status`` is the LIVE connection status for an
    inbound/outbound node (``running``/``stopping``/``stopped``/``failed``/``filtered``/``draining``/
    ``not_deployed``/``log_halted``) and ``None`` for a router/handler node. Names + status only — no
    PHI. The colour a console derives from ``status`` is live-derived, never operator-assigned (that is
    BACKLOG #79)."""

    name: str
    kind: str
    status: str | None = None


class GraphEdge(BaseModel):
    """One directed edge ``source`` → ``target`` in the data-flow graph (BACKLOG #76). ``provenance`` is
    ``declared``/``literal``/``heuristic`` (from :func:`messagefoundry.config.graph.build_wiring_graph`)."""

    source: str
    source_kind: str
    target: str
    target_kind: str
    provenance: str


class GraphResponse(BaseModel):
    """The static by-name wiring graph (BACKLOG #76, ADR 0065 amendment): the Registry edge set from
    :func:`messagefoundry.config.graph.build_wiring_graph` with each connection node's LIVE status joined
    in. Read-only (``monitoring:read``); it constructs **no** ``channel``/``route`` bundling object
    (CLAUDE.md §1) and carries **no** message body. ``dynamic`` lists the ``kind:name`` elements whose
    full target set is not statically resolvable (their edge list may be incomplete — surfaced, never
    silently dropped)."""

    nodes: list[GraphNode] = Field(default_factory=list)
    edges: list[GraphEdge] = Field(default_factory=list)
    dynamic: list[str] = Field(default_factory=list)


class Health(BaseModel):
    status: str = "ok"
    # WP-L3-07 (ASVS 13.4.6): the build version is a fingerprinting detail, disclosed only to an
    # authenticated caller. A tokenless liveness probe gets ``status`` with ``version`` omitted/None.
    version: str | None = None
    # The client address the ENGINE observes for this request, echoed ONLY when
    # [security].allowed_client_networks is in use (None — and omitted from nothing else — by default,
    # so a stock deployment's /health is unchanged). ``/health`` is exempt from the network gate
    # precisely so a locked-out operator can curl it and read this: it is the one self-service answer
    # to "which address is the engine actually matching?", which also immediately exposes a reverse
    # proxy or NAT that is rewriting the source. Disclosing the caller's own address to the caller
    # reveals nothing it does not already know.
    observed_client: str | None = None


class EngineInfo(BaseModel):
    """Inbound-only engine counters (vs :class:`EngineKpis`, which combines inbound + outbound).

    ``uptime_seconds`` is ``0.0`` until the engine has STARTED (``Engine.started_at`` is unset), so
    ``uptime_seconds > 0`` is the supported "this engine has started" test, and the console's health
    rollup keys its empty-graph warn on exactly that. It is NOT monotonic: ``/status`` derives it as
    ``max(0.0, time.time() - started_at)`` off the WALL clock, so a backwards step (an NTP
    correction on a long-running box) reads ``0.0`` on an engine that HAS started, until the clock
    catches up. A gate written as ``> 0`` therefore stays silent for that window rather than firing
    wrongly, which is the safe direction for one. Do not restate this as "uptime only grows": that
    reading invites the next gate to be built on it the other way round, where the same clock step
    produces a false alarm instead of a held one.

    ``channels_failed`` counts the DEPLOYED inbound connections that failed to build or bind at start
    (ADR 0031 isolation — the engine came up and serves the rest of the graph). It is an estate-wide
    count, exactly like ``channels_total`` / ``channels_running`` beside it. It is a SUBSET of
    ``channels_stopped``, never a fourth bucket: a connection that failed to start is not running, so
    ``channels_stopped == channels_total - channels_running`` already counts it. Do not add the two.

    ``channels_failed_names`` is the subset of those names the CALLER is authorized to see, so it can
    be shorter than ``channels_failed`` and empty while the count is not. ``/connections`` hides an
    out-of-scope inbound's name from a channel-scoped caller, and this field must not become a side
    channel around that; the count itself discloses nothing ``channels_total`` does not. Names only,
    never the failure reason — a reason is a raw exception string and this field renders into a
    tooltip.

    ``stages_degraded`` maps a pooled pipeline stage (``ingress``/``routed``/``outbound``/
    ``response``) to why it is not draining: its claimer task died and has not recovered (BACKLOG
    #1609). The engine respawns the claimer itself, so after one death the entry is brief; after
    repeated deaths it stays until the claimer has run cleanly for a while. No connection names, and
    the reason names only the task and the exception TYPE, so it needs no channel scoping.

    ``fhir_lookups_failed`` names each ``FhirLookup`` that failed to start and is isolated (vault
    BACKLOG #3008): every Handler call to it fails closed until a reload or a restart builds it.
    Names only, never the reason, for the reason ``channels_failed_names`` gives. A lookup belongs
    to no channel, so only an estate-wide caller gets the names; a channel-scoped one gets ``[]``.

    All four are additive + defaulted, so an older client deserializes ``/status`` unchanged."""

    version: str
    uptime_seconds: float
    pid: int
    channels_total: int
    channels_running: int
    channels_stopped: int
    outbox_by_status: dict[str, int]
    channels_failed: int = 0  # deployed inbounds that failed to start (ADR 0031), estate-wide
    channels_failed_names: list[str] = Field(default_factory=list)  # the caller-visible subset
    stages_degraded: dict[str, str] = Field(default_factory=dict)  # BACKLOG #1609
    fhir_lookups_failed: list[str] = Field(default_factory=list)  # vault BACKLOG #3008


class EngineKpis(BaseModel):
    """Engine-wide TOP-LINE roll-up KPIs (#93) — the single-glance headline no per-connection metric
    gives, surfaced first-class on ``/status`` (and the console Engine Status page + the #75 dashboard).

    ``messages_total`` is the total messages the engine has received (store-wide, process lifetime);
    ``connections_total`` / ``connections_running`` / ``connections_stopped`` combine **both** inbound
    and outbound endpoints (vs :class:`EngineInfo`.channels_*, which count inbound only);
    ``messages_per_second`` is the engine-wide drain rate, derived by **reusing the same
    ``recent_done`` rate window** that already powers the dashboard's per-destination backlog ETA (no
    second sampler). Additive + defaulted so an older client deserializes ``/status`` unchanged.

    ``connections_not_deployed`` (#233, ADR 0111) counts endpoints present in the graph but
    ``deployed=false`` — never wired, never a lane. Such a connection is deliberately EXCLUDED from
    ``connections_total`` (it is in the registry but is not a lane), so the running/stopped split keeps
    counting only lanes and the ``connections_stopped == connections_total - connections_running``
    identity holds unchanged. Without the exclusion, a not-deployed connection would inflate
    ``connections_stopped`` and read as "should be running, isn't" — the exact confusion this state
    exists to remove."""

    messages_total: int = 0
    connections_total: int = 0  # DEPLOYED inbound + outbound endpoints (not-deployed excluded)
    connections_running: int = 0
    connections_stopped: int = 0
    connections_not_deployed: int = 0  # #233: present in the graph, deployed=false; not a lane
    messages_per_second: float = 0.0  # engine-wide, from recent_done / rate_window


class DbInfo(BaseModel):
    path: str
    size_bytes: int  # db file + -wal + -shm
    # None = unmeasurable -- see DbStatus.disk_free_bytes (BACKLOG #1563). Required, not defaulted
    # like `synchronous` below: that default exists for wire compatibility, and this field has never
    # been optional on the wire, so a caller must say which of the two it means.
    disk_free_bytes: int | None
    # Which reading disk_free_bytes is, as the backend states it: the values of the store's
    # DiskFreeStatus, spelled out here so the API models import nothing from the store (BACKLOG
    # #1563). Required for the reason disk_free_bytes is: a caller must say which case it means.
    disk_free_status: Literal["observed", "not_applicable", "unobservable"]
    journal_mode: str
    messages: int
    events: int
    # The audit_log row count. None for a caller without users:manage (BACKLOG #1131): the count
    # includes the hidden lock rows, so it minus the rows GET /audit returns is their number.
    audit: int | None
    # SQLite durability mode (PRAGMA synchronous): "normal" (shipped default) or "full"; None on the
    # server backends (a SQLite-only knob). Read-only observability (B7) so a status reader / load run
    # records which durability mode it measured. Defaulted so older clients deserialize unchanged.
    synchronous: str | None = None

    @model_validator(mode="after")
    def _figure_exactly_when_observed(self) -> DbInfo:
        # The pair DbStatus.__post_init__ enforces, refused here too, so a reader of the wire
        # model never has to decide which half of a contradiction to trust (BACKLOG #1563).
        if (self.disk_free_status == "observed") != (self.disk_free_bytes is not None):
            raise ValueError(
                f"disk_free_status={self.disk_free_status!r} contradicts"
                f" disk_free_bytes={self.disk_free_bytes!r}"
            )
        return self


class LogInfo(BaseModel):
    """App-log storage metering for the configured ``[logging].log_dir`` (#50), mirroring
    :class:`DbInfo`'s DB-side ``size_bytes`` / ``disk_free_bytes``. **Metadata only — never any log
    content** (no PHI). Present only when a log directory is configured; when the engine logs to stdout
    (captured off-process by NSSM) the ``logs`` field on :class:`SystemStatus` is ``None``.

    **Three states, deliberately, and they used to be two** (BACKLOG #1563). ``logs is None`` means no
    log directory is CONFIGURED. A ``LogInfo`` whose fields are ``None`` means one is configured but
    the metering PROBE failed. A field holding ``0`` is a real measured zero. Collapsing the middle
    case into a bare ``None`` hid a vanished log directory behind the stdout-only answer."""

    path: str
    # None = unmeasurable (see DbStatus.disk_free_bytes). The two halves fail independently: a
    # readable directory on an unstattable mount yields a size with no free space, and vice versa.
    # Total bytes of regular files under the log directory (one level). Also None for a caller
    # without users:manage (BACKLOG #1131): the total counts the audit copies of hidden lock rows.
    size_bytes: int | None
    disk_free_bytes: int | None  # free space on the log directory's filesystem


class LogSinkInfo(BaseModel):
    """Health of one guarded **application-log sink** (BACKLOG #122, ADR 0162).

    The pull-side counterpart of the ``log_write_failed`` alert, and the reason it is worth having:
    the other two channels can both be down at once — a log line about a broken log sink may never
    land, and an engine with no notifier configured sends no page — but ``/status`` answers over HTTP
    from process memory, which an application-log failure does not touch. ``state`` is ``healthy`` /
    ``rolled`` (stage 1 absorbed a write failure and healed) / ``unwritable`` (stage 2 — the
    replacement failed too, or the sink keeps needing rolls; ADR 0162 section 1 and its amendment B
    say when). The published ``state`` may include the flap latch of amendment B, so a sink can
    read ``unwritable`` here while its own state is ``rolled``. The stop decision does not read
    this published state: it reads each sink's own state, under ``[logging].on_write_failure``,
    so ``unwritable`` here does not by itself mean connections were stopped. **Metadata only —
    never any log content** (no PHI): a sink label, a state, a count, a scrubbed reason and a path."""

    sink: str  # "stdout" | "file"
    state: str  # "healthy" | "rolled" | "unwritable"
    rollovers: int
    last_event: str | None = None  # safe_exc-scrubbed cause, never record content
    last_event_at: str | None = None  # ISO-8601 UTC
    rolled_aside: str | None = None  # where the broken file was renamed to


class LogForwarderInfo(BaseModel):
    """Health of the **off-box log forwarder** in THIS process (BACKLOG #2612).

    The pull-side counterpart of the ``log_forward_failed`` alert, read from process memory, so it
    still answers when the collector does not. ``state`` is ``healthy``, ``unconfirmed``,
    ``degraded`` (``send_failing`` is set, the spool cannot be read, or a record was lost since this
    process started; the last does not clear while the forwarder runs) or ``not_installed`` (a
    configured forwarder did not start or has stopped, so it sends nothing). What each count
    measures, and what it reads in each state, is stated once, on
    :class:`~messagefoundry.logging_setup.ForwarderStatus`. Under engine shards each process has
    its own forwarder, and this is the one that answered.

    **A UDP forwarder is never ``healthy``.** Over UDP a send is counted as failed only when it
    raises an error on this host (BACKLOG #5923), so the engine cannot see a record lost on the
    wire. ``delivery_confirmed`` is then ``False``, and a forwarder with no fault seen reads
    ``unconfirmed``. A send that raises a network error, such as ``ENETUNREACH``, sets
    ``send_failing``. It reaches ``lost`` at least as ``unsent`` with no spool, or as
    ``spool_dropped`` when the spool refused it; a spool that took the record holds it unsent.
    A datagram too large to send (``EMSGSIZE``) never sets ``send_failing``: it is dropped as
    undeliverable, is not kept for a retry, and is counted in ``undeliverable``, so in ``lost``.

    **Counts and fixed words only**: never a record, a collector address or an error text."""

    state: str  # "healthy" | "unconfirmed" | "degraded" | "not_installed"
    installed: bool
    delivery_confirmed: bool = True  # False over UDP: a datagram lost on the wire is not visible
    start_failure: str | None = None  # "permanent" | "transient"; why it is not installed
    send_failing: bool = False  # the last send, or a deferred start's connect, hit a network error
    lost: int = 0  # the five loss counts below, added up; a floor
    queued: int = 0  # on the hand-off queue now, both lanes, capped at the smaller lane bound
    queue_dropped: int = 0  # dropped because their lane of the hand-off queue was full
    unsent: int = 0  # a network error cost them, with no spool to keep them
    undeliverable: int = 0  # dropped: a datagram too large to send, or not a network error
    spool_dropped: int = 0  # the on-disk spool was full or refused the write
    spool_skipped: int = 0  # spooled records found torn, malformed or gone
    spool_read_errors: int = 0  # spool reads that failed; those records are held, not lost
    spool_read_faulted: bool = False  # the last spool read failed


class LogLevelInfo(BaseModel):
    """Runtime log-verbosity state (BACKLOG #171, ADR 0130). ``level`` is the current effective root
    level; ``configured`` is the startup ``[logging].level`` baseline a restart returns to; ``levels`` is
    the accepted set for the control. **Not PHI** — level names only."""

    level: str
    configured: str | None = None
    levels: list[str]


class LogLevelUpdate(RequestModel):
    """PATCH body for the runtime verbosity control (BACKLOG #171): the new root/uvicorn level. Ephemeral
    — the override resets on process restart, and NOT on ``/config/reload`` (ADR 0130 §1)."""

    # The authority for which names are legal is ``logging_setup.LOG_LEVELS``, which the route calls
    # and 4xxs on; this only fixes the shape (BACKLOG #1108).
    level: LogLevelName


class LogTailPage(BaseModel):
    """One page of the **redacted** application-log tail for the in-console viewer (BACKLOG #171, ADR
    0130). ``lines`` are already passed through ``support.redact`` (HL7/DOB/name + secret spans scrubbed),
    oldest-first within the page; ``offset`` counts lines back from the END of the newest log file and
    ``total_lines`` is that file's line count, so the viewer can page. ``available`` is False when no
    ``[logging].log_dir`` is configured or no readable log file exists (the viewer degrades gracefully).
    Best-effort redaction — a residual single-token identifier can survive, so this route is RBAC-gated +
    audited like a message view. **That residual includes an operator USERNAME**, which the engine's own
    settings classifier calls a credential; BACKLOG #1475 and the exclusion table in
    ``tests/test_log_redaction_secret_domain.py`` record why the username class is deliberately not
    scrubbed. Stated here as well as on the support bundle because both surfaces share this one
    redactor, so whatever survives it surfaces twice."""

    lines: list[str]
    total_lines: int
    offset: int
    limit: int
    available: bool


class UpdateInfo(BaseModel):
    """No-network version-update result (#30, ADR 0026): the running version vs the installed/pinned
    one + the derived ``update_available`` bool. Carries **only version strings** — no PHI, no
    dependency list. Present on :class:`SystemStatus` only when ``[update_check]`` is enabled and the
    runner has produced a result; ``None``/absent otherwise (so the payload is unchanged when off)."""

    current_version: str
    pinned_version: (
        str | None
    )  # None in a source/checkout run with no installed-distribution metadata
    update_available: bool


class PoolWaitInfo(BaseModel):
    """Connection-pool acquire-WAIT percentiles in milliseconds — the PRIMARY connection-scale
    pool-wait signal (B11). The time a stage worker spends waiting for a pooled connection grows
    monotonically with worker contention once the pool saturates (where size/idle occupancy can't tell
    500 connections from 1500), so these percentiles are the load-bearing wall metric."""

    count: int  # number of acquire() waits sampled since engine start
    p50_ms: float
    p95_ms: float
    p99_ms: float
    max_ms: float
    mean_ms: float


class ClaimPoolInfo(BaseModel):
    """The ADR 0114 dedicated-claim-connection holder snapshot (SQL Server only, the
    ``fifo_claim_prepared`` sub-lever). These connections live OUTSIDE the main pool — an aioodbc
    pool cannot retain a cursor across acquire/release — so without this additive sibling the B11
    connection-budget arithmetic would under-count the store's real connection footprint."""

    open: int  # holders currently open (borrowed + idle)
    idle: int  # holders sitting in the per-stage free lists
    opened_total: int  # lifetime opens (a reopen after a discard counts again)
    discarded_total: int  # lifetime discards (cancellation / unclassified errors only)


class PoolInfo(BaseModel):
    """A **server-only** connection-pool snapshot (B11), surfaced as the additive ``pool`` field on
    :class:`SystemStatus`. ``None`` on SQLite (no pool — it has a single writer + lockfree read
    connections, not a contended pool), so an older client deserializes ``/status`` unchanged. Carries
    the PRIMARY acquire-wait percentiles plus a secondary size/idle occupancy ("is it saturated":
    ``idle == 0`` at the wall). Read-only observability — never affects routing or disposition."""

    backend: str  # "postgres" | "sqlserver"
    max_size: int  # the configured pool maximum
    size: int  # connections currently open in the pool
    idle: int  # currently-free connections (idle == 0 ⇒ saturated)
    acquire_wait: PoolWaitInfo  # PRIMARY: acquire() wait-time percentiles
    # ADR 0114 sub-lever B: the out-of-pool dedicated claim holders. Additive + None unless
    # fifo_claim_prepared is effectively active on SQL Server, so existing clients are untouched.
    claim_pool: ClaimPoolInfo | None = None


class ClaimProcInfo(BaseModel):
    """The ADR 0114 sub-lever A (``fifo_claim_proc``) startup-gate verdict — AC-7's **degraded
    gauge**, surfaced as the additive ``claim_proc`` field on :class:`SystemStatus`.

    ``None`` on every backend without the lever and on SQL Server when the flag is off, so "not
    requested" reads differently from "requested and degraded". When ``effective`` is False,
    ``degraded_reason`` says why the store fell back to the shipped ad-hoc batch — claims keep
    flowing either way, so this is a performance-lever gauge, not a health alarm.

    Metadata only: proc names, a head-form word, and the gate's own reason string — no message
    content and no PHI."""

    effective: bool  # the gate passed; pooled claims run through the procs
    degraded_reason: str | None = None  # why it degraded to the batch; None when effective
    # proc name -> the stored head form the deployed module matched ("rewritten" | "verbatim").
    # "verbatim" means this server does NOT rewrite CREATE OR ALTER — no engine measured to date
    # does, so it is worth reporting; it is an engine difference, not a fault.
    head_forms: dict[str, str] = Field(default_factory=dict)


class SystemStatus(BaseModel):
    engine: EngineInfo
    # Engine-wide top-line roll-up KPIs (#93): total messages, combined in+out connection count with
    # running/stopped breakdown, and the engine-wide msg/s rate (reusing the recent_done window).
    # Additive + defaulted so an older client deserializes /status unchanged.
    kpis: EngineKpis = EngineKpis()
    db: DbInfo
    # App-log disk metering (#50), alongside the DB metrics. ``None`` when no [logging].log_dir is
    # configured (the engine logs to stdout under NSSM) or the directory is unreadable — never raises.
    logs: LogInfo | None = None
    # #122 (ADR 0162): per-sink application-log WRITE health — the "can the engine still log?" question,
    # which the byte/free-space metering above deliberately does not answer. Empty when logging was not
    # configured through configure_logging (an embedding/test), so the existing payload is unchanged.
    log_sinks: list[LogSinkInfo] = []
    # BACKLOG #2612: the off-box log forwarder's health. ``None`` when no forwarder is configured,
    # so "not configured" and "configured but absent" cannot be confused.
    log_forwarder: LogForwarderInfo | None = None
    # No-network version-update signal (#30, ADR 0026). Additive + ``None`` when [update_check] is
    # disabled or the runner hasn't produced a result yet, so the existing payload is unchanged when off.
    update: UpdateInfo | None = None
    # B11 connection-scale observability: a SERVER-ONLY connection-pool snapshot (acquire-wait
    # percentiles + size/idle occupancy). Additive + ``None`` on SQLite (no pool) so the existing
    # payload is unchanged on the default backend and an older client deserializes /status unchanged.
    pool: PoolInfo | None = None
    # ADR 0114 AC-7's degraded gauge: whether the SQL Server proc claim path is effectively active,
    # and why not when it isn't. Additive + ``None`` on every backend without the lever and whenever
    # [store].fifo_claim_proc is off, so the default payload is unchanged.
    claim_proc: ClaimProcInfo | None = None


class IntegrityResult(BaseModel):
    ok: bool
    detail: str


class ClusterStatus(BaseModel):
    """This node's cluster posture (Track B Step 7), from the cheap in-memory coordinator gates — no DB
    round-trip. ``clustered`` is False on a single node (NullCoordinator), where ``is_leader`` is always
    True and ``config_version`` is 0. ``role`` (Workstream A5) is the operator-facing active-passive
    role: ``"single-node"`` when not clustered, else ``"primary"`` when this node is the leader (it runs
    the graph) or ``"standby"`` when it is a warm follower (no listeners bound, no workers running)."""

    node_id: str
    clustered: bool
    is_leader: bool
    role: str
    config_version: int
    # Whether a stepdown on this node would SEND the lease-release write (BACKLOG #1988), published so
    # a client never judges lease liveness from ``lease_expires_at``, which is on the DB clock. The
    # coordinator's ``may_own_lease_row()``; its Protocol docstring in pipeline/cluster.py is the
    # source of record for when it is True. It means "may own": the stepdown can still answer 409.
    owns_lease_row: bool = False


class ClusterNode(BaseModel):
    """One node in the cluster (Track B Step 7). ``is_leader`` is the DERIVED live leader (the durable
    ``nodes.is_leader`` heartbeat flag filtered for freshness, so a crashed ex-leader's stale flag is not
    reported). ``started_at``/``last_seen`` are epoch seconds, ``None`` only for the single-node
    synthetic self-entry."""

    node_id: str
    host: str | None
    pid: int | None
    status: str
    started_at: float | None
    last_seen: float | None
    is_leader: bool
    # Leader-preference config (ADR 0096). ``acquire_delay_seconds`` = this node's take-over-of-expired
    # handicap (0.0 = none); ``promotable`` = whether it may ever become leader (False = a non-promotable
    # standby). Defaulted so single-node / older clients stay valid.
    acquire_delay_seconds: float = 0.0
    promotable: bool = True
    # Whether ``last_seen`` was inside ``node_timeout_seconds`` at the read: the engine's own verdict,
    # the one the stepdown's promotable-sibling check uses (BACKLOG #1509), published so a client never
    # re-derives freshness from ``last_seen`` with a threshold of its own. False on the single-node
    # synthetic self-entry, which has no heartbeat.
    fresh: bool = False


class ClusterNodeList(BaseModel):
    """Cluster membership (Track B Step 7). ``leader_node_id`` is the node_id of the single derived
    leader (from the ``nodes.is_leader`` heartbeat flag), or ``None`` if no fresh node currently holds
    it. ``lease_owner`` / ``lease_expires_at`` (Workstream A5) are the **authoritative** leadership-lease
    state — who holds the self-fencing lease and the DB-clock epoch at which it expires (when a standby
    could acquire if the leader stops renewing). ``lease_owner`` normally equals ``leader_node_id``; a
    brief divergence during failover is expected (the lease is the source of truth). ``lease_expires_at``
    is ``None`` single-node (no lease)."""

    nodes: list[ClusterNode]
    leader_node_id: str | None
    lease_owner: str | None
    lease_expires_at: float | None


class ClusterStepdownRequest(RequestModel):
    """The body of ``POST /cluster/stepdown`` (ADR 0056). No body, or ``{}``, means ``force=false``.

    ``force`` overrides exactly one refusal: the ``412`` a stepdown gets when no other promotable node
    has a fresh heartbeat (BACKLOG #1509), so an operator can drain the last such node on purpose. It
    does NOT override the ``400`` on a deployment that is not clustered, where no lease exists, nor
    the ``409`` on a node that is not the leader, where there is nothing to drain. A forced stepdown
    is the same clean lease release, not the immediate fence ADR 0056 first sketched. Because this is
    a :class:`~messagefoundry.api.request_model.RequestModel`, an unknown field is refused with 422
    rather than silently ignored."""

    force: bool = False


class ClusterStepdownResult(BaseModel):
    """The result of a planned failover (ADR 0056). ``node_id`` is the node the call was made against.
    ``was_leader`` and ``released_at`` are what the coordinator's ``step_down_leadership()`` RETURNED,
    never a prior ``is_leader()`` read: a fence or a lost-lease tick can flip leadership between the
    read and the release, so a pre-read could report a failover that released nothing.
    ``released_at`` is the epoch-seconds instant this call cleared the in-memory leader flag,
    ``None`` when the flag was already clear, which includes a self-fenced drain. Cluster metadata only — no PHI.

    ``lease_released`` says whether the release expired a lease row naming this node (BACKLOG
    #1508). It differs from ``was_leader`` in the self-fence window, where the node has already
    cleared its in-memory flag while its row is still live: that stepdown reads ``was_leader=false,
    lease_released=true`` and answers ``200``, because releasing the row is the drain. A ``409``
    means both are false.

    ``new_leader_eligible`` says whether another promotable node had a fresh heartbeat in the
    membership read taken before the release, the same read the ``412`` refusal checks. It names no
    successor: at the instant of release no standby has acquired yet, so the caller still re-polls
    ``GET /cluster/nodes`` and watches the lease move. On a ``200`` it is false only when ``force`` was
    set, and ``force`` is echoed because the audit row IS this body, so the record shows the
    override."""

    node_id: str
    was_leader: bool
    released_at: float | None
    lease_released: bool
    new_leader_eligible: bool
    force: bool


class DrStatus(BaseModel):
    """Third-tier DR standby posture (#61, ADR 0048). ``enabled`` = this deployment is a DR box at all
    (``[dr].enabled``); ``active`` = it is currently serving under the DR run-profile (the priority feeds
    are bound, the rest report ``status:"filtered"``); ``threshold`` is ``[dr].priority_threshold``;
    ``activation_mode`` is always ``"manual"`` in this slice (``auto`` is rejected at config load). A
    non-DR deployment reports ``enabled=false`` / ``active=false``."""

    enabled: bool
    active: bool
    threshold: str
    activation_mode: str
    #: The steps the activation that made the box active left unfinished, such as
    #: ``outbound_close`` (engine PR 2815); empty while the box is not active.
    failures: list[str] = []


class ServiceStatusInfo(BaseModel):
    """The engine's own hosting-service (NSSM) run state (L6a, ADR 0065). ``enabled`` reflects
    ``[service].report_status``; when off, no query runs and ``state`` is ``"disabled"``. Otherwise
    ``state`` is ``running`` / ``stopped`` / ``not_installed`` / ``unknown`` / ``unavailable`` (off
    Windows or when ``sc`` can't run). Read-only, ``monitoring:read``; carries no PHI and no secret."""

    enabled: bool
    state: str
    service_name: str


class DrActionResult(BaseModel):
    """The PHI-free outcome of a ``POST /dr/activate`` or ``/dr/release`` (#61, ADR 0048): the new
    posture plus, for an activation, the verified cold-seed archive name + restore-verify status + the
    new audit-chain segment marker hash. Paths/counts/one-way fingerprints only — never a body or key
    bytes."""

    action: str  # "activate" | "release"
    active: bool
    threshold: str
    archive: str | None = None
    verify_status: str | None = None
    seed_segment: str | None = None
    vip_hook_ran: bool = False
    #: Release only: the staged-queue depth left when the drain ended, held rows included. More
    #: than ``held_on_parked_outbounds`` means the drain gave up at its bound and those rows stay
    #: queued (vault BACKLOG #2752).
    depth_left: int | None = None
    #: Release only (vault BACKLOG #3067): whether every drainable row drained, and how many rows
    #: stay held on outbounds the engine parks. A release that did not drain says so here.
    drained: bool | None = None
    held_on_parked_outbounds: int | None = None
    #: Activate only (engine PR 2815): the profile is live and a follow-on step did not complete,
    #: so ``failures`` names each, with the step labels ``ReloadResult.failures`` uses, such as
    #: ``outbound_close``. A 200 with ``degraded`` True is not a clean activation.
    degraded: bool = False
    failures: list[str] = []


class DrActivateRequest(RequestModel):
    """Request body for ``POST /dr/activate`` (#61 / BACKLOG #102, ADR 0048). Both fields are optional so
    an empty body still reaches the fail-closed cold-seed step (a missing seed then aborts as before).

    ``archive`` overrides ``[dr].seed_archive`` (the runbook may pass the chosen #60 backup). It must
    lie under ``[dr].seed_dir``, and is refused while that setting is empty (vault BACKLOG #2581).
    ``dba_attests_restored`` is the operator's explicit, per-activation attestation that a DBA has restored
    the server-DB ``mefor`` database for THIS failover — REQUIRED on a Postgres/SQL Server store (the
    config-only cold-seed archive cannot restore/verify a DBA-managed DB), IGNORED on SQLite (the archive
    verifies the whole store). It is deliberately a per-request field, not a static ``[dr]`` setting: a
    permanent config attestation would be no attestation at all. NOTE: even when ``true`` the engine's live
    restore-provenance probe still fails closed against a fresh/unrestored DB (defense in depth); the
    attestation does NOT prove the restore's vintage or completeness — that rests on the DBA runbook
    (BACKLOG #102)."""

    archive: FilesystemPath | None = None
    dba_attests_restored: bool = False


class AiPolicy(BaseModel):
    """The effective AI-assistance policy for the IDE gate. ``assist_permitted`` is the
    identity-dependent bit: ``True``/``False`` when the caller's RBAC can be evaluated, ``None`` when
    no/invalid token under enabled auth made it unknown (a tokenless read still gets mode/scope, so a
    central ``off`` is honored)."""

    mode: AiMode
    data_scope: AiDataScope
    environment: str | None  # the free-form active-environment NAME (ADR 0017)
    production: bool | None = None  # production-tier posture, if resolvable
    assist_permitted: bool | None
    reason: str | None = None


class AiChatRequest(RequestModel):
    """A single engine-brokered AI-assist request (ADR 0135, BACKLOG #95) — the body of
    ``POST /ai/chat``. ``prompt`` is the IDE-assembled **code_only** context (the config graph *names* +
    the active editor *code* — never message bodies / PHI). ``data_scope`` is the IDE's CLAIMED scope; the
    SERVER IGNORES it for policy and re-resolves its own effective scope — a claim ABOVE what the server
    enforces is DENIED (403), never honoured (the server is the sole enforcement point)."""

    prompt: str = Field(min_length=1, max_length=200_000)
    # The IDE's claimed data scope. Defaults to the code_only floor; the server NEVER trusts it to widen
    # anything (it re-resolves the effective policy) and refuses an over-claim.
    data_scope: AiDataScope = AiDataScope.CODE_ONLY


class AiChatResponse(BaseModel):
    """The engine-brokered AI-assist reply (ADR 0135). ``data_scope`` is the SERVER-enforced effective
    scope actually applied (always ``code_only`` in this MVP), so the IDE can never infer it obtained
    more than the server granted."""

    reply: str
    model: str
    data_scope: AiDataScope


class SecurityLoosening(BaseModel):
    """One ``[security]`` switch currently at its INSECURE value (ADR 0118 AC-4/AC-5), as reported by the
    read-only posture view. ``switch`` is the plain-language ``[security]`` key; ``risk`` names what the
    deliberate opt-out gives up. Advisory — the posture GATES still refuse a production-PHI weakening."""

    switch: str
    risk: str


#: The value ``StorePrivilegeView.status`` carries when no preflight ran in THIS process (an
#: embedding, or an app built without the managed lifespan). It is deliberately its own value: the
#: three real statuses are what the probe found, and "nobody looked" must never render as one of them.
STORE_PRIVILEGE_NOT_PROBED = "not_probed"


class TransitBoundAttestationView(BaseModel):
    """The ``vault_transit`` AES-GCM bound attestation, as ``serve`` reads it at start (BACKLOG
    #2337). Present only when the store cipher is ``vault_transit``.

    ``attested`` is true only when the recorded row names ``key_name``, the configured Transit data
    key, and its audit row backs it. A backed row for another key is reported in the ``attested_*``
    fields with ``attested`` false. A row its audit row does not back leaves them empty, because a
    writer with DML chose their values. Either way ``gap`` says why. Under
    ``[security].enforcement = enforce`` a false here means the engine would refuse its next start.
    Non-secret: names, a reason, who and when."""

    key_name: str
    attested: bool
    gap: str | None = None
    attested_key_name: str | None = None
    attested_by: str | None = None
    attested_at: float | None = None
    reason: str | None = None


class StorePrivilegeView(BaseModel):
    """What the startup preflight OBSERVED about the store principal's effective privileges (#1008,
    ASVS 13.2.2).

    ``status`` is the load-bearing field and has four values, three of which come straight from
    ``StorePrivilegeStatus``: ``observed`` (the probe read the principal — ``excess`` then tells you
    whether it is clean), ``not_applicable`` (SQLite: a local file, no server principal exists),
    ``unobservable`` (the probe could NOT run) and ``not_probed`` (no preflight ran in this process).
    Only ``observed`` with an empty ``excess`` is a clean bill of health; the other three are each a
    DIFFERENT reason there isn't one, and none of them may be read as a pass."""

    status: str
    #: Privileges the principal holds beyond the documented least-privilege grant, named individually.
    #: A count would say "3 grants are excessive" without saying which, which is the shape that lets a
    #: grant nobody intended survive a posture review.
    excess: list[str] = Field(default_factory=list)
    #: Why the probe could not observe, or what it observed against. Never secret material.
    detail: str = ""


class VaultPrivilegeHopView(BaseModel):
    """One Vault token as the startup preflight judged it (vault BACKLOG #4851, ADR 0216).

    ``state`` is a :class:`~messagefoundry.privilege_check.HopState` value. ``refusing`` holds the
    reasons in the class that refuses an enforcing start, ``unexcused`` each probe failure that
    left the token unjudged, and ``partial`` says part of the token could not be read. ``detail``
    names policy names, paths and capabilities, never a token, an accessor or a digest of either."""

    hop: str
    state: str
    refusing: list[str] = Field(default_factory=list)
    refusing_count: int = 0
    unexcused: list[str] = Field(default_factory=list)
    partial: bool = False
    detail: str = ""


class VaultPrivilegeView(BaseModel):
    """What the startup preflight read of each Vault token the engine uses (vault BACKLOG #4851).

    ``status`` is ``probed`` (the preflight ran; ``hops`` holds one entry per token, and is empty
    when no Vault consumer is configured) or ``not_probed`` (no preflight ran in this process: an
    embedding, or an app built without the service settings that name the tokens). ``not_probed``
    is never a pass. ``scope`` is ``None`` for a whole reading; for a channel-scoped reader
    (BACKLOG #3189) it says the reading is narrowed, and each hop's ``detail`` and ``refusing`` are
    withheld, since they name KV paths that can name a connection. ``refusing_count`` stays."""

    status: str
    scope: str | None = None
    hops: list[VaultPrivilegeHopView] = Field(default_factory=list)


class StartupCodeItemView(BaseModel):
    """One file that runs when the engine's interpreter starts (vault BACKLOG #2701): a ``.pth``
    file with an ``import`` line, or a ``sitecustomize`` / ``usercustomize`` module.

    It may be one that a Python child of the engine would run and the engine itself would not.
    ``verdict`` is ``recorded``, ``interpreter`` or ``packaging_tool`` for a file the engine
    expects, and ``modified`` or ``unrecorded`` for one it does not; ``expected`` says which.
    ``owner`` is the installed distribution that lists the file, where one does. The rule is in
    ``messagefoundry/startupcode.py``."""

    kind: str
    path: str
    verdict: str
    owner: str | None = None
    expected: bool


class InterpreterView(BaseModel):
    """How the engine PROCESS that answered was started, and what its interpreter runs at start
    (vault BACKLOG #2701, #2700). A reading of one process: an engine shard reports its own.

    The four flags are ``sys.flags``. ``isolated`` is the one the shipped service launches set
    (``-I``); it implies the other three. ``remote_debug_enabled`` is
    ``sys.is_remote_debug_enabled()``. A hardened launch reads ``isolated`` true and
    ``remote_debug_enabled`` false. ``startup_code`` and the directory lists are the reading taken
    when the process started, so a file added since is not in them. Each deviation is also named
    in ``loosenings``; this is the whole observation."""

    isolated: bool
    safe_path: bool
    ignore_environment: bool
    no_user_site: bool
    remote_debug_enabled: bool
    remote_debug_guard_installed: bool
    #: Names only, never values: the ``PYTHON*`` variables set in the engine's environment that
    #: change where an interpreter loads code from.
    code_path_variables: list[str] = Field(default_factory=list)
    startup_code: list[StartupCodeItemView] = Field(default_factory=list)
    #: The directories start-up code is read from: the site directories and every directory on
    #: the engine's import path, which its Python children share (they repeat its isolation).
    startup_dirs: list[str] = Field(default_factory=list)
    #: The ones the engine's own account can add a file to. Empty is the safe reading only while
    #: ``startup_dirs`` is not empty and ``unchecked_startup_dirs`` is.
    writable_startup_dirs: list[str] = Field(default_factory=list)
    unchecked_startup_dirs: list[str] = Field(default_factory=list)

    @classmethod
    def from_readings(
        cls, startup: StartupPosture, remote_debug: RemoteDebugPosture
    ) -> InterpreterView:
        """The view of the two process readings ``GET /security/posture`` takes."""
        launch = startup.launch
        return cls(
            isolated=launch.isolated,
            safe_path=launch.safe_path,
            ignore_environment=launch.ignore_environment,
            no_user_site=launch.no_user_site,
            remote_debug_enabled=remote_debug.interpreter_enabled,
            remote_debug_guard_installed=remote_debug.guard_installed,
            code_path_variables=list(launch.code_path_variables),
            startup_code=[
                StartupCodeItemView.model_validate(item, from_attributes=True)
                for item in startup.items
            ],
            startup_dirs=list(startup.startup_dirs),
            writable_startup_dirs=list(startup.writable_startup_dirs),
            unchecked_startup_dirs=list(startup.unchecked_startup_dirs),
        )


#: ``SecurityPosture.static_credential_hops_scope`` when the inventory was not read at all.
STATIC_CREDENTIAL_HOPS_NOT_READ = "not read: this posture was built without the inventory"
#: The same field when both halves of the inventory were read.
STATIC_CREDENTIAL_HOPS_COMPLETE = (
    "complete: the connection graph and the service settings were read"
)
#: The same field's prefix when a half could not be read; the route appends which half and why.
STATIC_CREDENTIAL_HOPS_PARTIAL = "partial, not read: "
#: ``SecurityPosture.loosenings_scope`` for a channel-scoped reader (BACKLOG #3189), and the lead of
#: ``static_credential_hops_scope`` for one. Such a reader is shown a per-connection entry only for an
#: inbound in its own scope that the running graph holds.
POSTURE_NARROWED_TO_SCOPE = (
    "narrowed to your channel scope: a per-connection entry is listed only for an inbound in "
    "your scope, so one on any other connection is NOT included"
)


class StaticCredentialHopView(BaseModel):
    """One backend hop that presents an unchanging credential or none (BACKLOG #1182, ASVS 13.2.1),
    as ``config.static_credentials.static_credential_hops`` names it.

    ``name`` is the key an operator opts the hop out with. ``credential`` is ``static`` or ``none``.
    ``compliant_kind`` says whether the product offers ANY compliant credential kind for this hop; when
    it is false no configuration clears the hop. ``accepted`` is true when the opt-in refusal is on and
    ``[security].static_credential_accepted`` names the hop; with the refusal off no opt-out is
    honoured, so it is false. ``detail`` names what the hop presents and its peer as scheme, host and
    port only. It cannot carry a secret: it is fixed text plus a label built from parsed address parts,
    and an address that does not parse is withheld (``config.static_credentials`` module docstring)."""

    name: str
    credential: str
    compliant_kind: bool
    accepted: bool
    detail: str


class SecurityPosture(BaseModel):
    """The instance's **effective** PHI-at-rest security posture (M5), behind the authenticated,
    permission-gated ``GET /security/posture`` route. Surfaces what protection is *actually* in effect
    (vs. what an operator assumes) so an EF-3-class accidental-dangerous-deploy is visible.

    **No secret material ever appears here** (SECRET-1): ``key_id`` is only the active key's one-way
    **fingerprint** (the first 16 hex of SHA-256(key)), never key bytes, and ``key_source`` is the
    provider *name*, not a credential. ``production`` is the resolved tier;
    ``encryption_enabled`` is read from the *live* store cipher (not just config). ``plaintext_columns``
    lists any PHI-bearing columns that stay UNENCRYPTED at rest on the active backend — ``[]`` on every
    backend now (the SQL Server ``error``/``last_error``/``message_events.detail`` residual was retired
    by H4; SQLite, Postgres, and SQL Server all have full at-rest coverage of the PHI-bearing columns).
    """

    production: bool | None = None  # production-tier posture, if resolvable
    # The security REFUSE/WARN dial (this refactor): enforce (secure default) reproduces the historical
    # production=True refuse posture; warn reproduces the non-production warn+continue. Decoupled from the
    # production tier above (that stays a true property; this drives the posture gates + escape-clamp).
    enforcement: SecurityEnforcement = SecurityEnforcement.ENFORCE
    environment: str | None = None  # the active-environment NAME (ADR 0017)
    backend: str  # store backend: "sqlite" | "postgres" | "sqlserver"
    encryption_enabled: bool  # whether the LIVE store cipher encrypts at rest
    key_source: (
        str  # [store].key_provider name (store.keyprovider.KNOWN_PROVIDERS); NOT key material
    )
    key_id: str | None = (
        None  # active key FINGERPRINT only (first 16 hex of SHA-256(key)); never bytes
    )
    require_encryption: bool  # forces the keyless refusal even past allow_unencrypted_phi
    allow_unencrypted_phi: bool  # whether the audited keyless-PHI override is set
    # PHI-bearing columns NOT encrypted at rest on this backend; empty on every backend (the SQL Server
    # error/last_error/detail residual was retired by H4) or when encryption is off, where it is N/A.
    plaintext_columns: list[str] = Field(default_factory=list)
    # ADR 0118: the EFFECTIVE [security] switch values (the plain-language posture section), the active
    # loosenings (each opt-out at its insecure value), and — on a synthetic instance — the notice that the
    # PHI-only gates are (defensibly) relaxed. Read-only; the IDE is the sole authoring surface.
    security: dict[str, object] = Field(default_factory=dict)
    loosenings: list[SecurityLoosening] = Field(default_factory=list)
    # ``None`` = the loosening list above is COMPLETE. A string names what it could NOT see — set
    # when this engine has no loaded connection graph (an embedding, or an app queried before start),
    # where the ADR 0153 per-connection ``cleartext_accepted`` declarations are unreadable, and for a
    # channel-scoped reader, whose list is narrowed (POSTURE_NARROWED_TO_SCOPE, BACKLOG #3189). Reporting a
    # settings-only subset with no marker would understate the posture, which is the one thing this
    # route must not do; ``messagefoundry security show`` carries the same marker for the same reason.
    loosenings_scope: str | None = None
    # #1008 (ASVS 13.2.2): the store principal's OBSERVED effective privileges. Always present — the
    # default is the explicit ``not_probed`` status, never an empty/clean-looking value, so an app that
    # never ran the preflight says so rather than reading as observed-and-fine. An over-grant and an
    # unobservable probe ALSO appear in `loosenings` above; this field is the full observation.
    store_privilege: StorePrivilegeView = Field(
        default_factory=lambda: StorePrivilegeView(status=STORE_PRIVILEGE_NOT_PROBED)
    )
    # Vault BACKLOG #4851 (ADR 0216): each Vault token as the startup preflight judged it. The
    # default is the explicit ``not_probed`` status, as for ``store_privilege`` above.
    vault_privilege: VaultPrivilegeView = Field(
        default_factory=lambda: VaultPrivilegeView(status=STORE_PRIVILEGE_NOT_PROBED)
    )
    # BACKLOG #1182 (ASVS 13.2.1): every backend hop that presents an unchanging credential or none.
    # This is the INVENTORY, reported whether or not the opt-in refusal
    # ([security].require_nonstatic_credentials, echoed in `security` above) is on. The scope is always
    # a sentence and never absent: it says both halves were read, or names the half this engine could
    # not see (no loaded graph, or no resolved service configuration). For a channel-scoped reader it
    # starts with POSTURE_NARROWED_TO_SCOPE (BACKLOG #3189). Its default says the inventory
    # was not read at all, so a posture built without it can never pass for a clean, complete list.
    static_credential_hops: list[StaticCredentialHopView] = Field(default_factory=list)
    static_credential_hops_scope: str = STATIC_CREDENTIAL_HOPS_NOT_READ
    # Vault BACKLOG #2701 / #2700: how the engine process was started (isolated mode, remote
    # debugging) and the start-up code its interpreter runs. ``None`` means this posture was built
    # without the reading, never that the launch is hardened. The route always fills it.
    interpreter: InterpreterView | None = None
    # `synthetic_relaxation` SAT HERE and is gone with the declaration it described (BACKLOG #1279).
    # It reported that the strict PHI controls were relaxed instance-wide. Every instance carries
    # patient data now, so there is no such state to report: a relaxed control is a per-gate switch and
    # appears in `loosenings` above, named individually.
    # FIPS-provider attestation (report-only, #73 / ADR 0120). ``fips_mode`` is the FIPS-provider state of
    # the INTERPRETER's ssl/_hashlib OpenSSL (True/False, or None = undeterminable on a non-OpenSSL build);
    # ``openssl_version`` is that OpenSSL's version string. Metadata only — NOT secret material (SECRET-1),
    # and NOT a FIPS-140 certification. Scoped to the ssl/_hashlib OpenSSL, which is separate from the
    # cryptography-wheel OpenSSL that encrypts PHI at rest — so it is "reported", never "certified".
    fips_mode: bool | None = None
    openssl_version: str | None = None
    # TLS key-exchange groups read-out (report-only, #338 / ASVS 11.6.2). A read of whether the approved
    # KEX groups are PINNED on built contexts or INHERITED from OpenSSL's default group list — today
    # always inherited, because ``SSLContext.set_groups`` is a Python 3.15 API, and inherited is not the
    # approved list (docs/PHI.md §4 states which groups). Report-only: it reflects, and changes, NO live
    # TLS behaviour. Forward secrecy is enforced by the TLS 1.2+ floor TOGETHER with the cipher-suite
    # controls that refuse static-RSA suites, never by the floor alone (docs/PHI.md §4).
    kex_groups: str | None = None
    # Platform memory-encryption READ-OUT (report-only, ADR 0152 Phase 1 / ASVS 11.7.1) + the operator
    # declaration (Phase 2). Named "self_reported" on purpose: these are values the host OS emits
    # about ITSELF (/proc/cpuinfo flags, guest device-node presence), and 11.7.1 exists precisely
    # because that OS may be the adversary. NONE OF THESE FIELDS SATISFIES ASVS 11.7.1, at any value,
    # in any combination. Only a CPU-signed attestation report verified against the silicon vendor's
    # root PKI would, and that is ADR 0152 rung 3 — not built. Capability and activation are kept as
    # SEPARATE fields because a CPU flag ("this silicon can") and a guest device ("this guest is") are
    # different facts; fusing them is the most likely route to a false compliance claim.
    memory_encryption_self_reported_capability: bool | None = None
    memory_encryption_self_reported_active: bool | None = None
    memory_encryption_self_reported_mechanism: str | None = None
    memory_encryption_readout_source: str | None = None
    # [security].memory_encryption_operator_declared — the OPERATOR'S UNVERIFIED CLAIM that the host
    # provides memory encryption. NOT called "attested": in confidential computing (the domain of
    # 11.7.1) "attestation" means a CPU-signed quote verified against vendor root PKI, which is rung 3
    # and is not built — and this field, unlike the four above, has no measurement behind it at all,
    # so it is the single most quotable value in the response. The word has to carry its own weakness.
    memory_encryption_operator_declared: bool = False
    # Tri-state, and the third state is the point. None = nothing was measured that COULD contradict
    # anything (nobody declared, or the platform is unreadable, or a missing guest device node is
    # uninformative there — an SME/TME host, or a container that does not map /dev/sev-guest).
    # False = declared and the read-out reports a guest interface present. True = declared while the
    # host advertises a guest-attestable mechanism and exposes no guest interface. A bare bool would
    # render "corroborated", "undeterminable" and "nobody claimed" identically as `false` — on
    # Windows, false by vacuity — which is the same fusion this feature refuses for capability vs
    # activation.
    memory_encryption_readout_contradicts_declaration: bool | None = None
    # The disclaimer that TRAVELS WITH THE ARTIFACT. ADR 0152 designates this endpoint the evidence
    # artifact for 11.7.1, and every other disclaimer this feature writes lives where an assessor
    # never looks (comments, docstrings, the ADR, the console HTML). Always populated, on every
    # posture, precisely so no reading of this response is missing it.
    memory_encryption_note: str | None = None
    # [security].allowed_client_networks observability. A control nobody can see firing is a control
    # that gets ripped back out the first time someone cannot reach the console, so these answer "is it
    # firing, and at whom?" without log-file access. Zero/None on every deployment that has not set the
    # allow-list. ``client_address_monoculture`` is the R3 tripwire: the allow-list is set, no proxy is
    # declared, and every observed request resolved to the same loopback address — i.e. an UNDECLARED
    # reverse proxy is in front and the allow-list is INERT.
    client_network_denials: int = 0
    client_denied_last: str | None = None
    client_address_monoculture: bool = False
    # Vault BACKLOG #2954: the deny-by-default refusal count (#2604) of the process that answered;
    # under engine shards each process has its own. Empty is not proof that nothing was refused:
    # api.security.undeclared_route_refusal_counts says what a key is and what the count misses.
    undeclared_route_refusals: dict[str, int] = Field(default_factory=dict)
    # BACKLOG #2337: the recorded attestation of the vault_transit AES-GCM bound. None when the store
    # cipher is not vault_transit, where the engine counts the bound itself.
    transit_bound_attestation: TransitBoundAttestationView | None = None


class ConnectionMetadata(PhiGatedModel):
    """Static metadata for one connection (operability Tier 4). ``metadata`` is the operator's
    free-form label table (owner / runbook / environment); ``settings`` is **secret-scrubbed**
    (``env()`` refs shown as ``{"env": key}``, inline credentials redacted). No live probe — use
    ``POST /connections/{name}/test`` for reachability.

    Not PHI-free. ``error`` carries the same live text as ``ConnectionRow.error``, on a route that
    needs only ``monitoring:read``, so it is gated and masked the same way (BACKLOG #2443) and
    revealed by ``reveal=true``. Only ``error`` is gated: ``metadata`` is the operator's own label
    table, a dict, and the gate's serializer covers declared properties only."""

    phi_gated_properties: ClassVar[frozenset[str]] = frozenset({"error"})

    name: str
    direction: str  # "in" (inbound) | "out" (outbound)
    method: str  # connector type, e.g. "mllp" / "file" / "rest"
    running: bool
    router: str | None = None  # inbound only
    metadata: dict[str, Any] | None = None  # operator labels; None = none, unless metadata_withheld
    # True when ``metadata`` is null because it was withheld from a channel-scoped caller: it is
    # operator free text, which may name a connection outside that caller's scope (BACKLOG #6638).
    metadata_withheld: bool = False
    # True when an inbound's ``settings["reply_from"]``, if the inbound has one, is null because it
    # was withheld from a channel-scoped caller: it names an outbound, which that caller may not
    # reach (BACKLOG #6638). Set on every inbound row such a caller is shown, with or without one.
    reply_from_withheld: bool = False
    settings: dict[str, Any]  # secret-scrubbed view
    simulated: bool | None = None  # outbound only; True = egress-suppressed shadow lane (#15)
    # Why this connection failed to start (ADR 0031) or was DR-parked (ADR 0048). Rated in
    # docs/PHI.md section 2 (BACKLOG #1185). Gated and masked; see the class docstring.
    error: str | None = None
    # WHICH of the two causes set ``error``: "failed" (start failed, ADR 0031) or "filtered"
    # (DR-parked, ADR 0048); None when ``error`` is None. Not gated, so a role that sees ``error``
    # as null can still tell a failed connection from a healthy one, as ``ConnectionRow.status``
    # lets it on the dashboard (BACKLOG #2443).
    fault: Literal["failed", "filtered"] | None = None


class AlertRuleInfo(BaseModel):
    """One operator-authored alert rule (ADR 0014), read-only. Pure routing/threshold data — no secrets.
    Per-rule recipient addresses (#146) are reported as a COUNT only (never the addresses), matching the
    ``AlertsConfig.email_recipient_count`` policy."""

    event_type: str
    connection: str
    min_depth: int | None = None
    min_oldest_seconds: float | None = None
    severity: str
    transports: list[str] | None = None
    cooldown_seconds: float | None = None
    recipient_count: int = (
        0  # #146 — per-rule email recipients (count only; 0 = uses global email_to)
    )
    # #138 — operator rule label ({rule_id} template var). None = unlabelled, unless ``id_withheld``.
    id: str | None = None
    # True when ``id`` is null because it was withheld from the caller, not because the rule has none
    # (docs/SECURITY.md, GET /alerts/rules; #3378, #6638). Set on every rule a channel-scoped caller
    # is shown, labelled or not, so the flag does not tell it which rules carry a label.
    id_withheld: bool = False
    control_action: str | None = (
        None  # #144 — restart_inbound/restart_outbound fired on match (None = none)
    )
    control_target: str | None = (
        None  # #144 — connection acted on (None = the event's own connection)
    )
    mute: bool = False  # #143 — static per-rule NOTIFICATION mute (still records state)
    escalate_tiers: int = 0  # #81 — number of occurrence-driven escalation tiers (0 = none)
    schedule_configured: bool = False  # #81 — whether the rule is schedule-gated (present-or-not)


class AlertsConfig(BaseModel):
    """Read-only view of the loaded [alerts] config (ADR 0014, BACKLOG #22b). Transports are reported
    present-or-not; NO secrets (webhook URL, SMTP password/username) or recipient addresses are ever
    included. The #138 alert-email templates are reported present-or-not (booleans) — the template TEXT
    is non-PHI operator config, but present/absent is the honest read-only signal."""

    webhook_configured: bool
    webhook_timeout: float
    webhook_allowed_hosts: list[str]
    email_configured: bool
    email_smtp_port: int
    email_use_tls: bool
    email_recipient_count: int
    smtp_allowed_hosts: list[str]
    realert_seconds: float
    # #138 — whether each operator-editable alert-email template is set (validated at config-load).
    email_subject_template_configured: bool = False
    email_body_template_configured: bool = False
    email_html_template_configured: bool = False
    rules: list[AlertRuleInfo]


class ConnectionTestResult(BaseModel):
    """Result of ``POST /connections/{name}/test`` — a reachability probe that sends no real payload.
    ``supported`` is False when the connector has nothing external to probe (a bound listen source, a
    timer); ``success`` is the reachability outcome; ``detail`` carries the failure / not-supported
    reason."""

    name: str
    direction: str  # "in" | "out"
    supported: bool
    success: bool
    duration_ms: float
    detail: str | None = None


class AlertTestEmailRequest(RequestModel):
    """Body for ``POST /alerts/test-email`` (BACKLOG #118). All fields optional — an empty body tests
    the configured ``[alerts]`` email transport against the configured ``email_to``. ``recipient_override``,
    when set, redirects this one test send to a single alternate address (operator config, admin-gated);
    it is never echoed back in the result."""

    recipient_override: EmailAddress | None = None


class AlertTestEmailResult(BaseModel):
    """Result of ``POST /alerts/test-email`` (BACKLOG #118) — a live SMTP send of a synthetic, PHI-free
    event through the **real** alert-email transport (the same path a genuine alert takes). Carries NO
    email addresses: only whether email is configured, the send outcome, how long the attempt took, the
    recipient count, and a ``safe_exc``-scrubbed failure detail, which can name the relay host."""

    configured: bool
    success: bool
    duration_ms: float
    recipient_count: int
    detail: str | None = None


# --- Offline uploaded logs (BACKLOG #125/#126, ADR 0134) ----------------------------------------


class UploadedFileInfo(BaseModel):
    """Metadata about one operator-uploaded diagnostic file (no body). ``filename`` is display-only
    (sanitized, never a path); ``content_type`` is the format tag; ``message_count`` is the number of
    HL7 messages the file split into at upload time."""

    file_id: str
    filename: str
    uploader: str
    content_type: str
    size: int
    sha256: str
    uploaded_at: float
    message_count: int


class UploadedFileList(BaseModel):
    """The caller's visible uploaded files (metadata only).

    ``scope`` says WHOSE files ``total`` counted (ASVS 8.2.2): ``own`` for the owner-scoped default,
    ``any_owner`` when the caller holds ``files:access_any``. It is the same value the ``upload.list``
    audit row records, computed once at the route — so a reader of the response and a reader of the
    audit interpret the same count the same way, and a UI can state which listing it is showing
    instead of asserting one of the two unconditionally. It is a fixed enum, never operator text.

    **``total`` is the whole visible set; ``files`` is one page of it (BACKLOG #1152).** The two were
    the same number while the route was pageless, and a consumer that assumed ``len(files) ==
    total`` is now wrong — which is the point: an uploads directory grows without bound, and a
    listing that renders all of it makes response size a function of how long the install has been
    running. ``limit`` and ``offset`` echo the window the route actually applied after clamping, so a
    client paginates off the response rather than off the request it hoped was honoured."""

    total: int
    files: list[UploadedFileInfo]
    scope: Literal["own", "any_owner"]
    #: The page window, as APPLIED. Defaulted so a client built against the pageless shape still
    #: decodes this model; the route always sets both.
    limit: int = 50
    offset: int = 0


class UploadedMessageSummary(BaseModel):
    """One split message inside an uploaded file (metadata only — never the decrypted body). ``index``
    is its position in the file; ``message_type``/``control_id`` are peeked from the HL7."""

    index: int
    message_type: str | None
    control_id: str | None
    size: int


class UploadedMessagesResult(BaseModel):
    """A page of an uploaded file's split messages, after the (optional) offline filters/search.
    ``scanned`` is how many messages were examined; ``matched`` how many matched; ``truncated`` True
    when the result cap was hit."""

    file_id: str
    filename: str
    messages: list[UploadedMessageSummary]
    total_messages: int
    scanned: int
    matched: int
    truncated: bool


class UploadResendRequest(RequestModel):
    """Resend one message from an uploaded file INTO a chosen inbound connection's pipeline (ADR 0134).

    ``index`` is the 0-based message position in the file; ``to`` is the target inbound connection the
    message is injected onto (a fresh ``RECEIVED`` via ``enqueue_ingress`` — NOT ``reingress``).
    ``idempotency_key`` is unused today (each inject is a distinct receipt) but reserved for parity."""

    index: int = Field(ge=0)
    to: ConnectionName  # the target inbound connection


class UploadResendResult(BaseModel):
    """The outcome of an uploaded-message inject: the new ``message_id`` minted on the target inbound's
    channel. Carries ids only, never a body."""

    file_id: str
    index: int
    to: str
    message_id: str
    status: str  # "injected"


class UploadDeleteResult(BaseModel):
    file_id: str
    filename: str
    deleted: bool


# --- Saved / layered Log-Search filter presets (BACKLOG #151, ADR 0136) -------------------------


class SearchPresetCriteria(RequestModel):
    """The saved content-search form state. Mirrors the ``/messages/search`` typed params exactly (the
    ADR 0046 seam). ``content`` / ``field_value`` are PHI-shaped — the preset column is encrypted at
    rest and every save/recall is step-up-gated + audited."""

    content: SearchText | None = None
    field_path: str | None = Field(default=None, max_length=32)
    field_value: SearchText | None = None
    target: Literal["raw", "summary", "both"] = "both"
    channel_id: ConnectionName | None = None
    status: StatusFilter | None = None
    message_type: MessageTypeFilter | None = None
    control_id: ControlIdFilter | None = None
    limit: StrictInt = Field(default=50, ge=1, le=500)


class SearchPresetInfo(BaseModel):
    """A saved preset's identity + metadata (NO criteria — the PHI-shaped terms are returned only by the
    step-up-gated layered-search compose, never listed)."""

    id: str
    name: str
    created_at: float
    updated_at: float


class SearchPresetList(BaseModel):
    total: int
    presets: list[SearchPresetInfo]


class SearchPresetCreateRequest(RequestModel):
    """Create-or-replace a named preset for the calling user. ``name`` is a per-user unique label."""

    name: DisplayLabel
    criteria: SearchPresetCriteria


class SearchPresetCreateResult(BaseModel):
    id: str
    name: str
    status: str  # "created" | "replaced"


class SearchPresetDeleteResult(BaseModel):
    id: str
    deleted: bool
