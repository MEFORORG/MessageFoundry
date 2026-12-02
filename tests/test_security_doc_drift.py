# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""Doc-vs-code drift guard for ``docs/SECURITY.md``'s authorization documentation.

ASVS 8.1.1 / 8.1.2 / 8.1.3 / 8.1.4 score the **shipped documentation** as the control, so an
incomplete table is the defect itself — and every one of those cells was Partial because a table had
silently fallen behind the code (seven permissions, five Operator grants, 75 routes and one PHI field
were all missing at once). Prose lists are what let that happen; these assertions make the tables
mechanically comparable to the code, in **both** directions, so a new permission / role grant / route /
gate wrapper / PHI property / ingest allow-list that is not documented reds CI instead of drifting.

Most assertions here are derived from the code at test time — the enum, ``BUILTIN_ROLE_PERMISSIONS``,
``PHI_FIELDS``, a live ``create_app()`` route walk (including its ``Mount``s), ``ServiceSettings()``
defaults and a source scan of ``transports/``. The pinned literals are the ones a reviewer must
consciously re-approve: route counts, the un-gated route allow-list, per-model non-PHI field lists,
threshold defaults, the two decision tables' row counts, **and ``_CONTEXTUAL_TOKENS``** — a reviewed
name list, not a derivation. A contextual knob whose name nobody anticipated is caught not by that set
but by ``test_contextual_prefixed_settings_force_a_documented_decision``, which requires every field
matching a curated contextual prefix/suffix to be either documented or explicitly reviewed as a
non-input.
"""

from __future__ import annotations

import ast
import inspect
import logging
import re
from collections.abc import Callable, Mapping
from pathlib import Path

import pytest
from fastapi.routing import APIRoute, APIWebSocketRoute
from pydantic import BaseModel

from messagefoundry.api.app import create_app
from messagefoundry.api.field_authz import PHI_FIELDS
from messagefoundry.auth.permissions import (
    BUILTIN_ROLE_PERMISSIONS,
    CUSTOM_ROLE_FORBIDDEN_PERMISSIONS,
    CUSTOM_ROLE_ID_PREFIX,
    Permission,
    Role,
)
from messagefoundry.config.retention_classification import (
    BODY_ACKNOWLEDGEMENT_SETTING,
    RetentionGateLine,
    evaluate_retention_gate,
)
from messagefoundry.config.settings import AuthSettings, ServiceSettings
from messagefoundry.config.wiring import WiringError
from scripts.security.route_gates import gate_of, route_rows
from tests._ast_sites import call_sites, callee_name, calls_to, find_funcs, named_func
from tests._doc_blockquote import blockquote_lines, plant_in_blockquote
from tests._retention_override_graph import override_graph, override_guard
from tests.test_docs_security_pathways import _github_anchor

_ROOT = Path(__file__).resolve().parent.parent
_DOC = _ROOT / "docs" / "SECURITY.md"

# --- headings the guard slices on (change the doc heading -> change these together) ------------------
_H_DESIGN = "### Authorization design (ASVS 8.1.1)"
_H_CATALOGUE = "### Permission catalogue"
_H_ROLES = "### Built-in roles"
_H_CUSTOM = "### Custom roles (ADR 0045)"
_H_ROUTE_MAP = "### Route → permission map (engine API)"
_H_UI_ROUTE_MAP = "#### The `/ui` console plane (`serve_ui=True`)"
_H_NO_AUTHZ = "#### Functions requiring no authorization"
_H_ENFORCEMENT = "## Enforcement model"
_H_FIELDS = "### Field-level (property) authorization (WP-9)"
_H_CONTEXT = "### Contextual and environmental security inputs (ASVS 8.1.3 / 8.1.4)"

# --- pinned counting basis (see the doc's "Counting basis" paragraph) --------------------------------
# BACKLOG #1184 (ASVS 14.2.1) added three JSON routes -- POST /messages/search, POST /messages/export
# and POST /uploads/{file_id}/messages/search -- and two /ui routes, POST /ui/messages/search/run and
# POST /ui/uploaded-logs/file/{file_id}/filter, so the needle can travel in a body instead of a URL.
# BACKLOG #1494 (ADR 0056 slice 1) added one JSON route -- POST /cluster/stepdown, the planned-failover
# control plane -- so each basis moved by one.
# BACKLOG #1495 added six /ui routes -- the High Availability page, its live fragment, and a confirm
# GET plus a stepdown POST for each of the planned and forced variants -- and no JSON route.
# BACKLOG #1500 (ADR 0090 residual (a)) added two /ui routes -- the message resend confirm GET and the
# body-less resend POST behind it -- and no JSON route: the resend endpoint already shipped with #123.
# BACKLOG #1139 (ASVS 6.3.7) added one JSON route, POST /me/notify-email, and two /ui routes, the GET
# and POST of /ui/account/notify-address: the way out of the missing-address confinement.
# BACKLOG #1143 / #295 (ADR 0184 slice A) added two JSON routes -- PUT and DELETE
# /users/{user_id}/federated-identity, the only path that binds a federated identity -- and no /ui
# route: the console leg is slice B.
# BACKLOG #1143 / #295 (ADR 0184 slice B) added four /ui routes and no JSON route: the
# federated-identity screen and its unlink confirm page, and the link and unlink POSTs behind them.
# BACKLOG #1562 part B added one JSON route, POST /approvals/{approval_id}/resolve, and no /ui route.
# BACKLOG #2021 added one JSON route, POST /users/directory -- an administrator creating the
# directory mirror row a federated binding needs, with no Kerberos sign-in -- and no /ui route.
# BACKLOG #2345 (ASVS 14.2.6) added one JSON route, GET /messages/{message_id}/raw -- the raw body's
# own audited fetch, split from the open -- and no /ui route: the console calls it in-process.
# BACKLOG #2346 (ASVS 14.2.6) added two /ui routes and no JSON route: GET /ui/messages/{message_id}/summary
# and /body, the detail page with the summary, or the summary and the body, revealed on an explicit act.
# BACKLOG #2436 (ASVS 14.2.6, owner ruling R12) added one /ui route and no JSON route:
# GET /ui/messages/{message_id}/errors, the detail page with the error text revealed.
# BACKLOG #1982 added three /ui routes and no JSON route: GET /ui/approvals and the approve and
# reject POSTs under /ui/approvals/{approval_id}/, the console's side of dual control.
# BACKLOG #2443 (ASVS 14.2.6, owner ruling R12) added three /ui routes and no JSON route: the
# per-item reason reveals GET /ui/events/{event_id}/reason, /ui/alerts/{alert_id}/reason and
# /ui/connection/{name}/events/{event_id}/reason. The JSON reveal is a query parameter.
# BACKLOG #2460 added one /ui route and no JSON route: POST /ui/approvals/{approval_id}/resolve/
# {outcome}, the console's resolve of an interrupted release.
# Vault BACKLOG #2625 added one /ui route and no JSON route: GET /ui/messages/{message_id}/resend-done.
# BACKLOG #2331 added one JSON route: GET /users/{user_id}/federated-identity, users:manage.
# BACKLOG #2446 added one /ui route and no JSON route: GET /ui/audit/export, audit:export, the
# engine's audit export streamed from the console session.
# Vault BACKLOG #3373 added one /ui route and no JSON route: POST /ui/login/passkey, the passkey
# sign-in's begin leg (ADR 0197 Amendment A wave 2), un-gated like the sign-in it serves.
# BACKLOG #2614 added one JSON route: DELETE /sessions, users:manage.
# ADR 0207 (vault BACKLOG #2609) added two JSON routes, POST and DELETE
# /users/{user_id}/enrolment-code (users:manage), and their two /ui twins.
# BACKLOG #1562 added two JSON routes and no /ui route: GET /approvals/executing and POST
# /approvals/{approval_id}/interrupt, approvals:approve, the operator's way out for a release
# stranded in 'executing'.
# BACKLOG #5559 added one /ui route and no JSON route: GET /ui/users/{user_id}/delete-confirm.
# BACKLOG #2603 (ADR 0215 slice 2) added 31 JSON routes and no /ui route: the gate-only
# GET /auth/check, one GET /auth/check/<permission> per permission (29), and GET /me/step-up.
_ROUTES_DEFAULT = 152
_ROUTES_WITH_DOCS = 156
_ROUTES_WITH_UI = 283

#: The ``/ui`` routes that legitimately carry no gate: the sign-in (with its passkey begin leg),
#: re-auth and second-factor entry points. The three ``/ui/reauth*`` routes authenticate the session cookie MANUALLY — a gate
#: demanding a fresh step-up to perform a step-up would deadlock. ``/ui/mfa`` (ASVS 6.3.3) is the
#: same shape: require_ui 303s every MFA-pending session THERE, so gating it would redirect it to
#: itself. It re-implements the gate's checks by hand, in the gate's order.
_UI_NO_GATE_ROUTES = frozenset(
    {
        ("GET", "/ui/login"),
        ("POST", "/ui/login"),
        ("POST", "/ui/login/passkey"),
        ("POST", "/ui/logout"),
        ("GET", "/ui/sso"),
        ("POST", "/ui/csp-report"),
        ("GET", "/ui/reauth"),
        ("POST", "/ui/reauth"),
        ("POST", "/ui/reauth/webauthn"),
        ("GET", "/ui/mfa"),
        ("POST", "/ui/mfa"),
    }
)

#: Every route requiring MORE THAN ONE permission, across both planes. Each fails closed on either.
_MULTI_PERMISSION_ROUTES = frozenset(
    {
        ("GET", "/messages/export"),
        # BACKLOG #1184: the needle-bearing sibling of the export GET. Same two permissions, same
        # fail-closed-on-either behaviour; only the criteria's carrier differs.
        ("POST", "/messages/export"),
        # ASVS 14.2.6, vault BACKLOG #1187: owner ruling R18 makes this one-message request the
        # reveal act only for a messages:view_summary holder, so the payloads need it beside
        # messages:view_raw. Fails closed on either.
        ("GET", "/messages/{message_id}/outbound"),
        ("GET", "/ui/alerts"),
        # BACKLOG #324: the console editor DISPLAYS the body it edits (textarea + `data-original`),
        # and the POST's reject arm re-ships the pristine stored copy — so both verbs require
        # `messages:view_raw` alongside `messages:edit`.
        ("GET", "/ui/messages/{message_id}/edit"),
        ("POST", "/ui/messages/{message_id}/edit-resend"),
        # BACKLOG #1495: each stepdown confirm page re-reads cluster membership through the
        # monitoring:read handlers before it offers the cluster:control POST.
        ("GET", "/ui/cluster/stepdown-confirm"),
        ("GET", "/ui/cluster/force-stepdown-confirm"),
        # BACKLOG #2443: each per-item reason reveal needs its page's monitoring permission(s) to
        # render the list and messages:view_summary to unlock the one reason it returns whole.
        ("GET", "/ui/alerts/{alert_id}/reason"),
        ("GET", "/ui/events/{event_id}/reason"),
        ("GET", "/ui/connection/{name}/events/{event_id}/reason"),
        # Vault BACKLOG #2625: an upload resend injects a message, so it needs messages:edit beside
        # files:browse, on the JSON route, on the console POST and on the console confirm page.
        ("POST", "/uploads/{file_id}/resend"),
        ("POST", "/ui/uploaded-logs/file/{file_id}/resend"),
        ("GET", "/ui/uploaded-logs/file/{file_id}/resend-confirm"),
    }
)

#: ``/ui`` routes on plain ``require_ui`` while a JSON route with the same method and the same
#: permission set carries a stronger wrapper. Reviewed and disclosed, one reason each, in the doc's
#: "Behavioural differences from the JSON plane" block.
_UI_WEAKER_THAN_JSON_EQUIVALENT = frozenset(
    {
        ("GET", "/ui/dead-letters"),
        ("GET", "/ui/messages"),
        ("GET", "/ui/messages/{message_id}"),
        ("GET", "/ui/messages/{message_id}/attachments/{attachment_id}"),
        # BACKLOG #2346: the detail page with the body, and with the summary, revealed. Same gate and
        # same reason as the bare detail page above; item 4 of the doc block names them.
        ("GET", "/ui/messages/{message_id}/body"),
        # BACKLOG #2436: the detail page with the error text revealed. Same gate and same reason.
        ("GET", "/ui/messages/{message_id}/errors"),
        ("GET", "/ui/messages/{message_id}/parse-tree"),
        ("GET", "/ui/messages/{message_id}/summary"),
        ("GET", "/ui/uploaded-logs"),
        ("POST", "/ui/connections/{name}/flag"),
        ("POST", "/ui/messages/search/presets/{preset_id}/delete"),
        # BACKLOG #1982: the console's reject mirrors the JSON reject, require_paced, which
        # require_ui charges too. It is flagged only because the JSON approve and resolve, same
        # method and permission, are require_step_up. The console's approve (owner ruling
        # 2026-10-13, #3241 R4) and resolve (BACKLOG #2460) carry require_ui_step_up.
        ("POST", "/ui/approvals/{approval_id}/reject"),
        # BACKLOG #1739 removed ("POST", "/ui/uploaded-logs/upload") and BACKLOG #1822 removed
        # ("GET", "/ui/uploaded-logs/file/{file_id}/resend-confirm"): both now carry
        # `require_ui_step_up`, so the derivation below no longer flags them. The confirm page was
        # listed on the claim that a gate on a re-auth continuation loops; it does not, and
        # test_uploaded_logs_ui.py measures that. See docs/SECURITY.md item 3 of the
        # behavioural-differences block.
    }
)

#: Routes that legitimately require NO permission. 3 unauthenticated + 2 optional_identity (no gate
#: dependency at all) and 13 authenticated self-service routes (a gate with an EMPTY permission tuple).
#: A route losing its permission gate lands here and reds the test.
_NO_GATE_ROUTES = frozenset(
    {
        ("GET", "/auth/providers"),
        ("POST", "/auth/login"),
        ("POST", "/auth/negotiate"),
        ("GET", "/health"),
        ("GET", "/ai/policy"),
    }
)
_PERMISSIONLESS_ROUTES = frozenset(
    {
        ("POST", "/auth/logout"),
        ("GET", "/auth/me"),
        ("POST", "/me/password"),
        ("POST", "/me/notify-email"),
        ("POST", "/me/reauth"),
        ("POST", "/auth/mfa-verify"),
        ("GET", "/me/mfa"),
        ("POST", "/me/mfa/enroll"),
        ("POST", "/me/mfa/confirm"),
        ("DELETE", "/me/mfa"),
        ("GET", "/me/sessions"),
        ("GET", "/me/security-events"),
        ("DELETE", "/me/sessions/{session_id}"),
        ("DELETE", "/me/sessions"),
        ("GET", "/auth/check"),
        ("GET", "/me/step-up"),
    }
)

#: Fields of a PHI_FIELDS-mapped model that are reviewed as carrying no PHI. Adding a field to a mapped
#: model without gating it (or allow-listing it here, deliberately) reds the test — the half the older
#: PHI_FIELDS->model pinning tests structurally cannot do.
_MAPPED_MODEL_NON_PHI_FIELDS: dict[str, frozenset[str]] = {
    "MessageSummary": frozenset(
        {
            "channel_id",
            "control_id",
            "event",
            "id",
            "message_type",
            "received_at",
            "source_type",
            "status",
        }
    ),
    "DeadLetterRow": frozenset(
        {
            "attempts",
            "channel_id",
            "control_id",
            "destination_name",
            "failed_at",
            "message_id",
            "message_type",
            "outbox_id",
            "received_at",
        }
    ),
    "MessageDetail": frozenset(
        {
            "attachments",
            "channel_id",
            "control_id",
            "event",
            "events",
            "id",
            "message_type",
            "outbox",
            "received_at",
            "source_type",
            "status",
        }
    ),
    "OutboxInfo": frozenset({"attempts", "destination_name", "id", "next_attempt_at", "status"}),
    "EventInfo": frozenset({"destination", "event", "ts"}),
    "CapturedResponseInfo": frozenset(
        {
            # PHI, gated INLINE at GET /messages/{id}/responses on messages:view_raw, not via the map.
            "body",
            "captured_at",
            "destination_name",
            "outcome",
            "response_seq",
        }
    ),
    # BACKLOG #2443: only ``reason`` is gated. The rest is what an operator with monitoring:read
    # alone must still see: THAT a connection went down, and what kind of event it was.
    "ConnectionEventInfo": frozenset(
        {"connection", "direction", "id", "kind", "message_id", "peer_host", "transport", "ts"}
    ),
    "AlertInstanceInfo": frozenset(
        {
            "acked_at",
            "acked_by",
            "connection",
            "count",
            "event_type",
            "first_seen",
            "id",
            "last_seen",
            "resolved_at",
            "severity",
            "status",
            "suspended_until",
        }
    ),
    # BACKLOG #2443 step 4: only ``error`` is gated. The rest is the dashboard an operator with
    # monitoring:read alone must still read, including THAT a connection failed (``status``) and
    # how many messages errored on it (``errored``, a count, never text).
    "ConnectionRow": frozenset(
        {
            "alerts_active",
            "backlog_seconds",
            "channel_id",
            "channel_name",
            "delivered_age_seconds",
            "destination",
            "direction",
            "errored",
            "flagged",
            "idle_seconds",
            "method",
            "name",
            "owner_shard",
            "paused",
            "peer",
            "port",
            "queue_depth",
            "read",
            "role",
            "simulated",
            "status",
            "waiting_for_reply",
            "written",
        }
    ),
    # The same ``error`` for one connection, on its metadata route. ``metadata`` is the operator's
    # own label table and ``settings`` is credential-scrubbed for every role; neither is message data.
    "ConnectionMetadata": frozenset(
        {
            "direction",
            "fault",
            "metadata",
            # A boolean: whether a scoped reader's labels were withheld (BACKLOG #6638).
            "metadata_withheld",
            "method",
            "name",
            # A boolean: whether a scoped reader's reply_from was withheld (BACKLOG #6638).
            "reply_from_withheld",
            "router",
            "running",
            "settings",
            "simulated",
        }
    ),
}

#: Response models reachable on a message-family route that carry no PHI property, each reviewed once.
#: A NEW model on those routes must be either mapped in PHI_FIELDS or added here with a justification —
#: which is the review the fail-open default (an unmapped model is returned in full) makes mandatory.
_NO_PHI_RESPONSE_MODELS: dict[str, str] = {
    "AlertInstanceList": (
        "envelope: AlertInstanceInfo rows (mapped; reason gated, BACKLOG #2443) + total + "
        "worst_severity — a count and a severity NAME ('info'/'warning'/'critical'), both "
        "aggregated from alert metadata; the envelope's own fields carry no message data"
    ),
    "AlertRuleInfo": "operator-authored rule name/type/threshold — configuration, not message data",
    "AlertTestEmailResult": (
        "POST /alerts/test-email outcome only: configured/success flags, duration_ms, "
        "recipient_count, and a safe_exc-scrubbed failure detail. The event it sends is SYNTHETIC, so "
        "no message data can reach it, and it deliberately echoes back no email address (not even the "
        "request's recipient_override) — a count, never a recipient"
    ),
    "AlertsConfig": "sink configuration; credentials never returned",
    "AttachmentInfo": "content_type/id/total_bytes — attachment metadata, never bytes",
    "ConnectionEventList": (
        "GET /events envelope: limit/offset/total/before_id + ConnectionEventInfo rows (mapped; "
        "reason gated, BACKLOG #2443); the envelope's own fields are counts and a row id (BACKLOG "
        "#2438)"
    ),
    "DeadLetterList": (
        "envelope: limit/offset/total + DeadLetterRow rows (mapped) + DeadLetterTarget replay "
        "targets + the replayable_in_scope flag"
    ),
    "DeadLetterReplayResult": "requeued count only",
    "DeadLetterTarget": "channel_id/destination_name connection names only (BACKLOG #1743)",
    "EditResendResult": "ids + routing decision, no body",
    "MessageBody": (
        "raw IS PHI but rides GET /messages/{id}/raw's messages:view_raw whole-body gate (documented "
        "in the doc's whole-body table), plus message_id; BACKLOG #2345"
    ),
    "MessageList": "envelope: limit/offset/total + MessageSummary rows (mapped)",
    "MessageResponses": "envelope: message_id + CapturedResponseInfo rows (mapped)",
    "MessageSearchResults": "envelope: counters + MessageSummary rows (mapped)",
    "OutboundPayloadInfo": "payload IS PHI but rides the route's messages:view_raw whole-body gate",
    "OutboundPayloads": "envelope: message_id + OutboundPayloadInfo rows",
    "PendingApprovalResponse": "approval_id/operation/status + a scrubbed operation detail",
    "ReplayResult": "message_id + requeued count",
    "ResendResult": "ids + routing target, no body",
    "SearchPresetCreateResult": "id/name/status",
    "SearchPresetDeleteResult": "id/deleted",
    "SearchPresetInfo": "operator-authored preset name + timestamps",
    "SearchPresetList": "envelope: presets + total",
    "UploadDeleteResult": "file_id/filename/deleted",
    "UploadResendResult": "file_id/index/message_id/status/to",
    "UploadedFileInfo": "file metadata: name/size/sha256/uploader/count — never content",
    "UploadedFileList": (
        "envelope: files + total + scope, the fixed own/any_owner enum saying whose files the count "
        "was taken over (never operator text)"
    ),
    "UploadedMessageSummary": "index/message_type/control_id/size only — no body, no summary",
    "UploadedMessagesResult": "envelope: counters + UploadedMessageSummary rows",
}

#: Contextual/environmental knobs, headers and audit events the 8.1.3/8.1.4 inventory must name.
#:
#: HONEST SCOPE: this is a **reviewed list**, not a derivation. It cannot see a contextual knob whose
#: name nobody anticipated. What DOES back-stop it is
#: ``test_contextual_prefixed_settings_force_a_documented_decision`` below: every settings field whose
#: name matches a curated contextual prefix/suffix must be either in this set or in the explicitly
#: commented ``_CONTEXTUAL_REVIEWED_NON_INPUTS``, so a new knob forces a conscious
#: documented/not-documented decision instead of passing unseen.
_CONTEXTUAL_TOKENS = frozenset(
    {
        # operator-surface network + exposure posture
        "allowed_client_networks",
        "trusted_proxies",
        "public_origin",
        "tls_terminated_upstream",
        "exposure_protected",
        "tls_client_cert_identities",
        "ws_allowed_origins",
        # credential + session attributes
        "login_rate_limit_enabled",
        "login_rate_limit_per_ip",
        "login_rate_limit_global",
        "login_rate_limit_window_seconds",
        "lockout_threshold",
        "lockout_minutes",
        # ADR 0197: the ceiling an escalating lock doubles up to.
        "lockout_max_minutes",
        "admin_new_ip_step_up",
        "step_up_max_age_seconds",
        "require_action_step_up",
        "require_mfa",
        "session_idle_timeout_minutes",
        "session_absolute_hours",
        "max_session_hours",
        "oidc_session_max_hours",
        # BACKLOG #1150: time since the IdP authentication event. A hard DENY at the claims ladder
        # (missing / stale auth_time) and a cap on the minted session's deadline.
        "oidc_max_age_seconds",
        "max_sessions_per_user",
        "phi_read_rate_limit_enabled",
        "phi_read_rate_limit_per_actor",
        "phi_read_rate_limit_window_seconds",
        "phi_read_rate_limit_global",
        "admin_write_rate_limit_per_actor",
        "admin_write_rate_limit_window_seconds",
        "admin_write_rate_limit_enabled",
        # BACKLOG #2301: the minimum gap between two admin writes by one actor, a THROTTLE, and the
        # two minimum-elapsed floors on a second step, each a DENY.
        "admin_write_min_interval_seconds",
        "mfa_verify_min_elapsed_seconds",
        "oidc_callback_min_elapsed_seconds",
        # BACKLOG #2388: the verified amr values that skip that federated floor.
        "oidc_callback_floor_exempt_amr",
        "ad_session_recheck_seconds",
        "ad_session_recheck_strikes",
        "ad_session_recheck_max_users",
        "ad_session_revoke_max",
        "ad_session_revoke_max_fraction",
        # federated login-time gates: hard DENY decisions on identity-assertion attributes
        "oidc_require_mfa_claim",
        "oidc_mfa_amr_values",
        "oidc_required_acr_values",
        "oidc_allowed_username_domains",
        "oidc_username_strip_domain",
        # DATA PLANE — the binding correction: these are pre-auth, IP-keyed ALLOW/DENY decisions too
        "source_ip_allowlist",
        "calling_ae_allowlist",
        "require_called_ae_title",
        "capture_connection_errors",
        "require_calling_aet",
        "require_called_aet",
        # inbound mTLS: a pre-auth, consumer-keyed DENY at the TLS handshake
        "tls_ca_file",
        # the dials that decide whether a "DENY at startup" / hop refusal EXISTS at all.
        # ``data_class`` was one of these until BACKLOG #1279 deleted the axis. Do not re-add the
        # token to turn this list green: the only way to satisfy it would be to put a lever the code
        # does not have back into a decision table. NOTHING IN THIS MODULE would catch the axis
        # returning -- ``data_class`` matches no _CONTEXTUAL_NAME_MARKERS entry, so it was only ever
        # in this hand-reviewed set by hand. The guard that does bite is the load-time refusal in
        # ``_REMOVED_KEYS[("ai", "data_class")]`` (messagefoundry/config/settings.py).
        "enforcement",
        "allow_single_factor_admin_when_exposed",
        # the federated pending-flow per-IP cap: an IP-keyed refusal of a sign-in leg
        "oidc_flow_cache_max",
        "oidc_flow_ttl_seconds",
        "DEFAULT_PER_IP_CAP",
        # fetch metadata on the federated sign-in legs (distinct header + surface from Sec-Fetch-Site)
        "Sec-Fetch-Mode",
        "non_navigation_fetch",
        # environment posture x claimed AI scope, re-resolved server-side on every /ai/chat
        "derived_posture",
        "data_scope",
        # workflow dual control: operation x requester-vs-approver identity x hold age
        "approvals",
        "expiry_hours",
        # the hold-age FLOOR beside that ceiling (ASVS 2.4.2, BACKLOG #287)
        "min_dwell_seconds",
        "approval.too_early",
        # a repeat of an open hold joins it rather than filing a second (vault BACKLOG #2445)
        "approval.request_repeated",
        # a hold whose operation dual control no longer gates is refused, not released
        "approval.no_longer_gated",
        # observable outcomes
        "X-MessageFoundry-Denied",
        "client-network",
        "X-Step-Up-Required",
        "X-MFA-Required",
        "X-Step-Up-Action",
        "auth.new_address_reverify_required",
        # BACKLOG #288: the first-seen sign-in address signal and its fail-open record
        "auth.login_new_ip",
        "auth.login_address_unevaluated",
        "auth.ad_session_revoked",
        # the role-drift revocation arm: a PRESENT probe whose mapped roles differ, revoked on a
        # SINGLE pass with no strike accrual (auth/reconcile.py, reason="roles_changed")
        "roles_changed",
        "auth.ad_reconcile_aborted",
        "client_address_monoculture",
        "observed_client",
        "phi_read_hop_disposition",
    }
)

#: (settings section, field, value the doc was written against). The doc row that NAMES the field must
#: contain the value's rendering, and the live default must still equal it — so a default change reds
#: the doc test instead of silently invalidating the decision table.
_PINNED_THRESHOLDS: tuple[tuple[str, str, object, str], ...] = (
    ("auth", "login_rate_limit_per_ip", 10, "10"),
    ("auth", "login_rate_limit_global", 60, "60"),
    ("auth", "login_rate_limit_window_seconds", 60.0, "60 s"),
    ("auth", "lockout_threshold", 5, "5"),
    ("auth", "lockout_minutes", 15, "15 minutes"),
    ("auth", "lockout_max_minutes", 1440, "24 hours"),
    ("auth", "admin_new_ip_step_up", True, "**on**"),
    ("auth", "step_up_max_age_seconds", 300, "300 s"),
    ("auth", "require_mfa", True, "on"),
    ("auth", "require_action_step_up", True, "on"),
    ("auth", "session_idle_timeout_minutes", 30, "30 min"),
    ("auth", "session_absolute_hours", 12, "12 h"),
    ("auth", "max_sessions_per_user", 5, "5 sessions"),
    ("auth", "phi_read_rate_limit_per_actor", 120, "120 reads"),
    ("auth", "admin_write_rate_limit_per_actor", 12, "12 writes"),
    # BACKLOG #287: a provisional human-timing floor, so pinned like min_dwell_seconds below. Anchored
    # on "per 15 s", because a bare "15 s" is also a substring of "115 s".
    ("auth", "admin_write_rate_limit_window_seconds", 15.0, "per 15 s"),
    # BACKLOG #2301: the provisional minimum gap between two admin writes, pinned for the same reason.
    ("auth", "admin_write_min_interval_seconds", 0.15, "0.15 s"),
    ("auth", "mfa_verify_min_elapsed_seconds", 1.0, "less than 1 s"),
    ("auth", "oidc_callback_min_elapsed_seconds", 1.0, "less than 1 s"),
    ("auth", "ad_session_recheck_strikes", 2, "**2 consecutive**"),
    ("auth", "ad_session_recheck_max_users", 200, "200 users"),
    ("auth", "ad_session_revoke_max", 5, "**5**"),
    ("auth", "ad_session_revoke_max_fraction", 0.34, "**0.34**"),
    ("auth", "oidc_require_mfa_claim", True, "on"),
    # These three were documented but unpinned — precisely the defaults the trailing lanes plan to
    # move (#297's 8.3.2 route proposes an ADR-0080-style derived ad_session_recheck_seconds), so a
    # change would have made the row false with zero CI signal.
    ("auth", "ad_session_recheck_seconds", 300, "**300 s**"),
    ("auth", "phi_read_rate_limit_global", 0, "`0` = **off**"),
    ("auth", "phi_read_rate_limit_window_seconds", 60.0, "60 s"),
    ("auth", "oidc_flow_cache_max", 512, "**512**"),
    ("auth", "oidc_flow_ttl_seconds", 300, "300 s"),
    ("auth", "oidc_max_age_seconds", 43200, "43200 s"),
    # The approval hold-age floor (ASVS 2.4.2). Provisional, so pinned: a change must move the row.
    # Anchored on the "; " separator, because a bare "2 s" is also a substring of "12 s" and "0.2 s".
    ("approvals", "min_dwell_seconds", 2.0, "; 2 s"),
)

#: Settings-name fragments that make a field a candidate contextual/environmental input. Every field
#: matching one must be in ``_CONTEXTUAL_TOKENS`` or in the reviewed-non-input set below, so a knob
#: with an unanticipated name still forces an explicit decision (8.1.4's completeness axis).
_CONTEXTUAL_NAME_MARKERS = (
    "login_",
    "phi_read_",
    "admin_write_",
    "ad_session_",
    "oidc_",
    "step_up",
    "session_",
    "lockout_",
    "_allowlist",
    "_networks",
    "_origins",
)

#: Fields matching a contextual marker that are REVIEWED as not being consumer/environment inputs to
#: an access decision. Each is here because it configures HOW a pathway works, not WHETHER a given
#: request is allowed, so it belongs in the settings reference rather than the 8.1.3/8.1.4 tables.
_CONTEXTUAL_REVIEWED_NON_INPUTS = frozenset(
    {
        # OIDC wiring: endpoints, client identity, secrets, discovery and claim-mapping shape.
        "oidc_enabled",
        "oidc_issuer",
        "oidc_client_id",
        "oidc_client_secret",
        "oidc_client_secret_ref",
        # BACKLOG #296: how the engine authenticates ITSELF to the token endpoint, and with what key.
        # They decide what the engine presents to the IdP, not whether a request it receives is allowed.
        "oidc_token_endpoint_auth_method",
        "oidc_client_private_key",
        "oidc_client_private_key_ref",
        "oidc_client_private_key_password",
        "oidc_client_assertion_algorithm",
        "oidc_client_assertion_key_id",
        "oidc_client_assertion_audience",
        "oidc_client_certificate",
        "oidc_authorization_endpoint",
        "oidc_token_endpoint",
        "oidc_jwks_uri",
        "oidc_redirect_path",
        "oidc_scopes",
        "oidc_username_claim",
        "oidc_allowed_endpoints",
        "oidc_jwks_ttl_seconds",
        "oidc_jwks_min_refetch_seconds",
        "oidc_clock_skew_seconds",
        # Parameters the engine SENDS on the authorization request. They shape what the IdP does, not
        # what the engine decides about a request it receives.
        "oidc_acr_values",
        "oidc_prompt",
        # Part of the signature-verification ladder / IdP trust plumbing, not a consumer attribute:
        # a token failing these never becomes an identity at all (covered by the amr/acr row).
        "oidc_signing_algorithms",
        "oidc_tls_ca_cert_file",
        # WP #285 (ASVS 6.7.1): the optional SHA-256 integrity pin over the OIDC CA anchor above —
        # an integrity control on trust material, not a consumer/environment access-decision input.
        "oidc_tls_ca_cert_pin",
        # BACKLOG #299: the optional CRL checked against the IdP's certificate on the same back-channel
        # hop. Sits with its two siblings above for the same reason — it decides whether the ENGINE
        # trusts the IdP's certificate, not what the engine decides about a request it receives. A
        # certificate it rejects never yields an identity at all.
        "oidc_tls_crl_file",
        # Vault BACKLOG #5511: whether that CRL is checked against the IdP's whole chain, not only
        # its leaf. The same trust-material decision as the CRL file itself, so the same reason.
        "oidc_tls_crl_check_chain",
        # ASVS 3.7.3: destinations exempted from the "you are leaving this site" interstitial. It
        # decides whether the operator is SHOWN A NOTIFICATION before an outbound navigation — not
        # whether any request is authorized. No login, session, permission or authorization outcome
        # turns on it, and it is never read on an inbound request path at all.
        #
        # WARNING: It IS a security-relevant setting and it LOWERS security when non-empty, which is why the
        # serve gate warns and names every entry. That makes it a settings-reference concern, not an
        # 8.1.3/8.1.4 contextual-input one — the two are different questions and this list is the
        # place the difference gets recorded rather than assumed.
        "external_link_allowlist",
    }
)

#: Tokens the 8.1.3/8.1.4 section carries in PROSE rather than in a table row, each because it
#: qualifies a whole table rather than describing one attribute. Everything else must be in a ROW —
#: a doc-wide substring search made deleting the `allowed_client_networks`, mTLS, WS-Origin,
#: monoculture, Sec-Fetch, bind-posture and DICOM construction-gate rows completely undetectable,
#: because every one of those tokens also occurs elsewhere in the file.
_CONTEXTUAL_PROSE_ONLY = frozenset(
    {
        # qualifies the whole data-plane table's telemetry footnote
        "capture_connection_errors",
    }
)

#: Body-row counts of the two decision tables. Row-scoping alone cannot catch the deletion of a row
#: whose tokens are shared with a sibling row (Sec-Fetch, bind/exposure, the DICOM construction
#: gate), so the counts are pinned too: removing ANY row reds CI.
# -1 BACKLOG #1136 (ADR 0183 Amendment A, Wave 4): the first-run account's claim-state row went with
# that account; +2 BACKLOG #288: the first-seen sign-in address, split by outcome; +1 BACKLOG #1957
# (ADR 0198): the reconciler's scope re-diff; +2 BACKLOG #2301: the two second-step time floors;
# +1 BACKLOG #2298: a session whose temporary credential lapsed is ended; +1 vault BACKLOG #1191:
# the monitoring-read volume per actor; +1 BACKLOG #6065: the federated assertion's crit header.
_CONTEXT_TABLE_A_ROWS = 45
# +1 BACKLOG #4907 (Table B): the MLLP listener's expected-sender allowlist, tls_client_subjects.
_CONTEXT_TABLE_B_ROWS = 14

#: The closed action vocabulary the section declares. Every Action cell in BOTH tables must OPEN with
#: exactly one of these — the assertion that turns "no composite risk score" from a phrase the doc
#: asserts about itself into a property of the tables. Five of the old rows failed it: two named no
#: vocabulary word at all, two forked between two words, and one used ``confine``, which was not in
#: the declared set.
_ACTION_VOCABULARY = ("ALLOW", "DENY", "CONFINE", "CHALLENGE", "THROTTLE", "LOG")

#: Transport modules that BUILD an mTLS-capable inbound context (``ssl.CERT_REQUIRED``). The HTTP
#: listener shares ``mllp._mllp_ssl_context`` rather than constructing its own, so it does not appear
#: here; the doc row names all three listeners it covers.
_MTLS_LISTENER_MODULES = frozenset({"dicom", "mllp"})

#: Transport modules that enforce [inbound].source_ip_allowlist, and the label the doc's data-plane
#: table uses for each. Derived from the source at test time; a sixth listener reds the test.
_DATA_PLANE_LABELS = {
    "mllp": "**MLLP**",
    "tcp": "**TCP**",
    "x12": "**X12**",
    "http_listener": "**HTTP**",
    "dicom": "**DICOM C-STORE SCP**",
}

_PERM_RE = re.compile(r"`([a-z_]+:[a-z_]+)`")
_CONST_RE = re.compile(r"`([A-Z][A-Z_]+)`")
_BACKTICK_RE = re.compile(r"`([^`]+)`")


# --- doc parsing -------------------------------------------------------------------------------------


def _doc_text() -> str:
    return _DOC.read_text(encoding="utf-8")


def _section(text: str, heading_prefix: str) -> str:
    """The block under the first heading line starting with ``heading_prefix``, up to the next heading
    of the same or a shallower level (so ``####`` sub-blocks stay inside a ``###`` section)."""
    lines = text.splitlines()
    level = len(heading_prefix) - len(heading_prefix.lstrip("#"))
    start = next(
        (i for i, line in enumerate(lines) if line.startswith(heading_prefix)),
        None,
    )
    assert start is not None, (
        f"docs/SECURITY.md no longer has a heading starting {heading_prefix!r}. The authorization "
        "drift guard slices on that heading — update the doc and this guard together."
    )
    out: list[str] = []
    for line in lines[start + 1 :]:
        if line.startswith("#"):
            depth = len(line) - len(line.lstrip("#"))
            if depth <= level:
                break
        out.append(line)
    return "\n".join(out)


def _tables(block: str) -> list[list[list[str]]]:
    """Every markdown table in ``block`` as a list of rows, each a list of stripped cells. The header
    row is included; the ``|---|`` separator is dropped."""
    tables: list[list[list[str]]] = []
    current: list[list[str]] | None = None
    for raw in block.splitlines():
        line = raw.strip()
        if line.startswith("|") and line.endswith("|") and len(line) > 1:
            cells = [c.strip() for c in line[1:-1].split("|")]
            if cells and all(c and set(c) <= set("-: ") for c in cells):
                continue  # the |---|:--:| separator
            if current is None:
                current = []
            current.append(cells)
        elif current is not None:
            tables.append(current)
            current = None
    if current is not None:
        tables.append(current)
    return tables


def _table_with_header(block: str, first_cell: str) -> list[list[str]]:
    for table in _tables(block):
        if table and table[0] and table[0][0] == first_cell:
            return table
    raise AssertionError(
        f"no markdown table with a leading {first_cell!r} header cell in this section — the drift "
        "guard parses that table; update the doc and the guard together."
    )


# --- route walk (derived from the live app, never hardcoded) -----------------------------------------


# The walk itself lives in scripts/security/route_gates.py — ONE implementation, shared with the DAST
# authorization sweep (ADR 0155). It used to be a private copy here, and two copies of a derivation are
# free to disagree in a way nobody can see: messagefoundry/api/security.py already records a refactor
# that renamed the gate closure's qualname and made EVERY route read as UNGATED. A guard built on this
# walk therefore has a failure mode where it keeps passing while measuring nothing, and with the walk
# duplicated that failure would have had to be found TWICE.
#
# ``_gate_of`` keeps its private name because ``_ui_route_rows`` below reads the ``require_ui*``
# closures with it unchanged.
_gate_of = gate_of


def _route_rows() -> list[tuple[str, str, tuple[str, ...], str | None]]:
    """``(method, path, permissions, gate name)`` for every route object of a default ``create_app()``.
    ``gate name`` is ``None`` when no ``require*()`` dependency was found.

    A thin adapter over the shared :func:`scripts.security.route_gates.route_rows`, which returns
    ``RouteRow`` dataclasses; the tuple shape is what this module's call sites unpack.
    """
    return [(row.method, row.path, row.permissions, row.gate) for row in route_rows()]


# =====================================================================================================
# ASVS 8.1.1 — function-level authorization
# =====================================================================================================


def test_permission_catalogue_matches_the_enum_exactly() -> None:
    """Every ``Permission`` has a catalogue row and every catalogue row is a real ``Permission``.

    RULE: adding a permission means adding its catalogue row in the same change (ASVS 8.1.1) — seven
    permissions were missing when this cell was scored Partial.
    """
    block = _section(_doc_text(), _H_CATALOGUE)
    table = _table_with_header(block, "Constant")
    documented_values = {m for row in table[1:] for m in _PERM_RE.findall(row[1])}
    documented_consts = {m for row in table[1:] for m in _CONST_RE.findall(row[0])}
    assert documented_values == {p.value for p in Permission}, (
        "docs/SECURITY.md's permission catalogue does not match Permission. Missing from the doc: "
        f"{sorted({p.value for p in Permission} - documented_values)}; documented but not a real "
        f"permission: {sorted(documented_values - {p.value for p in Permission})}"
    )
    assert documented_consts == {p.name for p in Permission}, (
        "the catalogue's Constant column does not match the Permission member names: "
        f"{sorted(documented_consts ^ {p.name for p in Permission})}"
    )
    assert len(table) - 1 == len(Permission)


def test_permission_catalogue_heading_states_the_real_size() -> None:
    heading = next(line for line in _doc_text().splitlines() if line.startswith(_H_CATALOGUE))
    assert str(len(Permission)) in heading, (
        f"the catalogue heading {heading!r} no longer states the real catalogue size "
        f"({len(Permission)})."
    )


#: The gate-only check routes' prefix (ADR 0215 section 2). The catalogue counts them apart.
_CHECK_PREFIX = "/auth/check/"


def test_catalogue_route_counts_match_the_live_route_walk() -> None:
    """The per-permission route count in the catalogue equals what the app actually gates.

    RULE: re-gating a route onto a different permission must be reflected in the doc. A count-only
    total would not catch that; this does.
    """
    block = _section(_doc_text(), _H_CATALOGUE)
    table = _table_with_header(block, "Constant")
    documented: dict[str, int] = {}
    for row in table[1:]:
        value = _PERM_RE.findall(row[1])[0]
        documented[value] = int(row[3])

    derived: dict[str, int] = {p.value: 0 for p in Permission}
    checks: dict[str, list[tuple[tuple[str, ...], str | None]]] = {}
    for method, path, perms, gate in _route_rows():
        if method == "GET" and path.startswith(_CHECK_PREFIX):
            # Counted apart, as the catalogue's preamble says: one gate-only route per permission.
            checks.setdefault(path.removeprefix(_CHECK_PREFIX), []).append((perms, gate))
            continue
        for perm in perms:
            derived[perm] += 1
    assert checks == {p.value: [((p.value,), "require")] for p in Permission}, (
        "each permission must have exactly one GET /auth/check/<permission> route, gated "
        f"require(<that permission>) (ADR 0215 section 2); the walk read {checks}"
    )

    assert documented == derived, (
        "the catalogue's route counts drifted from the live app. Differences (permission: doc -> "
        f"code): { {k: (documented[k], derived[k]) for k in derived if documented.get(k) != derived[k]} }"
    )


def test_role_matrix_matches_builtin_role_permissions() -> None:
    """Each documented role row equals ``BUILTIN_ROLE_PERMISSIONS`` exactly.

    RULE: Administrator is asserted as the WHOLE enum (not a copied list), so a new permission flows
    into it automatically; the other five are asserted set-equal, which is how the Operator row's five
    missing PHI capabilities and the Auditor row's ``audit:export`` were found.
    """
    block = _section(_doc_text(), _H_ROLES)
    table = _table_with_header(block, "Role")
    rows = {row[0].strip("* ").lower(): row for row in table[1:]}
    assert set(rows) == {r.value for r in Role}, (
        f"documented roles {sorted(rows)} != Role members {sorted(r.value for r in Role)}"
    )
    for role in Role:
        row = rows[role.value]
        expected = BUILTIN_ROLE_PERMISSIONS[role]
        assert int(row[1]) == len(expected), (
            f"the {role.value} row claims {row[1]} permissions; the code grants {len(expected)}"
        )
        if role is Role.ADMINISTRATOR:
            assert expected == frozenset(Permission), (
                "Administrator is no longer the whole catalogue — the doc row says it is."
            )
            assert "every permission" in row[2].lower()
            continue
        documented = set(_PERM_RE.findall(row[2]))
        assert documented == {p.value for p in expected}, (
            f"the {role.value} role row drifted. Granted but undocumented: "
            f"{sorted({p.value for p in expected} - documented)}; documented but not granted: "
            f"{sorted(documented - {p.value for p in expected})}"
        )


def test_custom_role_rules_are_documented() -> None:
    block = _section(_doc_text(), _H_CUSTOM)
    assert CUSTOM_ROLE_ID_PREFIX in block, (
        f"the custom-role section must state the {CUSTOM_ROLE_ID_PREFIX!r} id prefix."
    )
    documented = set(_PERM_RE.findall(block))
    forbidden = {p.value for p in CUSTOM_ROLE_FORBIDDEN_PERMISSIONS}
    assert forbidden <= documented, (
        "the custom-role section must name every permission a custom role may never hold; missing: "
        f"{sorted(forbidden - documented)}"
    )
    # And the retired falsehood must not come back.
    assert "no custom-role builder yet" not in _doc_text(), (
        "docs/SECURITY.md claims there is no custom-role builder; ADR 0045 shipped one."
    )


def test_route_count_parity() -> None:
    """The doc's counting basis is pinned to the real app.

    RULE: update the route map and this number together. Built with no arguments so ``expose_docs`` /
    ``serve_ui`` cannot perturb it.
    """
    assert len(create_app().routes) == _ROUTES_DEFAULT, (
        f"create_app() now has {len(create_app().routes)} route objects, not {_ROUTES_DEFAULT}. Add "
        "the new route(s) to docs/SECURITY.md's route -> permission map and update the counting-basis "
        "paragraph and this constant in the same change (ASVS 8.1.1)."
    )
    assert len(create_app(expose_docs=True).routes) == _ROUTES_WITH_DOCS


def test_the_counting_basis_per_module_split_matches_the_declaring_modules() -> None:
    """The counting basis' per-module split is measured against the modules, not just asserted.

    RULE: the two module counts must add to the total, and each must match the module that actually
    declares those routes.

    The totals were pinned from the day this file was written. **The split was not**, and it shipped
    reading "68 declared in api/app.py (67 HTTP + 1 WebSocket) and 38 declared in api/auth_routes.py"
    against a pinned total of 109 — an arithmetic claim that sums to 106, sitting three lines above a
    number CI checks every run. Prose arithmetic beside a tested number is exactly the shape that
    drifts unnoticed, so it is derived here instead of re-approved by eye.
    """
    routes = create_app().routes

    def _module_of(route: object) -> str:
        endpoint = getattr(route, "endpoint", None)
        return getattr(inspect.getmodule(endpoint), "__name__", "") if endpoint is not None else ""

    app_module, auth_module = "messagefoundry.api.app", "messagefoundry.api.auth_routes"
    in_app = [r for r in routes if _module_of(r) == app_module]
    in_auth = [r for r in routes if _module_of(r) == auth_module]
    ws_in_app = [r for r in in_app if isinstance(r, APIWebSocketRoute)]
    assert len(in_app) + len(in_auth) == _ROUTES_DEFAULT, (
        f"{_ROUTES_DEFAULT - len(in_app) - len(in_auth)} route object(s) are declared somewhere other "
        "than api/app.py and api/auth_routes.py, which the counting-basis paragraph says is nowhere. "
        "Name the third module in the doc, or stop declaring routes there."
    )
    sentence = (
        f"builds **{_ROUTES_DEFAULT} route objects** — {len(in_app)} declared in "
        "[`api/app.py`](../messagefoundry/api/app.py) "
        f"({len(in_app) - len(ws_in_app)} HTTP + {len(ws_in_app)} WebSocket) and {len(in_auth)} "
        "declared in [`api/auth_routes.py`](../messagefoundry/api/auth_routes.py)."
    )
    assert " ".join(sentence.split()) in " ".join(_doc_text().split()), (
        "docs/SECURITY.md's counting-basis sentence no longer matches the measured split. It should "
        f"read: {sentence}"
    )


def test_route_count_parity_with_the_console_mounted() -> None:
    pytest.importorskip("messagefoundry_webconsole")
    assert len(create_app(serve_ui=True).routes) == _ROUTES_WITH_UI, (
        "the /ui plane's route count changed; update docs/SECURITY.md's counting basis and the "
        "'N routes + one /ui/static mount' statement in the same change."
    )
    # The prose counts are derived, not pinned: when two branches each add a /ui route, git merges
    # their identical doc bumps cleanly and leaves every sentence one short while the constant
    # above is fixed by hand. Only a check against the live rows catches that.
    rows = _ui_route_rows()
    console, gated = len(rows), sum(1 for row in rows if row[3] is not None)
    doc = " ".join(_doc_text().split())
    for sentence in (
        f"`create_app(serve_ui=True)` yields {_ROUTES_WITH_UI}",
        f"({_ROUTES_DEFAULT} + the {console} console routes + the `/ui/static` mount)",
        f"the `/ui` plane adds **{console} routes + one `/ui/static` mount**",
        f"{gated} of the {console} carry a gate",
    ):
        assert sentence in doc, f"docs/SECURITY.md should read: {sentence}"


#: Gate names that appear in the doc but are not the wrapper the introspection reports, because the
#: route documents its enforcement in prose instead (the WS route authorizes inside its body).
_DocRow = tuple[frozenset[str], str | None]


def _json_route_map_block() -> str:
    """The JSON plane's half of the route-map section.

    ``#### The /ui console plane`` is nested inside the ``###`` route-map heading, so its table must
    be cut off here or its rows would compare as "routes the app does not serve".
    """
    block = _section(_doc_text(), _H_ROUTE_MAP)
    cut = block.find(_H_UI_ROUTE_MAP)
    return block if cut < 0 else block[:cut]


def _documented_route_map(block: str) -> dict[tuple[str, str], _DocRow]:
    """``{(method, path): (permissions, gate)}`` parsed from the route-map tables.

    The Permission and Gate cells are located by HEADER NAME, because the sub-tables differ
    (``Method|Path|Permission|Gate[|Extra constraints]``, ``Method|Path|Gate|Extra constraints``,
    ``Method|Path|Why|Compensating control``). A table with no ``Permission`` column contributes an
    empty permission set — which is the truth for the no-authorization sub-table.
    """
    documented: dict[tuple[str, str], _DocRow] = {}
    for table in _tables(block):
        if not table or table[0][0] != "Method":
            continue
        header = table[0]
        perm_col = header.index("Permission") if "Permission" in header else None
        gate_col = header.index("Gate") if "Gate" in header else None
        for row in table[1:]:
            perms = (
                frozenset(_PERM_RE.findall(row[perm_col])) if perm_col is not None else frozenset()
            )
            gate: str | None = None
            if gate_col is not None and gate_col < len(row):
                names = [n for n in _BACKTICK_RE.findall(row[gate_col]) if n.startswith("require")]
                if names:
                    gate = names[0]
                elif "authorize_ws" in row[gate_col]:
                    gate = "authorize_ws"
            for method in _BACKTICK_RE.findall(row[0]):
                for path in _BACKTICK_RE.findall(row[1]):
                    documented[(method, path)] = (perms, gate)
    return documented


def test_every_engine_route_appears_in_the_route_map_with_its_permission_and_gate() -> None:
    """The full row, not just ``(method, path)``.

    RULE: a route that ships without a doc row is the 8.1.1 defect — but so is a row that states the
    WRONG permission or the wrong gate, and the earlier version of this test discarded exactly those
    two cells. Three planted mutations (``PATCH /logging/level`` shown as ``monitoring:read``;
    ``POST /uploads`` shown as ``require``; ``audit:read``/``audit:export`` swapped) all passed. The
    comparison is now over the whole tuple, in both directions.
    """
    documented = _documented_route_map(_json_route_map_block())
    derived = {
        (method, path): (frozenset(perms), gate) for method, path, perms, gate in _route_rows()
    }
    missing = sorted(set(derived) - set(documented))
    assert not missing, (
        "routes missing from docs/SECURITY.md's route -> permission map (ASVS 8.1.1 requires the "
        f"authorization required for EVERY function to be documented): {missing}"
    )
    extra = sorted(set(documented) - set(derived))
    assert not extra, (
        f"docs/SECURITY.md's route map documents routes the app does not serve: {extra}"
    )
    mismatches = _row_mismatches(derived, documented)
    assert not mismatches, (
        "docs/SECURITY.md states the wrong authorization for these routes (permission and/or gate "
        f"disagree with the live app): {mismatches}"
    )


def _row_mismatches(
    derived: Mapping[tuple[str, str], _DocRow], documented: Mapping[tuple[str, str], _DocRow]
) -> list[str]:
    """Every route whose documented permission set or gate wrapper disagrees with the live app."""
    out: list[str] = []
    for key, (perms, gate) in sorted(derived.items()):
        if key not in documented:
            continue
        doc_perms, doc_gate = documented[key]
        if doc_perms != perms:
            out.append(
                f"{key[0]} {key[1]}: doc says {sorted(doc_perms)}, code says {sorted(perms)}"
            )
        elif doc_gate != gate:
            out.append(f"{key[0]} {key[1]}: doc gate {doc_gate!r}, code gate {gate!r}")
    return out


def test_route_map_parser_detects_a_planted_permission_mutation() -> None:
    """Proves the comparison above can fail, so a reformat cannot make it silently fail open.

    Mutates one Permission cell and one Gate cell in an IN-MEMORY copy of the section and requires
    the checker to name both routes. Without this the header-keyed parser could stop finding the
    columns and every row would compare as "no permission documented" against… nothing.
    """
    block = _json_route_map_block()
    derived = {
        (method, path): (frozenset(perms), gate) for method, path, perms, gate in _route_rows()
    }
    assert not _row_mismatches(derived, _documented_route_map(block)), "baseline is not clean"
    mutated = block.replace(
        "| `PATCH` | `/logging/level` | `monitoring:diagnose` |",
        "| `PATCH` | `/logging/level` | `monitoring:read` |",
    ).replace(
        "| `POST` | `/uploads` | `files:upload` | `require_step_up` |",
        "| `POST` | `/uploads` | `files:upload` | `require` |",
    )
    assert mutated != block, "the planted mutations did not apply; the fixture rows moved"
    reported = _row_mismatches(derived, _documented_route_map(mutated))
    assert any("/logging/level" in r for r in reported), (
        f"a wrong Permission cell was not detected: {reported}"
    )
    assert any("/uploads:" in r and "gate" in r for r in reported), (
        f"a wrong Gate cell was not detected: {reported}"
    )


def _ui_route_rows() -> list[tuple[str, str, tuple[str, ...], str | None]]:
    """``(method, path, permissions, gate)`` for every ``/ui`` route of ``create_app(serve_ui=True)``.

    ``require_ui*`` factories capture ``permissions`` in the same closure shape as their JSON
    siblings, so ``_gate_of`` reads them unchanged.
    """
    rows: list[tuple[str, str, tuple[str, ...], str | None]] = []
    for route in create_app(serve_ui=True).routes:
        if not isinstance(route, APIRoute) or not route.path.startswith("/ui"):
            continue
        gate: tuple[str, tuple[str, ...], str | None] | None = None
        for dep in route.dependant.dependencies:
            found = _gate_of(dep.call)
            if found is not None:
                gate = found
                break
        for method in sorted(m for m in (route.methods or set()) if m not in ("HEAD", "OPTIONS")):
            rows.append((method, route.path, gate[1] if gate else (), gate[0] if gate else None))
    return rows


def test_every_ui_route_appears_in_the_ui_route_map() -> None:
    """The console plane is the larger half of the route objects a ``serve_ui=True`` app serves — the
    endpoint functions plus the one ``/ui/static`` mount — and the SOLE operator UI in the deployed
    posture, so 8.1.1's "every function" includes it. The live totals are ``_ROUTES_WITH_UI`` and
    ``_ROUTES_DEFAULT`` above, which CI checks; a second copy spelled out here is a number nothing
    reads and that every /ui lane silently falsifies.

    RULE: a ``/ui`` route needs a row stating its permission and its wrapper, in both directions.
    ~20 of them have no JSON counterpart from which the authorization could be inferred.
    """
    pytest.importorskip("messagefoundry_webconsole")
    documented = _documented_route_map(_section(_doc_text(), _H_UI_ROUTE_MAP))
    derived = {
        (method, path): (frozenset(perms), gate)
        for method, path, perms, gate in _ui_route_rows()
        if gate is not None
    }
    missing = sorted(set(derived) - set(documented))
    assert not missing, f"/ui routes with no row in the /ui route -> permission map: {missing}"
    extra = sorted(set(documented) - set(derived))
    assert not extra, f"the /ui route map documents routes the console does not serve: {extra}"
    mismatches = _row_mismatches(derived, documented)
    assert not mismatches, f"the /ui route map states the wrong authorization: {mismatches}"


def test_ungated_ui_routes_are_exactly_the_reviewed_allowlist() -> None:
    """Mirrors the JSON plane's allow-list: a ``/ui`` route losing its gate must red CI."""
    pytest.importorskip("messagefoundry_webconsole")
    ungated = {(m, p) for m, p, _perms, gate in _ui_route_rows() if gate is None}
    assert ungated == _UI_NO_GATE_ROUTES, (
        f"the un-gated /ui route set changed: {sorted(ungated ^ _UI_NO_GATE_ROUTES)}. These are the "
        "sign-in, sign-out, re-auth and second-factor entry points and the CSP report sink; anything "
        "else here is a console route that lost its gate."
    )
    block = _section(_doc_text(), _H_UI_ROUTE_MAP)
    assert f"**Unauthenticated `/ui` routes ({len(ungated)}).**" in block, (
        f"the /ui section must state the un-gated count ({len(ungated)})"
    )


def test_multi_permission_routes_are_exactly_the_documented_set() -> None:
    """A third two-permission route cannot appear silently.

    The doc named ``GET /messages/export`` "the only two-permission route" while ``GET /ui/alerts``
    required both ``monitoring:read`` and ``monitoring:diagnose``.
    """
    pytest.importorskip("messagefoundry_webconsole")
    multi = {
        (method, path)
        for method, path, perms, _gate in [*_route_rows(), *_ui_route_rows()]
        if len(perms) > 1
    }
    assert multi == _MULTI_PERMISSION_ROUTES, (
        f"the multi-permission route set changed: {sorted(multi ^ _MULTI_PERMISSION_ROUTES)}. Each "
        "one needs a row naming BOTH permissions and a note that it fails closed on either."
    )
    text = _doc_text()
    # BACKLOG #1184 gave export a needle-bearing POST sibling, so "the ONLY two-permission route"
    # became false the moment that route landed. The set above is the real guard; this pins that the
    # prose claim stays SCOPED to the JSON plane rather than reading as a whole-app enumeration.
    assert "the two-permission routes **on the JSON plane**" in text, (
        "the export rows' exhaustiveness claim must be scoped to the JSON plane"
    )


def test_ui_gate_divergences_are_exactly_the_reviewed_set() -> None:
    """The console routes that are WEAKER than a permission-equivalent JSON route.

    RULE: a new divergence must red CI, and must be disclosed. Derived structurally — a ``/ui`` route
    on plain ``require_ui`` is flagged when ANY JSON route with the same method and the same
    permission set carries ``require_step_up`` / ``require_step_up_action`` / ``require_phi_read`` —
    rather than by path arithmetic, because ``/ui/uploaded-logs`` does not sit under ``/uploads``, so
    a prefix rule would have missed the two upload/resend routes that lose their step-up.
    """
    pytest.importorskip("messagefoundry_webconsole")
    stronger = {"require_step_up", "require_step_up_action", "require_phi_read"}
    json_rows = [(m, frozenset(perms), g) for m, _p, perms, g in _route_rows()]
    diverged: set[tuple[str, str]] = set()
    for method, path, perms, gate in _ui_route_rows():
        if gate != "require_ui" or not perms:
            continue
        if any(
            jm == method and jperms == frozenset(perms) and jg in stronger
            for jm, jperms, jg in json_rows
        ):
            diverged.add((method, path))
    assert diverged == _UI_WEAKER_THAN_JSON_EQUIVALENT, (
        f"the /ui-vs-JSON gate divergence set changed: "
        f"{sorted(diverged ^ _UI_WEAKER_THAN_JSON_EQUIVALENT)}. Every divergence must be listed in "
        "the /ui plane's 'Behavioural differences' block with the reason it is accepted."
    )
    block = _section(_doc_text(), _H_UI_ROUTE_MAP)
    differences = block[block.index("**Behavioural differences from the JSON plane**") :]
    # Tokens may be written bare (`/ui/messages`) or method-qualified (`GET /ui/messages`), so match
    # on the token's tail rather than on one spelling — and on WHOLE tokens, so `/ui/messages` is not
    # satisfied by `/ui/messages/{message_id}`.
    named = {t.split(" ")[-1] for t in _BACKTICK_RE.findall(differences)}
    for _method, path in sorted(diverged):
        assert path in named, (
            f"{path} is weaker than a permission-equivalent JSON route and is not disclosed in the "
            "behavioural-differences block"
        )


# --- console gate parity: each /ui route against the JSON route it performs (vault BACKLOG #3241) ---
#
# The console calls the engine's handlers by reference, so the JSON route's gate never runs on a /ui
# request: each /ui route has to re-assert it. PR 2142 (vault BACKLOG #2625) moved six JSON routes to
# a proof bound to their action and re-asserted five of them on the console by hand. Nothing checked
# the pairs: a /ui route left on the shared window, or bound to the wrong action, kept every test
# green. ``test_ui_gate_divergences_are_exactly_the_reviewed_set`` above cannot see it, because it
# flags only a /ui route on plain ``require_ui``.

#: ``(method, /ui path) -> (method, JSON path)``: the JSON route whose operation each /ui route
#: performs, for every JSON route on a step-up gate that the console offers. Reviewed by hand. The
#: completeness tests below red when a step-up route on either plane is in neither this map nor a
#: reviewed set beside it.
_UI_JSON_COUNTERPARTS: dict[tuple[str, str], tuple[str, str]] = {
    ("POST", "/ui/ad-groups/map"): ("PUT", "/ad-group-map"),
    ("POST", "/ui/ad-groups/scope-map"): ("PUT", "/ad-group-scope-map"),
    ("POST", "/ui/approvals/{approval_id}/resolve/{outcome}"): (
        "POST",
        "/approvals/{approval_id}/resolve",
    ),
    # Owner ruling 2026-10-13 (#3241 R4).
    ("POST", "/ui/approvals/{approval_id}/approve"): ("POST", "/approvals/{approval_id}/approve"),
    ("POST", "/ui/cluster/stepdown"): ("POST", "/cluster/stepdown"),
    ("POST", "/ui/cluster/force-stepdown"): ("POST", "/cluster/stepdown"),
    ("POST", "/ui/config/reload"): ("POST", "/config/reload"),
    ("POST", "/ui/connections/{name}/purge/{scope}"): ("POST", "/connections/{name}/purge"),
    ("POST", "/ui/connections/purge-bulk"): ("POST", "/connections/{name}/purge"),
    ("POST", "/ui/dead-letters/replay-all"): ("POST", "/dead-letters/replay"),
    ("POST", "/ui/dead-letters/{channel_id}/replay"): ("POST", "/dead-letters/replay"),
    ("POST", "/ui/dead-letters/{channel_id}/{destination_name}/replay"): (
        "POST",
        "/dead-letters/replay",
    ),
    ("POST", "/ui/dr/activate"): ("POST", "/dr/activate"),
    ("POST", "/ui/dr/release"): ("POST", "/dr/release"),
    ("POST", "/ui/account/mfa/disable"): ("DELETE", "/me/mfa"),
    ("POST", "/ui/account/mfa/enroll"): ("POST", "/me/mfa/enroll"),
    ("POST", "/ui/account/mfa/verify"): ("POST", "/me/mfa/confirm"),
    ("POST", "/ui/account/sessions/revoke-others"): ("DELETE", "/me/sessions"),
    ("POST", "/ui/account/sessions/{session_id}/revoke"): ("DELETE", "/me/sessions/{session_id}"),
    ("GET", "/ui/messages/search"): ("GET", "/messages/search"),
    ("POST", "/ui/messages/search/run"): ("POST", "/messages/search"),
    ("GET", "/ui/messages/search/layered"): ("GET", "/search/layered"),
    ("POST", "/ui/messages/search/presets"): ("POST", "/search/presets"),
    ("POST", "/ui/messages/{message_id}/edit-resend"): (
        "POST",
        "/messages/{message_id}/edit-resend",
    ),
    ("POST", "/ui/messages/{message_id}/replay"): ("POST", "/messages/{message_id}/replay"),
    ("POST", "/ui/messages/{message_id}/resend"): ("POST", "/messages/{message_id}/resend"),
    ("POST", "/ui/roles/custom"): ("POST", "/roles/custom"),
    ("POST", "/ui/roles/custom/{role_id}/delete"): ("DELETE", "/roles/custom/{role_id}"),
    ("POST", "/ui/roles/custom/{role_id}/update"): ("PUT", "/roles/custom/{role_id}"),
    ("POST", "/ui/uploaded-logs/upload"): ("POST", "/uploads"),
    ("POST", "/ui/uploaded-logs/file/{file_id}/delete"): ("DELETE", "/uploads/{file_id}"),
    ("GET", "/ui/uploaded-logs/file/{file_id}"): ("GET", "/uploads/{file_id}/messages"),
    ("POST", "/ui/uploaded-logs/file/{file_id}/filter"): (
        "POST",
        "/uploads/{file_id}/messages/search",
    ),
    ("POST", "/ui/uploaded-logs/file/{file_id}/resend"): ("POST", "/uploads/{file_id}/resend"),
    ("POST", "/ui/users"): ("POST", "/users"),
    ("POST", "/ui/users/{user_id}/delete"): ("DELETE", "/users/{user_id}"),
    ("POST", "/ui/users/{user_id}/update"): ("PATCH", "/users/{user_id}"),
    ("POST", "/ui/users/{user_id}/channel-scope"): ("PUT", "/users/{user_id}/channel-scope"),
    ("POST", "/ui/users/{user_id}/federated-identity/link"): (
        "PUT",
        "/users/{user_id}/federated-identity",
    ),
    ("POST", "/ui/users/{user_id}/federated-identity/unlink"): (
        "DELETE",
        "/users/{user_id}/federated-identity",
    ),
    ("POST", "/ui/users/{user_id}/reset-mfa"): ("POST", "/users/{user_id}/reset-mfa"),
    # ADR 0207: a directory account's enrolment code, issued and revoked.
    ("POST", "/ui/users/{user_id}/enrolment-code"): ("POST", "/users/{user_id}/enrolment-code"),
    ("POST", "/ui/users/{user_id}/enrolment-code/revoke"): (
        "DELETE",
        "/users/{user_id}/enrolment-code",
    ),
    ("POST", "/ui/users/{user_id}/reset-password"): ("POST", "/users/{user_id}/reset-password"),
    ("POST", "/ui/users/{user_id}/roles"): ("PUT", "/users/{user_id}/roles"),
    ("POST", "/ui/users/{user_id}/revoke-sessions"): ("DELETE", "/users/{user_id}/sessions"),
}

#: JSON routes on a step-up gate that the console does not offer, one reason each.
_JSON_STEP_UP_WITHOUT_CONSOLE = frozenset(
    {
        # Bulk export has no console route (vault BACKLOG #2625 names it).
        ("GET", "/messages/export"),
        ("POST", "/messages/export"),
        # The console creates a directory account through POST /ui/users, not this route.
        ("POST", "/users/directory"),
        # Ending every account's sessions is a JSON and host-CLI act; no console page offers it yet
        # (BACKLOG #2614).
        ("DELETE", "/sessions"),
        # Interrupting a release stranded in 'executing' is a JSON act; the ruling that built it
        # (decision d20261029T205247402-81159c) asks for no console page (BACKLOG #1562).
        ("POST", "/approvals/{approval_id}/interrupt"),
    }
)

#: /ui routes on an ACTION-BOUND gate that perform no JSON route's operation. The webauthn routes
#: have no JSON plane at all (passkeys are browser-only). The editor page only checks that the
#: edit-resend proof is held and spends nothing; its POST is paired above.
_UI_BOUND_WITHOUT_JSON = frozenset(
    {
        ("POST", "/ui/account/webauthn/enroll"),
        ("POST", "/ui/account/webauthn/{credential_id_hash}/delete"),
        ("GET", "/ui/messages/{message_id}/edit"),
        # The confirm pages hold the proof their POST spends (owner ruling 2026-10-13, #3241 R2).
        ("GET", "/ui/connections/purge-confirm"),
        ("GET", "/ui/uploaded-logs/file/{file_id}/resend-confirm"),
    }
)

_GateInfo = tuple[str, frozenset[str], str | None]


def _gates_by_operation() -> dict[tuple[str, str], _GateInfo]:
    """``(method, path) -> (gate name, permissions, bound action)`` over both planes of a
    ``create_app(serve_ui=True)``, from the shared route walk. Only gated routes appear."""
    return {
        (row.method, row.path): (row.gate, frozenset(row.permissions), row.action)
        for row in route_rows(create_app(serve_ui=True))
        if row.gate is not None
    }


#: The gate factories that ask for a step-up, on both planes, and those that do not. A closed set,
#: never a name pattern (route_gates.py recognises a gate by its mark, BACKLOG #2604):
#: ``test_every_gate_is_classed_as_step_up_or_not`` reds when a new factory appears in neither.
_STEP_UP_GATES = frozenset(
    {
        "require_step_up",
        "require_step_up_action",
        "require_reauth_only",
        "require_reauth_only_action",
        "require_ui_step_up",
        "require_ui_step_up_action",
        # BACKLOG #3401: the window, or the proof bound to its action when the save would end the
        # caller's own sessions. Keeps the MFA gate.
        "require_ui_step_up_when_own_sessions_end",
        "require_ui_reauth_only",
        "require_ui_reauth_only_action",
    }
)
_NOT_STEP_UP_GATES = frozenset(
    {
        "require",
        "require_monitoring_read",
        "require_paced",
        "require_phi_read",
        "require_ui",
        "require_service_cert",
        # The /ws/stats socket's gates, read off the endpoint body by the shared walk.
        "authorize_ui_ws",
        "authorize_ws",
    }
)


#: The step-up gates that skip the MFA gate (the factor-enrolment and session-terminate lanes).
_MFA_DROPPING_GATES = frozenset(
    {
        "require_reauth_only",
        "require_reauth_only_action",
        "require_ui_reauth_only",
        "require_ui_reauth_only_action",
    }
)


def _is_step_up(gate: str) -> bool:
    return gate in _STEP_UP_GATES


def test_every_gate_is_classed_as_step_up_or_not() -> None:
    """The parity tests below sort gates by these two sets, so a gate in neither is unreviewed."""
    pytest.importorskip("messagefoundry_webconsole")
    seen = {gate for gate, _perms, _action in _gates_by_operation().values()}
    assert _MFA_DROPPING_GATES <= _STEP_UP_GATES
    assert seen <= _STEP_UP_GATES | _NOT_STEP_UP_GATES, (
        f"gate factories classed as neither step-up nor not: {sorted(seen - _STEP_UP_GATES - _NOT_STEP_UP_GATES)}"
    )
    assert not _STEP_UP_GATES & _NOT_STEP_UP_GATES


def _parity_breaks(
    pairs: Mapping[tuple[str, str], tuple[str, str]], gates: Mapping[tuple[str, str], _GateInfo]
) -> list[str]:
    """Each way a /ui route's gate is weaker than its JSON counterpart's, one line per break.

    A /ui route must: take a step-up when the JSON route does; take a proof bound to the SAME action
    when the JSON route binds one; keep the MFA gate when the JSON route keeps it (a ``reauth_only``
    gate drops it); and require every permission the JSON route requires.

    It reads the gate, not the route body, so it cannot see ``spend=False``: a /ui gate that only
    holds the proof leaves the spend to the route, and this does not check that the route spends it.
    That is each lane's own tests' job."""
    breaks: list[str] = []
    for ui, json_op in sorted(pairs.items()):
        if ui not in gates or json_op not in gates:
            breaks.append(f"{ui} -> {json_op}: a route of the pair is not served, or has no gate")
            continue
        ui_gate, ui_perms, ui_action = gates[ui]
        json_gate, json_perms, json_action = gates[json_op]
        if _is_step_up(json_gate) and not _is_step_up(ui_gate):
            breaks.append(f"{ui}: {ui_gate} takes no step-up; {json_op} takes {json_gate}")
        if json_action is not None and ui_action != json_action:
            breaks.append(f"{ui}: bound to {ui_action!r}; {json_op} is bound to {json_action!r}")
        if (
            _is_step_up(json_gate)
            and json_gate not in _MFA_DROPPING_GATES
            and (ui_gate in _MFA_DROPPING_GATES)
        ):
            breaks.append(f"{ui}: {ui_gate} drops the MFA gate {json_op}'s {json_gate} keeps")
        if not json_perms <= ui_perms:
            breaks.append(f"{ui}: lacks {sorted(json_perms - ui_perms)}, which {json_op} requires")
    return breaks


def test_each_console_gate_is_at_least_its_json_gate() -> None:
    """Vault BACKLOG #3241 (PR 2142 item 6): no /ui route is weaker than the JSON route it performs.

    RULE: a /ui route that performs a JSON route's operation re-asserts that route's step-up, its
    bound action, its MFA gate and its permissions. ``_parity_breaks`` says what each means."""
    pytest.importorskip("messagefoundry_webconsole")
    breaks = _parity_breaks(_UI_JSON_COUNTERPARTS, _gates_by_operation())
    assert not breaks, "a /ui route is weaker than its JSON counterpart:\n" + "\n".join(breaks)


def test_every_json_step_up_route_has_a_reviewed_console_counterpart() -> None:
    """A JSON route that gains a step-up, or a new one, must be paired or reviewed as console-less."""
    pytest.importorskip("messagefoundry_webconsole")
    stepped = {
        op
        for op, (gate, _perms, _action) in _gates_by_operation().items()
        if not op[1].startswith("/ui") and _is_step_up(gate)
    }
    reviewed = set(_UI_JSON_COUNTERPARTS.values()) | _JSON_STEP_UP_WITHOUT_CONSOLE
    assert stepped == reviewed, (
        f"the JSON step-up routes changed: {sorted(stepped ^ reviewed)}. Pair each new one with the "
        "/ui route that performs it in _UI_JSON_COUNTERPARTS, or list it in "
        "_JSON_STEP_UP_WITHOUT_CONSOLE with the reason the console has none."
    )
    assert not set(_UI_JSON_COUNTERPARTS.values()) & _JSON_STEP_UP_WITHOUT_CONSOLE


def test_every_action_bound_console_route_is_paired_or_reviewed() -> None:
    """A /ui route bound to an action must name the JSON route it performs, or say it has none."""
    pytest.importorskip("messagefoundry_webconsole")
    bound = {
        op
        for op, (_gate, _perms, action) in _gates_by_operation().items()
        if op[1].startswith("/ui") and action is not None
    }
    reviewed = (bound & set(_UI_JSON_COUNTERPARTS)) | _UI_BOUND_WITHOUT_JSON
    assert bound == reviewed, (
        f"action-bound /ui routes with no reviewed counterpart: {sorted(bound - reviewed)}; "
        f"reviewed but no longer action-bound: {sorted(reviewed - bound)}"
    )


def test_console_gate_parity_detects_each_planted_weakening() -> None:
    """The parity check is not vacuous: each way a console gate can be weaker reds it."""
    ui, json_op = ("POST", "/ui/config/reload"), ("POST", "/config/reload")
    perms = frozenset({"config:deploy"})
    json_gate: _GateInfo = ("require_step_up_action", perms, "config_reload")
    pair = {ui: json_op}
    sound: _GateInfo = ("require_ui_step_up_action", perms, "config_reload")
    assert _parity_breaks(pair, {ui: sound, json_op: json_gate}) == []
    planted: dict[str, _GateInfo] = {
        "the shared window": ("require_ui_step_up", perms, None),
        "another action": ("require_ui_step_up_action", perms, "message_resend"),
        "no step-up": ("require_ui", perms, None),
        "no MFA gate": ("require_ui_reauth_only_action", perms, "config_reload"),
        "a lost permission": ("require_ui_step_up_action", frozenset(), "config_reload"),
    }
    for name, weak in planted.items():
        assert _parity_breaks(pair, {ui: weak, json_op: json_gate}), f"{name} was not detected"


# --- source probes: AST walks, never substring scans (BACKLOG #1818) ----------------------------------
#
# Several guards below decide whether a CONTROL exists by reading engine source. A substring scan
# cannot tell code from a mention: a docstring, a comment or an error string that names the symbol
# keeps it True after the code is deleted, so the probe cannot fail in the direction it exists to
# detect. Measured on main at c1f466676: deleting ``transports/dicom.py``'s real
# ``ctx.verify_mode = ssl.CERT_REQUIRED`` left the data-plane mTLS probe GREEN, because a comment in
# the same file names ``CERT_REQUIRED``. These helpers read only code: a docstring is a bare string
# constant and a comment never reaches the tree. ``test_source_probe_helpers_ignore_mentions`` pins
# that for each helper, and ``test_source_probes_do_not_regress_to_a_substring_scan`` flags at least
# the common spellings of a raw-text scan in the modules it covers. It does not see raw text that a
# probe receives through a parameter or a local helper's return value.


def _parse(source: str) -> ast.Module:
    """``ast.parse`` that tolerates a UTF-8 byte-order mark, which ``read_text`` leaves in place."""
    return ast.parse(source.removeprefix("\ufeff"))


def _referenced_names(tree: ast.AST) -> set[str]:
    """Every name ``tree`` reads or binds in CODE: bare names and attribute tails (``ssl.X`` -> ``X``)."""
    names: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Name):
            names.add(node.id)
        elif isinstance(node, ast.Attribute):
            names.add(node.attr)
    return names


def _code_calls(source: str, function_name: str) -> bool:
    """Whether ``source`` CALLS ``function_name``. An import or an ``__all__`` entry is not a call."""
    return bool(calls_to(_parse(source), {function_name}))


def _code_references(source: str, name: str) -> bool:
    """Whether CODE in ``source`` uses ``name`` (``ssl.CERT_REQUIRED``, ``x.tls_client_ca_file``)."""
    return name in _referenced_names(_parse(source))


def _code_passes_keyword(source: str, keyword: str, value: str) -> bool:
    """Whether some call in ``source`` passes ``keyword=value``, with ``value`` a string literal."""
    return any(
        isinstance(node, ast.Call)
        and any(
            kw.arg == keyword and isinstance(kw.value, ast.Constant) and kw.value.value == value
            for kw in node.keywords
        )
        for node in ast.walk(_parse(source))
    )


def _function_references(source: str, function: str, name: str) -> bool:
    """Whether the CODE of the one ``def function`` in ``source`` uses ``name``."""
    return name in _referenced_names(named_func(_parse(source), function))


def _console_calls(function_name: str) -> bool:
    """Whether any module under ``messagefoundry_webconsole/`` CALLS ``function_name``.

    An AST call walk, deliberately not a substring scan over the source. A text probe CANNOT FAIL in
    the direction that matters here: BACKLOG #1738 put ``enforce_phi_read_hop`` into two ``_auth.py``
    docstrings as well as into the gate, so a later refactor that deleted the call and left the prose
    would keep a substring probe True, let the caller below take the parity branch, and stop requiring
    ``docs/SECURITY.md`` to re-disclose a gap that had reopened.
    """
    return any(
        _code_calls(module.read_text(encoding="utf-8"), function_name)
        for module in (_ROOT / "messagefoundry_webconsole").rglob("*.py")
    )


#: Engine-shaped source that only MENTIONS each symbol the probes look for: in a module docstring, an
#: import, ``__all__``, a string constant, a function docstring and comments. Every helper must read
#: it as ABSENT; a substring scan reads every one of them as present.
_MENTION_ONLY_SOURCE = '''
"""Calls peer_ip_allowed(peer, allow), sets ssl.CERT_REQUIRED, passes reason="roles_changed"."""
from messagefoundry.netaddr import peer_ip_allowed  # peer_ip_allowed(peer) is the gate

__all__ = ["peer_ip_allowed"]
MESSAGE = 'peer_ip_allowed( refused; ssl.CERT_REQUIRED; reason="roles_changed"; tls_client_ca_file'


def api_client_anchor_spec(api):
    """Reads api.tls_client_ca_file and calls peer_ip_allowed(peer, allow)."""
    # ctx.verify_mode = ssl.CERT_REQUIRED
    # revoke(user, reason="roles_changed")
    return "roles_changed"
'''

_SOURCE_PROBE_CASES = [
    pytest.param(
        lambda src: _code_calls(src, "peer_ip_allowed"),
        "if not peer_ip_allowed(peer, self.source_ip_allowlist):\n    pass\n",
        id="call-bare",
    ),
    pytest.param(
        lambda src: _code_calls(src, "peer_ip_allowed"),
        "allowed = netaddr.peer_ip_allowed(peer, allow)\n",
        id="call-attribute",
    ),
    pytest.param(
        lambda src: _code_references(src, "CERT_REQUIRED"),
        "ctx.verify_mode = ssl.CERT_REQUIRED\n",
        id="reference",
    ),
    pytest.param(
        lambda src: _code_passes_keyword(src, "reason", "roles_changed"),
        'revocations.append(SessionRevocation(uid, name, reason="roles_changed"))\n',
        id="keyword",
    ),
    pytest.param(
        lambda src: _function_references(src, "api_client_anchor_spec", "tls_client_ca_file"),
        "def api_client_anchor_spec(api):\n    return api.tls_client_ca_file\n",
        id="function-reference",
    ),
]


@pytest.mark.parametrize(("probe", "real"), _SOURCE_PROBE_CASES)
def test_source_probe_helpers_ignore_mentions(probe: Callable[[str], bool], real: str) -> None:
    """Pins each helper's falsifiability both ways, so none can silently become a substring scan.

    A mention alone must read ABSENT, and the real construct must read PRESENT (BACKLOG #1818).
    """
    assert not probe(_MENTION_ONLY_SOURCE), "a mention alone was read as the real construct"
    assert probe(real), "the real construct was not found; the helper cannot see what it guards"


def test_assignment_and_arm_helpers_ignore_mentions() -> None:
    """The ``__main__.py`` shape guards' helpers, pinned the same way (BACKLOG #1818)."""
    mention = "admin_exposed = instance_exposed  # never settings.api.serve_ui\n"
    assert not _derives_from_console(mention), "a comment was read as the derivation"
    for derived in (
        "admin_exposed = (\n    instance_exposed\n    and settings.api.serve_ui\n)\n",
        'admin_exposed = instance_exposed or getattr(settings.api, "serve_ui")\n',
        "admin_exposed = instance_exposed or console_ui_exposed\n",
        "admin_exposed = instance_exposed\nadmin_exposed |= ui_exposed\n",
        "admin_exposed: bool = instance_exposed or settings.api.serve_ui\n",
        "if (admin_exposed := settings.api.serve_ui):\n    pass\n",
        "admin_exposed, desc = settings.api.serve_ui, 'x'\n",
    ):
        assert _derives_from_console(derived), f"missed a console derivation: {derived!r}"

    head = "if admin_exposed and not settings.approvals.enabled:\n"
    warn_only = (
        head + '    """Warn; the owner may later make this return 2."""\n'
        '    print("warning: approvals off")\n'
        "    # return 2 once the owner rules\n"
        "else:\n"
        "    return 2\n"
    )
    arms = _approvals_arms(warn_only)
    assert _arm_prints_its_warning(arms[0]), "the arm's warning print was not found"
    assert not _arm_prints_its_warning(_approvals_arms(head + "    print('debug')\n")[0])
    assert len(arms) == 1 and not _arm_can_refuse(arms[0]), (
        "a mention of `return 2`, or a refusal in the else branch, was read as the arm refusing"
    )
    for refusal in ("return 2", "raise SystemExit(2)", "sys.exit(2)", "os.abort()", "return"):
        arm = _approvals_arms(head + '    print("warning: approvals off")\n    ' + refusal + "\n")
        assert _arm_can_refuse(arm[0]), f"the arm refusing via {refusal!r} was not detected"


#: Modules the substring-scan regression check covers: this one, at least the sibling doc-drift and
#: security-record modules BACKLOG #1818 converted, and the four BACKLOG #2056 triaged. NOT a census
#: of ``tests/``. Re-measured for #2056 at engine ``8b2411e2e``, over every ``.py`` under ``tests/``
#: outside ``tests/fixtures/``: the same scanner flags 572 scopes in 241 modules (#1818 measured 490
#: in 215 at its own head). #2056 triaged only the four modules its item named: after it, the
#: scanner flags 563 scopes in all, of which about 540 sit outside the reviewed list here. Most
#: of those read prose; which of them decide a control from code is still to be triaged.
_SOURCE_PROBE_MODULES = (
    "test_security_doc_drift.py",
    "test_security_doc_rate_limits.py",
    "test_crit2_inline_doc_drift.py",
    "test_docs_security_pathways.py",
    "test_threat_model_doc_drift.py",
    "test_adaptive_attributes_doc_drift.py",
    "test_crypto_inventory_doc.py",
    "test_no_store_phi_coverage.py",
    "test_browser_storage_doc_drift.py",
    "test_phi_at_rest_inventory.py",
    "test_phi_logging_inventory.py",
)

#: Functions in those modules that DO test raw text, each reviewed and kept, keyed by
#: ``(module, function)`` with the reason. A claim about prose or about a string literal is a text
#: claim. An ABSENCE check over text can only over-fire on a mention, which is loud; it cannot
#: under-fire, which is the silent failure this guard exists for. A scan that only LOCATES an anchor
#: for a planted mutation, and fails loudly when the anchor moves, decides nothing and is admitted.
#: An entry exempts its WHOLE function, so a new raw-text scan added to a listed function is not
#: flagged. Review that function's diff by hand.
_REVIEWED_TEXT_CHECKS: dict[tuple[str, str], str] = {
    ("test_adaptive_attributes_doc_drift.py", "_disclaimer_paragraph"): "slices SECURITY.md prose",
    (
        "test_adaptive_attributes_doc_drift.py",
        "test_no_authorization_decision_reads_a_time_window",
    ): ("absence over text: a mention in auth/ can only over-fire"),
    (
        "test_adaptive_attributes_doc_drift.py",
        "test_the_engine_ships_a_time_of_day_evaluator_this_pattern_can_see",
    ): "positive control for the text instrument of the absence check, so it must share it",
    ("test_crit2_inline_doc_drift.py", "test_adr_0057_does_not_claim_unwired"): "ADR 0057 prose",
    ("test_crypto_inventory_doc.py", "_section4"): "slices the Phase 0 changes document",
    ("test_crypto_inventory_doc.py", "test_default_keyless_claim_is_absent_from_its_other_sites"): (
        "absence of a retired prose claim, in PHI.md and in audit_tee.py's docstrings"
    ),
    (
        "test_docs_security_pathways.py",
        "test_the_console_dependency_of_the_browser_legs_is_stated",
    ): ("absence over text: a mention of serve_ui can only over-fire"),
    (
        "test_docs_security_pathways.py",
        "test_the_seventh_sweep_offers_no_mtls_remedy_and_states_which_locks_double",
    ): (
        "absence of a retired mTLS remedy in two docs and a settings.py comment (BACKLOG #1133); "
        "its code claims are pinned by AST and by calling the functions"
    ),
    ("test_docs_security_pathways.py", "_config_row"): "slices a CONFIGURATION.md table row",
    (
        "test_docs_security_pathways.py",
        "test_the_docker_manifests_say_what_require_encryption_does",
    ): (
        "reads the comment on each docker manifest line that sets MEFOR_STORE_REQUIRE_ENCRYPTION "
        "(vault BACKLOG #4178); what the setting does is pinned by calling "
        "keyless_opt_out_refusal in tests/test_security_config.py"
    ),
    (
        "test_docs_security_pathways.py",
        "test_the_guide_keeps_the_corrected_crl_signature_sentences",
    ): (
        "absence of four retired CRL-signature sentences in CONFIGURATION.md, and presence of two "
        "kept ones (vault BACKLOG #3506); the code they describe is pinned by calling it in "
        "tests/test_crl_signature_at_start.py"
    ),
    (
        "test_docs_security_pathways.py",
        "test_the_ninth_sweep_states_the_local_pathway_after_amendment_a",
    ): (
        "absence of eight retired SECURITY.md and CONFIGURATION.md sentences (BACKLOG #1133); the "
        "code they describe is pinned by calling it in the ninth-sweep probe test"
    ),
    (
        "test_docs_security_pathways.py",
        "test_the_tenth_sweep_states_the_mfa_scope_reach_for_both_account_kinds",
    ): (
        "absence of a retired MFA-scope sentence in EARLY-ADOPTER-GUIDE.md (BACKLOG #1133); the "
        "code it describes is pinned by calling it in the tenth-sweep probe test"
    ),
    (
        "test_docs_security_pathways.py",
        "test_the_eleventh_sweep_says_no_doc_delegates_directory_mfa",
    ): (
        "absence of retired delegated-directory-MFA, local-only-lockout and local-admin-gate "
        "sentences in operator docs and container manifests (BACKLOG #1133); the MFA rule they "
        "describe is pinned by calling it in the tenth-sweep probe test, the exposure gate by "
        "tests/test_cli.py, and the lockout claim by absence only"
    ),
    ("test_security_doc_drift.py", "test_the_changelog_records_the_re_bind_role_test"): (
        "absence of a retired release-note sentence in CHANGELOG.md and presence of the #3081 "
        "entry (BACKLOG #3822); the code is pinned by AST in the re-bind role-test test"
    ),
    ("test_security_doc_drift.py", "test_the_changelog_states_the_directory_grant_limits"): (
        "presence of the no-alert cases in SECURITY.md's *A directory grant* bullet and in the "
        "changelog entry completing the 0.5.2 notes (vault BACKLOG #3141). Of the code behind the "
        "cases, at least the breaker case is pinned by calling it in "
        "tests/test_directory_last_admin_alert.py and the recheck-0 case in "
        "tests/test_ad_session_reconcile.py; no code test pins that a sign-in failing after the "
        "role sync raises nothing, and the no-live-session case was not traced"
    ),
    ("test_security_doc_drift.py", "test_retired_ws_cookie_wording_is_absent_from_sibling_docs"): (
        "absence of retired prose in two sibling docs (BACKLOG #1959)"
    ),
    ("test_security_doc_drift.py", "test_retention_gate_reader_detects_a_planted_violation"): (
        "two halves, both reading finding strings. The code plants mutate __main__.py and the "
        "verdict is _retention_gate_findings' AST read. The doc plants mutate CONFIGURATION.md "
        "prose and the verdict is _retention_doc_findings' text read, a prose claim (BACKLOG #1186)"
    ),
    ("test_security_doc_drift.py", "test_the_override_prose_readers_detect_a_planted_violation"): (
        "reads finding strings about prose. Each plant mutates a document and the verdict is "
        "_override_note_findings' or _gate_audit_prose_findings' text read, a prose claim; the "
        "code each claim describes is driven in the two tests beside it (vault BACKLOG #2368)"
    ),
    (
        "test_security_doc_drift.py",
        "test_the_override_note_no_longer_states_an_engine_shard_limit",
    ): (
        "reads CONFIGURATION.md prose for the absence of a removed claim; "
        "tests/test_per_connection_retention.py drives the purge behaviour (BACKLOG #5967, "
        "#5889)"
    ),
    ("test_security_doc_rate_limits.py", "_config_section"): "slices CONFIGURATION.md prose",
    ("test_security_doc_rate_limits.py", "test_ui_refusal_reader_can_fail"): (
        "locates the anchor for a planted mutation, and fails loudly if it moves; the verdict is "
        "_ui_refusal's AST read"
    ),
    ("test_security_doc_rate_limits.py", "test_ui_refusal_is_described_as_the_code_behaves"): (
        "the text scan reads CONFIGURATION.md prose; the code half is _ui_refusal's AST read. It also "
        "holds _auth.py source in `src`, which it only passes to _ui_refusal"
    ),
    (
        "test_security_doc_rate_limits.py",
        "test_phi_read_retry_after_is_the_limiters_wait_on_both_surfaces",
    ): (
        "the text scan reads SECURITY.md prose; the code half is _ui_refusal's AST read, whose "
        "result is an unparsed expression, not source text"
    ),
    ("test_threat_model_doc_drift.py", "test_checks_py_only_names_os_system_as_a_lint_string"): (
        "the claim is about a string literal in checks.py"
    ),
    (
        "test_threat_model_doc_drift.py",
        "test_the_open_gap_is_tracked_against_an_artifact_that_exists",
    ): ("reads the cited tracker document's prose"),
    # BACKLOG #2056. Each "fail when the code is gone" test locates the code it deletes by text and
    # checks the planted mention survives; the verdict is the code probe's.
    ("test_no_store_phi_coverage.py", "test_the_hop_probe_reads_the_call_not_a_mention"): (
        "locates the hop call it deletes, and checks the planted mention survives"
    ),
    ("test_browser_storage_doc_drift.py", "_storage_bullet"): "slices PHI.md prose",
    (
        "test_browser_storage_doc_drift.py",
        "test_the_console_writes_neither_session_storage_nor_indexeddb",
    ): ("absence over text: a mention in app.js can only over-fire, and the message asks for that"),
    (
        "test_browser_storage_doc_drift.py",
        "test_the_presence_probes_fail_when_the_storage_code_is_gone",
    ): ("locates the storage code it deletes, and checks the planted mentions survive"),
    ("test_phi_at_rest_inventory.py", "_retired_claim_hits"): "scans the operator docs' prose",
    ("test_phi_at_rest_inventory.py", "_per_backend_cipher_counts"): (
        "the DDL table filter shares tests/_cipher_registry.py's raw-text read, so the two cipher "
        "definitions agree; a mention only widens the filter, and the shared_body check is an absence"
    ),
    (
        "test_phi_at_rest_inventory.py",
        "test_owner_only_file_acl_is_always_qualified_to_the_sqlite_store",
    ): (
        "absence over text for the server stores, which also sees an aliased import; the SQLite "
        "presence half is a call walk"
    ),
    ("test_phi_logging_inventory.py", "_sink_modules"): (
        "a text pre-filter before the AST verdict: every code hit is a text hit, so it drops none"
    ),
    ("test_phi_at_rest_inventory.py", "test_plaintext_key_columns_are_inventoried"): (
        "the claim is that config/state.py's own prose describes patient-id correlation"
    ),
    (
        "test_phi_logging_inventory.py",
        "test_the_sink_probe_reads_a_basic_config_mention_as_no_sink",
    ): ("checks the planted mention is present before the code probes read it as absent"),
}

#: Calls that turn raw text into code, so what they return is not raw text any more.
_TEXT_TO_CODE = frozenset({"parse", "_parse", "_code_only", "_code_text"})
#: Calls that return raw source or prose.
_RAW_TEXT_READS = frozenset({"read_text", "read_bytes", "getsource", "getsourcelines"})
#: Regex functions that scan the raw text passed to them. ``prefixmatch`` is CPython 3.15's new name
#: for ``match``.
_TEXT_SCANS = frozenset(
    {"search", "match", "prefixmatch", "fullmatch", "findall", "finditer", "split", "sub", "subn"}
)
#: String methods that scan the raw text they are called on.
_TEXT_METHODS = frozenset(
    {
        "count",
        "find",
        "rfind",
        "index",
        "rindex",
        "startswith",
        "endswith",
        "split",
        "splitlines",
        "partition",
        "rpartition",
    }
)


def _holds_raw_text(expr: ast.AST, names: set[str]) -> bool:
    """Whether ``expr`` is, or is built from, raw text: a read, or a name bound from one."""
    stack = [expr]
    while stack:
        node = stack.pop()
        if isinstance(node, ast.Call):
            called = callee_name(node)
            if called in _TEXT_TO_CODE:
                continue
            if called in _RAW_TEXT_READS:
                return True
        if isinstance(node, ast.Name) and node.id in names:
            return True
        stack.extend(ast.iter_child_nodes(node))
    return False


def _raw_text_names(nodes: list[ast.AST], inherited: set[str]) -> set[str]:
    """Names bound, in ``nodes``, from raw text or from a name already known to hold it."""
    names = set(inherited)
    while True:
        before = len(names)
        for node in nodes:
            pairs: list[tuple[ast.AST, ast.AST | None]] = []
            if isinstance(node, ast.Assign):
                pairs = [(t, node.value) for t in node.targets]
            elif isinstance(node, ast.AnnAssign | ast.AugAssign | ast.NamedExpr):
                pairs = [(node.target, node.value)]
            elif isinstance(node, ast.For | ast.comprehension):
                pairs = [(node.target, node.iter)]
            for target, value in pairs:
                if value is not None and _holds_raw_text(value, names):
                    names |= {n.id for n in ast.walk(target) if isinstance(n, ast.Name)}
        if len(names) == before:
            return names


def _scans_raw_text(node: ast.AST, names: set[str]) -> bool:
    """Whether ``node`` tests raw text: ``in`` / ``not in``, a regex call, or a string method."""
    if isinstance(node, ast.Compare):
        return any(
            isinstance(op, ast.In | ast.NotIn) and _holds_raw_text(right, names)
            for op, right in zip(node.ops, node.comparators, strict=True)
        )
    if not isinstance(node, ast.Call):
        return False
    called = callee_name(node)
    if called in _TEXT_SCANS and any(_holds_raw_text(arg, names) for arg in node.args):
        return True
    return (
        called in _TEXT_METHODS
        and isinstance(node.func, ast.Attribute)
        and _holds_raw_text(node.func.value, names)
    )


def _substring_scans(tree: ast.Module) -> set[str]:
    """Scopes in ``tree`` that scan raw text: ``in`` / ``not in``, a regex, or a string method.

    Raw text is a ``read_text``, ``read_bytes`` or ``getsource`` result, or a name bound from one by
    assignment, walrus, or loop or comprehension target, followed to a fixed point. A module-level
    binding counts inside every function. Text passed through ``ast.parse`` or ``_code_only`` is
    code and is not followed. It catches at least these spellings; it is not a proof that no other
    spelling exists. It does NOT follow raw text into a parameter, so ``def has(text, tok): return
    tok in text`` called with a read is missed, and so is raw text returned by a local helper such
    as ``_console_sources()``. Module-level statements, class bodies excluded, are
    one scope, named ``<module>``.
    """
    module_nodes = [
        node
        for st in tree.body
        if not isinstance(st, ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef)
        for node in ast.walk(st)
    ]
    module_names = _raw_text_names(module_nodes, set())
    scopes: list[tuple[str, list[ast.AST], set[str]]] = [("<module>", module_nodes, set())]
    scopes += [
        (func.name, list(ast.walk(func)), module_names)
        for func in ast.walk(tree)
        if isinstance(func, ast.FunctionDef | ast.AsyncFunctionDef)
    ]
    offenders: set[str] = set()
    for scope, nodes, inherited in scopes:
        names = _raw_text_names(nodes, inherited)
        if any(_scans_raw_text(node, names) for node in nodes):
            offenders.add(scope)
    return offenders


def test_source_probes_do_not_regress_to_a_substring_scan() -> None:
    """No probe in the census decides a control exists by scanning source text (BACKLOG #1818).

    Every raw-text scan in those modules must be a reviewed text claim in
    ``_REVIEWED_TEXT_CHECKS``, and every reviewed entry must still exist. Planted spellings run
    first, so the check is shown to be able to fail before its clean result is trusted.
    """
    planted = _parse(
        "def assigned():\n"
        "    src = (ROOT / 'tls.py').read_text(encoding='utf-8')\n"
        "    assert 'CERT_REQUIRED' in src\n"
        "def annotated():\n"
        "    src: str = PATH.read_text()\n"
        "    return src.count('peer_ip_allowed(')\n"
        "def by_regex():\n"
        "    return re.search('roles_changed', inspect.getsource(mod))\n"
        "def by_walrus():\n"
        "    return (s := PATH.read_text()) and 'X' in s.lower()\n"
        "def parsed_is_fine():\n"
        "    return 'X' in names(ast.parse(PATH.read_text()))\n"
        "HITS = {p for p in PATHS if 'X' in p.read_text()}\n"
        "_SRC = PATH.read_text()\n"
        "def module_bound():\n"
        "    assert 'CERT_REQUIRED' in _SRC\n"
        "def by_bytes_and_split():\n"
        "    return re.split(b'X', PATH.read_bytes())\n"
        "def by_partition():\n"
        "    return inspect.getsourcelines(f)[0][0].partition('X')\n"
    )
    assert _substring_scans(planted) == {
        "<module>",
        "assigned",
        "annotated",
        "by_regex",
        "by_walrus",
        "module_bound",
        "by_bytes_and_split",
        "by_partition",
    }, "the regression check cannot fire on a spelling it claims to catch"
    found: set[tuple[str, str]] = set()
    for module in _SOURCE_PROBE_MODULES:
        tree = _parse((_ROOT / "tests" / module).read_text(encoding="utf-8"))
        found |= {(module, scope) for scope in _substring_scans(tree)}
    unreviewed = sorted(found - set(_REVIEWED_TEXT_CHECKS))
    assert not unreviewed, (
        f"these scopes scan raw source text: {unreviewed}. A docstring or comment keeps that True "
        "after the code is gone. Use _code_calls, _code_references or _code_passes_keyword; if the "
        "claim really is about text, add it to _REVIEWED_TEXT_CHECKS with the reason."
    )
    stale = sorted(set(_REVIEWED_TEXT_CHECKS) - found)
    assert not stale, f"_REVIEWED_TEXT_CHECKS names scopes that no longer scan text: {stale}"


def test_ui_plane_states_the_phi_read_hop_gap() -> None:
    """``require_ui``'s ``phi`` arm calls ``enforce_phi_read_hop``, so the ADR 0092 refusal DOES apply
    to the ``/ui`` PHI routes (BACKLOG #1738). Asserted both ways, so the disclosure comes back if the
    call is ever removed.

    It pins the DISCLOSURE only. It issues no request and cannot observe WHERE in the gate the refusal
    lands; the console suite's
    ``test_the_refusal_lands_after_identity_so_a_visitor_still_gets_the_login_page`` pins that."""
    pytest.importorskip("messagefoundry_webconsole")
    charges = _console_calls("enforce_phi_read_hop")
    block = _section(_doc_text(), _H_UI_ROUTE_MAP)
    stated = "does not apply on the `/ui` browse routes" in block
    if charges:
        assert not stated, (
            "the console now applies enforce_phi_read_hop; remove the disclosure in the same change."
        )
    else:
        assert stated, (
            "no module in messagefoundry_webconsole CALLS enforce_phi_read_hop, so the /ui PHI browse "
            "routes get the per-actor budget but not the posture-keyed refusal. Say so."
        )


def test_control_plane_mtls_handshake_gate_has_its_own_table_a_row() -> None:
    """The operator listener's own mTLS requirement, derived from the code that creates it.

    A row-count pin alone cannot protect this row, and neither can a token check: the section already
    names ``tls_client_ca_file`` in the subject-mapping row's Knob cell, so a doc-wide substring search
    passes with the handshake row deleted. The gate is therefore derived from ``api/tls.py`` and the
    row is located by the pair of tokens only it carries.

    Why it belongs in Table A at all: it is a pre-auth, consumer-keyed DENY on the CONTROL plane —
    the request never reaches the ASGI stack — and the section claims to inventory every such input on
    both planes, while Table B already gives the identical data-plane gate its own row.

    The code half is three AST reads (BACKLOG #1818). It used to be a substring scan for
    ``tls_client_ca_file`` in ``api/tls.py``, and only two docstrings there name it: the code reads
    the setting through ``auth/trust_anchors.py``'s ``api_client_anchor_spec``. So that conjunct was
    decided by prose and could not fail when the gate stopped reading the setting.
    """
    tls_src = (_ROOT / "messagefoundry" / "api" / "tls.py").read_text(encoding="utf-8")
    anchors_src = (_ROOT / "messagefoundry" / "auth" / "trust_anchors.py").read_text(
        encoding="utf-8"
    )
    assert (
        _code_references(tls_src, "CERT_REQUIRED")
        and _code_calls(tls_src, "api_client_anchor_spec")
        and _function_references(anchors_src, "api_client_anchor_spec", "tls_client_ca_file")
    ), (
        "api/tls.py no longer requires a client certificate when [api].tls_client_ca_file is set: "
        "its code must use ssl.CERT_REQUIRED and call api_client_anchor_spec, which must read "
        "tls_client_ca_file. If the control-plane mTLS gate is gone, remove its Table A row in the "
        "same change."
    )
    rows_a, _rows_b = _contextual_table_rows()
    hits = [
        r for r in rows_a if "tls_client_ca_file" in " ".join(r) and "CERT_REQUIRED" in " ".join(r)
    ]
    assert len(hits) == 1, (
        "docs/SECURITY.md's Table A must carry exactly one row for the operator-listener peer "
        "client-certificate handshake gate, naming both [api].tls_client_ca_file and CERT_REQUIRED. "
        f"Found {len(hits)}. api/tls.py sets ssl.CERT_REQUIRED there, so a DENY happens before any "
        "middleware, route or identity resolution — an un-inventoried pre-auth decision otherwise."
    )


def test_ad_role_drift_revocation_has_its_own_table_a_row() -> None:
    """The AD reconciliation produces FOUR outcomes, so the section's own rule makes it four rows.

    ``reconcile.py`` revokes on a second, distinct predicate: a PRESENT (resolvable) probe whose
    AD-group-mapped role set differs from the account's current roles is revoked on a **single** pass
    with **no** strike accrual. Documenting only the absence/strike arm tells a reader an AD demotion
    takes two passes when it takes one.
    """
    src = (_ROOT / "messagefoundry" / "auth" / "reconcile.py").read_text(encoding="utf-8")
    # A call passing reason="roles_changed", read from the AST: a docstring quoting the same
    # keyword kept the old substring scan green with the revocation deleted (BACKLOG #1818).
    assert _code_passes_keyword(src, "reason", "roles_changed"), (
        "auth/reconcile.py no longer revokes on role drift. If that arm is gone, remove its Table A "
        "row and restore the two-row wording in the same change."
    )
    rows_a, _rows_b = _contextual_table_rows()
    hits = [r for r in rows_a if "roles_changed" in " ".join(r)]
    assert len(hits) == 1, (
        f"docs/SECURITY.md's Table A must carry exactly one role-drift row (reason=roles_changed); "
        f"found {len(hits)}."
    )
    row = " ".join(hits[0])
    assert "single" in row.lower() and "no" in row.lower(), (
        "the role-drift row must say it fires on a SINGLE pass with NO strike accrual — that is the "
        "whole difference from the probe-strike row above it."
    )
    text = _doc_text()
    assert "the AD reconciliation four" in text, (
        "the vocabulary preamble no longer says the AD reconciliation occupies four rows."
    )


def test_ad_scope_drift_revocation_has_its_own_table_a_row() -> None:
    """The scope re-diff (BACKLOG #1957, ADR 0198) is a fourth AD reconciliation outcome, with its
    own reason, so the section's one-to-one rule makes it its own row.

    Read from the running code rather than the source text: the planner passes the reason by name,
    so the reason slug is the constant's value, and a plan that stopped producing it fails here.
    """
    from messagefoundry.auth import channel_scope, reconcile

    plan = reconcile.plan_pass(
        [reconcile.Probe("u1", "jdoe", reconcile.ProbeOutcome.PRESENT)],
        prior_strikes={},
        current_roles={},
        target_roles={},
        strike_threshold=2,
        max_absolute=5,
        max_fraction=0.34,
        scopes={
            "u1": channel_scope.ScopeInput(
                stored_scope='["IB_A"]', stored_source="ad", mapped=frozenset(), administrator=False
            )
        },
    )
    assert [r.reason for r in plan.revocations] == ["scope_changed"], (
        "auth/reconcile.py no longer revokes on a withdrawn directory scope. If that arm is gone, "
        "remove its Table A row and the four-row wording in the same change."
    )
    rows_a, _rows_b = _contextual_table_rows()
    hits = [r for r in rows_a if "scope_changed" in " ".join(r)]
    assert len(hits) == 1, (
        f"docs/SECURITY.md's Table A must carry exactly one scope-drift row (reason=scope_changed); "
        f"found {len(hits)}."
    )
    row = " ".join(hits[0])
    assert "single" in row.lower() and "never writes the scope" in row, (
        "the scope-drift row must say it fires on a SINGLE pass and that the pass never writes the "
        "scope: those are the two properties the owner's ruling fixed."
    )


def test_ungated_routes_are_exactly_the_reviewed_allowlist() -> None:
    """The 18 routes that require no permission are the reviewed set, and nothing else.

    RULE: a route losing its permission gate must red CI, not silently join the 'no authorization
    required' list the requirement equally demands be documented.
    """
    rows = _route_rows()
    no_gate = {(m, p) for m, p, _perms, gate in rows if gate is None}
    permissionless = {(m, p) for m, p, perms, gate in rows if gate is not None and not perms}
    assert no_gate == _NO_GATE_ROUTES, (
        f"routes with no require*() dependency changed: {sorted(no_gate ^ _NO_GATE_ROUTES)}"
    )
    assert permissionless == _PERMISSIONLESS_ROUTES, (
        "authenticated-but-permissionless routes changed: "
        f"{sorted(permissionless ^ _PERMISSIONLESS_ROUTES)}"
    )
    gated = [r for r in rows if r[2]]
    assert len(gated) == len(rows) - len(no_gate) - len(permissionless)
    # 87 -> 90: BACKLOG #1184's three needle-bearing POSTs, each gated exactly as its GET sibling.
    # 90 -> 91: BACKLOG #1494's POST /cluster/stepdown, gated on the new cluster:control.
    # 91 -> 93: BACKLOG #1143's PUT and DELETE /users/{user_id}/federated-identity, users:manage.
    # 93 -> 94: BACKLOG #1562 part B's POST /approvals/{approval_id}/resolve, approvals:approve.
    # 94 -> 95: BACKLOG #2021's POST /users/directory, users:manage.
    # 95 -> 96: BACKLOG #2345's GET /messages/{message_id}/raw, messages:view_raw.
    # 96 -> 97: BACKLOG #2331's GET /users/{user_id}/federated-identity, users:manage.
    # 97 -> 98: BACKLOG #2614's DELETE /sessions, users:manage.
    # 98 -> 100: ADR 0207's POST and DELETE /users/{user_id}/enrolment-code, users:manage.
    # 100 -> 102: BACKLOG #1562's GET /approvals/executing and POST /approvals/{approval_id}/interrupt,
    # approvals:approve.
    # 102 -> 131: BACKLOG #2603's 29 gate-only GET /auth/check/<permission> routes (ADR 0215).
    assert len(gated) == 131, (
        f"{len(gated)} permission-gated routes, not 131 — update the doc's totals."
    )


def _login_limiter_charged_routes() -> set[tuple[str, str]]:
    """``{(METHOD, path)}`` for engine routes whose handler charges ``allow_login_attempt``.

    Read from the source of ``api/auth_routes.py``, so the Enforcement-model summary's
    "bounded by the login limiter instead" claim is checked against the code rather than against
    itself.
    """
    tree = ast.parse((_ROOT / "messagefoundry" / "api" / "auth_routes.py").read_text("utf-8"))
    charged: set[tuple[str, str]] = set()
    for node in ast.walk(tree):
        if not isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef):
            continue
        decorators = [
            deco
            for deco in node.decorator_list
            if isinstance(deco, ast.Call)
            and isinstance(deco.func, ast.Attribute)
            and deco.func.attr in {"get", "post", "put", "patch", "delete"}
            and deco.args
            and isinstance(deco.args[0], ast.Constant)
        ]
        if not decorators:
            continue
        calls = {
            sub.func.attr
            for sub in ast.walk(node)
            if isinstance(sub, ast.Call) and isinstance(sub.func, ast.Attribute)
        }
        if "allow_login_attempt" in calls:
            deco = decorators[0]
            assert isinstance(deco.func, ast.Attribute)
            assert isinstance(deco.args[0], ast.Constant)
            charged.add((deco.func.attr.upper(), str(deco.args[0].value)))
    return charged


def test_enforcement_summary_agrees_with_the_no_authorization_table() -> None:
    """The summary of the unauthenticated routes must not contradict the table that enumerates them.

    RULE (8.1.1): a compensating-control claim about a function requiring no authorization is exactly
    the axis the no-authorization table exists to document. The summary said all three deliberately
    unauthenticated routes were "bounded by the login limiter instead" — while its own table said, of
    ``GET /auth/providers``, "login sliding window is **not** charged here". Both sides are now
    derived from the call sites.
    """
    charged = _login_limiter_charged_routes()
    assert charged, "no auth route charges allow_login_attempt any more"
    text = _doc_text()
    table = _table_with_header(_section(text, _H_NO_AUTHZ), "Method")
    unauthenticated = {
        (row[0].strip("`"), row[1].strip("`")): row[3]
        for row in table[1:]
        if len(row) >= 4 and row[1].strip("`").startswith("/auth")
    }
    assert unauthenticated, "the 'Functions requiring no authorization' table lost its /auth rows"
    for route, compensating in sorted(unauthenticated.items()):
        claims_limiter = "sliding window" in compensating and "not** charged" not in compensating
        assert claims_limiter == (route in charged), (
            f"{route[0]} {route[1]} charges allow_login_attempt = {route in charged}, but its "
            f"compensating-control cell reads {compensating!r}. The Enforcement-model summary and "
            "this table must state the same thing."
        )
    summary = _section(text, _H_ENFORCEMENT)
    unlimited = sorted(route for route in unauthenticated if route not in charged)
    assert unlimited, (
        "every deliberately unauthenticated /auth route now charges the login limiter; the "
        "Enforcement-model paragraph's carve-out is stale — simplify it in the same change."
    )
    for _method, path in unlimited:
        assert f"`GET {path}`" in summary, f"{path} is not named in the Enforcement-model summary"
        assert "charges **no** limiter" in summary, (
            f"{path} is unauthenticated AND charges no limiter; the Enforcement-model paragraph "
            "must not fold it into 'bounded by the login limiter instead'."
        )


def test_static_mount_is_the_only_mount_and_its_posture_is_documented() -> None:
    """A served path with no gate at all is still a function 8.1.1 requires an authorization rule for.

    ``/ui/static`` is a ``StaticFiles`` mount, not an ``APIRoute``, so every route-walking assertion
    in this module is blind to it. It answers 200 with no session in the same app where ``GET /ui``
    answers 503. Deriving the mount set means a SECOND mount — one that might carry PHI — cannot ship
    without its own documented rule.
    """
    from starlette.routing import Mount

    mounts = {route.path for route in create_app(serve_ui=True).routes if isinstance(route, Mount)}
    assert mounts == {"/ui/static"}, (
        f"the app's mount set changed: {sorted(mounts)}. A mount is a served path with no "
        "require*() dependency — state its authorization rule in docs/SECURITY.md's /ui plane "
        "section and update this guard in the same change (ASVS 8.1.1)."
    )
    ui_block = _section(_doc_text(), _H_UI_ROUTE_MAP)
    assert "/ui/static" in ui_block, (
        "the /ui plane section must classify the /ui/static mount — it is the one served path whose "
        "authorization posture the inventory never stated."
    )
    lowered = " ".join(ui_block.replace("*", " ").lower().split())
    assert "no gate whatsoever" in lowered or "no gate at all" in lowered, (
        "the /ui/static mount must be stated as requiring no authentication and no authorization, "
        "not merely counted."
    )


def test_gate_wrapper_preamble_matches_the_table_it_introduces() -> None:
    """The prose above the gate table said "seven wrappers build on that ladder (six table rows)"
    over a table with SEVEN data rows — and ``require_service_cert`` does not build on the ladder at
    all, it deliberately bypasses it."""
    block = _section(_doc_text(), _H_DESIGN)
    table = _table_with_header(block, "Gate wrapper")
    rows = len(table) - 1
    assert rows == 8, f"the gate-wrapper table now has {rows} rows; restate the preamble"
    assert (
        f"The table below has **{['', 'one', 'two', 'three', 'four', 'five', 'six', 'seven', 'eight'][rows]}** rows"
        in block
    ), f"the gate-wrapper preamble must state the real row count ({rows})"
    assert "deliberately\n**bypasses**" in block or "deliberately **bypasses**" in block, (
        "require_service_cert does not build on require()'s ladder — its own docstring says none of "
        "require's session concerns apply. The preamble must not count it among the wrappers that do."
    )


def test_operator_phi_capability_count_is_derived_from_the_catalogue() -> None:
    """The "five PHI-bearing capabilities" sentence must be assembled from the catalogue's own PHI
    column, not by hand: it previously counted ``files:delete`` (PHI column EMPTY — it destroys PHI,
    it does not emit it) and omitted ``messages:edit`` (PHI-marked, and it renders the raw body)."""
    catalogue = _table_with_header(_section(_doc_text(), _H_CATALOGUE), "Constant")
    header = catalogue[0]
    phi_col = header.index("PHI")
    perm_col = header.index("Permission")
    phi_marked = {
        row[perm_col].strip("`") for row in catalogue[1:] if "PHI" in row[phi_col].upper()
    }
    assert phi_marked, "the permission catalogue lost its PHI column markings"
    operator = {p.value for p in BUILTIN_ROLE_PERMISSIONS[Role.OPERATOR]}
    baseline = {"messages:view_summary", "messages:view_raw"}
    beyond = sorted((phi_marked & operator) - baseline)
    words = {3: "three", 4: "four", 5: "five", 6: "six", 7: "seven"}
    word = words.get(len(beyond))
    assert word is not None, f"add {len(beyond)} to the count words"
    text = _doc_text()
    assert f"**{word} PHI-marked capabilities beyond viewing one message**" in text, (
        f"the Operator's PHI-marked grants beyond viewing one message are {beyond} ({len(beyond)}); "
        "the sentence under the built-in roles table must state that count."
    )
    for permission in beyond:
        assert f"`{permission}`" in text, (
            f"{permission} is a PHI-marked Operator grant but the sentence does not name it"
        )
    assert "`files:delete` is **not** in that count" in text, (
        "files:delete has an EMPTY PHI column; the sentence must say why it is excluded, so the "
        "count cannot be re-assembled by hand next time."
    )


def test_gate_wrapper_table_counts_match_the_route_walk() -> None:
    """The doc's "what each gate ADDS" table lists every wrapper in use, with its real route count."""
    block = _section(_doc_text(), _H_DESIGN)
    table = _table_with_header(block, "Gate wrapper")
    documented: dict[str, int] = {}
    for row in table[1:]:
        names = _BACKTICK_RE.findall(row[0])
        counts = [int(part) for part in re.findall(r"\d+", row[1])]
        assert len(names) == len(counts), f"cannot pair gate names {names} with counts {counts}"
        documented.update(dict(zip(names, counts, strict=True)))

    derived: dict[str, int] = {}
    for _m, _p, _perms, gate in _route_rows():
        if gate is not None:
            derived[gate] = derived.get(gate, 0) + 1
    derived.pop("authorize_ws", None)  # described in prose beneath the table, not as a row

    assert documented == derived, (
        "the gate-wrapper table drifted from the live app (gate: doc -> code): "
        f"{ {k: (documented.get(k), derived.get(k)) for k in set(documented) | set(derived) if documented.get(k) != derived.get(k)} }"
    )


_WS_GATES = ("ui_ws_authorize", "authorize_ws")


def _ws_stats_handler(tree: ast.Module) -> ast.FunctionDef | ast.AsyncFunctionDef:
    """The one ``ws_stats`` definition in ``tree``, found once and shared by the readers below.

    The readers take parsed trees, never source text, so no raw text reaches a helper parameter,
    where ``test_source_probes_do_not_regress_to_a_substring_scan`` could not follow it."""
    return named_func(tree, "ws_stats")


def _ws_stats_gate_order(handler: ast.AST) -> list[str]:
    """The gates ``ws_stats`` calls, in source order, read by an AST walk of ``api/app.py``.

    Only two names count: ``ui_ws_authorize`` (the web console's hook, fetched from ``app.state``) and
    ``authorize_ws`` (the engine's header path). A substring scan cannot do this job: both names also
    sit in the handler's own comments, so a refactor that deleted a call and kept the comment would
    still read as present. ``scripts/security/route_gates.py`` now reads the body too (BACKLOG #2057),
    but it resolves ``ui_ws_authorize`` against a live app, so on the default JSON-only app it reports
    the header gate alone. This reader needs the call order whether or not the console is mounted.
    Sorted by line AND column, so two calls on one line keep their written order.
    """
    calls = [
        (call.lineno, call.col_offset, name)
        for name in _WS_GATES
        for call in call_sites(handler, name, bare_only=True)
    ]
    return [name for _line, _col, name in sorted(calls)]


def _assignments(node: ast.AST) -> list[tuple[int, list[ast.expr], ast.expr | None]]:
    """``(line, targets, value)`` for every plain or annotated assignment under ``node``."""
    found: list[tuple[int, list[ast.expr], ast.expr | None]] = []
    for sub in ast.walk(node):
        if isinstance(sub, ast.Assign):
            found.append((sub.lineno, list(sub.targets), sub.value))
        elif isinstance(sub, ast.AnnAssign):
            found.append((sub.lineno, [sub.target], sub.value))
    return sorted(found, key=lambda item: item[0])


def _ws_stats_fallback_gaps(handler: ast.AST) -> list[str]:
    """What is missing for the header gate to be a FALLBACK behind the cookie gate (empty = none).

    Each property is read from the AST. (1) The local ``ui_ws_authorize`` is bound only by
    ``getattr(websocket.app.state, "ui_ws_authorize", ...)``, so the slot ``mount_ui`` fills is the
    one the handler reads. (2) The cookie gate's result binds ``identity``. (3) Nothing resets
    ``identity`` to ``None`` after that. (4) Every ``authorize_ws`` call sits under
    ``if identity is None:``. Without all four, the doc's "step 2 runs only when step 1 yields no
    identity" can be false while the call order stays the same.

    NOT covered: a guard around the cookie call that can never be true. That is control flow, and a
    syntactic reader cannot decide it.
    """
    gaps: list[str] = []
    fetch = 'getattr(websocket.app.state, "ui_ws_authorize", None)'
    hook_values = [
        ast.unparse(value).replace("'", '"') if value is not None else "<none>"
        for _line, targets, value in _assignments(handler)
        if any(ast.unparse(t) == "ui_ws_authorize" for t in targets)
    ]
    if hook_values != [fetch]:
        gaps.append(f"ui_ws_authorize is not bound only by {fetch}: {hook_values}")

    cookie_lines = [
        line
        for line, targets, value in _assignments(handler)
        if isinstance(value, ast.Await) and call_sites(value, "ui_ws_authorize", bare_only=True)
        for first in targets[:1]
        if ast.unparse(first.elts[0] if isinstance(first, ast.Tuple) else first) == "identity"
    ]
    if not cookie_lines:
        gaps.append("the ui_ws_authorize result does not bind `identity`")
    else:
        resets = [
            line
            for line, targets, value in _assignments(handler)
            if line > cookie_lines[0]
            and any(ast.unparse(t) == "identity" for t in targets)
            and isinstance(value, ast.Constant)
            and value.value is None
        ]
        if resets:
            gaps.append(f"`identity` is reset to None after the cookie gate, at lines {resets}")

    header_calls = {id(call) for call in call_sites(handler, "authorize_ws", bare_only=True)}
    guarded: set[int] = set()
    for node in ast.walk(handler):
        if isinstance(node, ast.If) and ast.unparse(node.test) == "identity is None":
            for stmt in node.body:
                guarded |= {id(call) for call in call_sites(stmt, "authorize_ws", bare_only=True)}
    if not header_calls or not header_calls <= guarded:
        gaps.append("an authorize_ws call is not under `if identity is None:`")
    return gaps


def _mount_installs_ui_ws_hook(tree: ast.Module) -> bool:
    """Whether ``mount_ui`` leaves ``app.state.ui_ws_authorize`` set to ``_auth.authorize_ui_ws``.

    Scoped to ``mount_ui``'s own body, and the LAST assignment to that slot there decides, so a later
    overwrite or an assignment in some other helper does not count."""
    values = [
        ast.unparse(value) if value is not None else "<none>"
        for _line, targets, value in _assignments(named_func(tree, "mount_ui"))
        if any(ast.unparse(t) == "app.state.ui_ws_authorize" for t in targets)
    ]
    return bool(values) and values[-1] == "_auth.authorize_ui_ws"


def _ui_ws_audit_shape(tree: ast.Module) -> tuple[bool, bool]:
    """``(writes a grant row, passes a client address)`` for ``authorize_ui_ws``, read by AST.

    The WebSocket note says the cookie gate writes no grant row and its denial rows carry the client
    address (BACKLOG #1644). Both are facts about code that BACKLOG #1197 may change, so they are
    read, not assumed. ``with_client`` is true only when EVERY denial call passes
    ``client=client_ip(...)``. The note names that extractor, so a call that drops the keyword, passes
    ``None`` or reads the address inline makes the note false and turns this guard red.
    """
    gate = named_func(tree, "authorize_ui_ws")
    grants = bool(call_sites(gate, "audit_permission_granted"))
    denials = call_sites(gate, "audit_mfa_denied") + call_sites(gate, "audit_permission_denied")

    def _via_client_ip(call: ast.Call) -> bool:
        return any(
            kw.arg == "client"
            and isinstance(kw.value, ast.Call)
            and ast.unparse(kw.value.func) == "client_ip"
            for kw in call.keywords
        )

    with_client = bool(denials) and all(_via_client_ip(call) for call in denials)
    return grants, with_client


def test_ws_stats_gate_order_is_derived_and_documented() -> None:
    """``/ws/stats`` tries the web console's cookie gate first, then the header gate (BACKLOG #1959).

    RULE: the route map row and the WebSocket note under the gate table must name both gates in the
    order the handler calls them. The doc used to describe ``authorize_ws`` alone, with
    ``[api].ws_allowed_origins`` as THE browser control, while a same-origin browser actually passed
    through ``authorize_ui_ws`` and its session cookie. A reviewer reading that text would have
    assessed the wrong control for every browser.

    It reads ``messagefoundry_webconsole/`` source without ``importorskip``, unlike its console
    siblings, on purpose: the claim is about files in this tree, so a missing file must fail, not skip.
    """
    ws_routes = [row for row in _route_rows() if row[0] == "WS"]
    assert [row[1] for row in ws_routes] == ["/ws/stats"], (
        f"the app now serves WebSocket routes {ws_routes}; the doc calls /ws/stats 'the one "
        "WebSocket route', so restate that sentence and extend this guard to the new route."
    )
    handler = _ws_stats_handler(
        _parse((_ROOT / "messagefoundry" / "api" / "app.py").read_text(encoding="utf-8"))
    )
    order = _ws_stats_gate_order(handler)
    assert order == ["ui_ws_authorize", "authorize_ws"], (
        f"ws_stats now calls its gates as {order}; rewrite the plane-selection item, the /ws/stats "
        "route row, the WebSocket note under the gate table and the Table A Origin row, then this pin."
    )
    gaps = _ws_stats_fallback_gaps(handler)
    assert not gaps, (
        f"the header gate is no longer a plain fallback behind the cookie gate: {gaps}. The doc's "
        "step 2 condition ('when step 1 yields no identity') is now false; rewrite it."
    )
    console = _ROOT / "messagefoundry_webconsole"
    assert _mount_installs_ui_ws_hook(_parse((console / "mount.py").read_text(encoding="utf-8"))), (
        "mount_ui no longer installs authorize_ui_ws as app.state.ui_ws_authorize, so the cookie path "
        "the doc describes does not run. Rewrite the /ws/stats prose."
    )
    grants, with_client = _ui_ws_audit_shape(
        _parse((console / "_auth.py").read_text(encoding="utf-8"))
    )
    assert not grants and with_client, (
        f"authorize_ui_ws now writes a grant row ({grants}), or a denial call no longer passes "
        f"client=client_ip(...) (every call does: {with_client}). The WebSocket note says it writes "
        "no grant row and its denial rows carry the client, and the 16.3.2 paragraph says the "
        "console writes no grant row; rewrite whichever is now false."
    )

    rows = [
        row
        for table in _tables(_json_route_map_block())
        for row in table
        if len(row) > 3 and "`/ws/stats`" in row[1]
    ]
    assert len(rows) == 1, f"expected one /ws/stats route row, found {len(rows)}"
    gate_cell = rows[0][3]
    assert "authorize_ui_ws" in gate_cell and "authorize_ws" in gate_cell, gate_cell
    assert gate_cell.index("authorize_ui_ws") < gate_cell.index("authorize_ws"), (
        "the /ws/stats row must name the cookie gate before the header gate, as the handler runs them"
    )
    assert "ws_allowed_origins" in gate_cell and "session cookie" in gate_cell, gate_cell
    # The shared walk's gate chain for /ws/stats with the console mounted (BACKLOG #2057), so the
    # derived gates, and not only this module's own reading of the handler, meet the doc row.
    (ws_row,) = [r for r in route_rows(create_app(serve_ui=True)) if r.method == "WS"]
    named = [gate for gate in ws_row.gates if f"`{gate}`" in gate_cell]
    assert named == list(ws_row.gates) == ["authorize_ui_ws", "authorize_ws"], (
        f"the /ws/stats row names {named}; the live app with the console mounted runs {ws_row.gates}"
    )

    text = _doc_text()
    design = " ".join(_section(text, _H_DESIGN).split())
    ui_step = design.find("1. **`authorize_ui_ws`")
    header_step = design.find("2. **`authorize_ws`, when step 1 yields no identity")
    assert 0 <= ui_step < header_step, (
        "the WebSocket note under the gate table must list authorize_ui_ws as step 1 and "
        "authorize_ws as step 2, the fallback when step 1 yields no identity"
    )
    assert "`authorize_ui_ws` writes no grant row" in design, (
        "the WebSocket note must say the cookie gate writes no grant row"
    )
    assert "Its denial rows carry the client address" in design, (
        "the WebSocket note must say the cookie gate's denial rows carry the client (BACKLOG #1644)"
    )
    plane_item = design[design.find("2. **Authentication plane selection**") :][:900]
    assert "cookie first and header token second" in plane_item, (
        "the plane-selection item must say /ws/stats accepts the cookie first and the header second"
    )
    assert "never cross" not in plane_item, (
        "the plane-selection item must not say the planes never cross: /ws/stats takes two"
    )
    assert "`/ui`-confined" not in text, (
        "the session cookie is Path=/ and /ws/stats reads it, so it is not /ui-confined"
    )

    rows_a, _rows_b = _contextual_table_rows()
    origin_rows = [r for r in rows_a if r[0].startswith("Browser `Origin` at the WebSocket")]
    assert len(origin_rows) == 1, "fixture drifted: the WebSocket Origin row moved or split"
    origin_row = " ".join(origin_rows[0])
    for needed in ("session-cookie path", "web_console_public_address", "ws_allowed_origins"):
        assert needed in origin_row, (
            f"the Table A WebSocket Origin row no longer names {needed!r}; it must describe both "
            "paths, or a reviewer reads ws_allowed_origins as the only browser control"
        )


def test_retired_ws_cookie_wording_is_absent_from_sibling_docs() -> None:
    """``WEBCONSOLE-PACKAGE.md`` and ``ASVS-L2-PHASE0-CHANGES.md`` repeated the retired wording.

    BACKLOG #1959 corrected both. "``/ui``-confined" is false because the cookie is ``Path=/`` and
    ``/ws/stats`` reads it; "``Origin == Host``" is incomplete because
    ``[security].web_console_public_address`` replaces ``Host`` when it is set."""
    for name in ("WEBCONSOLE-PACKAGE.md", "ASVS-L2-PHASE0-CHANGES.md"):
        prose = (_ROOT / "docs" / name).read_text(encoding="utf-8")
        for retired in ("`/ui`-confined", "`Origin == Host`", "`Origin`-vs-`Host` check"):
            assert retired not in prose, f"docs/{name} still says {retired!r}"


def test_ws_stats_gate_order_reader_detects_a_planted_reorder() -> None:
    """Proves the AST readers can fail. A hook named only in a comment, or called second, must read
    differently from the shipped order; two calls on one line keep their written order; each broken
    fallback shape is named; and a hook left in the wrong slot, or overwritten, does not count."""

    def handler(body: str) -> ast.AST:
        return _ws_stats_handler(_parse("async def ws_stats(websocket):\n" + body))

    def mount(body: str) -> bool:
        return _mount_installs_ui_ws_hook(_parse("def mount_ui(app, deps):\n" + body))

    assert _ws_stats_gate_order(
        handler(
            "    # ui_ws_authorize(websocket) is only mentioned here\n"
            "    identity = await authorize_ws(websocket)\n"
        )
    ) == ["authorize_ws"]
    assert _ws_stats_gate_order(
        handler(
            "    identity = await authorize_ws(websocket)\n"
            "    identity, token = await ui_ws_authorize(websocket)\n"
        )
    ) == ["authorize_ws", "ui_ws_authorize"]
    assert _ws_stats_gate_order(
        handler(
            "    identity = await ui_ws_authorize(websocket) or await authorize_ws(websocket)\n"
        )
    ) == ["ui_ws_authorize", "authorize_ws"]

    fetch = '    ui_ws_authorize = getattr(websocket.app.state, "ui_ws_authorize", None)\n'
    cookie = "    identity, token = await ui_ws_authorize(websocket)\n"
    guarded = "    if identity is None:\n        identity = await authorize_ws(websocket)\n"
    assert _ws_stats_fallback_gaps(handler(fetch + cookie + guarded)) == []
    annotated = fetch.replace("ui_ws_authorize =", "ui_ws_authorize: Hook | None =")
    assert _ws_stats_fallback_gaps(handler(annotated + cookie + guarded)) == []

    def gap_texts(body: str) -> list[str]:
        return _ws_stats_fallback_gaps(handler(body))

    assert gap_texts(fetch + cookie + "    identity = await authorize_ws(websocket)\n") == [
        "an authorize_ws call is not under `if identity is None:`"
    ]
    assert gap_texts(fetch + cookie.replace("identity,", "ui_identity,") + guarded) == [
        "the ui_ws_authorize result does not bind `identity`"
    ]
    reset = gap_texts(fetch + cookie + "    identity = None\n" + guarded)
    assert len(reset) == 1 and reset[0].startswith("`identity` is reset to None"), reset
    for broken in (
        fetch.replace('"ui_ws_authorize", None', '"ui_ws_auth", None'),
        fetch.replace("websocket.app.state", "websocket.state"),
        fetch + "    ui_ws_authorize = other_hook\n",
    ):
        found = gap_texts(broken + cookie + guarded)
        assert len(found) == 1 and found[0].startswith("ui_ws_authorize is not bound only by"), (
            broken,
            found,
        )

    assert mount("    app.state.ui_ws_authorize = _auth.authorize_ui_ws\n")
    assert not mount("    app.state.ui_connections_render = _auth.authorize_ui_ws\n")
    assert not mount("    request.state.ui_ws_authorize = _auth.authorize_ui_ws\n")
    assert not mount("    app.state.ui_ws_authorize = other.authorize_ui_ws\n")
    assert not mount(
        "    app.state.ui_ws_authorize = _auth.authorize_ui_ws\n"
        "    app.state.ui_ws_authorize = None\n"
    ), "a later overwrite must win"
    helper_only = _parse(
        "def mount_ui(app, deps):\n    pass\n"
        "def _unused(app):\n    app.state.ui_ws_authorize = _auth.authorize_ui_ws\n"
    )
    assert not _mount_installs_ui_ws_hook(helper_only), "only mount_ui's own body counts"

    def shape(*denials: str) -> tuple[bool, bool]:
        body = "    pass\n" + "".join(f"    await auth.{d}\n" for d in denials)
        return _ui_ws_audit_shape(_parse(f"async def authorize_ui_ws(websocket):\n{body}"))

    mfa_via = "audit_mfa_denied(i, path, client=client_ip(websocket))"
    both = shape("audit_permission_granted(identity, p, path)", mfa_via)
    assert both == (True, True)
    # BACKLOG #1644: the note names client_ip, so each of these makes it false and must read False.
    one_short = shape(mfa_via, "audit_permission_denied(i, p, path)")
    assert one_short == (False, False), "one call without client= must fail the every-call rule"
    assert shape("audit_permission_denied(i, p, path, client=ip)") == (False, False), (
        "an inline address, not client_ip, must not count"
    )
    assert shape("audit_permission_denied(i, p, path, client=None)") == (False, False)
    assert shape() == (False, False), "no denial call at all must not read as every call passing"


# =====================================================================================================
# ASVS 8.1.2 — data-/field-level authorization
# =====================================================================================================


def _doc_field_triples(text: str) -> set[tuple[str, str, str]]:
    """``(response object, property, permission)`` triples parsed from the field-level read table."""
    block = _section(text, _H_FIELDS)
    table = _table_with_header(block, "Response object")
    triples: set[tuple[str, str, str]] = set()
    for row in table[1:]:
        model = _BACKTICK_RE.findall(row[0])[0]
        prop = _BACKTICK_RE.findall(row[1])[0]
        perm = _PERM_RE.findall(row[3])[0]
        triples.add((model, prop, perm))
    return triples


def test_field_level_table_equals_phi_fields_in_both_directions() -> None:
    """The read table is set-EQUAL to ``PHI_FIELDS``, permission literal included.

    RULE: equality, never subset — a subset check is exactly how the ``metadata`` rows went missing.
    """
    derived = {
        (cls.__name__, prop, perm.value)
        for cls, props in PHI_FIELDS.items()
        for prop, perm in props.items()
    }
    documented = _doc_field_triples(_doc_text())
    assert documented == derived, (
        "docs/SECURITY.md's field-level table does not match api/field_authz.PHI_FIELDS. Gated in "
        f"code but undocumented: {sorted(derived - documented)}; documented but not gated: "
        f"{sorted(documented - derived)}"
    )
    assert len(documented) == 15, f"{len(documented)} (object, property) rows, expected 15"


def test_field_level_table_parser_detects_a_planted_omission() -> None:
    """Self-test: if the table markup is reformatted so rows stop parsing, this guard must not silently
    pass. Deleting one row from an in-memory copy of the doc must be reported."""
    text = _doc_text()
    dropped = "| `MessageSummary` | `metadata` |"
    assert dropped in text, "the planted-omission self-test anchors on the metadata row"
    mutilated = "\n".join(line for line in text.splitlines() if not line.startswith(dropped))
    remaining = _doc_field_triples(mutilated)
    assert ("MessageSummary", "metadata", Permission.MESSAGES_VIEW_SUMMARY.value) not in remaining
    assert len(remaining) == 14, (
        "the parser did not notice a deleted row — it is not actually parsing"
    )


def test_mapped_models_have_no_ungated_field_outside_the_reviewed_list() -> None:
    """Adding a field to an ALREADY-mapped model forces a review.

    RULE: the older PHI_FIELDS -> model pinning tests iterate the MAP, so a new PHI field on a mapped
    model passes them. This iterates the MODEL.
    """
    for cls, props in PHI_FIELDS.items():
        ungated = set(cls.model_fields) - set(props)
        assert cls.__name__ in _MAPPED_MODEL_NON_PHI_FIELDS, (
            f"{cls.__name__} is mapped but has no reviewed non-PHI field list"
        )
        reviewed = _MAPPED_MODEL_NON_PHI_FIELDS[cls.__name__]
        assert ungated == set(reviewed), (
            f"{cls.__name__} gained/lost an ungated field: {sorted(ungated ^ set(reviewed))}. Either "
            "gate it in PHI_FIELDS (and document the row) or add it to the reviewed list here."
        )


def test_message_family_response_models_are_mapped_or_reviewed_as_phi_free() -> None:
    """A NEW response model on a message-family route must be mapped or explicitly reviewed.

    RULE: an unmapped model FAILS OPEN — ``redact_unauthorized`` returns it untouched and
    ``count_exposed`` scores it 0 — so it is both un-redacted and invisible to the exposure census.
    """
    import typing

    # /events and /alerts are in scope because ConnectionEventInfo.reason and AlertInstanceInfo.reason
    # are free-text diagnostic fragments PHI.md §2 classifies as *possibly* PHI-bearing. Both models
    # are in PHI_FIELDS since BACKLOG #2443, so a NEW field on either reds the reviewed-field test.
    families = ("/messages", "/dead-letters", "/search", "/uploads", "/events", "/alerts")
    seen: set[type[BaseModel]] = set()

    def walk(annotation: object) -> None:
        origin = typing.get_origin(annotation)
        if origin is not None:
            for arg in typing.get_args(annotation):
                walk(arg)
            return
        if isinstance(annotation, type) and issubclass(annotation, BaseModel):
            if annotation in seen:
                return
            seen.add(annotation)
            for field in annotation.model_fields.values():
                walk(field.annotation)

    for route in create_app().routes:
        if isinstance(route, APIRoute) and any(route.path.startswith(f) for f in families):
            walk(route.response_model)

    unreviewed = {
        cls.__name__
        for cls in seen
        if cls not in PHI_FIELDS and cls.__name__ not in _NO_PHI_RESPONSE_MODELS
    }
    assert not unreviewed, (
        f"response model(s) {sorted(unreviewed)} are reachable on a message-family route but are "
        "neither declared in PHI_FIELDS nor listed in this test's reviewed no-PHI allow-list. An "
        "unmapped model is returned in FULL and is invisible to the PHI-exposure census — declare it "
        "or justify it here."
    )
    # A model cannot be both mapped and "reviewed as PHI-free": the allow-list entry would then carry
    # a justification the map contradicts, which is how the pre-#2443 entries outlived their premise.
    both = {cls.__name__ for cls in PHI_FIELDS} & set(_NO_PHI_RESPONSE_MODELS)
    assert not both, f"{sorted(both)} are mapped in PHI_FIELDS and also allow-listed as PHI-free"
    stale = set(_NO_PHI_RESPONSE_MODELS) - {cls.__name__ for cls in seen}
    assert not stale, f"the reviewed no-PHI allow-list has stale entries: {sorted(stale)}"


# =====================================================================================================
# ASVS 8.1.3 / 8.1.4 — contextual and risk-based authorization
# =====================================================================================================


def _contextual_table_rows() -> tuple[list[list[str]], list[list[str]]]:
    """``(Table A body rows, Table B body rows)`` of the 8.1.3/8.1.4 section."""
    tables = _tables(_section(_doc_text(), _H_CONTEXT))
    table_a = next(t for t in tables if t[0][0] == "Attribute")
    table_b = next(t for t in tables if t[0][0] == "Listener")
    return table_a[1:], table_b[1:]


def test_contextual_inventory_names_every_tracked_input_in_a_table_row() -> None:
    """Every contextual knob / header / audit event appears in a ROW of the 8.1.3/8.1.4 tables.

    RULE: a new contextual input must land in the inventory **as a row**, with its attribute,
    threshold and action — that is what the requirement asks for.

    This used to search the whole document, which made it theatre: ``allowed_client_networks`` (×7),
    ``client_address_monoculture``, ``tls_client_cert_identities``, ``ws_allowed_origins`` and
    ``public_origin`` all occur elsewhere in SECURITY.md, so deleting their rows — including the
    ``[security].allowed_client_networks`` row the assessment residual names — left every guard
    green.
    """
    rows_a, rows_b = _contextual_table_rows()
    rows = "\n".join(" ".join(row) for row in [*rows_a, *rows_b])
    missing = sorted(
        token for token in _CONTEXTUAL_TOKENS - _CONTEXTUAL_PROSE_ONLY if token not in rows
    )
    assert not missing, (
        f"these contextual inputs have no ROW in the 8.1.3/8.1.4 decision tables: {missing}. A "
        "mention elsewhere in docs/SECURITY.md does not document the attribute, threshold and action."
    )
    block = _section(_doc_text(), _H_CONTEXT)
    prose_missing = sorted(token for token in _CONTEXTUAL_PROSE_ONLY if token not in block)
    assert not prose_missing, (
        f"prose-only contextual tokens absent from the 8.1.3/8.1.4 section: {prose_missing}"
    )


def test_contextual_decision_tables_keep_every_row() -> None:
    """Row-count pins, because row-scoping alone cannot see the loss of a row whose tokens are
    shared with a sibling (Sec-Fetch, bind/exposure, the DICOM construction gate).

    RULE: removing ANY row from either decision table reds CI.
    """
    rows_a, rows_b = _contextual_table_rows()
    assert len(rows_a) == _CONTEXT_TABLE_A_ROWS, (
        f"Table A (control plane) now has {len(rows_a)} rows, not {_CONTEXT_TABLE_A_ROWS}. A removed "
        "row is an un-inventoried contextual input; a new one needs its attribute/threshold/action "
        "and this constant updated together."
    )
    assert len(rows_b) == _CONTEXT_TABLE_B_ROWS, (
        f"Table B (data plane) now has {len(rows_b)} rows, not {_CONTEXT_TABLE_B_ROWS}."
    )


def test_contextual_row_guard_detects_a_planted_deletion() -> None:
    """Proves the two guards above can fail — the earlier doc-wide search could not.

    Deletes the ``Client source network`` row (the exact attribute the assessment residual names)
    from an
    in-memory copy and requires the row-scoped token check to notice.
    """
    rows_a, rows_b = _contextual_table_rows()
    victim = [r for r in rows_a if r[0].startswith("Client source network")]
    assert len(victim) == 1, "fixture drifted: the client-source-network row moved"
    mutated = [r for r in rows_a if r is not victim[0]]
    assert len(mutated) == len(rows_a) - 1
    text = "\n".join(" ".join(row) for row in [*mutated, *rows_b])
    still_missing = sorted(
        token for token in _CONTEXTUAL_TOKENS - _CONTEXTUAL_PROSE_ONLY if token not in text
    )
    assert "allowed_client_networks" in still_missing, (
        "deleting the client-source-network row must be detected; the row-scoped checker reported "
        f"{still_missing}"
    )


def test_data_plane_mtls_listeners_are_derived_from_the_transports() -> None:
    """The inbound mTLS peer-certificate gate is a Table B row, and its listener set is derived.

    RULE: a transport gaining ``ssl.CERT_REQUIRED`` on its listener is a new pre-auth,
    consumer-keyed DENY on the data plane and needs the row updated.

    The set is read from CODE (BACKLOG #1818). The substring scan it replaced could not fail for
    ``dicom``: a comment in ``transports/dicom.py`` names ``CERT_REQUIRED``, so deleting the real
    ``ctx.verify_mode = ssl.CERT_REQUIRED`` left the module in the set and this test green.
    """
    transports = _ROOT / "messagefoundry" / "transports"
    capable = {
        path.stem
        for path in sorted(transports.glob("*.py"))
        if _code_references(path.read_text(encoding="utf-8"), "CERT_REQUIRED")
    }
    assert capable == _MTLS_LISTENER_MODULES, (
        f"the transports building an mTLS-capable context changed: "
        f"{sorted(capable ^ _MTLS_LISTENER_MODULES)}. Update Table B's peer-client-certificate row."
    )
    _rows_a, rows_b = _contextual_table_rows()
    row = [r for r in rows_b if "peer client certificate" in " ".join(r).lower()]
    assert row, "Table B has no inbound mTLS peer-certificate row"
    joined = " ".join(row[0])
    assert "CERT_REQUIRED" in joined and "tls_ca_file" in joined, (
        "the mTLS data-plane row must name the verify mode and the setting that turns it on"
    )
    # BACKLOG #2479: the row used to say an HTTP connection on uvloop "never reaches the accept
    # path". The MLLP and HTTP listeners now admit every TLS socket before its handshake on every
    # loop, so what the row must still state is why the refusal writes no session event.
    assert "the only connection event is a throttled `tls_handshake_failed`" in joined, (
        "the row must state that a refusal at the TLS handshake opens no session, which is why "
        "its only connection event is the throttled handshake failure"
    )
    # And the stale loop scoping is gone, so the row cannot drift back to it unseen.
    for stale in ("never reaches the accept path", "standard asyncio loop", "BaseEventLoop"):
        assert stale not in joined, (
            f"the row scopes the HTTP listener's admission by loop: {stale!r}"
        )


def test_connection_event_capture_defaults_to_on() -> None:
    """The "Telemetry honesty" note said `capture_connection_errors` defaults to **false** and that
    every allow-list refusal is log-only. It is ``bool | None = None`` and inherits
    ``[diagnostics].connection_events``, which is ``True`` — so MLLP/TCP/HTTP refusals DO write a
    durable row on a default deployment. Pinned so the default can never silently invert again."""
    from messagefoundry.config.wiring import InboundConnection

    field = InboundConnection.__dataclass_fields__["capture_connection_errors"]
    assert field.default is None, (
        "capture_connection_errors is no longer inherit-by-default; the telemetry note is stale."
    )
    assert ServiceSettings().diagnostics.connection_events is True, (
        "[diagnostics].connection_events no longer defaults on; the telemetry note is stale."
    )
    block = _section(_doc_text(), _H_CONTEXT)
    assert "which it is by default" in block and "connection_events" in block, (
        "the telemetry note must state that an unset capture_connection_errors INHERITS the "
        "[diagnostics].connection_events master switch, which is on by default."
    )
    assert "**default false**" not in block, "the retired 'default false' claim is back"


def test_every_rate_limit_setting_is_documented() -> None:
    """Derived from ``AuthSettings`` — a fourth limiter added later without a doc row reds CI."""
    text = _doc_text()
    fields = [name for name in AuthSettings.model_fields if "_rate_limit_" in name]
    assert len(fields) >= 11, "expected at least the three limiters' 4+4+3 settings"
    missing = sorted(name for name in fields if name not in text)
    assert not missing, f"rate-limit settings absent from docs/SECURITY.md: {missing}"


def test_contextual_thresholds_match_the_shipped_defaults() -> None:
    """Each documented threshold literal sits in the row that names its setting, and the live default
    still equals the value the doc was written against."""
    settings = ServiceSettings()
    block = _section(_doc_text(), _H_CONTEXT)
    rows = [row for table in _tables(block) for row in table]
    for section, field, pinned, rendered in _PINNED_THRESHOLDS:
        live = getattr(getattr(settings, section), field)
        assert live == pinned, (
            f"[{section}].{field} now defaults to {live!r}, not {pinned!r}. Update the 8.1.3/8.1.4 "
            "decision table and this pin in the same change."
        )
        naming = [row for row in rows if any(field in cell for cell in row)]
        assert naming, f"no row in the contextual section names [{section}].{field}"
        assert any(rendered in " ".join(row) for row in naming), (
            f"the contextual row naming [{section}].{field} does not state its default {rendered!r}"
        )


def test_data_plane_allowlist_listeners_match_the_transports() -> None:
    """The listeners that enforce ``[inbound].source_ip_allowlist`` are derived from the transport
    sources, and each has a data-plane row.

    RULE (binding correction): 8.1.3/8.1.4's inventory must cover the DATA plane. A sixth listener
    gaining the allow-list without a doc row reds CI.

    A module counts only if its code CALLS ``peer_ip_allowed`` (BACKLOG #1818): an import, an
    ``__all__`` entry, or a comment quoting the call does not enforce anything. Since vault BACKLOG
    #2606 the socket listeners call it through the shared ``ListenerAdmission``, so a module that
    constructs one counts too, and ``admission.py`` itself, which owns the call, is not a listener.
    """
    transports = _ROOT / "messagefoundry" / "transports"
    enforcing = {
        path.stem
        for path in sorted(transports.glob("*.py"))
        if path.stem != "admission"
        and (
            _code_calls(path.read_text(encoding="utf-8"), "peer_ip_allowed")
            or _code_calls(path.read_text(encoding="utf-8"), "ListenerAdmission")
        )
    }
    # CONTROL: the shared helper really does make the call the listeners rely on.
    assert _code_calls((transports / "admission.py").read_text(encoding="utf-8"), "peer_ip_allowed")
    assert enforcing == set(_DATA_PLANE_LABELS), (
        "the set of transports enforcing [inbound].source_ip_allowlist changed: "
        f"{sorted(enforcing ^ set(_DATA_PLANE_LABELS))}. Add/remove its row in docs/SECURITY.md's "
        "data-plane decision table and update this guard in the same change."
    )
    block = _section(_doc_text(), _H_CONTEXT)
    for module, label in _DATA_PLANE_LABELS.items():
        assert label in block, (
            f"the data-plane table has no row for {module} ({label}) — the 8.1.3 binding correction "
            "requires every ingest listener enforcing the allow-list to be tabulated."
        )


def test_contextual_section_does_not_repeat_the_retired_falsehood() -> None:
    """``allowed_client_networks`` is NOT the only pre-auth source-address ALLOW/DENY input — five
    ingest listeners take the same kind of decision. A doc repeating that claim re-opens 8.1.3."""
    text = _doc_text()
    assert "only pre-auth source-address" not in text
    block = _section(text, _H_CONTEXT)
    assert "inert" in block.lower(), (
        "the operator-surface network gate's undeclared-proxy (R3) inertness must be stated; it must "
        "never be documented as if it closes that case."
    )


def test_risk_grading_model_is_stated_explicitly() -> None:
    """ASVS 8.1.4 asks how factors are graded. The honest answer — binary predicates, one fixed action,
    no composite score — must be written down, not implied."""
    block = _section(_doc_text(), _H_CONTEXT)
    lowered = " ".join(
        block.replace("*", " ").lower().split()
    )  # ignore wrapping + emphasis markers
    for phrase in ("binary predicate", "no composite risk score"):
        assert phrase in lowered, f"the 8.1.4 grading model must state {phrase!r}"
    for action in _ACTION_VOCABULARY:
        assert action in block, f"the closed action vocabulary must name {action}"


def _action_cells() -> list[tuple[str, str]]:
    """``[(row label, Action cell)]`` across BOTH decision tables."""
    block = _section(_doc_text(), _H_CONTEXT)
    out: list[tuple[str, str]] = []
    for table in _tables(block):
        header = table[0]
        if "Action" not in header:
            continue
        action = header.index("Action")
        for row in table[1:]:
            out.append((row[0], row[action]))
    return out


def _vocabulary_words(cell: str) -> list[str]:
    """The declared vocabulary word a cell OPENS with, as a list (empty = none, >1 = ambiguous)."""
    opener = cell.lstrip("* ").split(" ")[0].strip("*—-:,.")
    return [word for word in _ACTION_VOCABULARY if opener == word]


def test_every_action_cell_opens_with_exactly_one_vocabulary_word() -> None:
    """The 8.1.4 answer, asserted as a PROPERTY of the tables rather than a phrase about them.

    The retired model claimed "every row resolves to exactly one of ALLOW/DENY/CHALLENGE/THROTTLE/LOG"
    over a table where five rows falsified it: ``Account / session state`` read "DENY / confine"
    (``confine`` was not in the declared set and the row bundled three attributes with three
    outcomes), ``Live directory resolvability`` forked DENY-or-LOG on a second predicate, the startup
    posture forked refuse-vs-warn, and two rows named no vocabulary word at all. Phrase-presence could
    never see any of that — the very paragraph making the false claim satisfied it.
    """
    cells = _action_cells()
    assert cells, "the contextual section's decision tables lost their Action column"
    bad: list[tuple[str, str]] = []
    for label, cell in cells:
        if len(_vocabulary_words(cell)) != 1:
            bad.append((label, cell[:90]))
    assert not bad, (
        "these Action cells do not OPEN with exactly one word of the declared closed vocabulary "
        f"{list(_ACTION_VOCABULARY)}: {bad}. Split the row so one attribute maps to one action, or "
        "add the word to the declared vocabulary and say so in the grading-model block."
    )


def test_action_vocabulary_guard_detects_a_planted_ambiguity() -> None:
    """Proves the check above can fail: the retired "DENY / confine" shape must be rejected."""
    assert _vocabulary_words("**DENY** / confine") == ["DENY"], (
        "sanity: a leading DENY is still recognised"
    )
    assert _vocabulary_words("the session is born **without** step-up freshness") == [], (
        "a cell naming no vocabulary word must be reported, not silently accepted"
    )
    assert _vocabulary_words("**REVOKE** everything") == [], (
        "a cell opening with an UNDECLARED word must be reported"
    )


def test_contextual_prefixed_settings_force_a_documented_decision() -> None:
    """The backstop ``_CONTEXTUAL_TOKENS`` is not, and its own comment used to claim it was.

    RULE (8.1.4 completeness): a settings field whose NAME marks it as a candidate contextual input
    must be either named in the inventory (``_CONTEXTUAL_TOKENS``) or listed in the reviewed
    non-input set with a written reason. A new knob therefore forces a conscious decision instead of
    landing unseen — the mechanical backstop the same-PR rule was missing.
    """
    from messagefoundry.config.settings import ApiSettings, SecuritySettings

    candidates: set[str] = set()
    for model in (AuthSettings, ApiSettings, SecuritySettings):
        for name in model.model_fields:
            if any(marker in name for marker in _CONTEXTUAL_NAME_MARKERS):
                candidates.add(name)
    assert candidates, "the contextual name markers match nothing — the backstop is inert"
    undecided = sorted(candidates - _CONTEXTUAL_TOKENS - _CONTEXTUAL_REVIEWED_NON_INPUTS)
    assert not undecided, (
        f"these settings match a contextual name marker but are neither documented in the 8.1.3/8.1.4 "
        f"inventory nor reviewed as non-inputs: {undecided}. Add a table row (and its token), or add "
        "the field to _CONTEXTUAL_REVIEWED_NON_INPUTS with a comment saying why it shapes no access "
        "decision."
    )
    stale = sorted(_CONTEXTUAL_REVIEWED_NON_INPUTS - candidates)
    assert not stale, (
        f"_CONTEXTUAL_REVIEWED_NON_INPUTS names fields that no longer exist or no longer match a "
        f"contextual marker: {stale}"
    )


def _admin_exposed_values(source: str) -> list[ast.expr]:
    """The value of every binding of ``admin_exposed`` in ``source``: ``=``, ``|=``, ``: bool =``,
    ``:=`` and tuple unpacking. For an unpacking the whole right-hand side is returned.

    An AST read, so a wrapped right-hand side is read whole. The line slice it replaced saw only the
    first physical line, so ``admin_exposed = (`` over a continuation line naming ``serve_ui`` left
    the guard green (BACKLOG #1818).
    """
    values: list[ast.expr] = []
    for node in ast.walk(_parse(source)):
        if isinstance(node, ast.Assign):
            targets: list[ast.expr] = list(node.targets)
        elif isinstance(node, ast.AnnAssign | ast.AugAssign | ast.NamedExpr):
            targets = [node.target]
        else:
            continue
        binds = any(
            isinstance(n, ast.Name) and n.id == "admin_exposed"
            for t in targets
            for n in ast.walk(t)
        )
        if binds and node.value is not None:
            values.append(node.value)
    return values


def _derives_from_console(source: str) -> bool:
    """Whether any ``admin_exposed`` assignment in ``source`` reads a console-mount term.

    Each name, attribute and string literal in the value is matched as a SUBSTRING, as the old slice
    did, so ``console_ui_exposed`` and ``getattr(settings.api, "serve_ui")`` still count.
    """
    values = _admin_exposed_values(source)
    tokens = set().union(*(_referenced_names(value) for value in values)) | {
        node.value
        for value in values
        for node in ast.walk(value)
        if isinstance(node, ast.Constant) and isinstance(node.value, str)
    }
    return any(banned in token for token in tokens for banned in ("ui_exposed", "serve_ui"))


def _approvals_arms(source: str) -> list[ast.If]:
    """Every ``if`` whose TEST reads ``admin_exposed`` and ``approvals.enabled``: the #189 arm."""
    return [
        node
        for node in ast.walk(_parse(source))
        if isinstance(node, ast.If)
        and {"admin_exposed", "approvals", "enabled"} <= _referenced_names(node.test)
    ]


def _arm_can_refuse(arm: ast.If) -> bool:
    """Whether the arm's own body can stop startup: any ``return``, any ``raise``, or an exit call.

    The direct spellings, not only the literal ``return 2`` the text slice looked for. ``raise
    SystemExit(2)`` and ``sys.exit(2)`` refuse just as well, and the slice was green for both
    (BACKLOG #1818). The ``else`` branch is not the arm and is not read. A refusal hidden inside a
    helper the arm calls is NOT seen: the guard reads the arm, not the functions it calls.
    """
    return _stmts_can_refuse(arm.body)


def _stmts_can_refuse(stmts: list[ast.stmt]) -> bool:
    """Whether any of ``stmts`` can stop startup: any ``return``, any ``raise``, or an exit call."""
    return any(
        bool(calls_to(stmt, {"exit", "_exit", "abort"}))
        or any(isinstance(node, ast.Return | ast.Raise) for node in ast.walk(stmt))
        for stmt in stmts
    )


def _arm_prints_its_warning(arm: ast.If) -> bool:
    """Whether the arm's own body prints text containing ``warning:``, as the WARN action says."""
    return any(
        isinstance(node, ast.Constant) and isinstance(node.value, str) and "warning:" in node.value
        for stmt in arm.body
        for call in call_sites(stmt, "print")
        for node in ast.walk(call)
    )


def test_admin_exposed_is_not_derived_from_the_mutated_console_flag() -> None:
    """The exposure predicate must not read a field an earlier arm has already rewritten.

    ``settings.api.serve_ui`` is flipped to ``False`` IN PLACE by both ADR 0143 degrade arms before
    the exposure gates run, so by the time ``admin_exposed`` is derived it answers "is /ui mounted?",
    not "is the admin interface on the network?". Deriving the MFA-at-exposure and #189 dual-control
    gates from it (BACKLOG #326) made both unreachable on the runbook's RECOMMENDED loopback-behind-
    declared-proxy topology, while the ADR 0152 arm in the same function called that boot exposed.

    The behavioural pins live in ``tests/test_cli.py`` and ``tests/test_checks_gate_parity.py``. This
    is the SHAPE guard: it exists so the defect cannot quietly return through a refactor that keeps
    every current test green (re-introducing the console term only changes behaviour for configs no
    case happens to cover). Kept here beside the dual-control guard because both read the same file,
    each with its own liveness receipt.
    """
    source = (_ROOT / "messagefoundry" / "__main__.py").read_text(encoding="utf-8")
    # Liveness receipt FIRST: a rename that leaves nothing to read must red this test, not make it
    # unfailable.
    assert _admin_exposed_values(source), (
        "no `admin_exposed = ...` assignment found in messagefoundry/__main__.py. "
        "If it was renamed, update this guard AND docs/SECURITY.md Table A AND _approvals_arms, "
        "which all name it."
    )
    assert not _derives_from_console(source), (
        "`admin_exposed` is derived from `serve_ui` or a `ui_exposed` term, which the ADR 0143 "
        "degrade arms rewrite in place further up this same function (BACKLOG #326). Derive it from "
        "`instance_exposed` — the console being mounted is a presentation fact, not an exposure fact."
    )


def test_startup_dual_control_arm_is_documented_as_warn_only() -> None:
    """The bind/exposure inventory claimed a refusal the code does not implement.

    ``admin_exposed + PHI + approvals off`` prints a warning and falls through on EVERY instance;
    ``__main__.py`` records the refuse arm as an unresolved owner fork. Derived from the AST of that
    arm: its body must hold no ``return``, no ``raise`` and no exit call, so promoting it to a refusal
    later reds the doc.

    The arm is the ``if`` node and its own body, so nothing that sits after it can be blamed on it.
    The earlier text slice first ran to the next comment banner and measured whatever sat between,
    which blamed this arm for the ASVS 12.1.1 TLS-floor probe's ``return 2``. Its indentation-based
    successor fixed that, and still looked only for the literal ``return 2`` (BACKLOG #1818).
    """
    source = (_ROOT / "messagefoundry" / "__main__.py").read_text(encoding="utf-8")
    arms = _approvals_arms(source)
    # Liveness receipt: the assertion below is vacuous unless it is reading the real arm.
    assert len(arms) == 1 and _arm_prints_its_warning(arms[0]), (
        f"expected exactly one `if admin_exposed and not settings.approvals.enabled` arm that prints "
        f"its warning; found {len(arms)}. Re-locate the arm before trusting the assertion below."
    )
    assert not _arm_can_refuse(arms[0]), (
        "the approvals-at-exposure arm now REFUSES to start. Move its row out of the WARN action in "
        "docs/SECURITY.md's Table A (and re-check `_CONTEXT_TABLE_A_ROWS`) in the same change."
    )
    rows_a, _rows_b = _contextual_table_rows()
    row = [r for r in rows_a if r[0].startswith("Bind / exposure posture — dual-control arm")]
    assert row, "Table A has no dual-control-arm row"
    joined = " ".join(row[0])
    assert joined.split("|")[0] or True
    assert "**LOG**" in joined, (
        "the dual-control arm's action is a startup WARNING only; it must not be filed under DENY."
    )
    assert "owner fork" in joined, (
        "the row must say the refuse arm is an unresolved owner fork, not a shipped control"
    )
    # And the refusing arms must not claim a production keying the ladder does not have.
    refusing = [r for r in rows_a if r[0].startswith("Bind / exposure posture — refusing arms")]
    assert refusing, "Table A has no refusing-arms row"
    refusing_text = " ".join(refusing[0])
    assert "a non-production instance warns" not in refusing_text, (
        "no arm of the startup ladder keys on `production`; the refuse/warn dial is "
        "[security].enforcement."
    )
    assert "[security].enforcement" in refusing_text, (
        "the refusing-arms row must name the real dial, [security].enforcement"
    )
    from messagefoundry.config.settings import _KNOWN_ENV_POSTURE, SecurityEnforcement

    assert ServiceSettings().security.enforcement is SecurityEnforcement.ENFORCE, (
        "[security].enforcement no longer defaults to ENFORCE; the refuse/warn wording is stale."
    )
    # _KNOWN_ENV_POSTURE became a plain name -> production-tier map when BACKLOG #1279 removed the
    # data class; it used to be a (DataClass, bool) tuple, hence the retired [1] subscript.
    assert _KNOWN_ENV_POSTURE["staging"] is False and _KNOWN_ENV_POSTURE["dev"] is False, (
        "dev/staging are no longer non-production; the 'includes dev and staging' clause is stale."
    )
    # The clause this used to check -- "dev/staging derive PHI" -- is no longer derivable, because it
    # is no longer derived: BACKLOG #1279 made EVERY instance carry patient data, so there is nothing
    # in `_KNOWN_ENV_POSTURE` to read it off. What the doc's refusing-arms row now depends on is that
    # no data-class axis exists to exempt anything, so that is what is asserted.
    from messagefoundry.config.settings import SecuritySettings as _Sec

    assert "handles_real_patient_data" not in _Sec.model_fields, (
        "the data-class lever is back; the refusing-arms row's 'every instance' clause is stale."
    )


# --- the retention body-window gate, bound to docs/CONFIGURATION.md (BACKLOG #1186) -------------------

#: Retention prose has drifted from the code twice. The startup gate was inverted while four documents
#: still described a refusal. Then BACKLOG #1188 widened the dead-letter purge to every stage, and the
#: `dead_letter_days` row kept saying "outbound rows". Both corrections landed by hand with no guard,
#: so nothing could red on the next divergence. These tests bind the two gate facts the `[retention]`
#: section's posture paragraph states to the gate, both ways: a gate change the reader can see reds
#: against the doc, and rewriting the doc reds against the code.
#:
#: The gate is `evaluate_retention_gate` in `messagefoundry/config/retention_classification.py`
#: since vault BACKLOG #2280 moved it out of `_serve`, so that `messagefoundry check` could call
#: it too. `_serve` calls it and stops on its refusal, and `_serve_gate_call_findings` reads that.
#:
#: The reader is a SHAPE guard over one slice of that function, and that is its bound. At least these
#: are not seen: a refusal added elsewhere in the function, and a skip hidden in a helper the slice
#: calls. The behavioural pins in `tests/test_cli.py`, which run `serve`, cover part of that. The test
#: below checks only that each pin still EXISTS, not what it asserts, and none of them exercises
#: `reference_snapshot_days`. The row's third claim, that a per-outbound override of 0 meets its
#: own gate (vault BACKLOG #2368), is read here as a sentence, in `_retention_doc_findings`. The note
#: it points to is read below too, in `_override_note_findings`, beside the guard's behaviour.

_CONFIG_DOC = _ROOT / "docs" / "CONFIGURATION.md"
_RETENTION_HEADING = "### `[retention]`"
_DEAD_LETTER_WINDOW = "dead_letter_days"
#: `tests/test_cli.py` tests that run `serve` and pin the two gate facts by behaviour.
_RETENTION_GATE_BEHAVIOUR_PINS = (
    "test_serve_auto_bounds_an_unset_body_window_in_prod",
    "test_serve_refuses_an_explicitly_disabled_body_window_in_prod",
    "test_serve_refuses_unbounded_dead_letter_retention_in_prod",
    "test_serve_retention_auto_bounds_in_staging",
)


def _is_not_allow_unbounded(test: ast.expr) -> bool:
    """Whether ``test`` is exactly ``not <...>.allow_unbounded_phi``, the opt-out read alone."""
    return (
        isinstance(test, ast.UnaryOp)
        and isinstance(test.op, ast.Not)
        and isinstance(test.operand, ast.Attribute)
        and test.operand.attr == "allow_unbounded_phi"
    )


_RETENTION_GATE_MODULE = _ROOT / "messagefoundry" / "config" / "retention_classification.py"
_RETENTION_GATE_FUNCTION = "evaluate_retention_gate"


def _returns_a_refusal(stmts: list[ast.stmt]) -> bool:
    """Whether any of ``stmts`` returns ``_outcome(<refusal>, ...)`` with a refusal that is not the
    literal ``None``, or raises. The gate function reports a refusal by returning one, so a bare
    "any return" would also count ``return _outcome(None, ...)``, which lets the instance start."""
    for stmt in stmts:
        for node in ast.walk(stmt):
            if isinstance(node, ast.Raise):
                return True
            if (
                isinstance(node, ast.Return)
                and isinstance(node.value, ast.Call)
                and callee_name(node.value) == "_outcome"
                and node.value.args
                and not (
                    isinstance(node.value.args[0], ast.Constant)
                    and node.value.args[0].value is None
                )
            ):
                return True
    return False


def _serve_gate_call_findings(main_source: str) -> list[str]:
    """What is wrong with how ``_serve`` applies the gate function.

    It must call it once with its own ``settings``, ``enforcing``, ``production`` and
    ``env_name``, write the lines it returns, and stop on its refusal, the last two at the top
    level of ``_serve``. A shape read, with the bound stated above. At least this is not seen:
    whether those four names still hold what their names say when the call is reached."""
    serve = named_func(_parse(main_source), "_serve")
    findings: list[str] = []
    calls = call_sites(serve, _RETENTION_GATE_FUNCTION)
    if len(calls) != 1:
        findings.append(f"_serve no longer calls {_RETENTION_GATE_FUNCTION} exactly once")
    else:
        passed = {kw.arg: kw.value for kw in calls[0].keywords}
        own_names = (
            len(calls[0].args) == 1
            and isinstance(calls[0].args[0], ast.Name)
            and calls[0].args[0].id == "settings"
            and set(passed) == {"enforcing", "production", "env_name"}
            and all(isinstance(v, ast.Name) and v.id == k for k, v in passed.items())
        )
        if not own_names:
            findings.append(
                "_serve no longer passes its own `settings`, `enforcing`, `production` and "
                "`env_name` to the gate, so the gate may judge another dial, or default the "
                "windows on a copy the retention runner never sees"
            )
    emits = [
        st
        for st in serve.body
        if isinstance(st, ast.For)
        and isinstance(st.iter, ast.Attribute)
        and st.iter.attr == "lines"
        and isinstance(st.iter.value, ast.Name)
        and st.iter.value.id == "retention_gate"
        and calls_to(st, {"print"})
        and calls_to(st, {"warning"})
    ]
    if len(emits) != 1:
        findings.append(
            "_serve no longer has one top-level loop over `retention_gate.lines` that both prints "
            "and logs, so a warning or an AUDIT record the gate returns may never be written"
        )
    stops = [
        st
        for st in serve.body
        if isinstance(st, ast.If)
        and isinstance(st.test, ast.Compare)
        and isinstance(st.test.left, ast.Attribute)
        and st.test.left.attr == "refusal"
        and isinstance(st.test.left.value, ast.Name)
        and st.test.left.value.id == "retention_gate"
        and [type(op) for op in st.test.ops] == [ast.IsNot]
        and _stmts_can_refuse(st.body)
    ]
    if len(stops) != 1:
        findings.append(
            "_serve no longer has one top-level `if retention_gate.refusal is not None:` arm that "
            "stops startup, so a refusal the gate function returns may not refuse the start"
        )
    return findings


def _gate_preamble_findings(gate_function: ast.FunctionDef | ast.AsyncFunctionDef) -> list[str]:
    """What is wrong ABOVE the auto-bound arm: only the classification-floor check may return.

    The slice starts at the auto-bound arm, so without this a guard clause above it could invert
    either documented fact and the slice would still read clean. The floor check is recognised by
    the two classification names it compares, and it may read no setting and no dial."""
    findings: list[str] = []
    for st in gate_function.body:
        if isinstance(st, ast.If) and _is_not_allow_unbounded(st.test):
            break
        if not _stmts_can_refuse([st]):
            continue
        names = _referenced_names(st.test) if isinstance(st, ast.If) else set()
        is_floor = {"PHI_RETENTION_WINDOWS", "MIN_PHI_RETENTION_WINDOWS"} <= names and not (
            names & {"settings", "enforcing", "production"}
        )
        if not is_floor:
            findings.append(
                "a statement above the auto-bound arm can return before it, so an unset window "
                "may skip its auto-bound, or refuse, before the gate's two arms are reached"
            )
    return findings


def _retention_gate_slice(
    gate_function: ast.FunctionDef | ast.AsyncFunctionDef,
) -> list[ast.stmt]:
    """The gate function's TOP-LEVEL statements from the body-window auto-bound arm through its
    refuse arm.

    The slice starts at the one top-level ``if not settings.retention.allow_unbounded_phi:``, so an
    arm moved under an enforcement test, or given an extra condition, is not found. It ends at the
    top-level ``if refusable:``, BEFORE the BACKLOG #1967 per-tier acknowledgement block that follows.
    That block has its own ``if enforcing:`` arm that returns a refusal. A read that ran on into it
    would still find a refusal after the body-window refusal was deleted, so fact 2 could not fail.
    Returns an empty list when either end is missing, repeated, or out of order.
    """
    body = gate_function.body
    starts = [
        i
        for i, st in enumerate(body)
        if isinstance(st, ast.If) and _is_not_allow_unbounded(st.test)
    ]
    ends = [
        i
        for i, st in enumerate(body)
        if isinstance(st, ast.If) and isinstance(st.test, ast.Name) and st.test.id == "refusable"
    ]
    if len(starts) != 1 or len(ends) != 1 or ends[0] < starts[0]:
        return []
    return body[starts[0] : ends[0] + 1]


def _retention_gate_findings(source: str) -> list[str]:
    """What is wrong with the retention body-window gate in ``source``'s gate function.

    Empty means both documented facts hold. (1) An UNSET window is auto-bounded on both enforcement
    dials. (2) An explicit 0 refuses to start under ``enforce``, by a spelling
    ``_returns_a_refusal`` sees. An AST read, so a comment or docstring that still describes the
    gate cannot stand in for it.
    """
    gate_function = named_func(_parse(source), _RETENTION_GATE_FUNCTION)
    gate = _retention_gate_slice(gate_function)
    if not gate:
        return [
            "no top-level `if not settings.retention.allow_unbounded_phi:` auto-bound arm followed by "
            f"a top-level `if refusable:` arm in {_RETENTION_GATE_FUNCTION}. The arm was moved under "
            "an enforcement test, given another condition, renamed or deleted"
        ]
    findings: list[str] = _gate_preamble_findings(gate_function)
    auto, refuse = gate[0], gate[-1]
    # The slice's two ends are both `if` statements by construction; this narrows the type.
    assert isinstance(auto, ast.If) and isinstance(refuse, ast.If)
    # Fact 1: an UNSET window takes its classified auto-bound, whatever the dial says.
    auto_names = _referenced_names(auto)
    if not ({"model_fields_set", "auto_bound_days"} <= auto_names and calls_to(auto, {"setattr"})):
        findings.append(
            "the auto-bound arm no longer sets an UNSET window (model_fields_set) to its "
            "auto_bound_days"
        )
    # The posture dial and the production tier are the two conditions the gate's history has
    # confused; neither may decide whether an unset window is bounded.
    if auto_names & {"enforcing", "enforcement", "production"}:
        findings.append(
            "the auto-bound arm reads the enforcement dial or the production tier, so an unset "
            "window is no longer auto-bounded on both dials on every instance"
        )
    # The selection is bound once and applied unfiltered: one `defaulted` binding, and a loop over
    # it whose whole body is `setattr(..., <window>.auto_bound_days)`.
    bindings = [
        node
        for node in ast.walk(auto)
        if isinstance(node, ast.Assign | ast.AugAssign | ast.AnnAssign | ast.NamedExpr)
        and any(
            isinstance(n, ast.Name) and n.id == "defaulted"
            for t in (node.targets if isinstance(node, ast.Assign) else [node.target])
            for n in ast.walk(t)
        )
    ]
    loops = [
        node
        for node in ast.walk(auto)
        if isinstance(node, ast.For)
        and isinstance(node.iter, ast.Name)
        and node.iter.id == "defaulted"
    ]
    applies = (
        len(bindings) == 1
        and len(loops) == 1
        and len(loops[0].body) == 1
        and isinstance(loops[0].body[0], ast.Expr)
        and isinstance(call := loops[0].body[0].value, ast.Call)
        and callee_name(call) == "setattr"
        and len(call.args) == 3
        and isinstance(call.args[2], ast.Attribute)
        and call.args[2].attr == "auto_bound_days"
    )
    if not applies:
        findings.append(
            "the auto-bound arm no longer applies auto_bound_days to every selected window through "
            "one unconditional `for window in defaulted: setattr(...)` loop"
        )
    # Every auto-bounded window, filtered only by "is it unset": no other condition may skip one.
    selections = [
        gen
        for node in ast.walk(auto)
        if isinstance(node, ast.ListComp)
        for gen in node.generators
        if isinstance(gen.iter, ast.Call)
        and callee_name(gen.iter) == "auto_bounded_windows"
        and not gen.iter.args
    ]
    if not (
        len(selections) == 1
        and len(selections[0].ifs) == 1
        and isinstance(selections[0].ifs[0], ast.Compare)
        and [type(op) for op in selections[0].ifs[0].ops] == [ast.NotIn]
        and "model_fields_set" in _referenced_names(selections[0].ifs[0])
    ):
        findings.append(
            "the auto-bound arm no longer selects every auto_bounded_windows() entry filtered only "
            "by `not in model_fields_set`, so some unset window can skip its auto-bound"
        )
    # Nothing before the refuse arm may stop startup: an unset window must reach it auto-bounded.
    if _stmts_can_refuse(gate[:-1]):
        findings.append(
            "a statement before the `if refusable:` arm can stop startup, so an unset window may "
            "refuse before it is auto-bounded"
        )
    # Fact 2: a window still unbounded after the auto-bound (an explicit 0) refuses under enforce.
    # `refusable` must be every auto-bounded window `unbounded_windows` reports, filtered by
    # nothing but `auto_bound_days is not None`.
    sources = {
        target.id
        for st in gate
        if isinstance(st, ast.Assign) and calls_to(st.value, {"unbounded_windows"})
        for target in st.targets
        if isinstance(target, ast.Name)
    }
    derivations = [
        st.value
        for st in gate
        if isinstance(st, ast.Assign)
        and any(isinstance(t, ast.Name) and t.id == "refusable" for t in st.targets)
    ]
    derived = (
        len(derivations) == 1
        and isinstance(comp := derivations[0], ast.ListComp)
        and len(comp.generators) == 1
        and isinstance(comp.generators[0].iter, ast.Name)
        and comp.generators[0].iter.id in sources
        and len(comp.generators[0].ifs) == 1
        and isinstance(test := comp.generators[0].ifs[0], ast.Compare)
        and [type(op) for op in test.ops] == [ast.IsNot]
        and isinstance(test.left, ast.Attribute)
        and test.left.attr == "auto_bound_days"
    )
    if not derived:
        findings.append(
            "`refusable` is no longer every window unbounded_windows reports with an auto-bound, "
            "so an explicit 0 on some auto-bounded window may start under enforce"
        )
    refuses = any(
        isinstance(opt_out, ast.If)
        and _is_not_allow_unbounded(opt_out.test)
        and any(
            isinstance(arm, ast.If)
            and isinstance(arm.test, ast.Name)
            and arm.test.id == "enforcing"
            and _returns_a_refusal(arm.body)
            for arm in opt_out.body
        )
        for opt_out in refuse.body
    )
    if not refuses:
        findings.append(
            "the `if refusable:` arm no longer stops startup under `if enforcing:` when the opt-out "
            "is off, so an explicit 0 does not refuse to start under enforce"
        )
    return findings


def _auto_bound() -> tuple[int, tuple[str, ...]]:
    """The one bound the gate applies, and the settings it applies it to, from the classification.

    The posture paragraph names every auto-bounded window and gives them ONE number, so a window
    added or given a different bound must red here rather than leave that sentence quietly wrong.
    """
    from messagefoundry.config.retention_classification import auto_bounded_windows

    windows = auto_bounded_windows()
    bounds = {w.auto_bound_days for w in windows}
    assert len(bounds) == 1, (
        f"the auto-bounded windows no longer share one bound ({sorted(map(str, bounds))}); the "
        "[retention] posture paragraph in docs/CONFIGURATION.md gives them one number"
    )
    (days,) = bounds
    assert days is not None and _DEAD_LETTER_WINDOW in {w.field for w in windows}, (
        f"{_DEAD_LETTER_WINDOW} is no longer auto-bounded; its row points at the posture gate"
    )
    return days, tuple(w.setting for w in windows)


def _retention_section(text: str) -> str:
    """The ``[retention]`` section of CONFIGURATION.md ``text``, asserting the heading first so a
    missing heading names this document rather than ``_section``'s SECURITY.md message."""
    lines = text.splitlines()
    assert any(line.startswith(_RETENTION_HEADING) for line in lines), (
        f"docs/CONFIGURATION.md has no {_RETENTION_HEADING!r} heading; update this guard with the doc"
    )
    return _section(text, _RETENTION_HEADING)


def _retention_doc_findings(section: str, days: int, auto_bounded: tuple[str, ...]) -> list[str]:
    """What the ``[retention]`` section of CONFIGURATION.md gets wrong about the gate and the purge.

    Reads prose, so it is a text claim by design; the code half is ``_retention_gate_findings``. It
    checks that the right sentences are PRESENT, plus one retired phrase's absence. A contradicting
    sentence added beside the right ones is not caught.

    The gate facts are stated once, in the posture paragraph above the tables, and the
    ``dead_letter_days`` row points at that paragraph rather than restating it (SDS-3.5).
    """
    findings: list[str] = []
    # The posture paragraph alone, so a setting named only in a table row cannot satisfy it.
    paragraphs = [" ".join(block.split()) for block in section.split("\n\n")]
    posture = [p for p in paragraphs if "posture gate" in p and "**defaulted to" in p]
    if len(posture) != 1:
        findings.append("expected one posture paragraph saying which windows are **defaulted to**")
    for phrase in (
        f"is **defaulted to {days} days** at startup, under **both** `[security].enforcement` dials",
        "A window set **explicitly to `0`** is not defaulted: that **refuses to start (exit 2)** "
        "under `enforce`",
        *(f"`{setting}`" for setting in auto_bounded),
    ):
        if not any(phrase in p for p in posture):
            findings.append(f"the section's posture paragraph no longer says {phrase!r}")
    rows = [
        row
        for row in _table_with_header(section, "Key")
        if row and row[0] == f"`{_DEAD_LETTER_WINDOW}`"
    ]
    if len(rows) != 1 or len(rows[0]) != 4:
        return [*findings, f"expected one four-cell `{_DEAD_LETTER_WINDOW}` row in the Key table"]
    notes = rows[0][3]
    for phrase in (
        "rows at **every stage**",
        "Unset or `0`, this global window meets the startup posture gate described above this table",
        "`0` = keep only where that gate allows it",
        # Vault BACKLOG #2368: a per-outbound override of 0 is gated when `serve` loads the graph. The row used to
        # say the gate does not read the override, which was true and was the defect.
        "An override of `0` meets its own gate, described there",
    ):
        if phrase not in notes:
            findings.append(f"the `{_DEAD_LETTER_WINDOW}` row no longer says {phrase!r}")
    if "**dead-lettered** outbound rows" in notes:
        findings.append(
            f"the `{_DEAD_LETTER_WINDOW}` row scopes the purge to outbound rows again, which BACKLOG "
            "#1188 made false"
        )
    return findings


def test_retention_gate_behaviour_matches_the_configuration_doc() -> None:
    """``docs/CONFIGURATION.md`` states two gate facts, and the gate must still implement both.

    Unset, each auto-bounded PHI body window defaults to its classified bound on both dials. An
    explicit 0 refuses to start under ``enforce``. The same section's ``dead_letter_days`` row must
    also say the purge reaches dead rows at every stage. The code half of that claim is bound
    elsewhere, by ``tests/test_retention.py``'s cross-backend stage-predicate guard (BACKLOG #1188).
    """
    days, auto_bounded = _auto_bound()
    source = _RETENTION_GATE_MODULE.read_text(encoding="utf-8")
    code = _retention_gate_findings(source)
    code += _serve_gate_call_findings(
        (_ROOT / "messagefoundry" / "__main__.py").read_text(encoding="utf-8")
    )
    assert not code, (
        f"the retention gate in {_RETENTION_GATE_MODULE.name} no longer does what "
        f"docs/CONFIGURATION.md says: {code}. Restore the gate, or correct the [retention] posture "
        "paragraph and docs/PHI.md section 8 in the same change."
    )
    section = _retention_section(_CONFIG_DOC.read_text(encoding="utf-8"))
    doc = _retention_doc_findings(section, days, auto_bounded)
    assert not doc, f"docs/CONFIGURATION.md [retention] drifted from the gate: {doc}"
    cli_tests = _parse((_ROOT / "tests" / "test_cli.py").read_text(encoding="utf-8"))
    missing = [name for name in _RETENTION_GATE_BEHAVIOUR_PINS if not find_funcs(cli_tests, name)]
    assert not missing, (
        f"tests/test_cli.py no longer has {missing}. This guard reads one slice of the gate function "
        "and relies on those tests to pin the gate by behaviour; re-point "
        "_RETENTION_GATE_BEHAVIOUR_PINS."
    )


def test_retention_gate_reader_detects_a_planted_violation() -> None:
    """Each reader fails on a planted wrong fact, so a clean result above means something.

    The code plants mutate the real gate module's source, and the doc plants the real
    ``[retention]`` section. The refusal plant turns only the body-window refusal into a line
    the gate would write, with no return, and leaves the BACKLOG #1967 block's own refusal in
    place, which proves the slice stops before that block. Each plant checks that it changed its
    text, so a moved anchor fails loudly instead of mutating nothing.
    """
    source = _RETENTION_GATE_MODULE.read_text(encoding="utf-8")
    assert not _retention_gate_findings(source), "the real gate must read clean before planting"
    # A return that passes the literal None lets the instance start, so it is not a refusal.
    assert _returns_a_refusal(_parse("def f():\n    return _outcome('no', a, b)\n").body)
    assert not _returns_a_refusal(_parse("def f():\n    return _outcome(None, a, b)\n").body)
    main_source = (_ROOT / "messagefoundry" / "__main__.py").read_text(encoding="utf-8")
    assert not _serve_gate_call_findings(main_source), "the real _serve must read clean first"
    serve_plants = {
        # The refusal is printed and the start goes on.
        "refusal-not-returned": (
            '        print(f"error: {retention_gate.refusal}", file=sys.stderr)\n        return 2\n',
            '        print(f"error: {retention_gate.refusal}", file=sys.stderr)\n',
            "no longer has one top-level",
        ),
        # The gate function is no longer called at all.
        "gate-not-called": (
            "retention_gate = evaluate_retention_gate(",
            "retention_gate = _no_gate(",
            "no longer calls",
        ),
        # The gate judges the production tier in place of the enforcement dial.
        "wrong-dial": (
            "        settings, enforcing=enforcing, production=production, env_name=env_name\n",
            "        settings, enforcing=production, production=production, env_name=env_name\n",
            "no longer passes its own",
        ),
        # The gate defaults the windows on a copy, so the retention runner still gets 0.
        "judged-on-a-copy": (
            "        settings, enforcing=enforcing, production=production, env_name=env_name\n",
            "        settings.model_copy(deep=True),\n"
            "        enforcing=enforcing, production=production, env_name=env_name\n",
            "no longer passes its own",
        ),
        # The returned lines are dropped, so an acknowledged opt-out leaves no AUDIT record.
        "lines-not-written": (
            "    for gate_line in retention_gate.lines:\n",
            "    for gate_line in ():\n",
            "loop over `retention_gate.lines`",
        ),
    }
    for name, (old, new, expected) in serve_plants.items():
        mutated = main_source.replace(old, new, 1)
        assert mutated != main_source, f"plant {name!r} matched nothing; re-point it at _serve"
        found = _serve_gate_call_findings(mutated)
        assert any(expected in f for f in found), f"plant {name!r} was not detected: {found}"
    plants = {
        # The pre-inversion shape: auto-bound only on a non-enforcing instance.
        "re-inverted": (
            "    if not settings.retention.allow_unbounded_phi:\n        defaulted = [",
            "    if not enforcing and not settings.retention.allow_unbounded_phi:\n"
            "        defaulted = [",
            "no top-level",
        ),
        "dial-gated": (
            "for w in auto_bounded_windows()",
            "for w in (auto_bounded_windows() if not enforcing else ())",
            "reads the enforcement dial",
        ),
        "refusal-deleted": (
            "                return _outcome(\n"
            '                    f"a data-retention window is explicitly disabled',
            "                lines.append(\n"
            '                    f"a data-retention window is explicitly disabled',
            "no longer stops startup",
        ),
        # A skip in the loop that applies the bound.
        "skip-in-loop": (
            "        for window in defaulted:\n",
            "        for window in defaulted:\n"
            "            if window.field == 'dead_letter_days':\n"
            "                continue\n",
            "one unconditional",
        ),
        # A production-tier condition: the tier-versus-dial confusion.
        "tier-gated": (
            "        for window in defaulted:\n",
            "        defaulted = defaulted if not production else []\n"
            "        for window in defaulted:\n",
            "production tier",
        ),
        # One auto-bounded window dropped from the refusal.
        "narrowed-refusal": (
            "refusable = [w for w in still_unbounded if w.auto_bound_days is not None]",
            "refusable = [w for w in still_unbounded if w.auto_bound_days is not None "
            "and w.field != 'dead_letter_days']",
            "`refusable` is no longer",
        ),
        # A condition other than the dial that lets some unset window skip its auto-bound.
        "extra-filter": (
            "for w in auto_bounded_windows()\n",
            "for w in auto_bounded_windows()\n            if not production\n",
            "filtered only by",
        ),
        # A guard clause above both arms: no auto-bound at all under warn.
        "early-pass-above-the-arms": (
            '    prod = "production " if production else ""\n',
            '    prod = "production " if production else ""\n'
            "    if not enforcing:\n"
            "        return _outcome(None, lines)\n",
            "above the auto-bound arm",
        ),
        # A refusal between the two arms, reached before the refuse arm sees the auto-bounded window.
        "early-refusal": (
            "    still_unbounded = unbounded_windows(settings)\n",
            "    if enforcing and not settings.retention.allow_unbounded_phi:\n"
            "        return 2\n"
            "    still_unbounded = unbounded_windows(settings)\n",
            "can stop startup",
        ),
    }
    for name, (old, new, expected) in plants.items():
        mutated = source.replace(old, new, 1)
        assert mutated != source, f"plant {name!r} matched nothing; re-point it at the gate"
        found = _retention_gate_findings(mutated)
        assert any(expected in f for f in found), f"plant {name!r} was not detected: {found}"

    days, auto_bounded = _auto_bound()
    section = _retention_section(_CONFIG_DOC.read_text(encoding="utf-8"))
    assert not _retention_doc_findings(section, days, auto_bounded), (
        "the real doc must read clean before planting"
    )
    doc_plants = {
        # The pre-inversion paragraph: an unset window refused under enforce.
        "inverted-gate": (
            f"is **defaulted to {days} days** at startup",
            "**refuses to start** at startup",
            "defaulted to",
        ),
        # The retired row: the purge scoped to outbound rows only.
        "retired-scope": (
            "null the bodies of **dead-lettered** rows at **every stage**",
            "null the bodies of **dead-lettered** outbound rows",
            "scopes the purge to outbound rows again",
        ),
        # The retired row: a per-outbound override of 0 that no gate reads (vault BACKLOG #2368).
        "override-ungated": (
            "An override of `0` meets its own gate, described there",
            "The gate does not read that override",
            "meets its own gate",
        ),
        # A window dropped from the posture paragraph while a table row still names it.
        "window-unnamed": (
            "`[security].delete_message_bodies_after_days`, `[retention].dead_letter_days`,",
            "`[retention].dead_letter_days`,",
            "delete_message_bodies_after_days",
        ),
    }
    for name, (old, new, expected) in doc_plants.items():
        planted = section.replace(old, new, 1)
        assert planted != section, f"doc plant {name!r} matched nothing; re-point it at the doc"
        found = _retention_doc_findings(planted, days, auto_bounded)
        assert any(expected in f for f in found), f"doc plant {name!r} was not detected: {found}"


# --- The per-connection override note, and what the docs say the gates audit (BACKLOG #2368) ------
#: These read documents, so they live in this module, which the docs-only leg runs (`DOC_GUARDS` in
#: `.github/workflows/ci.yml`). In `tests/test_retention_override_gate.py`, which that leg does not
#: run, a docs-only pull request could change the sentences, merge green and red `main`.

_OVERRIDE_NOTE = "**Per-connection overrides ("
_BODY_SWITCH = "delete_message_bodies_after_days"
_BODY_WINDOW = f"[security].{_BODY_SWITCH}"
_OVERRIDE_LOG = logging.getLogger("tests.security_doc_drift.retention_override")
_OVERRIDE_AUDITED = "logs a WARNING-level `AUDIT:` line naming each connection"
#: Each arm's bullet, in the note's order: how it opens, and at least what else it must say.
_OVERRIDE_ARMS: tuple[tuple[str, tuple[str, ...]], ...] = (
    (
        f"- Without `{BODY_ACKNOWLEDGEMENT_SETTING} = true`, under `enforce`,",
        ("refuses the graph and names each connection",),
    ),
    (
        "- Without it, under `warn`, the gate passes the graph",
        (
            _OVERRIDE_AUDITED,
            "with the remedy",
            "what the override holds is kept forever",
        ),
    ),
    ("- With it, the gate passes the graph", (_OVERRIDE_AUDITED,)),
)
#: At least what the note must say outside the bullets.
_OVERRIDE_NOTE_FACTS = (
    "each time it passes such a graph",
    "A dry-run reload counts",
    "each engine shard writes its own",
    "It keeps forever what that override's purge holds",
    # The body windows' line is the older rule, left alone by the 2026-11-01 ruling. The other
    # global tiers are not in this claim: an acknowledged one writes its line on either dial.
    "The startup gate for the global body windows differs: it writes its `AUDIT:` line only under "
    "`enforce`.",
)
#: BACKLOG #5967: a configuration once recommended for keeping an inbound's bodies under engine
#: shards, removed because it also kept other tiers forever and failed with the holding engine
#: shard down. None of these may come back into the note.
_OVERRIDE_NOTE_REMOVED = (
    "One configuration that keeps them",
    "gives every other inbound a positive `messages_days`",
    "keeps the override as written",
)
_LOOSENING_DOC = _ROOT / "docs" / "SECURITY-LOOSENING.md"
_PHI_DOC = _ROOT / "docs" / "PHI.md"
_GUIDE_DOC = _ROOT / "docs" / "EARLY-ADOPTER-GUIDE.md"
_IDE_SECURITY_EDITOR = _ROOT / "ide" / "src" / "securityEditorWebview.ts"
_SETTINGS_SOURCE = _ROOT / "messagefoundry" / "config" / "settings.py"
_LOOSENING_RETENTION_ENTRY = "### `delete_message_bodies_after_days = 0`"
#: Sentences a source must not say again: the opt-out or the dial called audited with no scope, and
#: the retention entry's false claim about what the list names.
_RETIRED_RETENTION_CLAIMS: tuple[tuple[Path, str], ...] = (
    (_CONFIG_DOC, "`0` = keep indefinitely (audited)"),
    (_CONFIG_DOC, "audited escape: unbounded PHI retention"),
    (_CONFIG_DOC, "the audited keep-forever opt-out"),
    (_CONFIG_DOC, "a loud, audited loosening"),
    (_GUIDE_DOC, "loud, audited warnings"),
    (_LOOSENING_DOC, f"names that switch and an explicit `{_BODY_SWITCH} = 0`"),
    (_LOOSENING_DOC, "a loud, audited loosening"),
    (_LOOSENING_DOC, "loud audited loosening"),
    (_LOOSENING_DOC, "refusals downgrade to loud audited warnings"),
    (_IDE_SECURITY_EDITOR, "0 = keep indefinitely (audited)"),
    (_IDE_SECURITY_EDITOR, "Audited escape: unbounded PHI retention"),
    (_SETTINGS_SOURCE, "0 = keep indefinitely (audited)"),
    (_SETTINGS_SOURCE, "the explicit, audited override"),
    (_SETTINGS_SOURCE, "WARNED + audited"),
)


#: BACKLOG #5967 stated an engine shard limit on an inbound override, which BACKLOG #5889 removed
#: by making every engine shard read the whole config's overrides. None of it may come back.
_REMOVED_ENGINE_SHARD_LIMIT = (
    "engine shard limit",
    "process that does not hold an inbound",
    "keeps none of what the purge of message bodies holds",
)


def test_the_override_note_no_longer_states_an_engine_shard_limit() -> None:
    """Absence pin for the removed limit, in the note and in the connection field table. The
    control: the note itself is found, so an empty read cannot pass."""
    quoted = blockquote_lines(_CONFIG_DOC.read_text(encoding="utf-8"), _OVERRIDE_NOTE)
    note = " ".join(line.removeprefix(">").strip() for line in quoted)
    plain = note.replace("**", "").replace("`", "")
    assert "It keeps forever what that override's purge holds" in plain, plain[:200]
    connections = (_ROOT / "docs" / "CONNECTIONS.md").read_text(encoding="utf-8").casefold()
    for removed in _REMOVED_ENGINE_SHARD_LIMIT:
        assert removed.casefold() not in plain.casefold(), removed
        assert removed.casefold() not in connections, removed


def _override_note_findings(doc: str) -> list[str]:
    """What the *Per-connection overrides* note in CONFIGURATION.md no longer says.

    Reads prose. It checks that at least these phrases are PRESENT, and that the removed phrases of
    :data:`_OVERRIDE_NOTE_REMOVED` are absent. Any other contradicting sentence added beside them is
    not caught."""
    quoted = blockquote_lines(doc, _OVERRIDE_NOTE)
    text = "\n".join(line.removeprefix(">").strip() for line in quoted)
    # A wrapped line joins the one above it, so a phrase is found wherever the doc wraps it.
    entries = [entry.replace("\n", " ") for entry in re.split(r"\n\n|\n(?=- )", text)]
    bullets = [entry for entry in entries if entry.startswith("- ")]
    if len(bullets) != len(_OVERRIDE_ARMS):
        return [f"expected {len(_OVERRIDE_ARMS)} bullets in the note, found {len(bullets)}"]
    findings: list[str] = []
    for bullet, (opening, phrases) in zip(bullets, _OVERRIDE_ARMS, strict=True):
        if not bullet.startswith(opening):
            findings.append(f"no bullet in its place opens {opening!r}")
        findings += [f"bullet {opening!r} no longer says {p!r}" for p in phrases if p not in bullet]
    whole = " ".join(entries)
    findings += [f"the note no longer says {p!r}" for p in _OVERRIDE_NOTE_FACTS if p not in whole]
    findings += [f"the note says the removed {p!r}" for p in _OVERRIDE_NOTE_REMOVED if p in whole]
    return findings


def _gate_audit_prose_findings(config: str, loosening: str, phi: str) -> list[str]:
    """Where a document says the global body-window gate audits at ``warn``, which it does not.

    Reads prose: each site's retired words must be gone and its corrected words present. A
    reworded return of the old claim is not caught, and only the retention entry is sliced: every
    other phrase is looked for anywhere in its document."""
    entry = _section(loosening, _LOOSENING_RETENTION_ENTRY)
    # Computed, so a renamed heading fails here rather than leaving each site's link dangling.
    heading = next(
        line for line in loosening.splitlines() if line.startswith(_LOOSENING_RETENTION_ENTRY)
    )
    anchor = f"SECURITY-LOOSENING.md{_github_anchor(heading)}"
    findings: list[str] = []
    for where, text, retired, corrected in (
        (
            "the CONFIGURATION.md `enforcement` row",
            config,
            "`warn` logs + audits + continues",
            (
                "at least the global body-window gate in [`[retention]`](#retention) writes none "
                "at `warn`",
                "whose list the start's best-effort `config_loaded` audit row records",
            ),
        ),
        (
            "the SECURITY-LOOSENING.md dial paragraph",
            loosening,
            "downgrades them all to loud, audited warnings",
            (
                "at least the global body-window retention gate writes none at `warn`",
                "whose list the start's `config_loaded` audit row records. That row is best-effort",
            ),
        ),
        (
            "the SECURITY-LOOSENING.md retention entry",
            entry,
            "(e.g. 30 days); a startup **AUDIT** line",
            (
                "Under `enforcement = warn` the gate writes no **AUDIT** line for it",
                # The two readings of the list: neither record may read as the other.
                "The start's posture warning runs before the gate, on the settings as written",
                f"`{_BODY_SWITCH}` only on an explicit `0`",
                "`serve` then folds the effective window back into `[security]`",
                "the list the start's [best-effort](#the-switches) `config_loaded` audit row",
                f"they name `{_BODY_SWITCH}` too, though nobody wrote `0`",
                "read the effective value",
                "at least `dead_letter_days`, `reference_snapshot_days` and "
                "`processed_archive_days` can stay at `0`",
            ),
        ),
        (
            "the PHI.md retention section",
            phi,
            "The explicit, **audited** opt-out is",
            (
                "Under `warn` the gate writes no `AUDIT:` line for an auto-bounded window at `0`",
                anchor,
            ),
        ),
        (
            "the CONFIGURATION.md auto-bound paragraph",
            config,
            "The audited opt-out is `[security].allow_keeping_phi_indefinitely",
            # The opening words too: the anchor alone is met by this document's table rows.
            (f"as well as the refusal. [SECURITY-LOOSENING.md]({anchor})",),
        ),
        (
            "the SECURITY-LOOSENING.md `enforcement = warn` entry",
            loosening,
            "the warnings + startup **AUDIT** line + posture view",
            ("the start's best-effort `config_loaded` audit row keep the deviation visible",),
        ),
    ):
        flat = " ".join(text.split())
        if retired in flat:
            findings.append(f"{where} says again: {retired!r}")
        findings += [f"{where} no longer says {c!r}" for c in corrected if c not in flat]
    # Every link, since a row above is met by any one of them and nothing else reads a fragment.
    links = re.findall(r"SECURITY-LOOSENING\.md#delete_message[^)\s]*", config + phi)
    findings += [f"a link is not the entry's anchor: {link}" for link in links if link != anchor]
    return findings


def _retention_claim_sources() -> dict[Path, str]:
    """Every source :data:`_RETIRED_RETENTION_CLAIMS` names."""
    return {
        path: path.read_text(encoding="utf-8") for path in {p for p, _ in _RETIRED_RETENTION_CLAIMS}
    }


def _retired_retention_claims(sources: Mapping[Path, str]) -> list[str]:
    """Each retired claim still in its source. Flattening unwraps prose only: a claim split across
    two code comments or string literals keeps the ``#`` or the quotes between, and reads clean."""
    flat = {path: " ".join(text.split()) for path, text in sources.items()}
    return [
        f"{path.name} says again: {claim!r}"
        for path, claim in _RETIRED_RETENTION_CLAIMS
        if claim in flat[path]
    ]


def test_the_configuration_doc_states_what_each_arm_of_the_guard_does(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    """The note's bullets are read, then each arm is driven and does what its bullet says."""
    findings = _override_note_findings(_CONFIG_DOC.read_text(encoding="utf-8"))
    assert not findings, f"the *Per-connection overrides* note drifted from the guard: {findings}"
    registry = override_graph(tmp_path / "cfg", inbound_days=0, outbound_days=None)

    with pytest.raises(WiringError, match="IB_FEED"):
        override_guard(_OVERRIDE_LOG, acknowledged=False, enforcing=True)(registry)
    for acknowledged in (False, True):
        caplog.clear()
        with caplog.at_level(logging.WARNING, logger=_OVERRIDE_LOG.name):
            override_guard(_OVERRIDE_LOG, acknowledged=acknowledged, enforcing=False)(registry)
        (record,) = [r for r in caplog.records if r.name == _OVERRIDE_LOG.name]
        assert record.levelno == logging.WARNING
        assert record.getMessage().startswith("AUDIT:") and "IB_FEED" in record.getMessage()


def test_the_docs_say_the_body_window_gate_audits_only_under_enforce() -> None:
    """The prose is read, then the gate is driven on each arm the prose describes."""
    findings = _gate_audit_prose_findings(
        _CONFIG_DOC.read_text(encoding="utf-8"),
        _LOOSENING_DOC.read_text(encoding="utf-8"),
        _PHI_DOC.read_text(encoding="utf-8"),
    )
    assert not findings, f"the docs drifted from the retention gate: {findings}"

    def gate_lines(*, acknowledged: bool, enforcing: bool) -> tuple[RetentionGateLine, ...]:
        """The gate's lines on a start it lets through, with only the auto-bounded windows open."""
        settings = ServiceSettings()
        settings.retention.allow_unbounded_phi = acknowledged
        settings.retention.messages_days = 0
        # The tiers with no default of their own, or the enforcing start below would be refused.
        settings.retention.state_max_age_days = 30
        settings.retention.search_preset_days = 30
        outcome = evaluate_retention_gate(
            settings, enforcing=enforcing, production=True, env_name="prod"
        )
        assert outcome.refusal is None
        return outcome.lines

    (audit,) = [line for line in gate_lines(acknowledged=True, enforcing=True) if line.audit]
    assert audit.text.startswith("AUDIT:") and _BODY_WINDOW in audit.text
    # With the switch set under warn, every auto-bounded window stays at 0 and the gate writes
    # nothing about any of them.
    assert gate_lines(acknowledged=True, enforcing=False) == ()
    # Without it, a plain stderr warning and no AUDIT line.
    unacknowledged = gate_lines(acknowledged=False, enforcing=False)
    assert not any(line.audit for line in unacknowledged)
    (plain,) = [line for line in unacknowledged if _BODY_WINDOW in line.text]
    assert plain.text.startswith("warning:")


def test_the_retired_retention_claims_stay_gone() -> None:
    """At least the listed sentences. It is no census of the word "audited"."""
    assert not (found := _retired_retention_claims(_retention_claim_sources())), found


def test_the_override_prose_readers_detect_a_planted_violation() -> None:
    """Each reader fails on a planted wrong sentence, so a clean result above means something.

    Each plant checks that it changed its text, so a moved anchor fails loudly instead of mutating
    nothing."""
    config = _CONFIG_DOC.read_text(encoding="utf-8")
    assert not _override_note_findings(config), "the real note must read clean before planting"
    note_plants = {
        # The refusal stops naming who it refused.
        "refusal-names-nobody": (
            "graph and names each connection. At startup",
            "graph. At startup",
            "names each connection",
        ),
        # The retired warn arm: a plain warning and no AUDIT line.
        "warn-arm-unaudited": (
            "the gate passes the graph and logs a WARNING-level `AUDIT:` line naming\n"
            ">   each connection, with the remedy",
            "the engine logs a warning naming each connection",
            "Without it, under `warn`",
        ),
        # A warn arm that reads as if nothing is lost.
        "bodies-not-kept": ("and what the override holds is kept forever", "", "kept forever"),
        "acknowledged-arm-unaudited": (
            "the gate passes the graph and logs a WARNING-level `AUDIT:` line naming each "
            "connection.\n",
            "the gate passes the graph.\n",
            _OVERRIDE_AUDITED,
        ),
        # A whole arm gone. The bullet count fails before any bullet is read.
        "bullet-dropped": (
            "> - With it, the gate passes the graph and logs a WARNING-level `AUDIT:` line naming "
            "each connection.\n",
            "",
            "expected 3 bullets",
        ),
        "dry-run-dropped": ("A dry-run reload counts, and", "And", "A dry-run reload counts"),
        # BACKLOG #5967: the removed engine shard recommendation, put back where it stood.
        "removed-recommendation-back": (
            "each of those windows to an explicit number of days.",
            "each of those windows to an explicit number of days. One configuration that keeps them "
            "there gives every other inbound a positive `messages_days`.",
            "the removed",
        ),
        # The claim this row corrected: the global gate audits on either dial.
        "global-gate-unconditional": (
            "its `AUDIT:` line only under `enforce`.",
            "its `AUDIT:` line on either dial.",
            "The startup gate for the global body windows differs",
        ),
    }
    for name, (old, new, expected) in note_plants.items():
        found = _override_note_findings(plant_in_blockquote(config, _OVERRIDE_NOTE, old, new))
        assert any(expected in f for f in found), f"plant {name!r} was not detected: {found}"

    docs = {
        "config": config,
        "loosening": _LOOSENING_DOC.read_text(encoding="utf-8"),
        "phi": _PHI_DOC.read_text(encoding="utf-8"),
    }
    assert not _gate_audit_prose_findings(**docs), "the real docs must read clean before planting"
    prose_plants = {
        "enforcement-row": (
            "config",
            "`warn` logs + continues",
            "`warn` logs + audits + continues",
        ),
        "enforcement-row-exception": ("config", "writes none at `warn`", "writes one"),
        "dial-paragraph": (
            "loosening",
            "downgrades them all to loud warnings",
            "downgrades them all to loud, audited warnings",
        ),
        "dial-paragraph-exception": ("loosening", "retention gate writes none at `warn`", "gate"),
        "compensating-control": (
            "loosening",
            "(e.g. 30 days). Under `enforcement = enforce`, a startup\n  **AUDIT** line",
            "(e.g. 30 days); a startup\n  **AUDIT** line",
        ),
        "phi-opt-out": ("phi", "The explicit opt-out is", "The explicit, **audited** opt-out is"),
        "phi-exception": (
            "phi",
            "the gate writes no `AUDIT:` line",
            "the gate writes an `AUDIT:` line",
        ),
        # What stands in for the retired word: each site says where the switch is recorded, or
        # links to the entry that does.
        "row-unnamed-in-config": (
            "config",
            "whose list the start's best-effort `config_loaded` audit row records",
            "whose list no row records",
        ),
        "row-always-has-a-list": (
            "loosening",
            "That row is best-effort: at least some of those rows record no list",
            "That row always records the list",
        ),
        "row-read-as-certain-in-the-entry": (
            "loosening",
            "[best-effort](#the-switches) `config_loaded`",
            "`config_loaded`",
        ),
        "other-windows-read-as-shown": (
            "loosening",
            "at least `dead_letter_days`,",
            "`dead_letter_days`,",
        ),
        "a-table-link-goes-stale": (
            "config",
            "shows](SECURITY-LOOSENING.md#delete_message_bodies_after_days--0",
            "shows](SECURITY-LOOSENING.md#delete_message_bodies_after_days--1",
        ),
        "entry-renamed-under-its-links": (
            "loosening",
            "= true` — unbounded PHI retention",
            "= true` — unbounded retention",
        ),
        "a-zero-nobody-typed-goes-unsaid": (
            "loosening",
            "too, though nobody wrote `0`",
            "too",
        ),
        "auto-bound-paragraph-opt-out": (
            "config",
            "The opt-out is `[security].allow_keeping_phi_indefinitely",
            "The audited opt-out is `[security].allow_keeping_phi_indefinitely",
        ),
        "auto-bound-paragraph-link-dropped": (
            "config",
            "as well as the refusal.\n[SECURITY-LOOSENING.md]",
            "as well as the refusal.\n[the entry]",
        ),
        "warn-entry-retired": (
            "loosening",
            "the warnings, the\n  posture view",
            "the warnings + startup **AUDIT** line + posture view",
        ),
        "warn-entry-record-gone": (
            "loosening",
            "keep the deviation visible.",
            "stay.",
        ),
        "phi-link-dropped": (
            "phi",
            "(SECURITY-LOOSENING.md#delete_message_bodies_after_days",
            "(SECURITY-LOOSENING.md#retention",
        ),
    }
    for name, (key, old, new) in prose_plants.items():
        planted = docs[key].replace(old, new, 1)
        assert planted != docs[key], f"plant {name!r} matched nothing; re-point it at the doc"
        found = _gate_audit_prose_findings(**{**docs, key: planted})
        assert found, f"plant {name!r} was not detected"

    sources = _retention_claim_sources()
    assert not _retired_retention_claims(sources), "the real sources must read clean first"
    for path, claim in _RETIRED_RETENTION_CLAIMS:
        found = _retired_retention_claims({**sources, path: f"{sources[path]}\n{claim}"})
        assert len(found) == 1 and path.name in found[0], f"plant {claim!r} read {found}"


#: The opening words of the SECURITY.md paragraph that states the directory role rule. The re-bind
#: and IdP step-up paragraphs cite the rule by these words rather than restating it (#3822).
_ROLE_RULE_OPENER = (
    "A directory step-up or enrolment leg refuses a present account that lost a role in the "
    "directory"
)


def _assert_role_rule_paragraph_opens(doc: str) -> None:
    """The cited words must OPEN a paragraph, bold, after a blank line, however they wrap."""
    words = r"\s+".join(re.escape(w) for w in _ROLE_RULE_OPENER.split())
    assert re.search(r"\n\s*\n\*\*" + words, doc), (
        "the role-rule paragraph the citations name no longer opens with its cited words"
    )


def test_the_password_re_bind_role_test_is_documented_and_built() -> None:
    """BACKLOG #3081 item 8: the paragraph saying the password re-bind refuses a demoted directory
    account is pinned to the code that does it. RED when the doc drops the paragraph or brings back
    the old line saying the re-bind does not compare roles, or when ``_reproof_serialized`` stops
    calling the shared comparison, or that comparison stops refusing with
    ``DIRECTORY_ROLES_DEMOTED``."""
    src = (_ROOT / "messagefoundry" / "auth" / "service.py").read_text(encoding="utf-8")
    # The shared comparison returns the refusal reason itself (BACKLOG #3082), so the re-bind
    # leg uses it and the comparison names DIRECTORY_ROLES_DEMOTED.
    for function, name in (
        ("_reproof_serialized", "_directory_roles_lost"),
        ("_directory_roles_lost", "DIRECTORY_ROLES_DEMOTED"),
    ):
        assert _function_references(src, function, name), (
            f"{function} no longer uses {name}; if the re-bind leg stopped refusing a "
            "demoted account, docs/SECURITY.md's re-bind paragraph must change with it."
        )
    doc = _doc_text()
    assert "do not compare roles yet" not in " ".join(doc.split()), (
        "docs/SECURITY.md still says the password re-bind does not compare roles."
    )
    marker = "**The password re-bind makes the same role test (BACKLOG #3081).**"
    assert marker in doc, "docs/SECURITY.md lost the re-bind role-test paragraph"
    paragraph = " ".join(doc.split(marker, 1)[1].split("\n\n", 1)[0].split())
    for fact in (
        "reason=directory_roles_demoted",
        "reading the stored roles after the bind returns",
        "no action-bound grant is minted",
        "charged to neither the lockout nor the session's re-proof budget",
        # BACKLOG #3822: the paragraph cites the role rule by the opening words of the paragraph
        # that states it, so those words must still open a paragraph.
        _ROLE_RULE_OPENER,
    ):
        assert fact in paragraph, f"the re-bind paragraph no longer says: {fact}"
    _assert_role_rule_paragraph_opens(doc)


def test_the_idp_step_up_role_test_cites_the_rule_paragraph() -> None:
    """BACKLOG #3822: the IdP step-up paragraph and the federated check list state the role test
    only by citing the rule paragraph, so the citation is the statement. RED when either drops the
    citation, the paragraph drops its lost-role reason, or the cited words no longer open a
    paragraph."""
    doc = _doc_text()
    _assert_role_rule_paragraph_opens(doc)
    bullet = "  - the account passes the role test in the paragraph that opens"
    assert bullet in doc, "the complete_oidc_step_up check list lost its role-test item"
    item = " ".join(doc.split(bullet, 1)[1].split("\n  - ", 1)[0].split("\n\n", 1)[0].split())
    for fact in (_ROLE_RULE_OPENER, "reason=directory_role_map_unsealed"):
        assert fact in item, f"the federated role-test item no longer says: {fact}"
    idp = "**The IdP step-up leg makes the same role test (BACKLOG #2154).**"
    assert idp in doc, "docs/SECURITY.md lost the IdP step-up role-test paragraph"
    paragraph = " ".join(doc.split(idp, 1)[1].split("\n\n", 1)[0].split())
    for fact in (_ROLE_RULE_OPENER, "reason=directory_roles_demoted"):
        assert fact in paragraph, f"the IdP step-up paragraph no longer says: {fact}"


def test_the_changelog_records_the_re_bind_role_test() -> None:
    """BACKLOG #3822: the released 0.5.2 notes said the password re-bind does not compare roles,
    and had no entry for the #3081 refusal. RED when that exact phrase returns, or when the entry
    is not in the 0.5.2 section exactly once, or drops a fact below. A reworded return of the old
    claim is not caught. A text check only: the behaviour is pinned by
    ``tests/test_reauth_directory_demotion.py``."""
    lines = (_ROOT / "CHANGELOG.md").read_text(encoding="utf-8").splitlines()
    assert "do not compare roles yet" not in " ".join(" ".join(lines).split()), (
        "CHANGELOG.md still says the password re-bind does not compare roles."
    )
    heads = [i for i, line in enumerate(lines) if line.startswith("## [")]
    start = next(i for i in heads if lines[i].startswith("## [0.5.2]"))
    release = lines[start : next(i for i in heads if i > start)]
    marker = "- **The password re-bind step-up refuses a directory account demoted"
    hits = [i for i, line in enumerate(release) if line.startswith(marker)]
    assert len(hits) == 1, f"CHANGELOG.md [0.5.2] holds the #3081 entry {len(hits)} times, not once"
    body = [release[hits[0]]]
    for line in release[hits[0] + 1 :]:
        if not line.startswith("  "):
            break
        body.append(line)
    entry = " ".join(" ".join(body).split())
    for fact in (
        "reason=directory_roles_demoted",
        "reason=directory_identity_conflict",
        "reason=directory_role_map_unsealed",
        "none of them is charged to the lockout or to the session's re-proof budget",
        "**403** on `POST /me/reauth`",
    ):
        assert fact in entry, f"the #3081 changelog entry no longer says: {fact}"


def _bullet(lines: list[str], marker: str) -> list[str]:
    """Each top-level bullet in ``lines`` that opens with ``marker``, as one whitespace-normalised
    string. The bullet ends at its first line that is not indented or that opens a sub-bullet, and
    is cut at its first ``**CORRECTED`` note, which quotes retired wording and must not satisfy a
    check. A blank line ends it too, so a second paragraph reads as a dropped case: loud, not
    silent."""
    found = []
    for i, line in enumerate(lines):
        if not line.startswith(marker):
            continue
        body = [line]
        for rest in lines[i + 1 :]:
            if not rest[:1].isspace() or rest.lstrip().startswith("- "):
                break
            body.append(rest)
        found.append(" ".join(" ".join(body).split("**CORRECTED", 1)[0].split()))
    return found


def test_the_changelog_states_the_directory_grant_limits() -> None:
    """vault BACKLOG #3141: the 0.5.2 notes named only some of the directory grants of
    Administrator that raise no ``administrator_granted`` alert, and none named the
    ``ad_session_recheck_seconds = 0`` case. RED when the *A directory grant* bullet of SECURITY.md
    or the changelog entry that completes those notes drops a case below, or stops saying "at
    least these cases", or when that entry is not held exactly once across ``changelog.d/`` and
    ``CHANGELOG.md``. The entry moves from its fragment into ``CHANGELOG.md`` at release, so both
    are read, as ``changelog_fragments.py`` reads them, byte order mark allowed. The phrases are
    kept short enough to survive a rewording of SECURITY.md, since the entry freezes at release. A
    text check only: a case added to SECURITY.md is not caught here, and the behaviour behind the
    cases is pinned elsewhere, if at all (see ``_REVIEWED_TEXT_CHECKS``)."""
    cases = (
        "at least these cases raise none",
        "a server error after the revoke and the notice",
        "mass-revoke breaker aborts writes no roles",
        "holds no live session",
        "`[auth].ad_session_recheck_seconds` is 0",
    )
    security = _bullet(_doc_text().splitlines(), "- **A directory grant.**")
    assert len(security) == 1, f"SECURITY.md holds the directory-grant bullet {len(security)} times"
    entries: list[str] = []
    for path in [*(_ROOT / "changelog.d").glob("*.md"), _ROOT / "CHANGELOG.md"]:
        lines = path.read_text(encoding="utf-8-sig").splitlines()
        entries += _bullet(lines, "- **The 0.5.2 notes listed only some of the directory grants")
    assert len(entries) == 1, f"the #3141 grant-limits changelog entry is held {len(entries)} times"
    for case in cases:
        assert case in security[0], f"SECURITY.md, A directory grant, no longer says: {case}"
        assert case in entries[0], f"the #3141 grant-limits changelog entry no longer says: {case}"
