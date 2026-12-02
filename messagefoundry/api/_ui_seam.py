# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""The engine-side contract for the mounted web console (Option B, ADR 0065).

This is a **leaf** module: it imports NO engine core and NO console package, so
``import messagefoundry.api.app`` still succeeds with ``messagefoundry-webconsole`` uninstalled
(``add_auth_routes`` — which runs unconditionally — returns an :class:`AdminHandlers` built from
this module, so its concrete type must live engine-side). The console package imports these
dataclasses for typing (package → engine-api-leaf is the allowed direction) and pins itself against
:data:`ENGINE_UI_SEAM`.

The handler fields are typed ``Callable[..., Awaitable[Any]]`` (or ``Callable[..., Any]`` for the
sync presentation helpers): the real runtime objects are ``create_app`` / ``add_auth_routes`` nested
closures, and the engine/gate parameters inside their signatures are ``Any`` here — the console never
imports :class:`~messagefoundry.pipeline.Engine` / :class:`~messagefoundry.api.approvals.ApprovalGate`
(both pull ``store``/``pipeline``). ``mypy --strict`` at the ``deps = UiDeps(...)`` construction site
still catches a builder-signature drift within a supported seam; a shape change across seams trips the
version handshake (``assert_engine_seam`` + the PEP 508 range), never a silent runtime error.
"""

from __future__ import annotations

from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from typing import Any

#: The contract identity the engine ships: a 16-hex-character SHA-256 DIGEST of the discovered seam
#: surface, produced by ``scripts/webconsole_seam_snapshot.py --write``. The console declares
#: ``SUPPORTED_ENGINE_SEAMS`` and refuses a skew at startup (``assert_engine_seam``).
#:
#: **NOBODY CHOOSES THIS VALUE, AND IT IS NOT ORDERED.** It was a hand-picked incrementing integer
#: until BACKLOG #1220, which is the defect the two entries below record: two unlanded branches both
#: bumped to 19 for two independent contract changes, git raised a COSMETIC conflict in this comment
#: block, and the golden snapshot AUTO-MERGED CLEAN carrying both changes under one seam. Resolving
#: the visible conflict correctly still shipped the fault. A digest cannot collide that way -- two
#: branches changing different surfaces derive different values, and their MERGED surface derives a
#: third that matches neither, so the merge reds.
#:
#: It is a ``str`` rather than a truncated integer on purpose. An integer seam stays hand-typable
#: (someone can write ``21`` and it looks legitimate) and lets ordering assumptions survive silently:
#: the skew test used to assert ``ENGINE_UI_SEAM - 1`` is refused, which under an int digest would
#: keep PASSING while its own docstring became false. Nobody types a hex digest by hand and believes
#: it, and the type change makes every arithmetic site fail loudly instead.
#:
#: The history below is kept because it is what made #1220 visible, and because "why did the contract
#: change" is a question a digest cannot answer. The ``vN`` labels are RETIRED as identifiers -- they
#: no longer name the shipped value, they date the change.
#: seam v4: MessageDetail gained the additive `attachments` list + a `download_attachment` handler
#: (the streaming-attachment operator read surface, BACKLOG #149 / ADR 0105 Phase 3b).
#: seam v5: SecurityPosture gained the additive report-only `fips_mode` + `openssl_version` fields
#: (the FIPS-provider attestation the status page renders, BACKLOG #73 / ADR 0120).
#: seam v6: CoreHandlers gained `suspend_alert` / `resume_alert` (the windowed alert suspend/resume the
#: /ui Alerts page invokes) + AlertInstanceInfo gained the additive `suspended_until` field (#143 /
#: ADR 0044 amendment).
#: seam v7: CoreHandlers gained the offline uploaded-logs handlers `upload_file` / `list_uploaded_files`
#: / `browse_uploaded_file` / `resend_uploaded_message` / `delete_uploaded_file` (the /ui Uploaded Logs
#: page, BACKLOG #125/#126 / ADR 0134).
#: seam v8: CoreHandlers gained the saved-search preset handlers `list_search_presets` /
#: `create_search_preset` / `delete_search_preset` / `layered_search` (the /ui save/recall/layer UI on
#: the content-search page, BACKLOG #151 / ADR 0136).
#: seam v9: the S8a console-dashboard lane (BACKLOG #76/#131/#136, ADR 0065 + ADR 0007 amendments) —
#: CoreHandlers gained `metrics_history` / `graph_edges` (the Flow & trends page's read-only history
#: ring + status-colored data-flow graph, #76) and `set_connection_flag` (the FIRST
#: console→connections.toml write seam — the object-flag toggle, #131); ConnectionRow gained the
#: additive `flagged` (#131) + `waiting_for_reply` (#136) fields; MetricsHistoryResponse / GraphResponse
#: are new rendered DTOs. (Fields are added across the lane's commits; the seam is bumped once.)
#: seam v10: federated SSO (ADR 0142, BACKLOG #274) — AuthService gained the browser-facing
#: `begin_oidc_login` / `complete_oidc_login` / `audit_oidc_reject` methods the /ui/oidc legs call,
#: plus the `oidc_enabled` / `oidc_available` properties. The METHODS are what force the bump (a
#: missing method is a hard AttributeError at request time); the console reads the properties via
#: getattr with a default, so an older engine degrades instead of raising.
#: seam v11: SecurityPosture gained the additive report-only `enforcement` field — the
#: `[security].enforcement` level (enforce|warn) the status page renders alongside `production`
#: (GIVEN 2 / ADR 0148): the explicit refuse/warn dial that replaces the derived production tier as the
#: serve-gate + ADR 0092 escape-clamp key. Additive with a default, so older seams are retained.
#: seam v12: SecurityPosture gained the additive `client_network_denials` / `client_denied_last` /
#: `client_address_monoculture` observability fields for `[security].allowed_client_networks` — is the
#: operator-surface source-network gate firing, at whom, and is it silently inert behind an undeclared
#: reverse proxy. Additive with defaults, so older seams are retained.
#: seam v13: SecurityPosture gained the additive REPORT-ONLY memory-encryption read-out
#: (`memory_encryption_self_reported_capability` / `_active` / `_mechanism`,
#: `memory_encryption_readout_source`) plus the operator declaration, the tri-state read-out check and
#: the in-body disclaimer (`memory_encryption_operator_declared`,
#: `memory_encryption_readout_contradicts_declaration`, `memory_encryption_note`) — ADR 0152 rungs 1+2
#: for ASVS 11.7.1. Report-only in the ADR 0120 shape (additive, None = undeterminable); NONE of these
#: fields satisfies 11.7.1, and the status page renders them worded "self-reported", never "compliant".
#: (The last three were renamed/retyped from an earlier draft of THIS seam — v13 is unreleased, so the
#: field set is corrected in place rather than burning v14 on a shape no console ever saw.)
#: seam v15: SecurityPosture gained the additive `loosenings_scope` — `None` when the loosening list is
#: COMPLETE, else a string naming what it could not see (an engine with no loaded connection graph
#: cannot read the ADR 0153 per-connection `cleartext_accepted` declarations). Additive with a default,
#: so an older console simply ignores it; bumped rather than corrected in place because v14 SHIPPED
#: (v0.3.2). Under "one shipped posture, loosen only" a subset that reads as the whole posture is the
#: failure this field exists to prevent, so the console must be able to render the caveat.
#: seam v16: SystemStatus gained the additive `claim_proc` — ADR 0114 AC-7's degraded gauge (whether the
#: SQL Server stored-procedure claim path passed its startup gate, and the reason string when it did
#: not), which the status page's store panel renders. Additive with a default and `None` on every
#: backend without the lever, so an older console simply ignores it; a separate seam rather than a
#: correction to v15 because v15 is a SecurityPosture change and folding an unrelated DTO into it would
#: make that note describe a field set it does not cover.
#: v17 (ASVS 3.7.3): the external-navigation interstitial policy — `organization_domains`,
#: `external_link_interstitial`, `external_link_allowlist` and `oidc_authorization_host`. Passed as
#: CONFIG for the same reason `oidc_enabled` is: `create_managed_app` attaches the AuthService inside
#: the lifespan, long after `mount_ui` has fixed the route table, so a registrar reading it off
#: `app.state.auth` would register nothing in production while passing every test that constructs the
#: app with `auth=` directly. Additive with defaults, and the defaults are the STRICT position — an
#: older or partial caller gets the interstitial on every absolute destination, never none.
#: seam v18 (ASVS 11.6.2, #338): SecurityPosture gained the additive REPORT-ONLY `kex_groups` field — a
#: read-out of whether the approved TLS key-exchange groups are PINNED on built contexts or INHERITED
#: from OpenSSL's default group list (today always inherited: `SSLContext.set_groups` is a Python 3.15
#: API). Report-only, reflects/changes NO live TLS behaviour; additive with a default, so an older
#: console simply ignores it. Bumped because the golden seam snapshot introspects SecurityPosture's
#: field set, so any added field trips the handshake even when it is purely additive.
#: seam v20 (ASVS 8.2.2, BACKLOG #1152): ``UploadedFileList`` gained a REQUIRED
#: ``scope: Literal["own", "any_owner"]`` naming which population the listing actually contains, and
#: ``pages/uploaded_logs.py`` reads it unconditionally to render the matching sentence. NOT additive
#: with a default: a console carrying that render against an engine without the field would pass the
#: handshake and then AttributeError, which is exactly the skew this constant exists to refuse.
#: ASVS 14.2.1 / BACKLOG #1184 (the PHI search needle off the query string): the console now
#: constructs ``UploadedMessageSearchRequest`` to validate its posted browse filter, so that model
#: joins the discovered surface. The handler signatures behind ``CoreHandlers.search_messages`` and
#: ``.browse_uploaded_file`` also changed shape (each is now the shared implementation the route pair
#: calls, not the GET route object) — the keyword arguments the console passes are unchanged, but the
#: contract did move, and a bump is the honest signal for that.
#: 2026-09-14 (ASVS 6.3.3, BACKLOG #1549): ``AuthService`` gained the public
#: ``factor_binding_is_blocked``, which the console's ``_ui_action_step_up_ok`` calls so the /ui lane
#: applies the factor-binding refusal without reaching a private engine symbol. A METHOD the console
#: calls forces a bump for the reason the federated-SSO entry above gives: a missing method is a hard
#: AttributeError at request time, not a degraded render. The change that added it shipped without
#: this bump, and the golden gate is what caught it.
#:
#: **v19 WAS DELIBERATELY SKIPPED, and the reason was a defect rather than an accident.** Two unlanded
#: branches — ``w3-log-write-failure`` (``SystemStatus.log_sinks``, #122) and
#: ``w3-store-privilege-preflight`` (``SecurityPosture.store_privilege``, #1008) — BOTH bumped to 19,
#: for two independent contract changes. Skipping to 20 bought room but fixed nothing: the next pair
#: of branches would collide identically. BACKLOG #1220 removed the hand-chosen number entirely.
#:
#: ASVS 6.4.5 / BACKLOG #1141: ``PasswordResetResponse`` gained the additive ``expires_at`` -- the
#: instant the login gate stops accepting an admin-issued credential -- and ``routes/admin.py``
#: reads it to state the deadline on the one-time page. Additive with a default, so an older
#: console ignores it. **DELIBERATELY UNNUMBERED.** The ``vN`` labels are retired as identifiers
#: (see #1220 above), and picking "v21" here is precisely the collision that entry records: PR 1145
#: is an open branch that also moves this contract, and two branches choosing one number is how the
#: golden snapshot once auto-merged clean carrying both changes under a single seam. The digest is
#: the identifier; this line is the reason.
#:
#: ADR 0092 / BACKLOG #1738: ``_auth.require_ui`` now imports ``api.security.enforce_phi_read_hop`` and
#: calls it on its ``phi=True`` arm, so the /ui PHI browse routes take the posture-keyed serve-hop
#: refusal the JSON plane has always taken. A FUNCTION the console imports at module scope, so a skew
#: is an ImportError at mount time rather than a degraded render -- the same class as the
#: ``factor_binding_is_blocked`` entry above, and it forces a bump for the same reason. Unnumbered:
#: the ``vN`` labels are retired as identifiers (#1220 above); the digest is the identifier.
#:
#: BACKLOG #1564: ``AlertInstanceList`` gained a REQUIRED ``total: int`` and ``worst_severity: str |
#: None`` -- the store-computed aggregate over every active instance in the caller's scope -- and
#: ``routes/status.py``'s nav-status poll reads BOTH unconditionally to colour the alert bell. NOT
#: additive with a default, for the reason the ``UploadedFileList.scope`` entry above gives: a console
#: carrying that render against an engine without the fields would pass the handshake and then
#: AttributeError. A default would be worse than the skew here, because ``total=0`` renders a
#: confident "no alerts" -- the silent-wrong class this item exists to remove. NO ``CoreHandlers``
#: field was added: the aggregate rides the existing ``list_active_alerts``, so this bump is a DTO
#: field-set change only. Unnumbered: the ``vN`` labels are retired as identifiers (#1220 above).
#:
#: ADR 0090 / BACKLOG #1500: ``CoreHandlers`` gained ``resend_message`` — the resend-to-an-alternate-
#: outbound handler the /ui message-detail affordance calls, closing ADR 0090's residual (a). A NEW
#: REQUIRED field on a frozen slotted dataclass with no default, so a console carrying that render
#: against an engine without it fails at the ``UiDeps`` construction rather than degrading — the same
#: class as the ``UploadedFileList.scope`` entry above, and it forces a bump for the same reason.
#: Unnumbered: the ``vN`` labels are retired as identifiers (#1220 above); the digest is the identifier.
#:
#: ASVS 6.4.5 / BACKLOG #1141, engine limbs: the console now imports ``api.security``'s
#: ``pending_credential_deadline``, ``pending_credential_deadline_for`` and
#: ``initial_credential_window_hours``, and ``UserSummary`` gained the additive
#: ``credential_expires_at`` that ``pages/admin.py`` renders. The first three are FUNCTIONS imported at
#: module scope, so a skew is an ImportError at mount time -- the ``enforce_phi_read_hop`` class
#: above -- and they force a bump. Unnumbered: the ``vN`` labels are retired as identifiers (#1220
#: above); the digest is the identifier.
#:
#: BACKLOG #1954 (ASVS 6.3.3): ``AuthService`` gained the public ``password_change_owes_factor``,
#: which the console's password page, ``require_ui`` and the ``/ui/login``, ``/ui/mfa``,
#: ``/ui/reauth`` and ``/ui/reauth/webauthn`` routes call to decide where a must-change session
#: goes. A METHOD the console calls, so it forces a bump for the reason the
#: ``factor_binding_is_blocked`` entry above gives. Unnumbered, as above.
#:
#: ASVS 13.2.1 / BACKLOG #1182: ``SecurityPosture`` gained the additive ``static_credential_hops`` (a
#: list of the new ``StaticCredentialHopView``) and ``static_credential_hops_scope``, the inventory
#: of backend hops that present an unchanging credential or none. The two new fields change the
#: snapshot's ``SecurityPosture`` line, and the nested model joins the discovered DTO surface; each
#: alone moves the digest. The fields carry defaults, but the console pins exactly one seam
#: (BACKLOG #279), so an older console refuses this engine at startup rather than ignoring them.
#: Unnumbered: the ``vN`` labels are retired as identifiers (#1220 above).
#:
#: BACKLOG #1139: ``AuthService`` gained the public static ``suggested_notify_email``, which the
#: console's ``/ui/account/notify-address`` form calls to pre-fill the address. It was first a
#: module function in ``auth.service``, which discovery did not read then, so the seam did not move
#: and an older engine passed the handshake and then failed the console's import. A METHOD the
#: console calls, so it forces a bump for the reason the ``factor_binding_is_blocked`` entry above
#: gives. (Discovery reads the console's ``auth.service`` imports since BACKLOG #2015, below.)
#:
#: BACKLOG #1139, slice 3 (ADR 0182 Amendment A): ``UserUpdateRequest`` gained ``notify_email``, the
#: one field that moves the notification address. Saving the profile ``email`` no longer moves it.
#: The console's user page builds that model in-process with the new key. An engine without the
#: field refuses it (``RequestModel`` forbids unknown keys), so every save that changes the address
#: would render "invalid input". An older engine must fail the handshake instead.
#:
#: BACKLOG #1143 / #295, ADR 0184 slice B: ``AdminHandlers`` gained the REQUIRED
#: ``bind_user_federated_identity`` and ``unbind_user_federated_identity``, the handlers behind
#: ``PUT`` and ``DELETE /users/{id}/federated-identity`` that the console's federated-identity screen
#: calls, and the sync ``federated_identity_view`` projection its pages render, a new
#: ``FederatedIdentityView`` DTO. ``AuthService`` gained the ``oidc_issuer`` property that view reads.
#: The console also imports ``FederatedIdentityRequest``. New required fields on a frozen dataclass,
#: so a skew fails at the ``UiDeps`` construction; the digest moves and the handshake refuses it
#: first. Unnumbered, as above.
#:
#: BACKLOG #1144 step 5 (ASVS 6.8.4): ``AuthService.authenticate_kerberos`` dropped its
#: ``seed_reauth`` keyword, because the engine now withholds the step-up window on every directory
#: login itself. ``GET /ui/sso`` passed ``seed_reauth=False``, so a console that still passes it
#: gets a ``TypeError`` on every SSO sign-in. A signature the console calls, so it forces a bump.
#:
#: BACKLOG #1143 slice C (ADR 0184 AC-5): ``FederatedIdentityView`` gained
#: ``has_directory_object_id``. The engine now refuses a bind on an account with no immutable
#: directory id, and the federated-identity screen reads the flag to offer no Link form there. A
#: field the console renders, so it forces a bump.
#:
#: BACKLOG #296 (ADR 0142 Amendment B, ADR 0184 item (iv)): ``AuthService`` gained
#: ``session_steps_up_at_idp``, ``begin_oidc_step_up``, ``oidc_flow_is_step_up``,
#: ``complete_oidc_step_up`` and ``abandon_oidc_step_up``, the federated step-up leg that
#: ``/ui/reauth``, ``POST /ui/reauth/oidc`` and ``/ui/oidc/callback`` call. Methods the console
#: calls, so a skew would be an AttributeError at request time; it forces a bump. Unnumbered.
#:
#: BACKLOG #1131 (ASVS 6.1.1): ``UserSummary`` gained ``lock_state``, a new ``UserLockState`` DTO
#: the users list and the user page render, and the ``user_summary`` projection gained the
#: ``lock_state_at`` keyword the user page passes. ``list_users`` now reads its caller as
#: ``identity`` rather than ``_``, and the console passes it by that name. A keyword the console
#: passes, so a skew is a ``TypeError`` at request time; it forces a bump. Unnumbered.
#:
#: BACKLOG #2026: ``FederatedIdentityRequest`` gained the REQUIRED ``expected_issuer`` and
#: ``expected_subject``, and ``unbind_user_federated_identity`` now takes a REQUIRED ``body``, the new
#: ``ExpectedFederatedPair``. Both carry the pair the operator's page showed, which the
#: engine compares under the clear's own row lock. The console also imports
#: ``FEDERATED_BINDING_CHANGED`` to tell that 409 apart. An older engine refuses the new keys and a
#: newer one refuses a body without them, so a skew must fail the handshake. Unnumbered, as above.
#:
#: BACKLOG #2345 (ASVS 14.2.6): ``MessageDetail`` lost ``raw``, and ``CoreHandlers`` gained the
#: REQUIRED ``get_message_body``, the body's own audited fetch. The console's detail, parse-tree and
#: edit routes now read the body through it. A console expecting ``detail.raw`` against this engine
#: would AttributeError at render, and a new required field fails the ``UiDeps`` construction, so a
#: skew must fail the handshake. Unnumbered, as above.
#:
#: BACKLOG #2346 (ASVS 14.2.6): ``get_message`` gained the keyword ``reveal_summary``, and the console
#: passes it on every call. That did NOT move the digest, because the snapshot records a
#: ``CoreHandlers`` field's name and not the handler's parameters. So an engine that carries #2345 but
#: not #2346 would pass the handshake with this console and then fail each message page with a
#: TypeError. Neither is released, so no such pair can ship, but the gate does not see it.
#:
#: BACKLOG #2436 (ASVS 14.2.6, owner ruling R12): ``get_message`` gained a second keyword,
#: ``reveal_errors``, on the same terms and with the same blind spot. The digest did not move.
#:
#: BACKLOG #2443 (ASVS 14.2.6, owner ruling R12): ``list_connection_events`` and
#: ``list_active_alerts`` gained the keyword ``reveal``, and ``list_active_alerts`` now takes
#: ``request``; the console passes both. ``ConnectionEventInfo`` and ``AlertInstanceInfo`` now
#: subclass ``PhiGatedModel``, with the same fields. Same blind spot again: the digest did not move.
#:
#: BACKLOG #2443 step 4 (ASVS 14.2.6, owner ruling R12): ``list_connections`` now takes ``request``
#: and the keyword ``reveal``; the console passes ``request`` and no ``reveal``. ``ConnectionRow``
#: now subclasses ``PhiGatedModel``, with the same fields. Same blind spot: the digest did not move.
#: A console without this change calls ``list_connections`` with no ``request`` and gets a
#: TypeError on the dashboard, which the handshake does not catch.
#:
#: BACKLOG #2015: discovery now reads every name the console imports from ``auth.service``, not
#: only ``AuthService``. Those include step-up action constants, an exception, and result
#: dataclasses whose fields the console reads; ``tests/test_seam_discovery.py`` pins the set.
#: Renaming one moved nothing before, so a skewed pair passed the gate and failed at import. The
#: contract did not change; the digest moved because the gate now sees more of it. A skewed pair
#: still fails at import rather than with ``UiSeamMismatch`` until BACKLOG #1907 lands, because the
#: console's route modules import these names eagerly.
#:
#: Vault BACKLOG #2581: ``dr_activate`` and ``dr_release`` moved to ``require_step_up``, and the
#: console re-asserts that gate on its own two routes in the same change. The digest did not move:
#: it records a handler's name, not its gate.
#:
#: Vault BACKLOG #2701 / #2700: ``SecurityPosture`` gained the additive ``interpreter`` field, the
#: new ``InterpreterView`` with its nested ``StartupCodeItemView``: how the engine process was
#: started (isolated mode, remote debugging) and the start-up code its interpreter runs. The status
#: page renders it. The field has a default; the digest moved because the DTO surface grew.
#:
#: Vault BACKLOG #2604: the console imports ``mark_route_gate`` and ``public_route`` from
#: ``api.security``. Every ``require_ui*`` gate carries the mark, and each anonymous console route is
#: declared public, because the engine now refuses a route that declares neither.
#:
#: Vault BACKLOG #2610: the console imports ``alert_directory_administrator_granted`` from
#: ``api.security``. ``GET /ui/sso`` and the ``/ui/oidc`` callback raise ``administrator_granted``
#: when a directory sign-in's role sync newly grants Administrator, as ``POST /auth/negotiate`` does.
#:
#: Vault BACKLOG #2132: ``AuthService.audit_oidc_reject`` and ``audit_kerberos_reject`` take a
#: required keyword ``client``, and the ``/ui/oidc`` and ``/ui/sso`` routes pass the caller's
#: address, so their ``auth.login_failed`` rows record where a reject came from. A breaking change
#: in both directions: an older console calls both with the reason alone, and a newer console
#: passes ``client=`` to an engine that takes none. Either way every route-level reject would raise
#: ``TypeError``; the pinned digest refuses the pair at mount first. The digest moved because both
#: signatures changed.
#:
#: BACKLOG #2438: the audit, security-event and event-log pages page by ``offset`` against a
#: total. ``AuditList`` and ``SecurityEventsList`` gained the required ``total``, ``limit`` and
#: ``offset``; ``CoreHandlers`` gained the required ``connection_event_page``, which returns the new
#: ``ConnectionEventList``; ``list_audit`` and ``my_security_events`` take the keyword ``offset``.
#: ``list_connection_events`` is now an unpaged wrapper with the same parameters, so the
#: connection detail page is unchanged. The digest moved because the DTO surface and
#: ``CoreHandlers`` grew; a skewed pair fails the handshake.
#:
#: BACKLOG #2446: ``AuditList`` gained the required ``withheld``, which the audit page states, and
#: ``AdminHandlers`` gained the required ``export_audit``, which the new ``/ui/audit/export``
#: streams from the console session. The digest moved because both grew.
#:
#: BACKLOG #2438, the review's repair: each list model gained the snapshot a page was read under.
#: ``AuditList`` and ``SecurityEventsList`` carry ``as_of``, a timestamp, which ``list_audit`` and
#: ``my_security_events`` take as a keyword. ``ConnectionEventList`` carries ``before_id``, which
#: ``connection_event_page`` takes. Without a pin, the grant row each audit read writes made every
#: page repeat a row. The audit pins are timestamps because an audit row id would count the lock
#: rows a reader may not see. The digest moved because the DTO surface grew.
#:
#: Vault BACKLOG #2460 / #2458: ``CoreHandlers`` gains a required ``resolve_action`` for the
#: console's resolve of an interrupted release, with ``ApprovalResolveRequest`` and its ``outcome``
#: values. ``PendingApprovalInfo`` gains ``params``, ``caller_is_requester`` and ``gated``. The
#: digest moved because the surface grew. An older console on this engine is refused at mount by the
#: digest. A newer console on an older engine fails earlier, at import: its approvals modules import
#: the alias ``ResolveOutcome`` from ``api.models``. The engine reports that as an installed console
#: that failed to import (BACKLOG #1907), before any digest check runs. The digest records the
#: alias's values, not its name, so renaming it alone would not move the digest.
#:
#: Vault BACKLOG #2625: ``AuthService`` gained ``holds_action_step_up``, which the console's
#: message editor calls to ask for an action-bound proof without spending it, and the console imports
#: five new step-up action constants, for the resend, edit-resend, upload-resend, purge and reload
#: lanes (message export has no console route). A method the console calls, so a skew would be an
#: AttributeError at request time; it forces a bump. Unnumbered, as above. Re-derived on the tree
#: merged with vault BACKLOG #3062 (``AuthService.enabled`` removed), which moved the digest on its
#: own; the value below covers both changes. ``CoreHandlers`` then gained the REQUIRED
#: ``prior_resend``, the read-only repeat lookup the resend and edit-resend routes ask before they
#: demand a proof. The engine builds ``CoreHandlers``, so a console that calls it against an engine
#: without it would raise AttributeError at request time; the pinned digest refuses the pair at
#: mount first. Re-derived again on the tree merged with the #2460 / #2458 change above, so the value
#: below covers #3062, #2460 / #2458 and #2625 together.
#:
#: BACKLOG #2438 / #2446 merged with vault BACKLOG #2625: the audit paging and export surface above and the
#: action-bound step-up surface each moved the digest on its own branch. The value below was
#: re-derived on the merged tree, so it covers both.
#:
#: BACKLOG #2454: the console imports ``authorization_header`` from ``api.security``. ``GET /ui/sso``
#: reads ``Authorization`` through it, so a repeated header is refused 400 by the same rule the
#: engine's own reads use. The digest moved because the imported surface grew. It moved again
#: when the console's session-cookie read joined the rule: the console now imports
#: ``RepeatedCredentialError`` and ``record_repeated_credential``, so a repeated cookie is logged
#: and audited by the same handler as a repeated header.
#:
#: BACKLOG #2337: ``SecurityPosture`` gains ``transit_bound_attestation``, a
#: ``TransitBoundAttestationView``, the vault_transit AES-GCM bound attestation. The console renders
#: no new field, but the DTO is on the discovered surface, so the digest moved because it grew.
#: Re-derived on the tree merged with BACKLOG #2438 / #2446 above, so the value below covers #2337 too.
#:
#: BACKLOG #2337 merged with BACKLOG #2454: each branch moved the digest on its own (#2454 to
#: c44474a7b5777455 on main). The value below was re-derived on the merged tree, so it covers both.
#:
#: Vault BACKLOG #2144: ``AuthService`` gained ``admin_write_retry_after``, which ``require_ui``
#: calls to fill the ``Retry-After`` of a throttled ``/ui`` write. A method the console calls, so a
#: skew would be an AttributeError where the 429 belongs; it forces a bump. Re-derived on the
#: tree merged with BACKLOG #2454, so the value below covers both.
#:
#: BACKLOG #2337 merged with vault BACKLOG #2144: the value below was re-derived on the tree
#: merged with main's change, so it covers both.
#:
#: Vault BACKLOG #3259 / #3260: six ``AdminHandlers`` now take ``request``. They are ``update_user``,
#: ``delete_user``, ``reset_user_password``, ``reset_user_mfa``, ``bind_user_federated_identity`` and
#: ``unbind_user_federated_identity``. The address goes on their ``auth.self_target_refused`` row,
#: and the console passes it on each call. Same blind spot as #2346, so the digest did not move. A
#: skew in either direction raises TypeError on those six calls, which the handshake does not catch:
#: an older console omits ``request``, and a newer console passes it to an engine that lacks it.
#: Re-derived on the tree merged with BACKLOG #2337; this item leaves the value below unchanged.
#:
#: BACKLOG #2612: ``SystemStatus`` gained ``log_forwarder``, a ``LogForwarderInfo`` the console's
#: status page and health indicator render. A DTO the console reads by attribute, so it forces a
#: bump. Re-derived on the tree merged with BACKLOG #2337, and again on the tree merged with vault
#: BACKLOG #3259 / #3260, which did not move it. The value below covers all three.
#:
#: BACKLOG #2289: ``api.security.client_ip`` takes starlette's ``HTTPConnection``, where it took
#: ``Request | WebSocket``, so the raw-ASGI network gate can build one from its scope. The
#: console imports ``client_ip`` and calls it with a ``Request`` or a ``WebSocket``, which both
#: still fit, so no console call changed. The digest moved because a signature on the discovered
#: surface did. Re-derived on the tree merged with BACKLOG #2612, so the value below covers both.
#:
#: BACKLOG #1149: three more ``AdminHandlers`` take ``request`` for the same row:
#: ``admin_revoke_user_sessions``, ``set_user_roles`` and ``set_channel_scope``. The digest did not
#: move, for the same reason, and the same TypeError skew applies to those three calls.
#:
#: BACKLOG #1154: ``export_audit`` gained the keyword ``token``, the session it resolves again
#: before each page, and ``/ui/audit/export`` passes its cookie session. The digest did not move,
#: for the same reason. A call without ``token`` raises TypeError before any row is read.
#:
#: Vault BACKLOG #3198: ``AuthService`` gained ``abandon_oidc_login``, which the ``/ui/oidc``
#: callback calls for an ``error=`` or malformed sign-in callback, so a forged one cannot end a
#: sign-in in flight. It returns whether the flow was consumed. ``LoginOutcome`` and ``OidcStepUp``
#: gained ``flow_consumed``, which the route reads to keep the flow cookie when a refusal consumed
#: nothing. The route types its ``LoginOutcome`` so discovery sees that class (and ``RolesGained``,
#: one of its field types), which it did not before. The digest moved because the
#: surface grew. An older console on this engine is refused at mount; a newer console on an older
#: engine would call a method that does not exist.
#:
#: Vault BACKLOG #3260, limb 2: ``AuthService.revoke_own_session`` takes a required keyword
#: ``client``, the address on its new ``auth.session_revoke_missed`` row and on its
#: ``auth.session_revoked`` row, and ``/ui/account/sessions/{id}/revoke`` passes it. Unlike the
#: ``AdminHandlers`` fields of #3259, an ``AuthService`` method is on the discovered surface with
#: its signature, so the digest moved and a skew in either direction is refused at mount.
#:
#: Vault BACKLOG #2709: the digest now covers each console route's gate. The vault BACKLOG #2581
#: entry above records the gap: the console calls ``dr_activate`` and ``dr_release`` in process,
#: which never runs their gates, so the console route's own gate is the only one on that path. That
#: change moved the gate and not the digest, so a console wheel that kept the session-only gate
#: pinned the same digest and passed the handshake. The snapshot now records what the console
#: installs on the app: each route's top-level dependencies, gates included, with their own source
#: and the values they captured, and its mounts, middleware and ``app.state`` hooks.
#: ``console_route_gates`` in ``scripts/webconsole_seam_snapshot.py`` lists at least what that
#: misses, such as module-level data a gate reads. A change to a route's gate moves the digest, so a
#: console built before it is refused at mount. A new console route moves it too, so a console
#: change that adds or re-gates a route now needs an engine with the new seam. The released console
#: 0.4.0 was already refused before this change, by unrelated seam moves; this is the guard against
#: the next gate change that moves nothing else.
#:
#: Vault BACKLOG #3192: ``PendingApprovalInfo`` gained ``release_blocked``, typed by the new alias
#: ``ReleaseBlocked``, which the Approvals page reads to stop offering Approve on a row the gate
#: always refuses. The page imports the alias, so a newer console fails at import on an older
#: engine; an older console on this engine is refused at mount. The digest moved because the DTO
#: surface grew.
#:
#: Vault BACKLOG #2709 merged with vault BACKLOG #3192: each branch moved the digest on its own
#: (#2709 to 589456358a5fe441, #3192 to bd77ef41628d287c). The value below was re-derived with
#: ``--write`` on the merged tree, so it covers both: the route-gate section and the grown DTO.
#:
#: Vault BACKLOG #3189, #3031 and #3192, MOVED ON PURPOSE: ``UserSummary`` gained the required
#: ``channel_scope_withheld``, which the users page reads to tell a withheld scope from one that
#: denies. ``ConfigProvenance`` gained the required ``reload_refused``, the engine's own reload
#: refusal for the caller, which the config page reads to stop offering a Reload the engine will
#: refuse after the step-up. ``ReleaseBlocked`` gained ``requester_not_authorized``, which the
#: Approvals page has a note for. The channel-scope change before these moved no digest, so a
#: console built before it shared this engine's digest and passed the handshake. Such a console
#: rendered "(none)" for a withheld scope, never rendered the posture's ``loosenings_scope`` line on
#: ``/ui/status``, and skipped the name check on a channel-scoped actor's bulk selection, which
#: ``audit_channel_denied`` in ``message_scope.py`` now bounds itself. Moving the digest refuses that console at mount, which
#: closes all three. Re-derived with ``--write``.
#:
#: Vault BACKLOG #2709, review repair: the route-gate table also records the qualified name of each
#: engine function a gate reaches by a plain global name, follows names in nested code at any depth,
#: reads a ``functools.wraps`` wrapper's source from the function it wraps, and its section is
#: retitled to say it holds more than gates. The digest moved from ``589456358a5fe441``; the value
#: below was re-derived on the tree merged with main.
#:
#: Vault BACKLOG #2709's review repair merged with vault BACKLOG #3192: re-derived with ``--write``
#: on the merged tree, so the value below covers both.
#:
#: BACKLOG #3015: ``ReloadResult`` gained ``restart_required``, the settings trust anchors a
#: restart must apply. The console's reload result and approval pages read it by attribute, so it
#: forces a bump. Re-derived on batch/b260-c, the tree merged with BACKLOG #3091, #3105 and #2731,
#: none of which moved it. The value below covers all four, and vault BACKLOG #3260 above: it was
#: re-derived again on the batch 257 branch's merge of those changes.
#:
#: BACKLOG #3029: `AuthService.logout` returns a `LogoutOutcome` where it returned `None`. The
#: console's `/ui/logout` ignores the value, but the return type is part of the discovered
#: signature, so the digest moved on main with it. The value below covers it too: it was
#: re-derived on the batch 257 branch's fourth merge of main.
#:
#: Vault BACKLOG #2709 merged with BACKLOG #3015: each moved the digest on its own (#2709 to
#: ca9d9d31c1e53c1b, #3015 to fe903ffc23dbda0d on main). The value below was re-derived with
#: ``--write`` on the merged tree, so it covers both.
#:
#: Vault BACKLOG #2709, second review repair: every layer of a ``functools.wraps`` chain is read,
#: its own body and the helpers it calls, and a function outside the engine and console packages
#: is no longer recorded, since a standard-library name can differ by platform. The digest moved
#: from the merged value 6d97ea22c90b73a4.
#:
#: Vault BACKLOG #3192 merged with the #2709 branch, whose digest was 0b41a33c5d9e66b8: the value
#: below was re-derived with ``--write`` on the merged tree, so it covers every entry above.
#:
#: Vault BACKLOG #2709 merged with BACKLOG #3029: each moved the digest on its own (#2709 to
#: 0b41a33c5d9e66b8, #3029 to b86ce593ab8a43a4 on main). #3029 added no entry here; its move is
#: ``AuthService.logout`` returning ``LogoutOutcome`` where it returned ``None``. The console
#: ignores that return value, so no call breaks in either skew direction. The value below was
#: re-derived with ``--write`` on the merged tree, so it covers both.
#:
#: Vault BACKLOG #3192 / #3193 / #3236 merged with the #2709 branch again, after that branch took
#: main's #3029 (digests 0cd684e3f53d2469 and 344979df3bd2c662). The value below was re-derived
#: with ``--write`` on the merged tree, so it covers every entry above.
#:
#: Vault BACKLOG #3189 and #3031 merged with the #3192 branch, whose digest was 0cd684e3f53d2469,
#: and with main: re-derived with ``--write`` on that merged tree. The #3189 branch stood at
#: 1246ce9b2b511c9e before the last merge below.
#:
#: Vault BACKLOG #3192 review repair, on the #3192 branch: ``ReleaseBlocked`` gained
#: ``params_no_requester``, a held purge or reload whose params name no requester, which the gate
#: now refuses before its claim (vault BACKLOG #3217). The Approvals page keys a note on every
#: value, so an older console on this engine is refused at mount rather than meeting a value it
#: has no note for. Re-derived with ``--write`` from 71c27581e7c9f921 to 6d7dcabe1103f08d.
#:
#: Vault BACKLOG #3189 and #3031 (at 1246ce9b2b511c9e) merged again with the #3192 branch after
#: its review repair (at 6d7dcabe1103f08d), then with main: re-derived with ``--write`` on the
#: merged tree, so the value below covers every entry above.
#:
#: Vault BACKLOG #3192, #3193 and #3236 merged with main after vault BACKLOG #2709 landed there
#: (PR 2341, digest 344979df3bd2c662 on main). On main, PR 2341 was the only commit to touch this
#: file since the branch's previous merge of main: the route-gate table and its review repairs,
#: which the branch had already taken. Re-derived with ``--write`` on the merged tree; the digest
#: did not move. Main carries that branch at 6d7dcabe1103f08d (PR 2352).
#:
#: Vault BACKLOG #3189 and #3031 (at seam digest 0b2a8d6524e4acc6) merged with main after PR 2352
#: landed there, at seam digest 6d7dcabe1103f08d. That value, here and in the entry above, is a
#: seam digest, not a commit. The #3192 review-repair entry above is that branch's own, kept once.
#: Re-derived with ``--write`` on the merged tree; the digest did not move, so the value below
#: covers every entry above.
#:
#: Vault BACKLOG #3260 merged with vault BACKLOG #2709 and #3192: each side moved the digest on its
#: own (the batch 257 branch to 41c0a8c59f83685a, main to 6d7dcabe1103f08d). The value below was
#: re-derived with ``--write`` on the batch 257 branch's merge of main at cc768e40a, so it covers
#: both.
#:
#: The batch 257 branch (at 909ed2c80270abb3) merged again with main (at da529979e55cb966, which
#: carries at least BACKLOG #3189, #3031 and #3052). The value below was re-derived with
#: ``--write`` on that merged tree, so it covers both sides.
#:
#: BACKLOG #3082: ``Elevation.directory_unconfirmed`` was replaced by the new
#: ``directory_refusal`` field, a ``DirectoryRefusal``, so the console can tell a lost role, which a
#: new sign-in clears, from an outage, which it does not, and show each its own fix. The console
#: imports ``DirectoryRefusal`` and builds no ``Elevation`` with the old keyword. The digest moved
#: from ``344979df3bd2c662`` because the imported surface and a field changed, and again when the
#: derived ``directory_unconfirmed`` property, which nothing read, was removed. An older console on
#: this engine is refused at mount; a newer console on an older engine fails earlier, at import,
#: since ``DirectoryRefusal`` does not exist there.
#:
#: BACKLOG #3082 merged with main after the vault BACKLOG #3192 entries above. Re-derived
#: with ``--write`` on the merged tree, so the value below covers every entry above.
#:
#: BACKLOG #3082 (at 257a8fbb6caed9e3) merged with main again after BACKLOG #3052 (PR 2400)
#: moved main's seam to da529979e55cb966. Re-derived with ``--write`` on the merged tree, from
#: both values to ecbe601fd4934dcb, so the value below covers every entry above.
#:
#: Vault BACKLOG #3316 merged with main after BACKLOG #2709 landed there (digest
#: da529979e55cb966 on main). #2709 hashes the console helpers a gate calls, and #3316 changes
#: them in ``_auth.py``: it edits ``assert_same_origin`` and ``assert_not_cross_site`` and adds
#: ``_sec_fetch_site`` and ``_fetch_site_lines_disagree``. Each parent was consistent alone, so
#: the move comes from the merge.
#: Re-derived with ``--write`` on the merged tree.
#:
#: The batch 257 branch (at 51458c2cec66fd46) merged with main again (at 8b2fa06dd4c4938b, which
#: carries at least vault BACKLOG #3316). The value below was re-derived with ``--write`` on that
#: merged tree, so it covers both sides.
#:
#: BACKLOG #3082 (at ecbe601fd4934dcb) merged with main again after vault BACKLOG #3316
#: (PR 2396) moved main's seam to 8b2fa06dd4c4938b. Re-derived with ``--write`` on the merged
#: tree, from both values to 685dca559a2f6600, so the value below covers every entry above.
#:
#: 2026-10-16, vault BACKLOG #2954: ``SecurityPosture`` gained ``undeclared_route_refusals``, the
#: deny-by-default refusal count (#2604) by path template. The console renders no new field, but the
#: DTO is on the discovered surface, so the digest moved because it grew. A default of ``{}`` keeps
#: the field additive; the pinned digest still refuses a skewed pair at mount.
#:
#: Vault BACKLOG #2954 (and #2956, which builds on it) merged with main after the #3189 / #3031
#: entries above landed there (main at 440d71aaf, seam digest da529979e55cb966). #2956 moves no
#: seam field itself. Re-derived with ``--write`` on that merged tree to 40dde1530423fece, which
#: covered the entries above it at the time. It does not cover at least the #3316, #3082 and
#: batch 257 (#3260) entries above it now.
#:
#: Vault BACKLOG #2954 / #2956 merged with main again after BACKLOG #3316 landed there (main at
#: fc0d05e1b, seam digest 8b2fa06dd4c4938b; the branch at 40dde1530423fece). The #3316 entry
#: above is main's, kept once. Neither parent's value covered both, so the move comes from the merge.
#: Re-derived with ``--write`` on the merged tree to 863c08417700e49c, before #3082 landed.
#:
#: Vault BACKLOG #2954 / #2956 merged with main a third time after BACKLOG #3082 (PR 2373)
#: landed there (main at fc5095ce1, seam digest 685dca559a2f6600; the branch at
#: 863c08417700e49c). Neither parent's value covered both, so the move comes from the merge.
#: Re-derived with ``--write`` on the merged tree, so the value below covers every entry above.
#:
#: Vault BACKLOG #2954 merged with main after the entries above: #2954 had moved the digest to
#: 29c3dad6b850d71e (with #3015), then 620ca34580f8dfda on the tree merged with #2709 and #3029,
#: and main moved it to 6d7dcabe1103f08d with #3192, #3193 and #3236. The value below was
#: re-derived with ``--write`` on the merged tree, so it covers every entry above.
#:
#: That #2954 branch merged with main again at 440d71aaf (digest da529979e55cb966 on main).
#: The move is this branch's ``SecurityPosture.undeclared_route_refusals`` field alone; every
#: other line of the golden matches main's. Re-derived with ``--write`` on the merged tree.
#:
#: PR 2359 (vault BACKLOG #2954 with #3252, #3157, #3063 and #3183; the two #2954 entries just
#: above are that PR's own) merged with main after PR 2377 carried #2954 and #2956 there (main
#: at 9f279f182, seam digest 5b6fd34b36a52c84; the branch at 40dde1530423fece). Re-derived with
#: ``--write`` on the merged tree; the digest did not move and the golden matches main's, because
#: #2954's field was this branch's only seam change and main already carries it.
#:
#: The batch 257 branch (vault BACKLOG #3260 and its siblings, at 9dffd8fa7f1c4ba2) merged with
#: main again after BACKLOG #3082 (PR 2373) and #2954 (PR 2377) moved main's seam (main at
#: 501bfdcf5, seam digest 5b6fd34b36a52c84; PR 2359 moved no seam field). Neither parent's value
#: covered both, so the move comes from the merge.
#: Re-derived with ``--write`` on the merged tree, so the value below covers every entry above.
#:
#: BACKLOG #3339: ``AuthService.logout`` gained a required keyword ``client``, the caller's
#: address, which ``/ui/logout`` now passes so the ``auth.logout`` row records it. The digest moved
#: from ``5d9c162790077dfc`` because the discovered signature changed. A console on an engine from
#: the other side of this change would fail its sign-out with a ``TypeError``; the pinned digest
#: refuses that pair at mount. Re-derived with ``--write``.
#:
#: Vault BACKLOG #3293: ``AuthService`` gained ``phi_read_retry_after``, ``login_retry_after`` and
#: ``reauth_retry_after`` (the last SUPERSEDED: removed again below). ``require_ui``'s PHI-read 429
#: and the ``POST /ui/login`` 429 call them for their ``Retry-After``, where they sent literals; the
#: ceremony 429s did too until the later paragraph below. Methods the console calls, so a skew would be an AttributeError where the 429
#: belongs; they force a bump. ``require_ui``'s body changed too, which moved the route-gate lines.
#: The console's ``allow_reauth_attempt`` lost its ``getattr`` fallback and calls
#: ``AuthService.allow_reauth_attempt`` directly, so that method is on the discovered surface now.
#: Owner ruling 2026-10-20 then made ``login_retry_after`` take no argument: it answers the whole
#: sign-in window, so a skew raises TypeError at the ``POST /ui/login`` 429.
#: Re-derived with ``--write`` on this branch's tree, cut from main at 45c5ebcfa (59d55f046f916cff).
#:
#: Vault BACKLOG #3293 merged with main after BACKLOG #3339 (engine PR 2435) moved main's seam to
#: 1f2d208818510f18. Neither parent's value covered both, so the move comes from the merge.
#: Re-derived with ``--write`` on the merged tree, so the value below covers both entries above.
#:
#: Vault BACKLOG #3293, later: a Lander decision under the owner's Driver delegation (2026-10-20)
#: kept the constant ``Retry-After: 30`` on ``/ui/mfa``, ``/ui/reauth`` and
#: ``/ui/reauth/webauthn``, so ``AuthService.reauth_retry_after`` lost its only caller and was
#: removed. The digest moved again; re-derived with ``--write``.
#:
#: Vault BACKLOG #3373 (ADR 0197 Amendment A, wave 2): ``AuthService`` gained
#: ``begin_passkey_sign_in`` and ``login`` gained the ``passkey`` keyword, carrying the new
#: ``PasskeyProof``, for the combined passkey sign-in. ``POST /ui/login/passkey`` calls the first and
#: ``POST /ui/login`` passes the second. The console imports ``PasskeyProof`` at module scope, so a
#: skew fails the console's import at mount, before any request; an engine that kept the name but
#: lost a member would fail at sign-in instead. They force a bump. Re-derived with ``--write`` on
#: this branch's tree (e45be008d9bd193a).
#:
#: Vault BACKLOG #3422 (engine PR 2453) added the additive ``totp_reenrolment_recommended`` field to
#: ``MfaStatus`` and ``MfaStatusResponse`` and moved main's seam to 6d8b36eb7bb94bf0. Vault BACKLOG
#: #3373 (at e45be008d9bd193a) then merged main; neither parent's value covered both, so the move
#: comes from the merge. Re-derived with ``--write`` on the merged tree, so the value below covered
#: both entries.
#:
#: BACKLOG #3401: the four group-wide saves take a step-up bound to ``save_ends_own_sessions``
#: when they would end the caller's own sessions. ``AuthService`` gained
#: ``sessions_ended_by_ad_map_save`` and ``sessions_ended_by_custom_role_save``, which the
#: console's new ``require_ui_step_up_when_own_sessions_end`` gate asks, and the four console
#: routes moved to that gate. ``AdminHandlers.update_custom_role``, ``delete_custom_role``,
#: ``set_ad_group_map`` and ``set_ad_group_scope_map`` are now the cores past the JSON routes'
#: step-up, with the signatures the console then called, so no console call changed (BACKLOG #5505,
#: below, has since added a keyword the console passes). The JSON
#: routes themselves now take ``request``, which the seam does not carry. The digest moved from
#: ``7f01058f7699dfe8`` because the discovered surface and the route gates did. An older console
#: on this engine is refused at mount, as is a newer console on an older engine, which lacks the
#: two methods. Re-derived with ``--write``.
#:
#: BACKLOG #3393: ``AdminHandlers`` gained ``refuse_own_channel_scope``, the channel-scope write's
#: self-target refusal, which ``set_channel_scope`` also runs. ``/ui/users/{id}/channel-scope``
#: calls it before its form checks, so a malformed post aimed at the caller's own account writes
#: ``auth.self_target_refused`` rather than being answered by a form error with no row. The digest
#: moved from ``a75c587ccc09a85c`` because the discovered surface grew. An older console on this
#: engine is refused at mount; a newer console on an older engine would raise AttributeError at the
#: save, and the pinned digest refuses that pair at mount first. Re-derived with ``--write``.
#:
#: BACKLOG #3393, the factor-change offer: ``AuthService`` gained ``count_other_sessions``, which
#: the console's account page and TOTP confirm call for the offer's count.
#: ``AdminHandlers.disable_my_mfa`` is now ``_disable_my_mfa_core``, the disable past the JSON
#: route's gate, which takes ``token`` (the session the offer is counted against, the console's
#: cookie session) and ``client``, and returns ``MfaDisableResponse``, whose ``other_sessions`` the
#: console reads to decide the mark. The snapshot records none of that, because ``AdminHandlers``
#: fields are typed ``Callable[..., Awaitable[Any]]``; the new ``AuthService`` method moved the
#: digest from ``382cd35a6af61f7b``, so a skew in either direction is refused at mount, before a
#: call with the wrong keywords. Re-derived with ``--write``. Review round 2 made
#: ``count_other_sessions`` return ``int | None``, None for a count the store refused, which the
#: account page reads to keep its mark, so the digest moved again, from ``108e906e98fd66f0``.
#:
#: Re-derived with ``--write`` on the #3401 / #3393 branch's merge of main at 4b0aa7ec9 (seam
#: digest ``6d8b36eb7bb94bf0``, where BACKLOG #3422 gave ``MfaStatus`` and ``MfaStatusResponse`` a
#: ``totp_reenrolment_recommended`` field; the branch at ``35b9f58cdc447306``). Neither parent's
#: value covered both surfaces, so the move comes from the merge.
#:
#: Vault BACKLOG #3373 merged main after BACKLOG #3401 / #3393 (engine PR 2466): this branch's seam
#: was ``c52ca8f0200fbecf`` and main's ``bcdc6665f3b8a958``. Neither parent's value covered both
#: surfaces, so the move comes from the merge. Re-derived with ``--write`` on the merged tree.
#:
#: BACKLOG #3374: ``AuthService.oidc_flow_is_step_up`` became ``oidc_step_up_flow``, which returns
#: a live step-up flow's user id and continuation as the new ``OidcStepUpFlow``, or None, where it
#: returned a bool. The route types its value so discovery sees the DTO. The
#: ``/ui/oidc/callback`` route charges an IdP step-up's return to that user's ceremony budget
#: rather than the sign-in window, so a newer console on an older engine would raise
#: AttributeError on every callback, and an older console on this engine would on every one too.
#: A method the console calls, so it forces a bump; the pinned digest refuses either pair at
#: mount. Re-derived with ``--write``.
#:
#: BACKLOG #3374 merged with main: each side moved the digest on its own (this branch to
#: b6270406897ee7c6, main to 6d8b36eb7bb94bf0). The value below was re-derived with ``--write``
#: on the merged tree, so it covers both.
#:
#: BACKLOG #3374 merged again with main, after #3401 / #3393 landed there (digest
#: bcdc6665f3b8a958; this branch at 3c209cdd46721b6c). The value below was re-derived with
#: ``--write`` on the merged tree, so it covers both.
#:
#: BACKLOG #3374 merged a third time with main, after vault BACKLOG #3373 landed there (digest
#: ea0b48d0bf69ec09; this branch at d3f76a351d8328bd). The value below was re-derived with
#: ``--write`` on the merged tree, so it covers both.
#:
#: BACKLOG #3638 and #3639 (owner ruling 2026-10-26): ``ReleaseBlocked`` gained ``seal_failed``,
#: a pending request whose row failed its integrity seal, which the queue now lists flagged with
#: its params withheld, and which the reject now closes. The Approvals page keys a note on every
#: value and renders "withheld" for this one, so an older console on this engine is refused at
#: mount rather than meeting a value it has no note for. Re-derived with ``--write`` from
#: ``abc94c8c0254d1ff``.
#:
#: BACKLOG #3715 / #3749: ``AuthService.logout`` gained a REQUIRED keyword ``proven_at``, when a
#: credential proved the token live, which ``/ui/logout`` passes as ``None``; and ``LogoutOutcome``
#: gained ``lapsed``, which the console ignores. A console from before this change on this engine
#: would fail its sign-out with a ``TypeError``, and a newer console on an older one would too; the
#: pinned digest refuses either pair at mount. The digest moved from ``abc94c8c0254d1ff``.
#: Merged with main: this branch at ``9c07023b6b0f0ba2``; main at ``5c0af7774d52531e``, moved by
#: BACKLOG #1563's required ``DbInfo.disk_free_status``. Neither parent's value covered both, so the
#: value below was re-derived with ``--write`` on the merged tree.
#:
#: BACKLOG #3937 items 1, 2 and 5: ``AuthService`` gained ``take_passkey_challenge`` (returning a
#: ``StagedChallenge``), ``passkeys_count_as_way_past`` (the enrol-first notice) and ``login`` the
#: ``passkey_challenge`` keyword. ``POST /ui/login`` pops the staged challenge itself and skips its
#: own sign-in limiter charge only when the result is ``paid`` (docs/SECURITY.md has the rule). The
#: console keeps ``must_enrol_before_rotating``'s answer in the request scope for the request, and
#: ``require_ui``'s body changed, which moved the route-gate lines. An older console on this engine
#: would charge twice; a newer one on an older engine would raise AttributeError at sign-in. They
#: force a bump. Re-derived with ``--write`` on this branch's tree (from abc94c8c0254d1ff).
#:
#: BACKLOG #3937 merged with main, after BACKLOG #1563 landed there (digest 5c0af7774d52531e;
#: this branch at 27c38abe54f0ffde). The value below was re-derived with ``--write`` on the merged
#: tree, so it covers both.
#:
#: BACKLOG #3749 merged with main again, after BACKLOG #3937 landed there (digest
#: 36c5fa9d74fc1625; this branch at 7c5b0091271a1294). Neither parent's value covered both, so
#: the value below was re-derived with ``--write`` on the merged tree.
#:
#: BACKLOG #3638 and #3639 merged with main (digest 9cd9fe02e6e90c18; this branch at
#: 9dffd6dc9d2a0b5d). Neither parent's value covered both, so the value below was
#: re-derived with ``--write`` on the merged tree.
#:
#: BACKLOG #3690: ``AuthService.finish_webauthn_registration`` gained the ``factor_refused``
#: keyword, which ``POST /ui/account/webauthn/verify`` passes when it skipped its ceremony-budget
#: draw, so the finish refuses on the route's read rather than a later one. A newer console on an
#: older engine would raise TypeError at the passkey finish, and the pinned digest refuses that
#: pair, and an older console on this engine, at mount. The digest moved from
#: ``9cd9fe02e6e90c18`` (derived with ``--digest``).
#:
#: BACKLOG #3638 and #3639 merged with main again, after BACKLOG #3690 landed there (digest
#: 84ae818da5f2f1ed; this branch at 57a4b8457b930c63). Neither parent's value covered both, so
#: the value below was re-derived with ``--write`` on the merged tree.
#:
#: BACKLOG #3965: the ``/ui/oidc/callback`` route calls the new
#: ``AuthService.allow_step_up_return_audit`` before it writes a step-up return's
#: ``non_navigation_fetch`` row. A newer console on an older engine would raise AttributeError on
#: that branch, so it forces a bump. Re-derived with ``--write`` (from 9cd9fe02e6e90c18).
#:
#: BACKLOG #3965 review repair: ``allow_step_up_return_audit`` now takes the callback's ``client``
#: and the refusal's ``reason``, so the budget is kept per source with a paging backstop. The
#: console's call passes both, and an older engine would raise TypeError there, so it forces a
#: bump. Re-derived with ``--write`` on the merged tree (from 449ea6021c083aa8). Its review then spelled
#: ``reason``'s closed set out in the signature, so the digest records it; re-derived again (from
#: 17b6da621787ad8b).
#:
#: BACKLOG #3965 merged with main again, after BACKLOG #3690 landed there (digest
#: 84ae818da5f2f1ed; this branch at dd768841fe24ec45). Neither parent's value covered both, so
#: the value below was re-derived with ``--write`` on the merged tree.
#:
#: BACKLOG #3965 merged with main again, after BACKLOG #3638 and #3639 landed there (digest
#: 9ad245683e8594e1; this branch at 75c4b3550c195a62). Neither parent's value covered both, so
#: the value below was re-derived with ``--write`` on the merged tree.
#:
#: BACKLOG #2623: the connection flag moved to the store, so ``ConnectionRow.toml_managed`` is gone
#: and the console offers the toggle on every row. Re-derived with ``--write`` (from
#: b634db50214474e2). ``ConnectionRow.flagged`` also became ``bool | None``, null on a failed read.
#: The digest reads field names only, so that part did not move it: a console from before it would
#: take null for unflagged, hide every row under Flagged only and post ``flagged=true``.
#:
#: BACKLOG #3811: the console imports ``api.security.ConfigWriteNotRecorded``, the 503 the
#: connection flag handler raises for a toggle its audit row did not record, and names that fix by
#: the type rather than by any 503. A newer console on an older engine would raise ImportError at
#: mount, so it forces a bump. Re-derived with ``--write`` (from b634db50214474e2).
#:
#: Vault BACKLOG #3747: ``list_approvals`` now takes ``request``, for the caller's address on the
#: ``approval.standing_shown`` row it writes, and ``GET /ui/approvals`` passes it. Same blind spot
#: as #2346, so the digest did not move. A skew in either direction raises TypeError on that page,
#: which the handshake does not catch: an older console omits ``request``, and a newer console
#: passes it to an engine that lacks it.
#:
#: Vault BACKLOG #3765: ``ConfigProvenance`` gained ``left_out_files``, which the console's config
#: page reads by attribute, so it forces a bump. ``drift`` may now be ``None``, which an older
#: console would render as clean, and the digest records field names only, so that alone would not
#: have moved it.
#:
#: BACKLOG #2623 and #3765 merged in one batch branch (digests f3c064fe186b81d4 and
#: 0341bb4cd2670000). Neither parent's value covered both, so the value below was re-derived with
#: ``--write`` on the merged tree.
#:
#: BACKLOG #2623 and #3765 merged with main, after BACKLOG #3811 landed there (digest
#: 8774e324f0b1b7cf; this branch at 86ccf1e26578f65a). Neither parent's value covered both, so the
#: value below was re-derived with ``--write`` on the merged tree. The flag handler now raises
#: ``ConfigWriteNotRecorded`` for ``ConnectionFlagNotRecorded``, because the audit refusal that
#: #3811 typed went with the config write.
#:
#: Vault BACKLOG #3316, B291-R1 of the vault file ``OWNER-RULINGS-2026-10-17-BATCH291.md``: on a
#: GET, ``assert_same_origin`` now treats an empty or unknown ``Sec-Fetch-Site`` as absent, so the
#: ``Origin`` decides. That function is a hashed gate helper (BACKLOG #2709), so the digest moved
#: from ``1a399261c0bf7e2b``; no engine field changed. The new ``_KNOWN_FETCH_SITE`` set it reads is
#: NOT hashed: the walk follows functions only, so a change to that set's members moves no digest.
#: ``test_ui_origin_guard.py`` drives its effect, through the docstring table.
#:
#: BACKLOG #3378: the console imports ``api.message_scope.CONNECTION_DENIED_DETAIL``, a module
#: constant, and passes the keyword ``flag_direction_not_inbound`` to the ``audit_channel_denied``
#: callback. The digest covers neither a module constant (BACKLOG #1624) nor that callback's
#: signature, so it did not move, and the handshake catches neither skew. A newer console on an
#: older engine raises ImportError at mount; the console release that carries this raises its
#: ``messagefoundry`` floor instead. An older console on this engine passes the handshake and still
#: answers a scoped caller's bad flag direction with the unaudited 404.
#:
#: Vault BACKLOG #3241, added item 9: ``AuthService.complete_oidc_step_up`` gained the keyword
#: ``mint_grant``, which ``/ui/oidc/callback`` passes as False at least for a flow whose continuation
#: another re-auth took. A keyword the console passes, so it forces a bump. Re-derived with ``--write`` (from
#: 734e7007fb95eb75, to ce424894d11883ec on its own branch).
#:
#: ADR 0207 (vault BACKLOG #2609 item 2): ``AdminHandlers`` gained the required
#: ``issue_user_enrolment_code`` and ``revoke_user_enrolment_code``, ``my_mfa`` is now the core that
#: takes the console's session ``token``, and the MFA reset and status replies gained the
#: enrolment-code fields the console renders. The digest moved from ``734e7007fb95eb75`` (to
#: ``348fe2ce7f78d903`` on main).
#:
#: Merge of the two entries above (``mint_grant`` and the ADR 0207 enrolment-code surface): the
#: two digests were each derived without the other's change, so neither held for the merged surface.
#: Re-derived with ``--write`` over both, from ``ce424894d11883ec`` and ``348fe2ce7f78d903``
#: to ``bfae7aa7c6c809e6``.
#:
#: Engine PR 2815 (BACKLOG #5197): ``DrStatus`` gained ``failures``, the steps a degraded DR
#: activation left unfinished, which the console's status page renders. The digest moved from
#: ``348fe2ce7f78d903`` (to ``4b8f0c19e6301e96`` on its own branch). Merged with main's ``bfae7aa7c6c809e6`` and re-derived with ``--write`` over
#: both, to ``2a4589213e5e782c``.
#:
#: Vault BACKLOG #3192 and #3193 N3: ``ReleaseBlocked`` gained ``params_no_fingerprint``, a held
#: reload whose params carry no config digest, which the gate now refuses before its claim, and
#: ``PendingApprovalInfo`` lost ``gated``, which ``release_blocked = "not_gated"`` already said.
#: The Approvals page keys a note on every value and never read ``gated``. An older console on
#: this engine is refused at mount rather than meeting a value it has no note for. The digest
#: moved from ``734e7007fb95eb75`` (derived with ``--digest``, then written with ``--write``).
#:
#: Merge of the #3192/#3193 entry with main after engine PR 2815: each digest was derived without
#: the other's change, so neither held for the merged surface. Re-derived with ``--write`` over
#: both, from ``1cbeb65e0ed8e86d`` and ``2a4589213e5e782c`` to ``a71505053af14cae``.
#:
#: Vault BACKLOG #2955: the console imports ``api.security.record_ws_gate``, and
#: ``authorize_ui_ws`` records with it whether it admitted a handshake, because the engine's
#: ``WebSocketAcceptGate`` now refuses ``accept()`` on an in-body socket no gate admitted. An older
#: console on this engine would have its browser socket refused; a newer console on an older
#: engine would raise ImportError at mount. Both force a bump. Re-derived with ``--write`` (from
#: 734e7007fb95eb75).
#:
#: Merged with main's ``2a4589213e5e782c`` and re-derived with ``--write`` over both, to
#: ``44d2ecd02c8d2b1b``.
#:
#: Vault BACKLOG #2955, review round 5: ``authorize_ui_ws`` records nothing for a native client's
#: handshake, so it no longer clears the header gate's admission. Its body moved, and with it the
#: digest, re-derived with ``--write`` from ``44d2ecd02c8d2b1b`` to ``e233fc19966d856a``.
#:
#: Merge of the #3192/#3193 entry with main after engine PR 2852 (#2955): each digest was derived
#: without the other's change, so neither held for the merged surface. Re-derived with ``--write``
#: over both, from ``a71505053af14cae`` and ``e233fc19966d856a`` to ``ae0ea5c81cc935b7``. The
#: three #2955 entries just above are engine PR 2852's, kept once.
#:
#: Vault BACKLOG #3748 item 5: the ``AdminHandlers`` projection ``user_summary`` was renamed
#: ``user_summary_scoped``, because it now withholds the channel scope unless its caller passes the
#: REQUIRED keyword ``show_scope``. A console built before that calls it without the keyword and
#: would raise TypeError on the user pages at request time, which the handshake would not catch,
#: since an ``AdminHandlers`` field is recorded by name only (the #3259 blind spot). The rename is
#: the deliberate bump: it moves the recorded name, so such a console refuses to mount instead.
#: Re-derived with ``--write``, from ``2a4589213e5e782c`` to ``4f631135c80e1120`` on its own branch.
#:
#: Merge of the #3748 entry with main after engine PR 2851, at seam digest ``ae0ea5c81cc935b7``
#: (a digest, not a commit): each was derived without the other's change, so neither held for the
#: merged surface. Re-derived with ``--write``
#: over both, from ``4f631135c80e1120`` and ``ae0ea5c81cc935b7`` to ``f44b72b2102da33e``.
#:
#: BACKLOG #5520: ``GET /users``, which the users page renders through ``admin.list_users``, now
#: lists an account whose record fails its integrity seal as the new ``IntegrityFailedUser``, its id
#: alone. The page imports the DTO, so the surface grew. An older console on this engine would
#: render such a row by reading ``username`` and ``roles`` off it, and raise; the digest refuses it
#: at mount instead. Re-derived with ``--write``, from ``f44b72b2102da33e`` to ``4b5769ef2c675677``.
#:
#: BACKLOG #5931: ``POST /ui/account/mfa/verify`` gains a dependency ahead of its confirm gate.
#: It sends an empty code to the re-auth before the gate can spend a held grant. The route's
#: recorded gate chain grew. Re-derived with ``--write``, from ``4b5769ef2c675677`` to
#: ``6737556a16ce6d15``.
#:
#: BACKLOG #5930: the console's edit-resend form parser ``_resubmit_form`` now restores the
#: original's line endings through ``restore_eol`` and reads the body through ``_form_pairs``. Both
#: are globals of ``routes/core.py``, so the snapshot hashes their bodies with the closure's. What
#: it leaves unhashed includes at least the ``EDIT_EOL_TERMINATORS`` mapping, which is module
#: data, and the route's refusal of an unknown ``eol``, which sits in the endpoint body. No engine
#: surface changed.
#: Re-derived with ``--write``, on the branch from ``4b5769ef2c675677`` to ``8386df80553a4313``,
#: and over the merge with #5931 from ``6737556a16ce6d15`` to ``c537067c6952d93c``.
#:
#: BACKLOG #5559: ``AdminHandlers`` gained ``checked_user``, ``auth_routes._checked_user``, and the
#: console's user pages read the account through it rather than the store. What each page answers
#: for a record that fails its seal is docs/SECURITY.md's to say, in *What an admin user read
#: reports*. Two changes the digest does not see, as it records field names only:
#: ``user_summary_scoped`` takes ``role_ids`` None for a checked record, and
#: ``refuse_own_channel_scope`` lost its ``target`` parameter, which the console no longer passes.
#: So an older console on this engine would raise TypeError on every channel scope save, which
#: passed ``target``, and a newer console on an older engine would raise AttributeError on the user
#: pages, which call ``checked_user``. The digest refuses both pairs at mount. Re-derived with
#: ``--write``, from ``c537067c6952d93c`` to ``796ce45eeff0cf1e``. Then ``api.security`` gained
#: ``account_read_errors``, the failures those post-action pages fall back on, which the console
#: imports, so the surface grew again: from ``796ce45eeff0cf1e`` to ``080ed019349126b8``.
#:
#: The OIDC start legs' session read: ``AuthService`` gained ``session_shows_signed_in``, which
#: the console's "leaving this site" page and IdP hop call to decide whether they show Sign-out
#: and the session watchdog. A method the console calls, so a skew would be an AttributeError at
#: request time. Unnumbered. Re-derived with ``--write``, from ``080ed019349126b8`` to ``bc56eed44a1590fd``.
#:
#: BACKLOG #5397, #5398, #5399: the console's sign-in, MFA, step-up and enrolment-confirm forms
#: check some of their hand-parsed fields through the JSON routes' own ``LoginRequest``,
#: ``MfaVerifyRequest``, ``ReauthRequest`` and ``MfaConfirmRequest``, so those four models joined the
#: discovered surface. Which fields each form checks is stated once, on ``_form_fits`` in
#: ``messagefoundry_webconsole/routes/core.py``. The digest records the models' field names, not
#: their bounds. Re-derived with ``--write``, from ``bc56eed44a1590fd`` to ``f16ae6b198ad952b``.
#:
#: BACKLOG #5505: the four ``AdminHandlers`` cores of the group-wide saves,
#: ``update_custom_role``, ``delete_custom_role``, ``set_ad_group_map`` and
#: ``set_ad_group_scope_map``, take the keyword ``ended``, the set the step-up gate read, and the
#: console passes ``ended=gate_ended_sessions(request)`` on each call. The digest records
#: ``AdminHandlers`` field names only, the blind spot BACKLOG #1149 names above, so it does not see
#: that keyword: a newer console on an older engine would raise TypeError on each of those four
#: saves, and an older console on this engine omits ``ended``, which the save then reads itself.
#: The digest moved for another reason: the console's
#: ``require_ui_step_up_when_own_sessions_end`` gate now keeps its set for the route, and the
#: snapshot hashes that gate's body. Re-derived with ``--write`` on the branch, from
#: ``bc56eed44a1590fd`` to ``3485aab8a5abd1bc``, and over the merge with BACKLOG #5397 above, from
#: ``f16ae6b198ad952b`` to ``10638208017f77d0``.
#:
#: BACKLOG #5930: ``_resubmit_form`` now restores the line endings of a form with no ``eol``
#: field too, to the style ``missing_eol_style`` names (at the time, CR for a body that starts with
#: MSH; the batch-header note below widens it). That helper
#: is defined in ``pages/messages.py`` and imported as a ``routes/core.py`` global, so the
#: hashed closure changed. No engine surface changed. Re-derived with ``--write`` on the branch,
#: from ``f16ae6b198ad952b`` to ``3ae6bcfdebbf1401``, and over the merge with BACKLOG #5505 above,
#: from ``10638208017f77d0`` to ``92b8db415d6730cc``.
#:
#: BACKLOG #5931: the console's ``require_ui_reauth_only_action`` gate takes a ``before_spend``
#: hook, and the TOTP verify route passes it the empty-code check that used to run as its own
#: dependency ahead of the gate. The snapshot hashes that gate's body and closure, so the digest
#: moved. No engine surface changed. Re-derived with ``--write``, from ``92b8db415d6730cc`` to
#: ``fb220e2a1ada115e``.
#:
#: BACKLOG #5789: the console's ``authorize_ui_ws`` now reads every ``Origin`` copy and refuses a
#: blank or repeated one, and the snapshot hashes that gate's body. No engine surface changed.
#: Re-derived with ``--write`` on the branch, from ``92b8db415d6730cc`` to ``0c684e8deb86b688``,
#: and over the merge with BACKLOG #5931 above, from ``fb220e2a1ada115e`` to ``0cb66e183386b7c8``.
#:
#: BACKLOG #5646: the console's ``require_ui`` takes ``step_up_new_address``, and the five step-up
#: factories hand it their new-address question, so a refused request spends no budget. The
#: snapshot hashes those gates' bodies and closures, so the digest moved. No engine surface
#: changed. Re-derived with ``--write``, from ``0cb66e183386b7c8`` to ``3ada6b29fc47e480``, and
#: again when those factories took every continuation from ``_step_up_continuation``, working it
#: out only on a refusal, to ``7c3240bbbaf0605a``.
#:
#: BACKLOG #5559: the console adds ``GET /ui/users/{user_id}/delete-confirm``, the confirmation
#: the users list links to for an account whose record fails its seal, and the snapshot records
#: each ``/ui`` route. No engine surface changed. Re-derived with ``--write``, from
#: ``0cb66e183386b7c8`` to ``10cd6745cb708c1a``, and over the merge with BACKLOG #5646 above, from
#: ``7c3240bbbaf0605a`` to ``a888b8fed812bbe6``.
#:
#: Vault BACKLOG #3748 item 7: the console passes the keyword ``operation`` to the
#: ``audit_channel_denied`` callback on its refusals that name no channel. As for BACKLOG #3378
#: above, the digest does not cover that callback's signature, so it did not move and the handshake
#: does not catch the skew. A newer console on an older engine raises TypeError on such a refusal:
#: the bulk routes catch and log it and write no denial row, and the purge confirm page answers 500
#: with no row. The console release that carries this raises its ``messagefoundry`` floor instead.
#: ADR 0215's slice 5 drops the callback from the bundle, and each JSON route then writes its own
#: row.
#:
#: BACKLOG #1149: the console's reauth-only action gate sends a pending session with no factor to
#: enrolment when a session-ending action refuses it. The snapshot hashes that gate's body, so the
#: digest moved. No engine surface changed. Re-derived with ``--write``, from
#: ``a888b8fed812bbe6`` to ``c5417861cbb1bd67``.
#:
#: BACKLOG #6886: the console imports ``StoredPasskeysUnreadable``, which
#: ``AuthService.begin_webauthn_assertion`` now raises for an account whose passkeys under the
#: relying party all have stored ids that do not decode, and shows its own notice for it. Before,
#: that leg let the decode error escape, a 500. A console built against the old seam
#: would meet that exception unhandled, so the seam moves. Re-derived with ``--write``, from
#: ``c5417861cbb1bd67`` to ``7802871bd39526f1``.
#:
#: BACKLOG #5930: ``missing_eol_style``, which ``_resubmit_form`` calls for a form with no ``eol``
#: field, now names CR for a body led by a ``BHS`` or ``FHS`` batch header in its separator shape,
#: as well as for one that starts with MSH. The snapshot hashes that function's body, so the digest
#: moved. What it leaves unhashed includes at least the ``_LEADS_WITH_BATCH_HEADER`` pattern, which
#: is module data. No engine surface changed. Re-derived with ``--write``, on the branch from
#: ``c5417861cbb1bd67`` to ``46614ee1fc6617d6``, and over the merge with BACKLOG #6886 above, from
#: ``7802871bd39526f1`` to ``2fdef0ec34ace13d``.
#:
#: BACKLOG #5903: the console installs ``app.state.ui_interrupted_render``, the page the app's
#: ``OperationInterrupted`` handler renders for a ``/ui`` path. The hook is new console surface, so
#: the seam moves and the handshake refuses a console and an engine on different sides of it.
#: Re-derived with ``--write``, from
#: ``2fdef0ec34ace13d`` to ``605d329d7e840bb8``.
#:
#: BACKLOG #5559 added items 6 and 10: ``api.security`` drops ``account_read_errors`` for
#: ``is_account_read_refusal``, which states the console's refusal-versus-defect rule once and reads
#: ``AUDIT_WRITE_DEFECTS`` on the engine side, so the console no longer imports
#: ``messagefoundry.audit_write``. A newer console on an older engine, or an older console on this
#: engine, fails at its import of the missing name, before the digest is compared, so the import
#: failure is what refuses that pair. Re-derived with ``--write``, from ``605d329d7e840bb8`` to
#: ``4033184244d47e90``.
#:
#: Vault BACKLOG #3771: ``_reauth_redirect``'s default continuation is now the new
#: ``_routed_path``, the decoded path the request was routed on, encoded once. The snapshot hashes
#: the helpers a gate calls, so the digest moved. No engine surface changed. Re-derived with
#: ``--write``, from ``4033184244d47e90`` to ``be04f29ecb86c73b``.
#:
#: BACKLOG #6638: ``CoreHandlers`` gained ``refuse_connection_flag``, the engine's one flag-route
#: scope refusal, which the console's flag route now calls in place of its own copy, so the console
#: no longer imports ``api.message_scope.CONNECTION_DENIED_DETAIL`` (the blind spot the #3378 entry
#: above names). ``AlertRuleInfo`` gained ``id_withheld``. Re-derived with ``--write``, from
#: ``4033184244d47e90`` to ``649e40ac2b7f6902``.
#:
#: Merge of the #6638 entry with main after engine PR 3568 (#3771): each digest was derived without
#: the other's change, so neither held for the merged surface. Re-derived with ``--write`` over
#: both, from ``649e40ac2b7f6902`` and ``be04f29ecb86c73b`` to ``955191cd49e25c20``.
#:
#: Vault BACKLOG #3782: ``_fetch_site_lines_disagree`` became ``_header_lines_disagree``, read
#: through the new ``request_header_line``, which ``_sec_fetch_site`` now calls, by
#: ``assert_same_origin``'s ``Origin`` read, and through ``sign_in_fetch_mode``, which the
#: sign-in routes' fetch-metadata reads call; the fetch-metadata middleware refuses disagreeing lines of all
#: four ``Sec-Fetch-*`` headers, except those it passed before #3782, which it passes to a sign-in
#: leg or flags for the route to refuse after its audit row; ``assert_same_origin`` can defer its
#: disagreeing-lines refusal to after a leg's audit row. The snapshot hashes the helpers a gate
#: calls, so the digest moved. No engine surface changed. Re-derived with ``--write`` over main
#: after engine PR 3568, from ``955191cd49e25c20`` to ``652359b39ba70b42``.
#:
#: The digest below covers the surface DISCOVERED from the console's own imports and uses, which is
#: strictly larger than the five hand-maintained tuples it replaced -- those had drifted, and the
#: proof is that commit 40a4d5d9 added a REQUIRED ``UploadedFileList.scope`` field the console renders
#: unconditionally while touching no seam file at all. Regenerate with
#: ``python scripts/webconsole_seam_snapshot.py --write``; never hand-edit it to silence a gate.
ENGINE_UI_SEAM: str = "652359b39ba70b42"


@dataclass(frozen=True, slots=True)
class CoreHandlers:
    """The ``create_app``-nested JSON handlers the moved ``/ui`` routes call directly.

    Each is the exact in-process handler the JSON API registers, reached by reference so the console
    reuses the single audited PHI path. Calling it as a plain function SKIPS its own ``Depends`` gate,
    so the ``/ui`` route standing in front of it must re-assert **at least** the permissions that gate
    carries — re-asserting a *different* one is this seam's failure mode, and it is silent, because
    the skipped gate never runs to disagree. Measured instance: ``GET /ui/messages/{id}/edit`` reached
    ``get_message`` (``require_phi_read(MESSAGES_VIEW_RAW)``) while itself asserting only
    ``messages:edit``, so a custom role holding ``messages:edit`` alone would have read the raw body on
    a deployed instance; both edit verbs now assert ``messages:edit`` **and** ``messages:view_raw``
    (BACKLOG #324). Async unless noted.
    """

    list_connections: Callable[..., Awaitable[Any]]
    list_messages: Callable[..., Awaitable[Any]]
    # Takes ``reveal_summary`` (BACKLOG #2346) and ``reveal_errors`` (BACKLOG #2436); the console
    # sets both from its per-route reveal table.
    get_message: Callable[..., Awaitable[Any]]
    # The raw body's own audited fetch (BACKLOG #2345). Its JSON gate is
    # require_phi_read(MESSAGES_VIEW_RAW), so a /ui route calling it must assert messages:view_raw
    # with phi=True. The engine records the audit row's surface as "console" itself, from the
    # matched /ui route, so the console passes none.
    get_message_body: Callable[..., Awaitable[Any]]
    download_attachment: Callable[
        ..., Awaitable[Any]
    ]  # streaming-attachment download (#149, seam v4)
    list_dead_letters: Callable[..., Awaitable[Any]]
    start_connection: Callable[..., Awaitable[Any]]
    stop_connection: Callable[..., Awaitable[Any]]
    restart_connection: Callable[..., Awaitable[Any]]
    replay_message: Callable[..., Awaitable[Any]]
    # Resend a stored body to an ALTERNATE outbound (ADR 0090 §§1-8, BACKLOG #123/#1500). Its JSON
    # gate is require_step_up_action(message_resend, MESSAGES_RESEND) and NOTHING more: the handler
    # returns ids only and never a body, so the /ui route in front of it asserts that one permission
    # with the same bound proof and passes no ``phi=``. Copying the edit verbs' MESSAGES_VIEW_RAW +
    # phi=True here would charge the PHI budget for a route that emits none, and would lock out a
    # role narrowed to resend alone. Vault BACKLOG #2625 bound the proof on this handler and on
    # ``edit_resend_message``, ``resend_uploaded_message``, ``purge_connection`` and
    # ``reload_config``; each /ui route in front of one re-asserts the same action.
    resend_message: Callable[..., Awaitable[Any]]
    edit_resend_message: Callable[..., Awaitable[Any]]  # edit-and-resubmit (ADR 0090 §9, seam v2)
    # Vault BACKLOG #2625: whether a resend or edit-and-resubmit key repeats a request that
    # already ran. Read-only. The console asks it before it demands a step-up proof.
    prior_resend: Callable[..., Awaitable[Any]]
    replay_dead_letters: Callable[..., Awaitable[Any]]
    list_active_alerts: Callable[..., Awaitable[Any]]
    alerts_rules: Callable[..., Awaitable[Any]]
    list_connection_events: Callable[..., Awaitable[Any]]
    system_status: Callable[..., Awaitable[Any]]
    security_posture: Callable[..., Awaitable[Any]]
    cluster_status: Callable[..., Awaitable[Any]]
    cluster_nodes: Callable[..., Awaitable[Any]]
    # Planned failover (ADR 0056, BACKLOG #1495): the High Availability page's one control. Its JSON
    # gate is require_step_up(CLUSTER_CONTROL), so the /ui route must be require_ui_step_up.
    cluster_stepdown: Callable[..., Awaitable[Any]]
    dr_status: Callable[..., Awaitable[Any]]
    service_status: Callable[..., Awaitable[Any]]
    ack_alert: Callable[..., Awaitable[Any]]
    resolve_alert: Callable[..., Awaitable[Any]]
    suspend_alert: Callable[..., Awaitable[Any]]  # #143 windowed suspend (seam v6)
    resume_alert: Callable[..., Awaitable[Any]]  # #143 windowed resume (seam v6)
    reset_statistics: Callable[..., Awaitable[Any]]
    integrity_check: Callable[..., Awaitable[Any]]
    dr_activate: Callable[..., Awaitable[Any]]
    dr_release: Callable[..., Awaitable[Any]]
    dual_role_control: Callable[..., Awaitable[Any]]
    purge_connection: Callable[..., Awaitable[Any]]
    config_provenance: Callable[..., Awaitable[Any]]
    reload_config: Callable[..., Awaitable[Any]]
    search_messages: Callable[..., Awaitable[Any]]
    audit_channel_denied: Callable[..., Awaitable[Any]]
    # Offline uploaded logs (BACKLOG #125/#126, ADR 0134; seam v7)
    upload_file: Callable[..., Awaitable[Any]]
    list_uploaded_files: Callable[..., Awaitable[Any]]
    browse_uploaded_file: Callable[..., Awaitable[Any]]
    resend_uploaded_message: Callable[..., Awaitable[Any]]
    delete_uploaded_file: Callable[..., Awaitable[Any]]
    # Saved / layered Log-Search filter presets (BACKLOG #151, ADR 0136; seam v8)
    list_search_presets: Callable[..., Awaitable[Any]]
    create_search_preset: Callable[..., Awaitable[Any]]
    delete_search_preset: Callable[..., Awaitable[Any]]
    layered_search: Callable[..., Awaitable[Any]]
    # Console Flow & trends page (BACKLOG #76, ADR 0065 amendment; seam v9): the metrics-history ring
    # + the status-colored by-name data-flow graph, both read-only + monitoring:read.
    metrics_history: Callable[..., Awaitable[Any]]
    graph_edges: Callable[..., Awaitable[Any]]
    # The object-flag toggle (BACKLOG #131, #2623; seam v9), config:deploy. Any connection in the
    # running graph; the store holds the flag. An unknown name is refused 409, as is a toggle that
    # arrives once a shutdown's drain has begun or reaches the engine's write lock after that. One
    # still queued for that lock when its wait runs out is refused 503 instead.
    set_connection_flag: Callable[..., Awaitable[Any]]
    # BACKLOG #6638: the flag routes' one scope refusal (``_refuse_connection_flag``), which the
    # console runs on the form's raw direction before it validates the form, so a channel-scoped
    # caller's bad name or direction is the audited 403 the JSON route gives.
    refuse_connection_flag: Callable[..., Awaitable[Any]]
    # Dual-control approvals (ASVS 2.3.5, BACKLOG #1982): the console's Approvals page. The JSON
    # gates are require(APPROVALS_APPROVE) on the list and require_paced(APPROVALS_APPROVE) on
    # reject, so those /ui routes assert approvals:approve through require_ui, which paces a /ui
    # write the same way. The resolve of an interrupted release (BACKLOG #2460) and, since owner
    # ruling 2026-10-13 (#3241 R4), the approve have the JSON gate require_step_up, so their /ui
    # routes take require_ui_step_up for the same fresh re-proof.
    list_approvals: Callable[..., Awaitable[Any]]
    approve_action: Callable[..., Awaitable[Any]]
    reject_action: Callable[..., Awaitable[Any]]
    # The paged event log (BACKLOG #2438): one page and its total, as a ConnectionEventList, under
    # GET /events' gates. ``list_connection_events`` above stays the unpaged bare-list read the
    # connection detail page uses.
    connection_event_page: Callable[..., Awaitable[Any]]
    resolve_action: Callable[..., Awaitable[Any]]


@dataclass(frozen=True, slots=True)
class AdminHandlers:
    """The ``add_auth_routes``-nested JSON handlers the moved ``/ui`` admin/account/audit routes call,
    plus the two sync presentation helpers that project store/identity records into DTOs.

    Returned by :func:`~messagefoundry.api.auth_routes.add_auth_routes` (which runs before
    ``create_app``'s own handlers exist, so the bundle is the only way the console reaches them).
    """

    list_roles: Callable[..., Awaitable[Any]]
    list_users: Callable[..., Awaitable[Any]]
    # BACKLOG #5559: ``auth_routes._checked_user``, the seal-checked account read the console's
    # user pages make; its docstring says what it answers.
    checked_user: Callable[..., Awaitable[Any]]
    list_custom_roles: Callable[..., Awaitable[Any]]
    create_user: Callable[..., Awaitable[Any]]
    update_user: Callable[..., Awaitable[Any]]
    set_user_roles: Callable[..., Awaitable[Any]]
    set_channel_scope: Callable[..., Awaitable[Any]]
    # BACKLOG #3393: ``auth_routes._refuse_own_channel_scope``; its docstring says why.
    refuse_own_channel_scope: Callable[..., Awaitable[Any]]
    reset_user_password: Callable[..., Awaitable[Any]]
    reset_user_mfa: Callable[..., Awaitable[Any]]
    # ADR 0207 section 4: POST and DELETE /users/{id}/enrolment-code. The issue is the core past
    # the JSON route's gate and takes ``via``; the /ui route in front of each must be
    # require_ui_step_up_action with that route's own action and USERS_MANAGE.
    issue_user_enrolment_code: Callable[..., Awaitable[Any]]
    revoke_user_enrolment_code: Callable[..., Awaitable[Any]]
    # BACKLOG #1143 / #295 (ADR 0184 slice B): PUT and DELETE /users/{id}/federated-identity. Their
    # JSON gate is require_step_up_action(admin_federated_identity, USERS_MANAGE), so the /ui route in
    # front of each must be require_ui_step_up_action with that same action.
    bind_user_federated_identity: Callable[..., Awaitable[Any]]
    unbind_user_federated_identity: Callable[..., Awaitable[Any]]
    admin_revoke_user_sessions: Callable[..., Awaitable[Any]]
    delete_user: Callable[..., Awaitable[Any]]
    create_custom_role: Callable[..., Awaitable[Any]]
    update_custom_role: Callable[..., Awaitable[Any]]
    delete_custom_role: Callable[..., Awaitable[Any]]
    get_ad_group_map: Callable[..., Awaitable[Any]]
    get_ad_group_scope_map: Callable[..., Awaitable[Any]]
    set_ad_group_map: Callable[..., Awaitable[Any]]
    set_ad_group_scope_map: Callable[..., Awaitable[Any]]
    my_mfa: Callable[..., Awaitable[Any]]
    change_password: Callable[..., Awaitable[Any]]
    enroll_mfa: Callable[..., Awaitable[Any]]
    disable_my_mfa: Callable[..., Awaitable[Any]]
    list_audit: Callable[..., Awaitable[Any]]
    # GET /audit/export (BACKLOG #2446): the console's /ui/audit/export streams it from the cookie
    # session, so an auditor who signs in only through OIDC, and so holds no bearer, can export.
    # Its JSON gate is require(AUDIT_EXPORT), and the /ui route asserts the same permission.
    export_audit: Callable[..., Awaitable[Any]]
    my_security_events: Callable[..., Awaitable[Any]]
    # Sync DTO projections (kept engine-side so the console never imports store.UserRecord — the
    # ``user`` arg stays opaque/Any across the seam).
    user_summary_scoped: Callable[..., Any]
    current_user: Callable[..., Any]
    # BACKLOG #1143 (ADR 0184 slice B): one account's stored (issuer, sub) plus the issuer a bind
    # would use, for the federated-identity screen. Takes the store row and the AuthService.
    federated_identity_view: Callable[..., Any]


@dataclass(frozen=True, slots=True)
class UiDeps:
    """The single typed bundle ``create_app`` injects into ``mount_ui(app, deps)``.

    The auth dep factories (``require`` / ``require_step_up`` / ``require_reauth_only`` / ``get_auth``
    / ``authorize_ws`` / ``ws_token``) are NOT here — the console imports those directly from
    :mod:`messagefoundry.api.security` (leaf-safe). Their public surface is part of the seam's compat
    scope even so (a re-signature there is seam-bumping).
    """

    engine_seam: str
    get_engine: Callable[..., Any]
    get_gate: Callable[..., Any]
    cookie_secure: Callable[..., Any]
    default_scan_limit: int
    core: CoreHandlers
    admin: AdminHandlers
    #: Whether ``[auth].oidc_enabled`` is set (ADR 0142). Passed as CONFIG rather than read off
    #: ``app.state.auth``, because ``create_managed_app`` — the path ``messagefoundry serve`` uses —
    #: attaches the AuthService inside the lifespan, LONG after ``mount_ui`` has fixed the route
    #: table. A registrar that gated on ``app.state.auth`` would therefore register nothing in
    #: production while passing every test that constructs the app with ``auth=`` directly.
    oidc_enabled: bool = False
    #: ASVS 3.7.3 (seam v17). Domains that count as INSIDE the organization — the interstitial is
    #: shown for anything else. Matched on a LABEL boundary by ``messagefoundry_webconsole._external``.
    #: EMPTY is the STRICT position, not the lax one: every absolute http(s) destination is external.
    organization_domains: tuple[str, ...] = ()
    #: Whether to interpose the "you are leaving this site" page at all. On by default; off is a
    #: posture decision and the serve gate says so.
    external_link_interstitial: bool = True
    #: WARNING: The audited escape — destinations navigated to with NO notification and NO cancel, which is
    #: exactly what 3.7.3 asks for. Non-empty produces a startup warning naming every entry.
    external_link_allowlist: tuple[str, ...] = ()
    #: Host of the configured IdP authorization endpoint, for DISPLAY on the interstitial. Derived
    #: from settings, never from request input — if the destination came from the request the
    #: interstitial would itself be an open redirect, which is worse than having no interstitial.
    oidc_authorization_host: str = ""
