# ADR 0002 — Phase 2: transport security & strong authentication (off-loopback exposure)

- **Status:** **Accepted (2026-06-14) — build authorized for the v0.1 transport-TLS subset.** The
  off-loopback trigger has fired: the v0.1 Release Plan makes **native
  off-loopback TLS a hard release gate (Gate #4)**, so **WP-13a (API/WSS TLS), WP-13b (MLLP-over-TLS),
  and WP-15 (reverse-proxy / forwarded headers) are authorized for v0.1**. **WP-14 (TOTP MFA) is now
  BUILT (2026-06-17)** — native RFC 6238 TOTP for local accounts, enforced for the Administrator role
  via `[auth].require_mfa` + the step-up gate (stale: see the 2026-10-16 correction in section 3); AD/Entra MFA stays delegated. *(Supersedes the
  2026-06-14 "defer to 0.2" decision — the owner pulled MFA forward because some level of local
  accounts is a supported deployment, so the engine carries its own MFA.)* On top of WP-14, the
  **multi-layer administrative-interface defense (ASVS 8.4.2, WP-L3-13) is now BUILT (2026-06-17)**:
  WP-14 MFA is wired as a genuine second factor at the step-up boundary, plus a **new-client-IP
  contextual-risk signal** (`[auth].admin_new_ip_step_up`, default off). **CORRECTED 2026-10-16
  (vault BACKLOG #3052):** "default off" was true when this was written and is stale. The default
  has been ON since BACKLOG #288 (owner ruling 2026-09-26, recorded in the
  [ADR 0068](0068-browser-webauthn-passkeys-offloopback.md) amendment of that date), and turning it
  off is a named loosening in `docs/SECURITY-LOOSENING.md`. Since vault BACKLOG #2620 the signal
  also refuses requests, not only forces a step-up; the
  [ADR 0068](0068-browser-webauthn-passkeys-offloopback.md) amendment of 2026-10-05 says which.
  **Device-posture assessment
  for 8.4.2 is delegated to the deployment** — a managed/attested host + an mTLS client cert terminated
  at the **WP-15** reverse proxy — not built in-process (stdlib `ssl` does no device attestation).
  **Federated SSO (OAuth 2.0 / OIDC /
  SAML via Entra) and SMART on FHIR are *out of this ADR's scope*** — they get a dedicated
  federated-SSO ADR when 0.2 design begins. *(Originally Proposed 2026-06-12 as design-only under the
  "design now, build then" rule; this acceptance supersedes that deferral.)*
- **Built:** **All four work packages are BUILT.** Corrected 2026-09-09. The stale sentence below is
  kept rather than deleted, because a reader planning off it would plan to build code that already
  exists. Its WP-14 parenthetical is that sentence's only build marker, so the leading claim reads as
  scoping the exception to MFA alone while WP-13a, WP-13b and WP-15 shipped underneath it. Verified by
  symbol against the tree on 2026-09-09, because line numbers rot and symbols do not: **WP-13a** is
  `build_api_ssl_context` and `ensure_api_tls_material` ([api/tls.py](../../messagefoundry/api/tls.py)),
  imported and called on the `serve` path ([__main__.py](../../messagefoundry/__main__.py)) for every
  topology that terminates TLS in-process -- a declared `[api].tls_terminated_upstream` proxy with no
  `[api].tls_cert_file` is the deliberate exception, where `ensure_api_tls_material` returns `None` and the serve path builds no
  context at all
  ([ADR 0172](0172-the-engine-always-serves-tls-minting-a-self-signed-certificate-on-first-run.md)
  decision 3); **WP-13b** is `_mllp_ssl_context`
  ([transports/mllp.py](../../messagefoundry/transports/mllp.py)), built once per connection and wired
  on both the outbound (`MLLPDestination`) and the inbound (`MLLPSource`) side, each call site
  self-labelled WP-13b; **WP-14** is `auth/totp.py` (RFC 6238) with the enroll / verify / step-up flow
  in [auth/service.py](../../messagefoundry/auth/service.py); **WP-15** is `[api].trusted_proxies` and
  `[api].tls_terminated_upstream` ([config/settings.py](../../messagefoundry/config/settings.py)),
  reaching uvicorn as `forwarded_allow_ips` and the app as `app.state.trusted_proxies`
  ([api/app.py](../../messagefoundry/api/app.py)); `ApiSettings.exposure_protected` is the §0
  exposed-gate predicate. **Scope: the four work packages shipped. That is NOT a claim that every
  clause of this ADR is live.** Two sub-clauses it already scopes stay unbuilt on purpose -- the mTLS
  client-certificate identity resolver is inert under stock uvicorn (§4,
  [ADR 0083](0083-mtls-client-certificate-identity.md)), and in-engine OCSP/CRL revocation is delegated
  rather than implemented (*Certificate revocation*,
  [ADR 0078](0078-certificate-revocation-posture.md)).
  **STALE AS WRITTEN, kept for the record. The stale span ENDS at "forwarded-header hardening)" and
  the claim was true only of the original design-only ADR. The Phase-0/1 groundwork sentence after
  that point is NOT stale and NOT corrected here -- its four anchors (`_security_headers`,
  `_ws_origin_allowed`, the `--allow-insecure-bind` bind guard, `insecure_tls_allowed()`) each still
  resolve to a live symbol, checked 2026-09-09:** Nothing in this ADR is built yet — it designs **WP-13a** (API/WebSocket TLS), **WP-13b**
  (MLLP-over-TLS, v0.1), **WP-14** (MFA, **built 2026-06-17 — see §3**), and **WP-15** (reverse-proxy /
  forwarded-header hardening). The
  Phase-0/1 groundwork it *builds on* is already shipped and must **not** be redesigned:
  the HSTS response header that fires on `https` ([api/app.py](../../messagefoundry/api/app.py)
  `_security_headers`), the transport-agnostic WebSocket `Origin` check
  ([api/security.py](../../messagefoundry/api/security.py) `_ws_origin_allowed`), the fail-closed
  non-loopback **bind guard** (`serve --allow-insecure-bind`, [__main__.py](../../messagefoundry/__main__.py)),
  and the house insecure-TLS escape hatch `insecure_tls_allowed()` / `MEFOR_ALLOW_INSECURE_TLS`
  ([config/settings.py](../../messagefoundry/config/settings.py), used by LDAPS + SQL Server).
- **Supersedes:** the `tls_*` "future" placeholder row in [CONFIGURATION.md](../CONFIGURATION.md) `[api]`
  and the one-line stub bullets under **Phase 2** in
  ASVS-L2-REMEDIATION-PLAN.md (expanded here).
- **Related:** ASVS-L3-ASSESSMENT.md (the five
  deferred-until-off-loopback Fails: HSTS 3.4.1, WSS 4.4.1, MFA 6.3.3, transport TLS 12.3.1, off-box
  logs 16.4.3 — this ADR addresses the first four), [PHI.md](../PHI.md) §4 (data in transit) + §11
  (roadmap P1-4 / P2-1 / P2-2 / P2-3), [SECURITY.md](../SECURITY.md) "Not yet built", and
  [ADR 0001](0001-staged-pipeline-architecture.md) (the staged pipeline these listeners feed).

## Context

MessageFoundry's L2 posture holds today **because the engine binds `127.0.0.1`**. A defined set of
controls are acceptable *only* under that loopback assumption and become **mandatory the instant the
API — or any inbound MLLP listener — binds off-loopback**:

- **API + WebSocket are plaintext** (`http`/`ws`): bearer tokens and PHI would cross the network in the
  clear (ASVS 12.3.1, 4.4.1; HSTS 3.4.1 can't engage without `https`).
- **MLLP is plaintext TCP** (`asyncio.open_connection` / `start_server`, no `ssl=`): HL7 bodies on the
  wire in the clear (12.3.1; [PHI.md](../PHI.md) §4 P1-4).
- **Authentication is single-factor** (local argon2id or AD bind/Kerberos): defensible on a trusted
  host, but single-factor remote PHI access is a HIPAA NPRM gap (6.3.3; [PHI.md](../PHI.md) P2-2).
- **No reverse-proxy trust:** the audit/rate-limit source IP is the direct TCP peer
  (`request.client.host`, [api/auth_routes.py](../../messagefoundry/api/auth_routes.py) `_client`, now
  [api/security.py](../../messagefoundry/api/security.py) `client_ip`, BACKLOG #2289); behind
  a proxy that becomes the proxy's IP unless forwarded headers are trusted from the proxy *only*
  (4.1.3, 4.2.1, 15.3.4).

The fail-closed bind guard (PR #165) already **refuses** a non-loopback bind unless the operator passes
`--allow-insecure-bind`, so this exposure can't happen *by accident*. This ADR designs what replaces
that escape hatch with real protection so a deliberate off-loopback deployment is **safe**, not merely
**acknowledged**.

**Design philosophy:** reuse the patterns already in the tree (the per-connection `settings` dict for
MLLP, the `insecure_tls_allowed()` gate, the store cipher for secrets, the sliding-window rate limiter,
the session model + revocation). Add the smallest surface that closes the gap; keep the on-prem,
broker-free, single-binary deployment story intact.

## Decision (proposed)

### 0. Cross-cutting — define "exposed" and gate on it

Introduce one predicate the whole engine agrees on: a deployment is **exposed** when the API
`[api].host` is not in `{127.0.0.1, localhost, ::1}` **or** any inbound MLLP `bind_host` is non-loopback.
The startup guard ([__main__.py](../../messagefoundry/__main__.py)) is extended so that, when exposed:

- the API must have **TLS configured** (WP-13a) **or** a declared upstream terminator (WP-15) — else
  refuse (today's `--allow-insecure-bind` warn-path becomes a TLS-or-refuse gate);
- a non-loopback **MLLP** listener must have per-connection TLS (WP-13b) — else refuse;
- `--allow-insecure-bind` survives only as the `insecure_tls_allowed()`-style **dev** override (loud
  warning), never the default.

This keeps "the loopback assumption" a single, enforced invariant rather than scattered checks.

**§0 extension — Posture-B fail-closed for production PHI (BACKLOG #200, ASVS 4.2.1/4.4.1, 11.6.2).**
The original §0 gate *allows* a declared-upstream-terminator (Posture-B) bind unconditionally once
`trusted_proxies` is set. That leaves two properties the engine cannot verify for itself on a Posture-B
bind — the authentication of the cleartext **proxy→engine internal hop**, and the proxy's negotiated
**TLS/KEX floor** (the engine terminates no browser TLS there, so 11.6.2 runtime inspection is
impossible). So the gate is tightened: a **production-PHI** Posture-B bind now **refuses to start**
(`return 2`) unless the operator **affirmatively declares** both `[api].proxy_intra_service_auth`
(≠ `"none"`) and `[api].proxy_tls_min_version` — **attestations made fail-closed**, mirroring the
require_mfa PHI-prod ladder (refuse prod PHI / warn non-prod PHI / quiet synthetic) and
`MEFOR_TLS_REVOCATION_ATTESTED` (ADR 0078). `--allow-insecure-bind` **cannot** bypass it (that override
lives only in the no-TLS arm of the mutually-exclusive exposed-gate, which a Posture-B bind never
reaches). This is an **extension, never a weakening** — loopback and synthetic instances start
byte-identically. See OFF-LOOPBACK-DEPLOYMENT.md row 1b.

### 1. WP-13a — Engine API + WebSocket TLS (primary termination path)

Terminate TLS **in-process** via uvicorn, the self-contained default. Add to `ApiSettings`
([config/settings.py](../../messagefoundry/config/settings.py)):

- `tls_cert_file: str | None`, `tls_key_file: str | None` (PEM paths; not secrets),
- `tls_key_password` (**secret**, env `MEFOR_API_TLS_KEY_PASSWORD`, for an encrypted key),
- `tls_min_version: str = "1.2"` (floor; 1.2+ per NIST 800-52r2). *Amended 2026-12-04 (BACKLOG
  #8725): the default is now `"1.3"`, with `"1.2"` selectable and named as a loosening; see
  [CONFIGURATION.md](../CONFIGURATION.md).*
- optional `tls_ciphers`, `tls_client_ca_file` (server-side trust anchor that makes the API **require**
  a client cert → `CERT_REQUIRED`; the console can now present one — see *Console* below). (12.3.5)

Wire them into the single `uvicorn.run(...)` call ([__main__.py](../../messagefoundry/__main__.py)) as
`ssl_certfile` / `ssl_keyfile` / `ssl_keyfile_password` / `ssl_version` / `ssl_ciphers`, **or** build an
`ssl.SSLContext` when finer control is needed. No new dependency.

Falls out for free:
- **HSTS** — `_security_headers` already emits `Strict-Transport-Security` when `request.url.scheme ==
  "https"` ([api/app.py](../../messagefoundry/api/app.py)); it activates the moment TLS is on. (3.4.1)
- **WSS** — `/ws/stats` is served over `wss` once the listener is TLS; the `Origin` + bearer handshake
  ([api/security.py](../../messagefoundry/api/security.py) `authorize_ws`) is transport-agnostic and
  needs **no** change. (4.4.1)
- **Console** — `EngineClient` already refuses plaintext `http` to a non-loopback host unless
  `--insecure` (`console/client.py` `_assert_safe_transport`);
  point it at `https://`/`wss://` for remote engines. For **mutual TLS** (12.3.5) it can now present a
  client certificate via `--client-cert` / `--client-key` (threaded into `httpx.Client(cert=…)`), so
  when the API sets `tls_client_ca_file` (→ `CERT_REQUIRED`) the console authenticates by certificate,
  not only the bearer token. Opt-in; cert issuance/PKI is delegated to the deploying org.

### 2. WP-13b — MLLP-over-TLS

Add an `ssl.SSLContext` to the two asyncio call sites in
[transports/mllp.py](../../messagefoundry/transports/mllp.py): `asyncio.start_server(..., ssl=ctx)`
(inbound `MLLPSource`) and `asyncio.open_connection(..., ssl=ctx)` (outbound `MLLPDestination`).
Per-connection config rides the existing free-form `settings` dict (the established mechanism — no
pipeline change), declared on the `MLLP(...)` factory ([config/wiring.py](../../messagefoundry/config/wiring.py)):

- `tls: bool = False`, `tls_cert_file` / `tls_key_file` (server identity inbound; **client** identity
  for outbound mTLS), `tls_ca_file` (trust anchor), `tls_verify: bool = True`,
  `tls_check_hostname: bool = True`.

The `SSLContext` is built once in the connector `__init__` (mirroring the LDAPS pattern in
[auth/ldap.py](../../messagefoundry/auth/ldap.py)); `tls_verify=False` is refused unless
`insecure_tls_allowed()`, with a loud warning — exactly as LDAPS/SQL Server do. TLS **composes with**
the WP-11c egress allowlist (both are enforced; allowlist first). Optional **mTLS** (client cert) gives
partner mutual authentication. When exposed, a non-loopback MLLP `bind_host` requires `tls=True`.

### 3. WP-14 — Multi-factor authentication (TOTP, local users)

**TOTP (RFC 6238)** for **local** users, implemented on the stdlib (`hmac` + `hashlib` + `base64`) —
**no new dependency** (consistent with the offline, minimal-dep posture; the breach-list and crypto
work stayed stdlib-first too). AD/Kerberos users' MFA is **delegated to the IdP/AD** (Entra/AD already
enforce it for those shops); re-implementing a second factor in-engine for federated users duplicates
that and complicates the bind/SPNEGO flow — documented as N/A in-engine, with an optional future "require
an AD MFA claim" hook.

**Storage** (extends the user + session records,
[store/store.py](../../messagefoundry/store/store.py) + the SQL Server DDL in
[store/sqlserver.py](../../messagefoundry/store/sqlserver.py)):

- `users += totp_secret` (the base32 seed — a **secret**, so routed through the store cipher like
  `messages.raw`; MFA in prod therefore expects a store key, consistent with the at-rest posture),
  `totp_enabled: bool`, `totp_enrolled_at`,
- `users += totp_recovery_codes` (a JSON list of **argon2id-hashed**, single-use codes),
- `sessions += mfa_verified_at` (NULL = second factor not yet satisfied this session).

**Flow** — session-level step-up (reuses the session model + revocation; cleanest audit trail):

1. `POST /auth/login` verifies the password as today and issues a session. If the user is
   `totp_enabled`, the session's `mfa_verified_at` stays NULL and `LoginResponse` carries
   `mfa_required = true`.
2. A `require_mfa` dependency on protected routes rejects (401, `mfa_required`) while an enrolled user's
   `mfa_verified_at` is unset.
3. `POST /auth/mfa-verify` (bearer + 6-digit code, or a recovery code) sets `mfa_verified_at`. Failures
   are rate-limited (reuse the sliding-window limiter, [auth/ratelimit.py](../../messagefoundry/auth/ratelimit.py))
   and audited.
4. Enrollment: `GET /me/mfa` (status), `POST /me/mfa/enroll` (mint secret, return the `otpauth://` URI
   for a QR + the recovery codes once), `POST /me/mfa/verify-enroll` (confirm a code, flip
   `totp_enabled`), `DELETE /me/mfa` (disable; admin can reset another user's MFA via a `users:manage`
   route). New audit events `auth.mfa_enrolled` / `auth.mfa_verified` / `auth.mfa_failed` /
   `auth.mfa_disabled` / `auth.mfa_reset`.

`[auth].require_mfa` (default off; **recommended on for local admins when exposed**) lets an operator
make it mandatory. **Future (WP-14b):** WebAuthn/FIDO2 as a phishing-resistant follow-on — a documented
extension point at the same step-up boundary, not designed in detail here. *(WP-14b designed: see
[ADR 0068](0068-browser-webauthn-passkeys-offloopback.md), 2026-07-03 — this sketch's design
amendment; passkeys land at exactly this step-up boundary, local users only. Building — this note
flips to "built" with the L5 code PRs.)*

**CORRECTED 2026-10-16 (vault BACKLOG #3052):** the paragraph above, and the Status line's "enforced
for the Administrator role via `[auth].require_mfa`", are stale and left as written. The key is now
`[security].require_mfa`, on by default, covering every local account by default
(`[security].require_mfa_scope`); the `[auth]` spelling is rejected at load. `docs/SECURITY.md` is
the record. The L5 code has landed, so the "Building" note reads "built": WebAuthn passkeys (PR-A),
the off-loopback hardening (PR-B) and `GET /ui/sso` (PR-C) are in the tree, and ADR 0068's own
*Open items* list is still open. The rest of this section's flow, such as its status codes and
route names, was not re-verified by this correction; `docs/SECURITY.md` is the record for it.

### 4. WP-15 — Reverse-proxy / forwarded-header path (alternative termination)

For shops that terminate TLS at a reverse proxy / load balancer (IIS, nginx, Caddy) — common in
enterprise healthcare — the engine stays `http` on a restricted interface **behind** the proxy:

- Run uvicorn with `proxy_headers=True` + `forwarded_allow_ips=<proxy>` so `X-Forwarded-For` /
  `X-Forwarded-Proto` are trusted **only** from the proxy; the audit/rate-limit source IP
  ([api/auth_routes.py](../../messagefoundry/api/auth_routes.py) `_client`, now
  [api/security.py](../../messagefoundry/api/security.py) `client_ip`) then reads the real client IP
  from the trusted XFF (4.1.3, 15.3.4).
- New `[api].trusted_proxies: list[str]` (empty = trust nothing, today's behavior) and
  `[api].tls_terminated_upstream: bool` — the latter satisfies the §0 exposed-gate **without** in-process
  TLS, but only when `trusted_proxies` is set (so the engine knows a terminator is really in front).
- Document the proxy↔uvicorn framing agreement (4.2.1) and explicit duplicate-query-parameter handling
  (HPP, 15.3.7).

**§4 extension — Posture-B attestations + mTLS-as-Identity (BACKLOG #200).**

- **Proxy→engine hop + TLS/KEX floor attestations.** New `[api].proxy_intra_service_auth`
  (`none`|`mtls`|`network`|`shared_secret`) and `[api].proxy_tls_min_version` (+ optional
  `proxy_tls_ciphers`, validated forward-secret via `validate_proxy_tls_posture` in
  [config/tls_policy.py](../../messagefoundry/config/tls_policy.py)) gate a production-PHI Posture-B bind
  (§0 extension above). These are **operator attestations, not runtime inspection**: the engine cannot
  observe the proxy's negotiated KEX in Posture-B, so it validates only the *coherence* of the
  declaration at config load and asserts its *presence* fail-closed at start. We deliberately do **not**
  over-claim runtime 11.6.2 enforcement on this path.
- **mTLS client certificate → Identity (attested model).** With in-process mTLS (`tls_client_ca_file`,
  `CERT_REQUIRED`), a verified peer cert's subject/SAN maps to a MessageFoundry principal via the
  allow-list `[api].tls_client_cert_identities` (`"CN:…"` / `"SAN:type:value"` → username; since
  [ADR 0083](0083-mtls-client-certificate-identity.md) Amendments 1-2, nested by issuer and targeting
  the account id), resolved
  **deny-by-default** by `resolve_client_cert_identity` beside `require()` in
  [api/security.py](../../messagefoundry/api/security.py); a new additive
  `AuthService.identity_for_username` turns the mapped username into an `Identity`. **Verified limitation
  (not over-claimed):** stock uvicorn does **not** surface the peer certificate to the ASGI scope, so the
  resolver is **inert under the shipped server** (it activates only when a TLS-extension-capable
  server/shim populates `scope['transport']`). It ships as a **ready, deny-by-default, documented model**
  — *not* a live authorization path, and it does **not** alter the bearer-token path. **Owner decision
  (resolved 2026-07-10):** the mTLS-identity model is now **formalized in
  [ADR 0083](0083-mtls-client-certificate-identity.md)** (owner-ratified), which owns the resolver design, its
  verified inert-under-stock-uvicorn limitation, and the deferred activation (a scope-populating server shim +
  guarded wiring that must not bypass step-up/MFA). This §4 records only the Posture-B attestations.

### Certificate revocation (12.1.4)

TLS certificate **revocation** is delegated to the deploying organization's PKI rather than
re-implemented in-engine. Python's stdlib `ssl` exposes **no** online revocation check (no built-in
OCSP/CRL fetch), and hand-rolling an OCSP client is error-prone and adds an outbound network
side-channel that fights the on-prem, offline-by-default posture (see *Context*). So the engine
**attempts no stdlib OCSP/CRL fetch of its own**; revocation is enforced where it belongs:

- **At the WP-15 reverse proxy / terminator** (the recommended exposed path): issue certs with
  **OCSP-must-staple** and let the proxy (IIS / nginx / Caddy) staple a fresh OCSP response — the
  standard, hardware-friendly place to do live revocation. The org PKI publishes the OCSP responder /
  CRL distribution points.
- **Via the OS trust store**: CA trust (and any platform CRL / AIA the OS itself consults) is managed
  by the enterprise's certificate plumbing, not duplicated by the engine.
- **What the engine *does* add** ([config/tls_policy.py](../../messagefoundry/config/tls_policy.py)
  `harden_verify_flags`): it ORs `ssl.VERIFY_X509_STRICT` into every *verifying* TLS context it builds —
  the API listener ([api/tls.py](../../messagefoundry/api/tls.py)) and the inbound / verifying-outbound
  MLLP contexts ([transports/mllp.py](../../messagefoundry/transports/mllp.py)) — so a presented chain
  must be RFC 5280-conformant, a precondition for any revocation metadata (AIA / CRL-DP) to be
  trustworthy. This is **strict path validation, not revocation checking**, and it is deliberately
  *skipped* on the opt-in `tls_verify=false` (`CERT_NONE`) MLLP path, where nothing is being validated.

**Residual — now ENFORCED, not merely documented ([ADR 0078](0078-certificate-revocation-posture.md)).**
The in-process (uvicorn) API-TLS and direct MLLP-over-TLS termination paths still perform **no** live,
in-engine revocation — a revoked-but-unexpired cert is not rejected by the engine itself on those paths
(stdlib `ssl` has no OCSP/CRL fetch and the on-prem, offline-by-default posture forbids a hand-rolled
outbound responder side-channel). ADR 0078 turns that delegation into an **enforced start-time control**:
`serve` **refuses to start** an in-process, off-loopback `[api]` TLS bind unless revocation is *proven
in front* — a declared WP-15 TLS-terminating proxy (`tls_terminated_upstream` + `trusted_proxies`, which
does its own OCSP-must-staple / CRL revocation) **or** an explicit operator attestation
(`MEFOR_TLS_REVOCATION_ATTESTED=1`) that the terminator/PKI enforces revocation. The loopback default
and the proxy-terminated path start byte-identically (the gate never fires). Operators who terminate
in-process are steered to pair short-lived (e.g. ACME-rotated) certs with the cert-expiry alerting
flagged under *Consequences*. This is the honest 12.1.4 posture — **Pass with an enforced-delegation
control** (fail-closed by default + a documented opt-out), not a claim of in-engine OCSP. The
MLLP-over-TLS per-connection enforced gate and the Postgres/REST/SOAP client paths are scope-adjacent
residuals tracked in ADR 0078.

*(Note 2026-11-04: a declared proxy is no longer a proof form off loopback, BACKLOG #4636. `serve`
now refuses a plaintext proxy-to-engine hop on a non-loopback bind, so a proxy in front of one
re-encrypts to an operator certificate the engine serves itself, and that bind needs
`MEFOR_TLS_REVOCATION_ATTESTED=1`. At least any loopback bind, a same-machine proxy in front or
not, still starts without it, and so does an off-loopback bind with no operator certificate, which
only `[security].enforcement = warn` with the insecure-bind escape starts. ADR 0078's notes of the same date carry the change; this paragraph keeps its original
wording.)*

## Options considered

1. **API TLS: built-in (uvicorn) vs reverse-proxy-only vs both.** Built-in alone is self-contained but
   forces small/direct deployments to hand-roll nothing while leaving enterprise proxy shops with an
   untrusted source IP. Proxy-only skips app-TLS code but makes the engine un-exposable without a proxy
   and discards the existing `tls_*` intent. **CHOSEN: both, built-in as the default (WP-13a) + a
   first-class proxy path (WP-15)** — they're already *separate* work packages, so covering both is the
   honest design, and the §0 gate accepts either terminator.
2. **MFA scope: local-only vs all-users vs local-now-+-WebAuthn-later.** All-users duplicates AD/Entra
   MFA and tangles the Kerberos path. **CHOSEN: TOTP local-only now, WebAuthn sketched as WP-14b** — fits
   the federated-delegation model and the offline posture; the WebAuthn door stays open.
3. **MFA secret: stdlib TOTP vs a library (e.g. `pyotp`).** A dependency is a supply-chain + lock cost
   for ~30 lines of HMAC. **CHOSEN: stdlib** (`hmac`/`hashlib`), matching the breach-screening/crypto
   precedent.
4. **MFA challenge: session-level step-up vs a separate provisional token.** A provisional token adds a
   second token type and lifecycle. **CHOSEN: session-level `mfa_verified_at`** — it reuses the existing
   session record, inventory, and revocation, and audits cleanly.

## Consequences

**Positive**
- Closes four of the five deferred-until-off-loopback Fails (3.4.1, 4.4.1, 6.3.3, 12.3.1) and the
  proxy-trust Partials (4.1.3/4.2.1) — the engine becomes **safely exposable**, not just refusable.
- No new runtime dependency; reuses the cipher, rate limiter, session model, `settings`-dict, and
  `insecure_tls_allowed()` patterns already in the tree.
- HSTS + WSS + the console plaintext-refuse are already built, so WP-13a is mostly *wiring*, not new
  security logic.

**Negative / risks**
- **Certificate lifecycle** is now an operator burden (issue/rotate/expire for API + MLLP). Mitigation:
  document an ops runbook; consider a cert-expiry alert (an `AlertSink` reason) — flagged to resolve.
- **MFA secret at rest** depends on the store key being set; MFA in prod therefore presumes the at-rest
  cipher is configured. Stated as a precondition, not silently assumed.
- **MLLP-over-TLS is per-connection**, so a mixed estate (some partners TLS, some not) is a config
  matrix; the §0 gate only forces TLS on *non-loopback* MLLP, so loopback test rigs stay plaintext.
- **Proxy path adds trust configuration** (`forwarded_allow_ips` must name the proxy precisely, or XFF
  spoofing returns) — the empty default (`trust nothing`) keeps it fail-safe.
- Build effort is **L** for 13a/13b/14 and **S** for 15; this is a multi-PR phase, not one change.

## To resolve on acceptance

1. **Cert management expectations** — do we ship a cert-expiry `AlertSink`, and is mTLS the *default* for
   MLLP or opt-in? (lean: expiry alert yes; mTLS opt-in.)
2. **`require_mfa` default when exposed** — recommend-only, or hard-require for local admins on an
   off-loopback bind? (lean: require for `Administrator`, recommend for others.)
3. **`tls_terminated_upstream`** — exact interplay with the §0 gate and the bind guard (must it pin the
   bind to a private interface?).
4. **Recovery codes** — count + regeneration policy; whether DELETE /me/mfa requires re-auth.
5. **Build order** — proposed **WP-13a → WP-15 → WP-13b → WP-14** (TLS + proxy first; they unblock the
   most ASVS rows and the console; MFA is independent and can land last).

---

*Accepted for v0.1 (Gate #4): build the transport-TLS subset in the order **WP-13a → WP-15 → WP-13b**,
one WP per branch/PR with the standard quartet gate. **WP-14 (MFA) was subsequently pulled forward and
BUILT 2026-06-17** (native RFC 6238 TOTP for local accounts) rather than waiting for 0.2, since the
engine must carry its own MFA for local-account deployments.
Flip the relevant ASVS-L3-ASSESSMENT.md rows and update
[PHI.md](../PHI.md) §4/§11 + [CONFIGURATION.md](../CONFIGURATION.md) + [SECURITY.md](../SECURITY.md) as
each lands. Update CLAUDE.md / ARCHITECTURE.md only when code ships, not now.*
