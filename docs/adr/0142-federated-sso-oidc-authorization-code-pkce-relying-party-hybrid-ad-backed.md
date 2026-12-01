# ADR 0142 — Federated SSO: an OIDC authorization-code + PKCE relying party (hybrid, AD-backed)

- **Status:** Proposed — **code COMPLETE, awaiting lab validation**  <!-- all six layers built + green 2026-07-21; flips to Accepted only when runbook cells L6a, L9 and L18 report. Do NOT flip on the strength of a green test suite: L9 can invalidate the architecture (passwordless step-up) and L18 is the real-IdP proof of the AC-11 username binding. -->
- **Date:** 2026-07-21
- **Related:** [ADR 0002](0002-phase2-transport-security-and-strong-auth.md) (promises a dedicated
  federated-SSO ADR) · [ADR 0068](0068-browser-webauthn-passkeys-offloopback.md) (browser SSO, the
  `/ui/sso` state machine this mirrors) · [ADR 0079](0079-kerberos-idp-session-coordination.md)
  (mechanism 1 ships here) · [ADR 0024](0024-smart-backend-services-token-provider.md) (the OUTBOUND
  OAuth2 posture, inverted here) · [ADR 0118](0118-secure-by-default-security-configuration-section.md)
  (`[security]` deliberately untouched) · BACKLOG #274 (this build), #99(g) (closed, delivered here),
  #187 / ASVS 7.1.3 · CLAUDE.md §9 (PHI), §4 (dependency direction)

---

## Context

MessageFoundry authenticates operators three ways today: a local account (password + TOTP/WebAuthn),
an **on-prem AD** LDAPS bind, and **Kerberos/SPNEGO** browser SSO. All three converge on one session
mint site, `AuthService._issue_session` (`auth/service.py`).

Two forcing problems arrived together.

**1. The engine cannot tell whether MFA actually happened for a directory login.** `auth/service.py`
issues every AD session with `mfa_verified=True`, commented *"AD/Kerberos MFA is delegated to the
directory"*, and `_mfa_required_for` returns `False` for any non-local provider. BACKLOG #99(g) filed
an engine-side "require an AD MFA claim" hook to fix that. **It is not buildable against on-prem AD
DS**: the LDAPS bind requests six attributes, none MFA-bearing (`auth/ldap.py:153-160`), a simple bind
proves only password possession, and `kerberos_principal` (`:255-284`) yields a bare account name with
no PAC/authorization-data accessor on pyspnego 0.12.1's public `ContextProxy`. Any hook there would
infer MFA from group membership or account policy — **a proxy signal presented as an assertion**, which
is a worse posture than the honest delegation already documented. #99(g) is therefore closed as
not-buildable-as-filed, and the only honest carrier of an MFA signal is a **signature-verified `amr` /
`acr` claim on a federated token**.

**2. ASVS 7.1.3 (session lifetime coordinated with the IdP) is accepted-but-open.** [ADR
0079](0079-kerberos-idp-session-coordination.md) designed it and deferred the build; its 2026-07-21
amendment records that mechanism 1's preferred input — the Kerberos ticket `endtime` — is unobtainable
via pyspnego, so on the Kerberos path it degrades to a second local constant. A federated `id_token`
carries `exp`, signed. **Mechanism 1 becomes buildable the moment a federated path exists.**

CLAUDE.md §9 binds the design: *"On-premises by default: no PHI leaves the local environment without
explicit, reviewed configuration"* and *"The API binds `127.0.0.1` by default and **requires
authentication**"*. Federation must therefore be **default-off**, must not weaken the loopback posture,
and must not make a reachable IdP a precondition for operating the engine.

The deployment shape that motivates this is **hybrid-joined**: an org with on-prem AD DS *and* a cloud
or federated IdP (Entra ID, AD FS, Okta) in front of it. That shape is what makes the cheap design below
possible — and its limits are stated honestly in *Consequences*.

## Decision

**Add cloud/federated login as a THIRD authentication mechanism for an identity that already exists in
on-prem AD — not as a new identity provider.** An OIDC **authorization-code + PKCE** relying party,
browser-only, default-off, with **no new dependency**.

The load-bearing property: once the `id_token` verifies, the flow extracts a username claim and calls
the **same password-free lookup the Kerberos path already uses** —
`LdapAuthenticator.resolve_principal(username)` — then `_complete_ad_login(...)` unchanged. Concretely:

- **Roles come from LDAP, never from the token.** A claims-parsing bug therefore degrades from
  *privilege escalation* to *wrong-user login*. In every design where the token carries groups, a
  parsing bug is directly role-bearing.
- **No new `AuthProvider` enum member.** `_build_identity` coerces any provider outside `{local, ad}`
  to `LOCAL`, which would route `reauth()` to a password check against a NULL hash and permanently 403
  every step-up route. Adding no member leaves that landmine unarmed.
- **Zero store work.** No column, no migration, no three-backend parity, no group-map namespace
  decision. **[SUPERSEDED by Amendment A (2026-08-06, BACKLOG #1015): a subject-continuity guard adds two
  nullable `oidc_issuer` / `oidc_subject` columns with idempotent three-backend migrations; see Amendment A.]**
- **A principal with no on-prem AD object is refused** (`not_in_directory`). Hybrid-only, by design.
- **The username claim's UPN suffix is checked against an operator-pinned allow-list**
  (`[auth].oidc_allowed_username_domains`, defaulting to `ad_domain`) **before** the local part is used
  to resolve an account. *Added 2026-07-21 after an adversarial review of the W4-4 build found the
  omission was a live privilege-escalation path, not a theoretical one.* `preferred_username` is
  declared neither unique nor stable by OIDC Core §5.7 and is self-editable on several IdPs, so
  without this the **local part alone** decides which AD object is resolved: any principal the pinned
  IdP will issue a token for — an Entra B2B guest, a cloud-only account — could assert
  `Administrator@somewhere.else`, strip to `Administrator`, and log in as the on-prem Domain Admin
  with its full LDAP-derived roles. Every ladder rung passes legitimately, so nothing else catches it.
  **This is the load-bearing caveat to the "roles come from LDAP" argument above:** that argument
  bounds the damage of a *parsing bug* to an *accidental* wrong-user login, and it does not hold when
  the wrong user is **attacker-chosen**. The same defect also fires with no attacker at all — a guest
  `jsmith@partner.com` and an employee `jsmith` collide silently. Stripping without a configured
  suffix source is refused at config load, so the control cannot be left off by omission.

**Session lifetime (ADR 0079 mechanism 1, delivered).** `_issue_session` gains a keyword-only
`max_expires_at: float | None = None`; the expiry becomes a `min()` of the local absolute lifetime and
the verified `id_token.exp`. Local and AD callers pass nothing and stay byte-identical.

**The MFA gate (#99(g), delivered).** `oidc_require_mfa_claim` defaults **true**: a login whose verified
token carries no configured `amr`/`acr` value is refused with `sso_mfa_required`. The engine verifies
what the IdP **asserts**, cryptographically — not what it enforced. Every doc string says so.

### What it must not break

- **Default-off is byte-identical.** With `oidc_enabled=false` (the default) the acceptor construction,
  session minting, `/auth/providers` payload, and route table are unchanged. Proven by a captured
  baseline, not by inspection.
- **Degradation is isolated.** An unreachable IdP must not affect local, LDAPS, or Kerberos login.
- **The loopback default stands.** No new host/port knob; the redirect URI derives from the existing
  `[api].public_origin`, and enabling OIDC without a resolvable one is refused at load.
- **`[security]` is untouched.** Federation is plumbing and stays in `[auth]`, as AD/LDAP does. Stated
  positively so a reviewer does not "helpfully" add a posture key and four hand-maintained mirrors.

### Verification is hand-rolled — and that is the highest risk here

There is **no JWKS fetch, no OIDC discovery, and no third-party JWT verification anywhere in the repo
today**; `transports/smart.py` only *mints* our own assertions. Consuming an IdP token is a different
problem, and it is ~400–500 lines of security-critical code with no upstream CVE stream. Two structural
mitigations make it defensible rather than reckless:

1. **The closed `SignatureAlgorithm` enum has no `none` and no `HS*`** (`config/models.py`), and header
   `alg` is coerced through it. `alg:none` and RS256→HS256 confusion are foreclosed by the type system,
   not by a hand-written check someone can delete.
2. **An explicit key-material floor**, because the enum forecloses the classic mistakes but not a weak
   key: reject `kty` ∉ {RSA, EC}; RSA modulus < 2048 bits; curve not matching the header `alg`; `use`
   present and ≠ `sig`; `key_ops` present without `verify`; and **refuse a JWKS with duplicate `kid`s**
   rather than taking the first. `kid` is required — there is no try-every-key fallback.

"Structurally cannot make the classic mistakes" is **not** "correct". The verification function merges
alone, first, and gets an adversarial review pass in isolation.

### Browser-flow binding

Server-side `state` is a CSRF/mix-up defence, **not** a browser binding — whoever presents a valid
`(state, code)` pair would otherwise get a session minted in *their* browser. Three mechanisms:

- **Flow cookie** — `/ui/oidc/start` sets a short-lived `__Host-`-prefixed, `HttpOnly`,
  `SameSite=Lax` cookie carrying a flow id; the callback requires cookie-id **and** `state` to match,
  compared with `hmac.compare_digest`. Lax *is* sent on the top-level cross-site GET return, so it
  survives the IdP redirect. The session cookie's `SameSite=Strict` is untouched.
- **Same-site landing hop** — the callback returns 200 HTML with `<meta http-equiv="refresh"
  content="0;url=/ui">` rather than a 303, so the next request is initiated by our own document and the
  Strict session cookie is unambiguously sent. No JS, so it is CSP-compatible.
- **Start-leg rate limit** — the limiter runs on **both** legs, and the bounded flow cache **rejects**
  when full rather than evicting oldest. Evict-oldest would make a start-leg flood a login
  denial-of-service.

## Acceptance Criteria

- **AC-1** — WHILE `[auth].oidc_enabled` is false, THE SYSTEM SHALL behave byte-identically to the
  pre-federation build: no `/ui/oidc/*` routes, `providers.oidc == false`, and unchanged session expiry.
  → `packaging/messagefoundry-webconsole/tests/test_webui_oidc.py` <!-- console-package suite -->

- **AC-2** — WHEN a federated login completes, THE SYSTEM SHALL resolve roles from on-prem AD via
  `resolve_principal`, never from a token claim.
  → `tests/test_auth_oidc_service.py`
- **AC-3** — IF the `id_token` fails any verification rung (at least: declared token class via
  `typ`/`events`, a `crit` header, signature, `iss`, `aud`/`azp`, `exp`/`iat` skew, required `sub`,
  `nonce`, `kid` unknown/ambiguous, key below the floor), THEN THE SYSTEM SHALL refuse the login,
  mint no session, and audit a closed-set reason slug.
  → `tests/test_auth_oidc.py`

  *Amended 2026-07-28 (ASVS 9.2.2).* The class rungs were added because an access token
  (`typ: at+jwt`), a back-channel logout token (`logout+jwt`) and an RFC 8417 security event token
  are minted by the **same issuer under the same key** as the `id_token`: every signature and key
  rung passes on them, so without an explicit class assertion the only thing between an access token
  and an accepted login is nonce equality. An **absent** `typ` is still accepted — RFC 7519 §5.1
  makes the header advisory and refusing it would lock out conforming IdPs.

  *Amended 2026-11-24 (BACKLOG #6065).* The `crit` rung was added. RFC 7515 section 4.1.11 makes
  a JWS invalid when its `crit` header names an extension the recipient does not process, and the
  engine implements none, so a `crit` header in any form, well-formed or malformed, refuses the
  login with `unsupported_crit`. It runs at key selection right after the `typ` check and before
  the `kid` lookup, so such a token spends no JWKS fetch. Since the same change, a JWKS that gives
  two usable keys one `kid` is audited `ambiguous_kid` on the sign-in whose fetch returned it.

  *Note 2026-12-01 (BACKLOG #8370).* The rung list above gains one rung, the shape of `amr`, which
  now applies. A token whose `amr` is present but is not an array of strings is always refused, on
  sign-in and on step-up, whatever `oidc_require_mfa_claim` says and even when the returned `acr`
  matches. The check runs inside the claims rung, after `iss` and `aud`/`azp` and before the time,
  `nonce` and `sub` checks, so it runs before the MFA gate in AC-5. A check that runs earlier, such
  as `iss` or `aud`, can refuse the token first with its own reason; only when none does is it
  refused as `claim_amr_malformed`. Then sign-in shows the console code `oidc_claim_malformed`,
  whose message sends the visitor to an administrator, and step-up keeps its own message. The text
  above is kept as the history of the list.

  > **Forward note for cell 10.5.5 (back-channel logout receiver).** A logout token legitimately
  > carries `events` and no `nonce`, so `validate_id_token` will refuse it — correctly. Build that
  > receiver its **own** logout-token ladder (OIDC Back-Channel Logout §2.4: require `events`, forbid
  > `nonce`, require `sid`/`sub`). Do **not** relax `unexpected_events_claim` to reuse this function:
  > that silently reopens ASVS 9.2.2 and no test outside this ADR note would catch it.
- **AC-4** — IF the protected header declares `alg` outside the configured allow-list, THEN THE SYSTEM
  SHALL raise before any signature computation (`none` and `HS*` are unrepresentable in
  `SignatureAlgorithm`).
  → `tests/test_compact_jws_verify.py`
- **AC-5** — WHEN `oidc_require_mfa_claim` is true and the verified token carries no configured
  `amr`/`acr` value, THE SYSTEM SHALL refuse with `sso_mfa_required` and audit `mfa_claim_missing`.
  → `tests/test_auth_oidc.py`, `tests/test_auth_oidc_service.py`

  *Note 2026-12-01 (BACKLOG #8370).* This criterion now applies only to a token whose `amr` is
  absent or an array of strings. A malformed `amr` is checked before this gate, in the claims rung
  (AC-3's note of the same date). A token with one is always refused, with the gate on or off and
  even when the returned `acr` matches. It gets the reason `claim_amr_malformed`, and sign-in shows
  `oidc_claim_malformed` rather than `sso_mfa_required`, only when no earlier check refuses it
  first. Before this, a non-string element was dropped and the rest judged, and an
  `amr` that was not an array read as no `amr`. The text above is kept as history.
  → `tests/test_oidc_claim_shapes.py`, `tests/test_verify_federation_amr_malformed_8370.py`,
  `packaging/messagefoundry-webconsole/tests/test_ui_oidc_amr_malformed_8370.py`
- **AC-6** — WHEN a federated session is minted, THE SYSTEM SHALL cap `expires_at` at the verified
  `id_token.exp`, and SHALL leave local and AD session expiry unchanged.
  → `tests/test_auth_session_lifecycle.py` (local/AD unchanged), `tests/test_auth_oidc_service.py` (the cap itself)
  *[Amended 2026-09-26 (BACKLOG #296). The cap is now the EARLIEST of the verified `id_token.exp`, the
  optional `[auth].oidc_session_max_hours`, and `auth_time + [auth].oidc_max_age_seconds`, where
  `auth_time` is the signature-verified IdP authentication time clamped to the engine's clock (BACKLOG
  #1150, built in engine PR 1432). A deadline already behind the engine's clock refuses the sign-in
  (`expired`, `auth_time_stale`) instead of minting a dead session. The federated step-up in Amendment B
  never extends the cap. Local and AD session expiry are still unchanged.]*
- **AC-7** — IF a callback arrives without a matching flow cookie, THEN THE SYSTEM SHALL refuse and
  audit `flow_binding_missing`, even when `state` and `code` are otherwise valid. IF a callback
  carries the cookie but not the flow's own `state`, including an `error=` or malformed callback,
  THEN THE SYSTEM SHALL refuse it and consume nothing, keeping the flow and its cookie for the real
  IdP return (BACKLOG #3198).
  → `packaging/messagefoundry-webconsole/tests/test_webui_oidc.py` <!-- console-package suite -->

- **AC-8** — WHILE the IdP is unreachable, THE SYSTEM SHALL continue to serve local, LDAPS, and Kerberos
  logins, and SHALL recover without an engine restart once it returns.
  → `tests/test_auth_oidc_service.py`
- **AC-9** — IF `oidc_enabled` is true without a resolvable `[api].public_origin`, a non-https endpoint,
  an empty allow-list, or an MFA gate that can never fire, THEN THE SYSTEM SHALL refuse at load, naming
  the exact key.
  → `tests/test_settings.py`
- **AC-10** — THE SYSTEM SHALL NOT log the client secret, authorization `code`, or any token.
  → `tests/test_auth_oidc_service.py`
- **AC-11** — IF the username claim's UPN suffix is absent, empty, or not in
  `oidc_allowed_username_domains` (defaulting to `ad_domain`), THEN THE SYSTEM SHALL refuse the login
  **before consulting the directory** and audit `username_domain_not_allowed`; AND IF
  `oidc_username_strip_domain` is true with no suffix source configured, the engine SHALL refuse at
  config load.
  → `tests/test_auth_oidc_service.py`, `tests/test_settings.py`

> **Note on the AC→test map.** AC-3/AC-5/AC-10 previously pointed at `tests/test_auth_oidc_claims.py`
> and `tests/test_auth_oidc_flow.py`, and AC-4 at `tests/test_outbound_signing.py`. None of those
> carried the tests: the package suite landed as a single `tests/test_auth_oidc.py`, and W4-1's
> adversarial cases as `tests/test_compact_jws_verify.py`. Corrected in place 2026-07-21.

## Options considered

1. **OIDC as a third mechanism for an existing AD identity — CHOSEN.** Cheapest, and its failure modes
   are structurally bounded (roles from LDAP, no enum member, no store change). Judged best on
   maintainability and deliverability.
2. **A pluggable federation seam (an `IdentityProvider` protocol the local/LDAP/Kerberos paths sit
   behind).** Rejected: speculative generality for a SAML implementation that is blocked regardless
   (below), bought with a refactor of shipped auth code, on a project with one maintainer. Revisit if a
   second federated protocol ever becomes real.
3. **A full external-identity spine, OIDC + SAML 2.0.** Best security analysis of the three, and its
   token-validation rigour is grafted in above — but ~2,000 engine LOC plus a three-backend migration
   for one login button.
4. **Cloud-only (non-hybrid) federated users.** Rejected for v1: requires `AuthProvider.OIDC`, the
   `_build_identity` coercion fix, a third `reauth()` arm, store parity, and a provider-qualified group
   map. Named here so the cost is known if the constraint ever bites.

**SAML 2.0 is declined for now, on XML-signature-wrapping grounds — not CSP grounds.** The existing
`parsing/xml/signature.py` verify path discards the verifier's return value and the caller re-reads the
original tree, which is the classic XSW footgun; a correct SP also needs reference resolution,
response-vs-assertion disambiguation, replay caching, metadata/cert rollover, and XML-Enc, and would
drag `lxml` + `signxml` out of an optional message codec into the always-loaded auth path. Recording the
*wrong* reason (a `form-action` CSP argument — `form-action 'self'` constrains submissions from
documents on **our** origin and does not block an IdP-served POST binding) would invite a future
reversal on a bad premise. Demand-gate trigger: **a named deployment whose IdP will not issue an OIDC
application registration for the console.**

*Amended 2026-10-02 (vault BACKLOG #2315):* the verify path no longer discards the verifier's
return value. It refuses any document the signature does not wholly cover and returns the signed
bytes as `signed_content`. That refusal also rejects the SAML shape of a signed assertion inside an
unsigned response, so the decline stands on the other grounds listed above.

*Note 2026-11-10 (vault BACKLOG #5538, owner ruling 2026-11-10, reviewed not-a-bug):* "wholly
cover" above claims more than the code does. Inside `ds:Signature` only `ds:SignedInfo` is signed,
and `verify` admits some unsigned content there, at least `ds:KeyInfo` leaf text and some
attributes. Under an exclusive-C14N signer, a namespace declaration no element or attribute name
uses is unsigned anywhere in the document. So `verified=True` covers `signed_content` only, not
the document as received. The amendment above is left as written; the
[`verify` docstring](../../messagefoundry/parsing/xml/signature.py) states the rules and lists at
least some of the unsigned content it admits.

## Consequences

**Positive** — Closes #99(g) with a real (IdP-asserted, signature-verified) MFA signal instead of an
inferred one. Delivers ADR 0079 mechanism 1 where the datum genuinely exists. Adds **no distribution**
to a hash-locked dependency set. Roles, revocation, and the group map stay single-sourced in on-prem AD.
Default-off and degradation-isolated, so the loopback posture is unchanged.

**Negative / risks** —
- Hand-rolled `id_token` verification is the highest-risk code in the change; a bug's failure mode is
  silent, total authentication bypass. Mitigations above are structural but not proof.
- **The engine verifies an assertion, not an enforcement.** A compromised or misconfigured IdP can
  assert `amr:["mfa"]` falsely. Strictly better than today's evidence-free `mfa_verified=True`, but the
  docs must never say "MFA was proven".
- **Step-up may be impossible for passwordless accounts.** `reauth()` for an AD identity re-binds with a
  password. If an org federates *because* its users are passwordless (WHfB/FIDO2) or smartcard-required,
  that bind cannot succeed and the user is permanently 403 on every step-up route — exactly the
  deployment shape that motivates federating. **This is tested in the lab and allowed to fail** (runbook
  cell L9). If it fails, the fallback (federated users needing admin writes retain a usable AD password,
  or admins use local accounts) is documented, and option 2 above is re-argued.
  **[SUPERSEDED for an OIDC session by Amendment B (2026-09-23): step-up for a session minted by the
  federated login goes back to the IdP, not to a password re-bind. A session minted by AD password or
  Kerberos login is not covered by that amendment.]**
- **Enabling OIDC changes the ASVS 7.1.3 residual's premise.** The accepted register row reasons that
  "the shipped posture mints no federated session"; that becomes conditional the moment an operator sets
  `oidc_enabled=true`. The row's trigger language is updated in the same PR.
- **Flow state is process-local**, inheriting the WebAuthn single-API-process assumption. Behind a
  non-sticky load balancer a start-on-A/callback-on-B flow fails; it must fail legibly
  (`state_unknown`), not mysteriously.
- **This does not remove the on-prem AD dependency; it adds to it.** Every federated login still needs a
  reachable DC over LDAPS.
- The engine's own TLS trust for the IdP is a **build item**. *Corrected 2026-07-21 — the original
  wording here was factually wrong and is kept visible rather than silently rewritten, because the
  false version was the stated justification for `oidc_tls_ca_cert_file`.* It claimed
  `ssl.create_default_context()` "does not consult the Windows machine store". It does: CPython's
  `load_default_certs` iterates `('CA', 'ROOT')` on win32 (measured: **79 anchors** on a stock
  domain-joined box), so a group-policy-published AD-CS enterprise root **is** honoured. The genuine
  gaps are narrower — a self-signed IdP certificate in neither store is still untrusted, the anchors
  are a snapshot taken when the context is built (a root published later needs an engine restart), and
  there is no CryptoAPI chain building or AIA intermediate fetch. `oidc_tls_ca_cert_file` remains
  justified by the first of those; the other two are shared with every outbound hop in the engine.
- **`truststore` is deliberately not used for this hop**, despite being a base dependency and despite
  being what `apiclient` uses. Its `SSLContext` re-configures a *shared* inner context to
  `check_hostname=False` / `verify_mode=CERT_NONE` for the duration of each handshake and restores it
  when `wrap_socket` returns — but `_verify_peercerts` reads those attributes back off that shared
  context *after* the restore. The relying party shares one opener across `asyncio.to_thread` workers,
  so a concurrent federated login can observe `CERT_NONE` and skip certificate validation outright.
  On the hop that carries the identity assertion that is an authentication bypass, so the live-store
  benefit does not pay for it. (`apiclient`'s usage is not implicated by this build; it is a separate
  question against a different concurrency model.)

**Out of scope** — SAML 2.0 (above); cloud-only users; `AuthProvider.OIDC` and any store migration; a
JSON/API federated path (`/ui` only, matching the shipped `/ui/sso` vs `/auth/negotiate` asymmetry);
`.well-known` discovery (endpoints are operator-pinned, so no attacker-influenced URL exists and `kid`
never drives an SSRF); refresh tokens, `offline_access`, UserInfo, and any stored IdP token; back-channel
or RP-initiated logout and ADR 0079 mechanism 2; account linking, multi-IdP, dynamic client
registration; a periodic Kerberos preflight re-probe ([ADR 0068](0068-browser-webauthn-passkeys-offloopback.md)
open item 5 — **stays open**, and this ADR's non-sticky OIDC availability flag does **not** close it).

## To resolve on acceptance

- [ ] **Lab cell L9** — does step-up survive a passwordless / smartcard-required AD account? If not,
      record the documented fallback and re-argue option 2. **This gates flipping to Accepted.**
- [ ] **Lab cell L6a** — does the lab IdP accept a loopback redirect URI for a confidential client, and
      `code_challenge_method=S256`? If not, the engine needs an https origin and the EPA/proxy
      interaction re-enters scope.
- [ ] Settle the secret-reference key name: the house `<field>_secret` convention yields the absurd
      `oidc_client_secret_secret`; `oidc_client_secret_ref` is proposed, with no in-tree precedent for a
      field already ending in `_secret`.
- [ ] Decide whether `oidc_allowed_endpoints` earns its place given endpoints are already operator-pinned
      https — it ships only with named enforcement sites; a placebo control is worse than none.
- [x] **Availability recovery — RESOLVED (a), 2026-07-21.** The start leg attempts per-request and no
      login path gates on the flag; `oidc_available` is advisory and **non-sticky** (set by a failed
      IdP interaction, cleared by the next success). AC-8 requires recovery *without an engine
      restart*, and `kerberos_available` is boot-once and sticky-until-restart by design (ADR 0068
      §9), so mirroring it would have violated AC-8 by construction. Option (b) stays out of scope.
- [x] **Is `truststore` usable for the IdP CA — RESOLVED: no, 2026-07-21.** It *is* a base dependency
      (`pyproject.toml`), so availability was never the blocker; it is excluded for the shared-context
      verification race documented in *Consequences*. The unpinned branch uses
      `ssl.create_default_context()`, which does read the Windows machine store.
- [ ] **Lab cell L18 (new, 2026-07-21)** — attempt the username-collision attack against the real IdP:
      create/obtain a principal whose `preferred_username` local part matches a privileged on-prem
      sAMAccountName but whose UPN suffix is foreign, and confirm the login is refused with
      `username_domain_not_allowed` **before** any LDAP lookup. Also confirm a legitimate alternate
      UPN suffix in `oidc_allowed_username_domains` still succeeds. This cell exists because the
      control was added late, after a review found the omission was exploitable.
- [ ] Confirm whether `truststore` is a base dependency before relying on it for the IdP TLS-trust knob.

---

## Amendment A (2026-08-06) — subject-continuity guard: pin the federated identity to `(issuer, sub)` (BACKLOG #1015)

> **Status: ACCEPTED — owner-ratified 2026-08-06.** Supersedes the **"Zero store work"** Decision bullet and
> reclassifies the residual that bullet framed as an acceptable *wrong-user login* to a **closed P1 account
> takeover** (ASVS 10.5.2). Built as BACKLOG #1015 (branch `fix-1015-oidc-sub`). *In force* means the store
> carries two nullable columns and the federated path enforces subject continuity — **not** that the lab cells
> are discharged.

### A.1 The gap this closes
The Decision bounds a claims-parsing bug to a *wrong-user login* ("roles come from LDAP"), and the UPN-suffix
allow-list closes the *attacker-chosen* username-collision path by checking the token's **domain**. Neither
closes a **username reassignment**: an IdP that reassigns an already-allowed username to a **different**
principal (same allowed domain, a **different, non-reassignable `sub`**) resolves — by username — to the
*prior* person's local account and mints a session on it. No credential is compromised, the domain check
passes, every ladder rung is green: an account **takeover**, not a benign wrong-user login. The
non-reassignable `sub` was discarded, so nothing detected the change.

### A.2 The mechanism (Option A — the AD-backed model is preserved)
The account is **still resolved by its AD username** and roles **still come from LDAP** — every property in the
Decision is unchanged. Added: the account's federated identity is **pinned to `(issuer, sub)`**. On an OIDC
login, after `resolve_principal` succeeds, the resolved account's bound `(oidc_issuer, oidc_subject)` is read;
if it differs from the presented token's, the login is **refused** (`LoginOutcome.reason =
"federated_subject_conflict"`, audited) **before a session is minted**; a first federated login records the
binding. AD-password and Kerberos callers pass `None` and stay byte-identical.
*[The clause "a first federated login records the binding" is SUPERSEDED by the owner rulings recorded in
[ADR 0184](0184-identify-a-federated-login-by-the-idp-namespaced-subject-not-by-the-username-it-claims.md)
(2026-09-06 and 2026-09-23): only the administrative binding surface may create a binding, and an unbound
federated login is refused. ADR 0184's pair-first selection (its AC-1) also bears on the rest of A.2;
where the two differ, ADR 0184 governs.]*
*[BUILT 2026-09-25 under BACKLOG #1143 / #295 (ADR 0184 slice A). The account is now selected by the
pair before any username is read, so the username-keyed check A.2 describes is gone and
`federated_subject_conflict` is no longer emitted. A reassigned username presenting a new `sub` is refused
as `federated_subject_not_bound` instead.]*

### A.3 What this overturns, precisely
- **"Zero store work" is superseded** by the minimum a continuity guard requires: two **nullable** columns
  `oidc_issuer` / `oidc_subject` on the users table with **idempotent** migrations in all three backends
  (SQLite PRAGMA-guarded, SQL Server `COL_LENGTH`-guarded, Postgres `information_schema`-guarded) plus an
  `AuthStore` setter. No group-map namespace, no per-message store work; the *Out of scope* "any store
  migration" is narrowed to this one additive, nullable, no-backfill pair.
- **AC-1 (byte-identical when `oidc_enabled=false`) is reconciled, not broken.** The idempotent `ALTER` runs
  regardless of `oidc_enabled`, so the *schema* carries two nullable columns even with federation off; they are
  unread and unwritten on every non-federated path, so **runtime behaviour** with `oidc_enabled=false` is
  byte-identical (a no-op migration, not a behavioural change). Read AC-1 as a runtime-behaviour guarantee;
  this footnote keeps the ADR and the shipped DDL from disagreeing.

### A.4 Residual (stated, not hidden)
A **legitimately** reassigned username — a *new* person taking over an old username and presenting a *new*
`sub` — is now permanently refused (`federated_subject_conflict`) with **no rebind path**. That is the *safe*
failure direction (refuse rather than take over) and is narrow, but a real availability edge. **Recommended
follow-on:** an operator **rebind** action that clears/re-binds an account's `(oidc_issuer, oidc_subject)`
after an out-of-band identity check, so a genuine reassignment is an admin operation rather than a lockout.
*[Both halves of this residual are stale since 2026-09-25 (BACKLOG #1143): the refusal is now
`federated_subject_not_bound`, and the recommended rebind exists as `PUT /users/{user_id}/federated-identity`.]*

**SECOND RESIDUAL, added 2026-08-09 — the guard is trust-on-first-use, so A.1's attack still succeeds
against an UNBOUND account.** This section previously stated only the availability edge above, which read as
though the takeover half were fully closed. It is not, and the omission is the more consequential half.

The guard's precondition is that the resolved account *already carries* a binding. AC-12 below says so in
terms — "WHEN the account is unbound, it SHALL record the binding on that login" — so on an account that has
never federated-logged-in there is nothing to compare against, the check short-circuits, and the binding is
recorded for whoever arrives first. That is **exactly the scenario A.1 names**: an IdP reassigns an
already-allowed username to a different principal, the domain check passes, every ladder rung is green, and a
session is minted on the prior person's account. The guard then protects the *new* holder's binding against
everyone else.

Reproduced end to end against the shipped code (in-memory SQLite, RS256 `id_token`, stubbed token exchange,
fake LDAP): an account created by AD-password login (`oidc_subject` NULL) was taken over by a *different*
verified subject presenting the same reassigned `preferred_username` — same user row, session minted, the
incumbent's **LDAP-derived roles inherited** — and a third subject was then refused.

The window is not narrow, because *unbound* is the default state:

- every account that predates enabling federation — i.e. the entire existing population on day one; and
- every account created afterwards by AD-password or Kerberos login, since those callers pass `None` and
  write no binding (A.2).

What bounds it: the attacker must be a principal the pinned IdP will mint a token for, within an allow-listed
UPN suffix, and the target AD object must exist (hybrid-only). The suffix allow-list constrains the *suffix*,
never the local part, and defaults to the configured `ad_domain` — the very suffix the organisation's own IdP
mints. So the residual is conditional on IdP tenancy, not on engine configuration.

**Follow-ons (a decision, not a recommendation — both carry a rollout cost, and this ADR does not pick one):**
either *(a)* refuse an unbound account that predates federation, closing the window at the price of locking out
every existing user until an operator binds them; or *(b)* an operator **pre-binding** step, which avoids the
lockout but needs a new admin surface and a migration path. Note *(b)* is the same admin surface the
availability residual above already recommends, so one control can discharge both.

Assessed downstream as ASVS **10.5.2** (`partial` — a refusing control exists and ships on, but covers only
bound accounts) and **6.8.1** (`partial` — cross-IdP identity is still keyed on the reassignable username, with
`(issuer, sub)` able only to veto the row that claim already selected). Neither can reach `pass` while this
window is open.

### A.5 Acceptance criterion added
- **AC-12 (subject continuity)** — WHEN an OIDC login's username resolves to an account already bound to an
  `(issuer, sub)` other than the token's, THE SYSTEM SHALL refuse with an audited `federated_subject_conflict`
  and mint no session; WHEN the account is unbound, it SHALL record the binding on that login; WHEN the bound
  tuple matches, the login proceeds unchanged -> the federated-path regression tests (changed-sub / same-username
  refused; same-sub / changed-username resolves to the same account).
  *[The clause "WHEN the account is unbound, it SHALL record the binding on that login" is SUPERSEDED by ADR
  0184 AC-4 (accepted 2026-09-23): an unbound federated login is refused and creates no binding. ADR 0184
  AC-1 (pair-first selection) also bears on the first clause; where the two differ, ADR 0184 governs.]*
  *[Built 2026-09-25 (BACKLOG #1143): the first clause's `federated_subject_conflict` is no longer emitted,
  because a username no longer selects the account. Its regression tests were restated for pair-first
  selection in `tests/test_auth_oidc_service.py`.]*

---

## Amendment B (2026-09-23) — step-up for an OIDC session goes back to the IdP; back-channel logout stays out of scope (BACKLOG #296, #295)

> **Status: ACCEPTED — owner ruling of 2026-09-23, given to a Manager seat.** The same ruling accepted
> [ADR 0184](0184-identify-a-federated-login-by-the-idp-namespaced-subject-not-by-the-username-it-claims.md).
> This amendment does not change the status line at the top of this ADR.

### B.1 Step-up for an OIDC session goes back to the IdP

When a session minted by the federated login needs step-up at `/ui/reauth`, the engine sends the
browser back to the IdP. The authorization request carries `max_age=0` and `prompt=login`. The engine
does not re-bind a password for that session.

- **What this records, and what it leaves to the build.** It records the request shape and the
  owner's choice of leg. It does not specify how the engine verifies what comes back, such as the
  `auth_time` claim OIDC requires when `max_age` is sent. That is the BACKLOG #296 build's to state,
  as acceptance criteria added with the code.
- **What this supersedes.** The *Consequences* bullet "Step-up may be impossible for passwordless
  accounts", for an OIDC session only. That bullet is marked in place.
- **What decides which leg runs: the session, not the account.** A hybrid account can also log in by
  AD password or Kerberos, and those sessions keep their existing step-up. So the session must record
  how it was minted. That field is the session mechanism item ADR 0184 resolved, and this leg is its
  only consumer, so the two are built together.
- **The store change that field needs.** A column on the sessions table narrows the *Out of scope*
  entry "any store migration" a second time, as A.3 did for its two columns. How AC-1 reads beside
  that column is the build's to settle, as A.3 settled it for its two.
- **What this does to lab cell L9.** L9 asks whether step-up survives a passwordless or
  smartcard-required account. This amendment changes that question for an OIDC session. It does not
  decide whether L9 is discharged, and the lab cells still stand as written under *To resolve on
  acceptance*.

### B.2 Back-channel logout stays out of scope

*Out of scope* above already names back-channel logout. This amendment keeps it there, for two
reasons the owner gave:

1. In the owner's assessment a receiver would move nothing up, and it would add a new
   unauthenticated POST surface.
2. Every federated user is also an AD user, because a principal with no on-prem AD object is refused.
   The directory reconciler, `AuthService.reconcile_directory_sessions` (ADR 0079 mechanism 2, built
   outside this ADR), already ends those sessions when the directory disables the account. Its pass
   runs every `[auth].ad_session_recheck_seconds`, 300 seconds by default.
   *Measured 2026-09-23, beside the owner's reason and not replacing it:* revocation takes
   `ad_session_recheck_strikes` consecutive absent probes, 2 by default. So at the shipped defaults
   it takes at least two passes, not one. `ad_session_recheck_max_users` (200 by default) can spread
   a large estate over more passes, and a value of 0 for the interval turns the loop off. The
   reconciler sees a directory disable or delete. It does not see a revocation made only at the IdP.

This ruling covers back-channel logout only. The rest of that *Out of scope* list is unchanged. The
AC-3 forward note on a logout-token ladder keeps its force if this is ever reopened.

### B.3 Related, and recorded in ADR 0184 rather than here

A.4's follow-ons, and the rebind action it recommended, are settled in ADR 0184's *To resolve on
acceptance* section. Read them there.

### B.4 Acceptance criteria added with the build (BACKLOG #296, 2026-09-26)

**How AC-1 reads beside the new column, which B.1 left to the build.** AC-1 is reconciled the way A.3
reconciled it for its two columns, and it is narrower than A.3's case in one respect. The idempotent
`ALTER` adding the nullable `sessions.auth_mechanism` runs whatever `oidc_enabled` says, and every
mint writes the column, so with federation off a session row now reads `password` or `kerberos`
where it had no such column. That is a schema difference and not a behaviour difference: with
federation off no session can read `oidc`, so no step-up takes the IdP leg, no `/ui/oidc/*` or
`/ui/reauth/oidc` route is registered, and session expiry is untouched. The behaviour AC-1 protects
is unchanged.

B.1 left the verification of what comes back to the build. These are its criteria. Each is pinned in
`tests/test_oidc_step_up.py` (service) or
`packaging/messagefoundry-webconsole/tests/test_ui_oidc_step_up.py` (console routes).

- **AC-13 (the session decides the leg)** — WHEN a session was minted by the federated login
  (`sessions.auth_mechanism = oidc`, ADR 0184 AC-7), THE SYSTEM SHALL NOT verify a password to step it
  up. `AuthService.reauth` SHALL refuse it before any directory bind, charging nothing to the lockout
  or the session's re-proof budget, and audit `auth.reauth` with `reason=idp_step_up_required`.
  `GET /ui/reauth` SHALL render no password field for it, `POST /ui/reauth` SHALL send it there
  without reading the password, and `POST /me/reauth` SHALL answer 403 naming `/ui/reauth`. A session minted by Kerberos on the same account SHALL keep the password re-bind.
- **AC-14 (the request)** — WHEN an OIDC session starts the step-up at `POST /ui/reauth/oidc`, THE
  SYSTEM SHALL stage a flow bound to that session's hash and send the browser to the IdP with
  `max_age=0` and `prompt=login`, replacing any configured `oidc_prompt`.
- **AC-15 (freshness)** — IF the returned `id_token`'s `auth_time` is earlier than the moment the flow
  was staged, less `[auth].oidc_clock_skew_seconds`, THEN THE SYSTEM SHALL refuse with
  `step_up_not_fresh` and elevate nothing. The full claims ladder, the MFA-claim gate included, SHALL
  also pass. IF that `auth_time` is not later than the IdP `auth_time` the session holds, THEN THE
  SYSTEM SHALL refuse with `step_up_idp_auth_time_not_later`, with no skew, because both values are
  IdP clock (BACKLOG #2143). The session SHALL store the sign-in's verified `auth_time` as the IdP
  stated it, rotation SHALL carry it, and a step-up that passes every check SHALL replace it with
  its own in the statement that stamps `reauth_at`. An `oidc` session holding none SHALL be refused
  with `step_up_idp_auth_time_missing`, whose text SHALL NOT tell the operator to try again,
  because a retry on the same session cannot pass. The `step_up_idp_auth_time_not_later` text SHALL
  offer a retry before a new sign-in, because a later IdP answer can pass it. *Amended 2026-10-06:* this criterion's residual
  read "an IdP that ignores `max_age=0` still passes when its
  last sign-in for the user is within that skew of the request", with storing the sign-in's IdP
  `auth_time` named as the fix and not built. It would now pass only when the user signed in at the
  IdP again after the stored value, inside that skew.
- **AC-16 (identity)** — IF the verified `(iss, sub)` is not byte-for-byte the pair bound to the
  session's account, THEN THE SYSTEM SHALL refuse with `step_up_subject_mismatch` and leave the session
  as it was. This test SHALL run after the claims ladder and the session and account checks, and
  before both AC-15 freshness tests. So an answer that passes those earlier checks, and fails this
  test and a freshness test, is refused as `step_up_subject_mismatch` (BACKLOG #2143). IF the directory no
  longer returns the account by its immutable id, THEN THE SYSTEM SHALL refuse with
  `not_in_directory`, and a row with no immutable id SHALL be refused with
  `directory_object_id_missing` rather than looked up by name. IF the directory's answer does not
  carry the row's own immutable id, THEN THE SYSTEM SHALL refuse with `directory_object_id_missing`
  (no id) or `directory_identity_conflict` (another id), before its groups are read (BACKLOG
  #3174). IF a role stored on the account is
  not among the roles its current directory groups map to, THEN THE SYSTEM SHALL refuse with
  `directory_roles_demoted`, write no roles, and leave the session as it was (BACKLOG #2154). Only a
  lost role refuses on the roles. **Amended 2026-11-06 (vault BACKLOG #3081 item 4):** this criterion
  said "and channel scope is not compared". IF the account's current groups would narrow its stored
  channel scope, THEN THE SYSTEM SHALL refuse with `directory_scope_narrowed`, or with
  `directory_scope_map_unsealed` when the group-to-channel map fails its seal, and write no scope;
  `docs/SECURITY.md` states the rule.
- **AC-17 (flow kinds do not cross)** — A step-up flow SHALL NOT mint a session, and a sign-in flow
  SHALL NOT elevate one. Either completion refuses the other kind with `flow_purpose_mismatch`.
- **AC-18 (the same elevation)** — WHEN the proof holds, THE SYSTEM SHALL elevate through the password
  leg's path: stamp `reauth_at` and the client address on the old hash, rotate the session (ASVS 7.2.4)
  carrying `mfa_verified_at` and `auth_mechanism` forward, and only then mint any single-use action
  grant against the new hash.

## Amendment C (2026-10-01) — a bound account signs in through the IdP only, and a bind ends its sessions (vault BACKLOG #2609)

> Decided 2026-10-01 after an adversarial review the owner asked for and said to follow. It came from
> the architecture review the owner approved the same day. This amendment does not change the status
> line at the top of this ADR.

An administrator binds an account to put it behind the identity provider's own sign-in. Windows SSO
mints at the minimum, one factor and nothing asserted. So a bound account that Windows SSO still
admitted kept a sign-in that never met the identity provider. Two things changed.

- **Windows SSO refuses a bound account.** `_directory_login_refusal` refuses the row at both of its
  call sites, audited as `auth.login_failed` with `reason=federated_sign_in_required`. The Windows
  SSO session insert also requires an unbound row, so a bind that lands during a sign-in, or a
  sign-in inside a rebind's clear-then-set gap, leaves no session. An account with no binding is
  unchanged.
- **Every bind ends every live session of the account**, in the same transaction that writes the
  pair. A first bind used to revoke nothing. The session doing the bind is never one of the
  account's own, because both routes refuse a caller binding its own account.

**This narrows three things above. It does not leave them true as written.**

- **AC-8 is narrowed.** For a bound account the system no longer serves a Kerberos login while the
  IdP is unreachable. AC-8 still holds for local accounts and for directory accounts with no
  binding. Its test, `test_unreachable_idp_does_not_affect_local_or_ad_login`, used a bound account
  for the directory leg and now uses an unbound one.
- **The Context sentence is narrowed.** Federation "must not make a reachable IdP a precondition for
  operating the engine" no longer holds for a site whose every enabled Administrator is bound. Such a
  site keeps one local, unbound Administrator.
  [SECURITY.md](../SECURITY.md#federated-sign-in-oidc-browser-only--adr-0142) is the source of record
  for that rule and for why `provision-admin` does not replace it.
- **AC-13's last sentence is narrowed.** "A session minted by Kerberos on the same account SHALL keep
  the password re-bind" cannot occur on a bound account, which holds no Kerberos session. It still
  describes an account with no binding. Amendment B's "A hybrid account can also log in by AD
  password or Kerberos" is narrowed the same way.

**Two limits, stated and not closed here.** On the SQL Server store, a session whose token is
rotated in the instant the bind's sweep runs can be missed, and it then lasts until it expires;
an unbind and an administrator's revoke of a user's sessions run the same sweep. And on the SQL
Server and Postgres stores a bind locks the account's row and then its sessions, while deleting
a user locks them in the other order, so the two can deadlock against one account. The worst
outcome is one administrator request failing and being retried: no bound account keeps its
sessions and no user is left half deleted.
[SECURITY.md](../SECURITY.md#federated-sign-in-oidc-browser-only--adr-0142) is the source of
record for both.

**CORRECTED 2026-10-30 (BACKLOG #2738).** The paragraph above is kept as written and no longer
describes the code. Its claim that a missed session lasts until it expires no longer holds in
general: the session epoch (BACKLOG #2592) refuses it on its next presentation, with at least one
exception. The deadlock with
a user delete has since been closed on both server stores (BACKLOG #2733, #2738). Its "being
retried" did not say who retries a failed request. It also did not say that both limits were read
from the code and not run. SECURITY.md, linked above, is the source of record for what remains,
including what a failed request costs.

**CORRECTED 2026-11-05 (BACKLOG #4974).** The first limit is closed: a session rotated while the
bind's sweep runs is swept too, on SQL Server because a rotation now takes the account's row
before its session row. SECURITY.md, *Limits of the session sweep*, says how.

**Not decided here.** An account with no binding still enrols its first engine factor on proof of the
directory credential alone. Closing that needs its own decision.
[ADR 0207](0207-a-single-use-enrolment-code-for-a-directory-account-s-first-engine-factor.md) takes
up that decision.

---

## Amendment D (2026-10-02) — the token request may authenticate with `private_key_jwt` (BACKLOG #296)

> Built on the owner's go for BACKLOG #296's last open limb. This amendment does not change the
> status line at the top of this ADR.

Until this amendment the relying party authenticated to the token endpoint one way:
`client_secret_post`, with the secret in the request body. A second, opt-in method is added.

- **`[auth].oidc_token_endpoint_auth_method`** is `client_secret_post` (the default, unchanged on
  the wire) or `private_key_jwt` (OIDC Core section 9, RFC 7523 section 2.2).
- **Under `private_key_jwt` the request carries `client_assertion_type` and a `client_assertion`,
  and no `client_secret`.** The assertion is minted per request: `iss` = `sub` = the client id,
  `aud` = the pinned token endpoint (or the pinned issuer, by `oidc_client_assertion_audience`),
  `iat`, a short `exp` (`CLIENT_ASSERTION_TTL_SECONDS`), and a fresh 256-bit `jti`. The claims and
  the signature come from `transports/signing.py`, shared with the SMART client, so no second JWT
  signer or claim builder exists. Its algorithm set is asymmetric only; `none` and HMAC cannot be
  configured. An optional `oidc_client_certificate` adds its `x5t#S256` thumbprint to the header,
  for an IdP that registers a certificate (Entra ID), and must hold the key's public half.
- **One credential, the one that is sent.** Under `private_key_jwt` a configured client secret is
  refused at load; under `client_secret_post` any assertion setting is. The key is resolved and
  loaded when the auth service is built, so a missing, unreadable, weak or wrong-curve key refuses
  startup, as an unresolvable secret already did.
- **AC-10 is widened:** the system SHALL NOT log the signing key, its passphrase, or a client
  assertion, as it already does not log the client secret.
- **No discovery is added.** The endpoints stay operator-pinned, so the engine does not read the
  IdP's `token_endpoint_auth_methods_supported`. Registering the client for `private_key_jwt`, and
  withdrawing the secret at the IdP, are the operator's.

**Not decided here.** Refusing `client_secret_post` outright, the enforce-refuse arm BACKLOG #296's
gate once named, stays an owner decision. The default is unchanged.

---

## Amendment E (2026-10-06) — only a transport failure marks the IdP unavailable (BACKLOG #1948)

> Decided 2026-10-06 by the batch 195 Manager, under the owner's standing driver rule. This
> amendment does not change the status line at the top of this ADR.

`oidc_available` drives the federated link on `/ui/login` and `/auth/providers`. The resolution
note above makes it advisory and non-sticky: a failed IdP interaction sets it, and the next
success clears it. It did not say which failures count, and a signed-out caller chooses the
authorization `code`. PR 1643 stopped a 4xx from the token endpoint setting the flag. A faulty
IdP may answer a bad `code` with a 5xx, though, so a caller could still hide the link from every
visitor, again and again.

- **Only a transport failure sets the flag.** That is a failure where no answer arrived:
  connection refused or reset, DNS, a timeout, a TLS handshake, or a reply cut short. In code it
  is `TokenEndpointUnreachableError`, an `http.client` exception such as `BadStatusLine`, or an
  `OSError` that is not an `HTTPError` (`_is_idp_transport_failure` in `auth/service.py`).
  **[NARROWED by Amendment G (2026-10-17): only the `http.client` exceptions it names.]** A reply
  that `bounded_read` refused for its header block, such as a bare CR, arrived, so it is an answer.
- **Any received status means the IdP answered**, a 5xx and a 3xx included, and so does a reply
  the engine cannot read as a token response. `exchange_code` raises `TokenRefusedError` with the
  status. The sign-in fails, audited `auth.login_failed` with `reason=token_refused` and the
  status; a step-up's `auth.reauth` row carries the same. The flag is left as it was, neither set
  nor cleared.
- **Any other non-transport failure the outage arm sees does not set the flag either.** At least a
  status from the JWKS fetch, and the engine's own token request refused over the length bound
  before it was sent. It is audited `auth.login_error` with the exception type, any status, and
  `marked_unavailable=false`, and the outcome reason is `idp_answer_unusable`.

**AC-8 is narrowed.** An outage that is a transport failure still sets the flag, and the next
success still clears it with no restart. An outage behind a reverse proxy, load balancer or web
application firewall usually arrives as a 502, 503 or 504 from that front end. That is a received
status, so it no longer hides the link, though local, LDAPS and Kerberos sign-in still work as
AC-8 requires.

**The costs, stated.** An IdP that is up but answers every request with a 5xx no longer hides the
link. Visitors keep seeing a federated sign-in that fails each time. The operator sees it on the
audit rows, each with its status. The same holds for a JWKS endpoint answering with an error
status, though no caller input reaches that request. That is the trade the decision makes: a link
that shows while the IdP is failing, rather than a link any caller can hide.

**At least these residuals remain.**

- A transport failure can itself be provoked at some sites. A web application firewall or load
  balancer in front of the token endpoint may reset a connection whose request body looks
  hostile, and the caller chooses the `code` in that body. At such a site a caller can still hide
  the link. The engine cannot tell that reset from an outage.
- A JWKS reply that `bounded_read` refuses for its body framing or size, or cuts short, still
  marks the IdP. `jwks_fetcher` in `auth/oidc_http.py` retypes it as a plain `http.client`
  exception, which reads as transport. No caller input reaches the JWKS request.
  **[NARROWED by Amendment G (2026-10-17): only a reply cut short still marks the IdP.]**
- Any other `http.client` exception also reads as transport, `BadStatusLine` among them, even
  where a reply did arrive, such as a header line over the length limit. So does a refusal the
  engine makes before it sends, such as a proxy URL carrying credentials.
  **[NARROWED by Amendment G (2026-10-17): only `BadStatusLine` and `IncompleteRead` still read as
  transport. The pre-send refusal is unchanged.]**

---

## Amendment F (2026-10-11) — a TOTP or recovery code opens no step-up window on an OIDC session (BACKLOG #2142)

> **Status: a seat decision under owner delegation 2026-10-08, not an owner ruling.** The vault's
> owner-rulings runbook for that date records it under *#2142 (batch 240)* as delegated and
> reviewed. It extends R3 of the vault's 2026-09-23 ASVS owner rulings, which accepted Amendment B,
> to a case R3 does not name. The extension is the seat's, not the owner's. This amendment does not
> change the status line at the top of this ADR.

Amendment B sent an OIDC session's step-up back to the IdP, and AC-13 refused a password for it. It
was silent on the TOTP gate. `AuthService.verify_mfa` still stamped `reauth_at` for every session,
so an OIDC session whose holder had enrolled an engine TOTP could open its step-up window with a code
alone, with no IdP round trip. On a first deployment with federation on, that would have bypassed
the leg Amendment B chose.

- **A good code still completes a pending second factor.** It marks the session MFA-verified, clears
  the second-step counter and re-keys the session (ASVS 7.2.4), as before.
- **It no longer opens the window or moves the address anchor.** For a session whose
  `auth_mechanism` is `oidc`, `verify_mfa` skips `mark_session_reauthed` and the new-address dedupe
  restart that pairs with it. Both run in one store statement, so the address re-anchor goes with
  the window. That session re-anchors only at the IdP: `complete_oidc_step_up` already stamps
  `reauth_at` and the callback's address in one statement and restarts the dedupe (AC-18). No new
  store method was added.
- **The known-address record still learns the address.** A factor was proved from it, so
  `verify_mfa` still records it, as the IdP leg records its own. This is the sign-in signal's
  baseline (vault BACKLOG #2145), not the session's anchor.
- **Every other session is unchanged.** A local or Kerberos session's code still opens the window
  and re-anchors the session.

**AC-19 (a code is not an OIDC step-up)** — WHEN `verify_mfa` accepts a TOTP or recovery code for a
session minted by the federated login, THE SYSTEM SHALL mark a pending second factor met and rotate
the session, and SHALL NOT stamp `reauth_at` or move the session's client address. IF that session
has already met its factor, THEN THE SYSTEM SHALL refuse the code with `idp_step_up_required` before
reading it, spending no code and charging nothing. A session minted
by password SHALL still have its window opened and its address re-anchored by the same code. Pinned in
`tests/test_oidc_step_up.py`.

**The cost, stated.** An OIDC session that owes an engine factor proves it at the MFA gate and then
still needs the IdP step-up before its first window-gated action. An action-bound route already
needed that step-up for its grant, so this adds a round trip only on the routes that ride the
session window. The code also no longer re-anchors the session, so an OIDC operator who proves the
factor from a new address still trips the new-client-IP signal (`admin_new_ip_step_up`) there,
and clears it only by the IdP step-up from that address.

**A code on an OIDC session that has already met its factor is refused unread.** It would complete
nothing and open nothing, so verifying it would only spend a TOTP step or a single-use recovery
code. `verify_mfa` refuses it before the code is read, as `reauth` refuses a password, and returns
`idp_step_up_required`. It audits `auth.mfa_failed` with `reason=idp_step_up_required`, spends no
code, and charges nothing to the lockout; the route's rate-limit budget is still drawn. `POST
/auth/mfa-verify` answers 403 with `X-Step-Up-Via: idp`, and `POST /ui/mfa` sends the browser to
`/ui`, as its GET does for any satisfied session. The check runs before the account-lock check,
because neither account lock refuses the IdP leg.

---

## Amendment G (2026-10-17) — typed JWKS refusals, and a verified token clears the flag (BACKLOG #3221)

> Decided 2026-10-17 by the batch 260 Manager, which ruled that the remedy be built. This amendment
> does not change the status line at the top of this ADR.

Amendment E drew the line at whether an answer arrived, and left two leaks on the JWKS leg and in
the `http.client` family. This amendment closes both, and states when the flag clears.

- **`jwks_fetcher` raises typed errors.** `auth/oidc_http.py` defines `IdpReplyError`, an
  `http.client.HTTPException` so every existing outage arm still catches it, and not a `JwksError`,
  which `claims.py` would retype as `ClaimsError('unknown_kid')`. A reply refused for its framing,
  or one the bounded reader could not read whole for another reason, raises
  `IdpReplyUnusableError`: an answer, refused with `reason=idp_answer_unusable`, and on the sign-in
  leg's `auth.login_error` row `marked_unavailable=false`. A reply that stops before its declared end, or a chunked body cut
  short, raises `IdpReplyCutShortError`: a transport failure, as the token leg already reads one. A
  body over the size bound is unchanged: `JwksCache` refuses it as a `JwksError`, so the sign-in is
  refused `unknown_kid` and the flag is left alone.
- **Only named `http.client` faults read as transport.** `is_idp_transport_http_exception` in the
  same module answers for the family: `IdpReplyCutShortError`, `BadStatusLine` (which covers
  `RemoteDisconnected`, a close before any status line) and `IncompleteRead`. Every other one no
  longer marks the IdP: a reply that arrived, such as `LineTooLong` or `UnknownProtocol`, or a fault
  on the engine's own side of the connection.
  `_is_idp_transport_failure` in `auth/service.py` calls it.
- **A verified token clears the flag.** Both legs clear it once the code exchange yields a token
  that passed the claims ladder, before any later check. A refusal after that point, a too-early
  one included, no longer leaves the flag set. A `token_refused` answer, and a token the ladder
  refuses (`ClaimsError`), still neither set nor clear it, as Amendment E says for the first.

**Why this cannot weaken a control.** The flag drives only the federated link on `/ui/login` and
`/auth/providers`; no sign-in path gates on it, and nothing falls back when it is set. Narrowing what
sets it keeps the link showing in more cases, which takes a lever away from a caller who would hide
it. Clearing it sooner shows the link once the IdP has proved it answers.

**The cost, stated.** A JWKS endpoint or proxy that answers with a misframed body, or a header line
over the limit, no longer hides the link. Visitors keep seeing a federated sign-in that fails. The
operator reads `idp_answer_unusable` with the exception type on the row of the sign-in that fetched.
Sign-ins inside the refetch floor after it whose key the cache does not hold meet its throttle, and
are refused `unknown_kid`; one whose key it still holds is served by that key.

**At least these residuals remain.** Amendment E's first residual stands: a firewall that resets a
connection whose body looks hostile still produces a transport failure. A `BadStatusLine` carrying a
non-HTTP status line is a reply that arrived, and still reads as transport. So does a refusal the
engine makes before it sends, such as a proxy URL carrying credentials. An IdP that keeps answering
with a token the claims ladder refuses, after a transport failure set the flag, leaves it set until
a token passes. A JWKS reply cut inside its header block, or a body with no declared length that a
clean close ends early, reaches `JwksCache` as a whole reply and is refused `unknown_kid`, not as a
transport failure. On the token leg, an `http.client` fault other than the named ones reaches the
outage arm and is refused `idp_answer_unusable`, where a bare CR in the head is `token_refused`.
