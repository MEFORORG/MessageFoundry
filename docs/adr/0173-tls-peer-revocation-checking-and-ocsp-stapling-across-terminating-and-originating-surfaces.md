<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
<!-- Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors -->

# ADR 0173 — TLS peer revocation checking and OCSP stapling across terminating and originating surfaces

- **Status:** **Accepted (2026-08-23; the accept half ratified by the owner 2026-09-22).** The original
  change carried no code. The §4.3 build rider's **three named hops are all guarded** as of
  2026-09-23: the SMART token endpoint and the syslog TLS forwarder under BACKLOG **#1498**
  (2026-09-22), and the OIDC token and JWKS legs under BACKLOG **#1887**, as two independent guards.
  A fourth hop the rider never named, the OAuth2 client-credentials token endpoint, carries the
  `client_secret` and was guarded under BACKLOG **#2112**
  (2026-09-27). No record called its omission deliberate.
  **The context constructions §7 once listed as ungraded are GRADED as of 2026-09-27, under BACKLOG
  #1498, in §7.1.** That grading built no guard. It found originating hops that need one, rows that
  needed an owner answer, and hops its reads could not see; §7.1 names each and holds the counts.
  **Every open row §7.1 names now has a tracker, BACKLOG #2193 or #2194, so those rows no longer
  need #1498 open.** The Lander filed both on 2026-09-27 for Manager batch 164. This ADR names them
  as of 2026-10-02. §7.1 says which rows each covers. The five ODBC rows are a named gap by owner
  ruling since 2026-10-05, and their driver test is BACKLOG #3009. The paragraph below §7.1's ODBC
  table holds the ruling's limits. §7.1's amendment of 2026-11-11 summarises the test's two
  recorded results.
  **The three Vault hops §7.1 graded *a guard is possible* are guarded as of 2026-10-13, by owner
  ruling of that date (vault BACKLOG #2983).** Each refuses unless its own settings pair attests,
  and no CRL lever is built. §12 holds the ruling and its limits.
  **A hop §7.1 never found has no tracker,**
  including any no-context hop beyond those #2194 lists. The two defects on rows §7.1 grades
  *Guarded*, #2188 and #2169, are built; the §4.3 note of 2026-10-04 says how. *(Corrected
  2026-10-04. This sentence read: "Two rows §7.1 grades *Guarded* carry open defects, #2188 and
  #2169, which §7.1 points to.")* The open owner questions in §1.1 and §2.1 do not
  hold #1498 open.
  *Until 2026-10-02 this paragraph read: "#1498 stays open until three things hold. Each hop §7.1
  grades *Needs a guard* has a tracking item of its own. The hops §7.1's reads could not see are
  graded or tracked. Each row §7.1 grades *Owner question* is answered or tracked. The owner has
  since answered one of those §7.1 rows, the apiclient `cacert` branch (2026-09-27); §7.1 says which
  are still open. The ADR's other open owner questions (§1.1, §2.1) do not hold #1498 open."*
  A Builder for Manager batch 188 read the three against vault `origin/main` `e505b698e`. The
  first is met by substitution: one shared row, #2193, with a checklist line per hop rather than an
  item per hop. The second is met only for the hops §7.1 names. The third is met, by an owner answer
  and by #2193. The rule this ADR now follows is the #1498 ledger banner of 2026-10-01, written by
  the Special seat in an owner-directed ledger sweep: *"Close once the ADR names both"*.
  **Three of this document's own premises
  moved under the §4.3 build and are corrected in place rather than rewritten** — see §4.3's amendment and
  the notice in §1.4. One of them reached a *decision* and not only evidence: §2.1 declined a
  direction-2 file CRL that BACKLOG #299 has since built. **Settled by the owner 2026-09-22. §2.1's
  amendment is the record, it is the only place this file states it, and it leaves reason 2 open.**
- **Date:** 2026-08-23 (ratified 2026-09-22)
- **Deciders:** owner (ratified the accept half 2026-09-22, owner ruling; later owner rulings
  touch at least §1.5 item 4, 2026-09-24 on PR 1502, one §7.1 row, 2026-09-27, and the ODBC rows
  of §7.1's 2026-10-04 note, 2026-10-05, with the limits stated below that note's table, and the
  three Vault rows of that note, 2026-10-13, in §12) · security working group
- **Related:** **extends [ADR 0078](0078-certificate-revocation-posture.md)** (Accepted 2026-07-10,
  owner-ratified — that ADR made the `[api]` in-process delegation an *enforced* start-time refusal;
  this one grades the two remaining directions and records why one of them is unbuildable) ·
  [ADR 0002](0002-phase2-transport-security-and-strong-auth.md) §"Certificate revocation (12.1.4)"
  (the original documented residual) · [ADR 0023](0023-inbound-http-listener.md) (the inbound HTTP
  listener, which inherits the MLLP builder) · [ADR 0024](0024-smart-backend-services-token-provider.md) (the
  SMART token provider) · [ADR 0025](0025-dicom-codec-store-connectors.md) (DICOM SCP/SCU) ·
  [ADR 0092](0092-posture-keyed-transport-hop-refusal-refuse-the-insecure-phi-hop.md) (the
  posture-keyed cleartext/verify-off refusals this composes with) · [ADR 0148](0148-phi-default-posture-and-an-explicit-security-enforcement-level.md) (the
  posture the gates key on) · BACKLOG **#201**, **#1005** · **ASVS 12.1.4 (L3)** ·
  [CLAUDE.md](../../CLAUDE.md) §0 (not-deployed beta), §2 (on-premises, offline by default), §11
  (SDS-3.5 to SDS-3.8 — reviewing security prose)
- **Code references** are this worktree at `3f18051b`. `e52055c7` was cited while drafting and is no longer an ancestor of HEAD; `git diff e52055c7 HEAD -- messagefoundry/` is EMPTY, so every code line below is byte-identical either way. The revocation code cited
  below is byte-for-byte present on `origin/main` at `06ef8ec8` at the **same line numbers**
  (`harden_crl_check` at `tls_policy.py:215`, its three call sites at `api/tls.py:69`,
  `mllp.py:558`, `dicom.py:150`, and `check_inbound_revocation` in `wiring_runner.py`), verified with
  `git grep` against `origin/main`. Line numbers drift; locate exactly at implementation time.

---

## 1. Context

### 1.1 What ASVS 12.1.4 asks, and the reading this ADR applies to it

The requirement is **one sentence**, graded Level 3. Quoted exactly from the ASVS 5.0.0 source the
vault tracks (`docs/security/asvs-5.0.0-source/OWASP_Application_Security_Verification_Standard_5.0.0_en.csv`,
line 254):

> Verify that proper certification revocation, such as Online Certificate Status Protocol (OCSP)
> Stapling, is enabled and configured.

**An earlier revision of this ADR misquoted that sentence** -- as "proper *certificate* revocation,
such as OCSP stapling" -- and asserted it "covers two independent behaviours". Corrected 2026-08-24
against the primary source. Two things follow, and **neither moves the verdict**:

* **The sentence names one behaviour and one example.** It contains no "client", no "peer" and no
  "server". ASVS uses the same `such as` construction one row up (12.1.1, "such as TLS 1.2 and TLS
  1.3") for a plainly non-exhaustive example, which is internal evidence that the operative noun is
  *proper certification revocation*. The client-side duty lives in a **different** requirement --
  12.3.2, Level 2 -- and that one is about *validation*, not revocation.
* **So the split into directions below is THIS ADR's reading, not the requirement's structure.** It
  is kept, because it is how the engine's surfaces genuinely differ and the two have different
  remedies. It is now labelled an interpretation rather than presented as the standard's wording.
  Whether the reasoning resting on it is amended is an **open owner decision**; the `fail` verdict
  stands either way, because a contested reading resolves to the worse verdict.

| # | Direction (this ADR's axes, not the requirement's) | The engine's role | The question it answers |
|---|---|---|---|
| **1** | **Staple my own status** | **terminating** (the engine is the TLS server) | can a client learn, from my handshake, that my certificate is still good, without fetching from my issuer? |
| **2** | **Check the peer's status** | **originating** (the engine is the TLS client) | is the certificate this partner just presented revoked? |

Neither is built. The rest of this section separates *why* per direction, because the two answers do
not share a fix.

### 1.2 THE RUNTIME CANNOT STAPLE, IN EITHER DIRECTION — and that is the first fact, not a footnote

Direction 1 is **unbuildable on every interpreter this project builds against**, not merely unbuilt. **THERE IS NO PINNED RUNTIME AND THIS ADR MUST NOT IMPLY ONE** -- corrected 2026-08-23 after the sibling ADR was refuted on exactly that phrase. `pyproject.toml:28` is `requires-python = ">=3.14"`, a FLOOR with no implementation constraint; there is no `.python-version`, `.tool-versions` or `runtime.txt`, and no OpenSSL pin anywhere. What is true is narrower and sufficient: CI exercises CPython 3.14 and the free-threaded 3.14t through `actions/setup-python`, no code branches on `sys.implementation` (zero occurrences), and the stapling surface is absent from the `ssl` module API that every conforming implementation shadows. The distinction decides
everything downstream: "nobody built it" opens a build item, "the runtime exposes no hook" does not.

Measured on this worktree, CPython 3.14.6 (`tags/v3.14.6:c63aec6`, Jun 10 2026) / OpenSSL 3.5.7
(9 Jun 2026):

```
sorted(a for a in dir(ssl.SSLContext) if any(k in a.lower() for k in ('ocsp','staple','status')))  ->  []
sorted(a for a in dir(ssl.SSLSocket)  if ...same filter...)                                        ->  []
sorted(a for a in dir(ssl.SSLObject)  if ...same filter...)                                        ->  []
```

**Positive controls, same `dir()` technique, so an empty list means absence rather than a dead
probe:** filter `verify` on `SSLContext` returns `['load_verify_locations',
'set_default_verify_paths', 'verify_flags', 'verify_mode']`; filter `cert` on `SSLSocket` returns
`['getpeercert']`. The instrument returns real attributes when they exist.

There is no `set_ocsp_server_callback` equivalent, no `status_request` extension surface, and no way
to attach a cached OCSP response to a stdlib handshake. **This is not a configuration the engine
failed to set. There is no configuration.**

Module-level `ssl` exposes exactly three names matching `crl|ocsp|staple`:
`VERIFY_CRL_CHECK_CHAIN`, `VERIFY_CRL_CHECK_LEAF`, and `enum_crls`. The first two check a CRL that
was **already loaded from a file** into the trust store. `enum_crls` is Windows-only and returns raw
bytes out of the OS certificate store; nothing in `messagefoundry/` calls it. **There is no fetch of
any kind**, so direction 2 is partly blocked too: the engine cannot request or read a stapled
response, and cannot do an OCSP or CRL-distribution-point fetch. What it *can* do is check a CRL an
operator placed on disk.

So the single revocation mechanism this runtime offers is a file-loaded CRL, and §1.4 shows the
engine built exactly that — on a third combination that neither graded direction covers.

### 1.3 What exists today on the two graded directions: nothing

**Four terminating surfaces. Zero stapling calls.** Each builds a `PROTOCOL_TLS_SERVER` context,
loads a chain, hardens key exchange, cipher suites and verify flags, and stops:

| Terminating surface | Context built at | Hardening | Stapling |
|---|---|---|---|
| Engine API, `/ui`, `/ws/stats` | `messagefoundry/api/tls.py:43` | `:49-53` chain, `:56` kex, `:57` suites, `:58` verify flags | none |
| MLLP inbound listener | `messagefoundry/transports/mllp.py:545` | `:549` chain, `:559-561` | none |
| Inbound HTTP/1.1 listener (ADR 0023) | `messagefoundry/transports/http_listener.py:419` | inherits the MLLP builder verbatim (`_mllp_ssl_context(s, server=True)`) | none |
| DICOM C-STORE SCP | `messagefoundry/transports/dicom.py:131` | `:142` chain, `:151-153` | none |

A repository-wide grep for `stapl` across `messagefoundry/` returns **six hits and every one is
prose** — a docstring or an operator-facing error string: `config/tls_policy.py:18`, `:203`, `:332`;
`pipeline/wiring_runner.py:6793`; `__main__.py:1716`, `:1734`. Zero code. Positive control on the
same path and technique: `harden_verify_flags` returns hits in seven files.

**Thirteen originating hops. None checks revocation.** Every one builds a verifying client context
and gets `harden_verify_flags` at most, which ORs only `ssl.VERIFY_X509_STRICT`
(`config/tls_policy.py:209-212`). Its own docstring states the limit: *"This is **strict validation,
not revocation checking**"* (`:202`).

| Originating hop | Context built at | What it carries |
|---|---|---|
| MLLP outbound | `transports/mllp.py:583`, `:585`; flags `:601` | HL7 message bodies |
| DICOM C-STORE SCU | `transports/dicom.py:454`, `:457`; flags `:471` | imaging headers |
| FTPS | `transports/remotefile.py:228`; flags `:253` | message files |
| REST / FHIR / DICOMweb / SOAP | `transports/soap.py:202`; the HTTP family rides urllib's own context via `_NO_REDIRECT_OPENER` (`transports/rest.py:267`) and builds none of its own -- `rest.py:275` and `:296` are the dev-escape openers, not this path *(half wrong: `:296` is `_expiry_relaxed_opener`, a verifying opener on this path; §7.1 corrects it)* | message bodies |
| SMTP and alerting egress | `config/tls_policy.py:1216`; flags `:1235` | alerts, Direct payloads |
| Shared pinned-anchor client builder | `config/tls_policy.py:1172`, `:1178` | anchors only; never touches `verify_flags` |
| Engine-to-store (asyncpg) | `store/postgres.py:752`, and `:760` where asyncpg builds it (`:729` is the `trust_server_certificate` escape, `CERT_NONE` at `:731`) | the whole PHI store |
| Syslog / SIEM forwarder (RFC 5425) | `logging_setup.py:310` | audit records |
| OIDC / IdP token and JWKS legs | `auth/oidc_http.py:99-101` | the client secret, the authorization code |
| SMART Backend Services token endpoint | **GUARDED 2026-09-22 (BACKLOG #1498) -- and this row's withdrawal was over-applied; see §4.3 correction 1.** The `ssl`-usage measurement stands: `transports/smart.py` contains ZERO `ssl` usage (`create_default_context`, `SSLContext`, `ssl.` all absent; control: 153 hits package-wide), `:183-184` is an opener and redirect handler, and it rides urllib's own context. **That makes it no member of the `harden_verify_flags` population and does NOT make it a non-hop**: the guard takes a scheme and a url. | the signed `client_assertion` |
| Shared engine-API client | `apiclient/client.py:214`, `:222` | session credentials |
| Windows tray probe | `tray/probe.py:123` | health only |
| TLS version prober | `config/tls_probe.py:97` | nothing; it scopes itself out at `:32` |

Two of these say so in their own shipped prose, which is the posture this ADR preserves:
`transports/rest.py:663` — the hop verifies the chain "(+ strict RFC 5280) but performs NO OCSP/CRL,
so a revoked-but-unexpired server cert is still accepted" — and `store/postgres.py:737`, the same
sentence for asyncpg.

### 1.4 ABSENT versus PRESENT-BUT-ORTHOGONAL — the one thing a reader will get wrong

**The engine DOES ship revocation checking. It is on neither graded direction.** Anyone who greps for
CRL code, finds `harden_crl_check`, and concludes 12.1.4 is partly satisfied has read the wrong axis.
Two axes, not one:

| | **terminating** (engine is the server) | **originating** (engine is the client) |
|---|---|---|
| **check MY OWN status** | **Direction 1. ABSENT — unbuildable (§1.2).** No stapling hook exists. | not a thing |
| **check the PEER's status** | **Direction 3. PRESENT, opt-in, default off.** `harden_crl_check` on a partner's *client* certificate. **Neither graded direction.** | **Direction 2. ABSENT.** Every client context gets strict path validation only. |

**Direction 3 is genuine revocation checking and it moves neither cell.** It is the same verb as
direction 2 — check the peer — performed in the **server** role, against a partner's client
certificate under mTLS. It staples nothing, so direction 1 is untouched. It never runs on an
originating context, so direction 2 is untouched.

> **THE MEASUREMENT BELOW IS FALSE AT HEAD, AND SO IS THIS SECTION'S CONCLUSION ABOUT DIRECTION 2.
> BACKLOG #299 IS WHY. Recorded 2026-09-22 with the #1498 build; nothing here was reversed by that
> build, which added no `harden_crl_check` call site.** #299 limb A (`3aa07e5d5`, *"outbound CRL
> revocation checking and the blanket-attestation clamp"*) landed **after** this ADR was drafted.
>
> Re-measured at HEAD, same instrument (`grep -rn '^\s*harden_crl_check('` over `messagefoundry/`):
> **seven call sites, not three, and four of the seven are CLIENT contexts** — `auth/oidc_http.py`,
> `logging_setup.py`, and `config/tls_policy.py` inside `build_verifying_client_context` and
> `build_anchored_https_handler`. The three original server-side sites are unchanged and still
> mTLS-only. Positive control on the same read: `harden_verify_flags` returns **eight** files (the
> ADR's seven plus `verify/smoke.py`), so the grep and the path are live.
>
> **What that costs this section:** its table cell *"Direction 2. ABSENT"* and its sentence *"It never
> runs on an originating context, so direction 2 is untouched"* no longer hold. Direction 2 now has a
> real, **opt-in, default-off** in-engine file CRL on originating hops. The two-axis framing this
> section exists to teach is unaffected and still correct — what moved is which cell is empty.
>
> **And it reaches the DECISION, not only the evidence: §2.1's *"Direction 2's buildable half is
> declined for now, on cost rather than on principle"* describes a build that has since happened.**
> #299 built the file-CRL-on-originating-hops that §2.1 declined, anchor-keyed, which is §2.1's own
> reason 1 accepted rather than avoided. **This notice does not reverse anything and no seat should
> read it as doing so** — it records that the accept half was ratified over a decline the tree had
> already overtaken. **The owner has since settled it; §2.1's amendment is the whole record and this
> notice does not restate it.** Direction 3's *"must not be
> counted toward either graded direction"* is untouched: that is still the terminating axis.

The measurement, with a positive control:

- **`ssl.VERIFY_CRL_CHECK` appears EXACTLY ONCE in all of `messagefoundry/`:**
  `config/tls_policy.py:276`, inside `harden_crl_check` (defined `:215-276`).
  Positive control for that search: the same grep over the same path returns `harden_verify_flags` in
  seven files, so the pattern and the path were live.
- **Exactly three call sites, and all three are `PROTOCOL_TLS_SERVER` contexts inside an
  mTLS-only branch:** `api/tls.py:69` (nested in `if client_ca is not None:` at `:60`),
  `transports/mllp.py:558` (nested in `if ca:` at `:550`), `transports/dicom.py:150` (nested in
  `if ca:` at `:143`). The inbound HTTP listener is a fourth beneficiary for free, because
  `http_listener.py:419` reuses the MLLP server builder.
- **The helper is careful, and each refusal is a measured failure mode**
  (`tls_policy.py:222-247` records them): it refuses a missing file (`:251-255`), refuses a CRL past
  `nextUpdate` (`:261-266`, because an expired CRL refuses *every* client rather than only revoked
  ones), loads through `cafile=` only, and asserts `cert_store_stats()["crl"] >= 1` (`:269-275`)
  because `cadata=` loads zero CRLs from the same bytes while still setting the flag.
- **Every default is off.** `config/settings.py:779` (`tls_client_crl_file: str | None = None`) and
  `config/wiring.py:1071` (MLLP), `:1356` (Http), `:2200` (DICOM) — all `None`.

So: the one mechanism the runtime offers is the one the engine built, and it built it on the axis
12.1.4's two graded directions do not name.

### 1.5 What the engine does instead: four enforced refusals and an attestation escape

The engine does not accept the gap quietly. It converts it into refusals that **admit the engine
performs no revocation** rather than claiming it does, which is what keeps them clear of SDS-3.7's
false-premise defect:

1. **Originating hops — `RevocationHopGuard`.** Refuses an off-loopback production-PHI verifying hop
   unless revocation is proven in front or attested. Disposition at `config/tls_policy.py:963-973`;
   the operator-facing detail at `:1032-1038`; `enforce_construction` at `:1040`. Wired at
   `transports/mllp.py:751-752`, `rest.py:1347`, `soap.py:403`, `fhir.py:370`, `dicomweb.py:261`,
   `email.py:239`, and `store/postgres.py:745` via `_refuse_store_revocation` (`:763`).
   **Nine sites since BACKLOG #1498 (2026-09-22), not seven** — `transports/smart.py` (the SMART
   token endpoint) and `logging_setup.py:_refuse_forward_revocation` (the syslog forwarder) joined
   under §4.3. `auth/service.py:_refuse_idp_revocation` (the OIDC token and JWKS legs, two guards)
   joined under BACKLOG #1887 (2026-09-23). The OAuth2 client-credentials token endpoint joined
   under BACKLOG #2112 (2026-09-27). Since BACKLOG #2115 both token endpoints reach the guard through
   one call, `_TokenEndpointProvider._open_token_hop` in `transports/smart.py`, so one site now
   serves two hops. Read the list as *"at least these"* and locate each by symbol: these line numbers were
   written in August and the §4.3 build moved several of them.
   *(Note 2026-10-27: revocation "proven in front" never crossed this refusal on a shipped hop: no
   engine call site set `proxy_proven` True, and the parameter is now gone from
   `revocation_hop_disposition` and `RevocationHopGuard`, vault BACKLOG #3514 item 5. The
   docstring of `revocation_hop_disposition` is the source of record.
   The item keeps its original wording.)*
2. **Terminating `[api]` TLS — `in_process_tls_revocation_refused`** (`config/tls_policy.py:344`),
   wired at `__main__.py:1722`. `serve` refuses an in-process off-loopback `[api]` TLS bind unless a
   declared TLS-terminating reverse proxy (WP-15) or `MEFOR_TLS_REVOCATION_ATTESTED` proves
   revocation in front. Loopback and proxy-terminated binds never trip it.
   *(Note 2026-11-04: a declared proxy no longer exempts the bind, BACKLOG #4636, Manager decision
   d20261104T080839080-981796. Since #4636 a plaintext proxy-to-engine hop is refused off loopback,
   so a proxy in front of an off-loopback bind re-encrypts to the engine's own operator certificate,
   and the declaration does not attest that the proxy checks that certificate's revocation. Such a
   bind now needs
   `MEFOR_TLS_REVOCATION_ATTESTED`. A plaintext proxy-terminated bind exists only on loopback, and
   it still never trips the refusal. docs/SECURITY.md, *API revocation gate*, states the rule. The
   item keeps its original wording.)*
3. **Terminating mTLS listeners — `check_inbound_revocation`** (`pipeline/wiring_runner.py:6779`,
   body `:6800-6826`). Refuses an mTLS listener that verifies client certificates with no
   `tls_crl_file`, on an enforcing production-PHI instance.
4. **Attestation escape, both directions.** `Source.tls_revocation_attested`
   (`config/models.py:269`, default `False`), `Destination.tls_revocation_attested`
   (`models.py:655`), and the blanket env read at `tls_policy.py:327-335`
   (`MEFOR_TLS_REVOCATION_ATTESTED`, constant at `:53`). An attestation that suppresses a would-be
   production-PHI refusal is **audited** at `tls_policy.py:1051-1060`.
5. **CRL expiry monitoring**, because an expired CRL refuses every client rather than only revoked
   ones: `MonitoredCert(kind="crl")` at `pipeline/cert_expiry.py:64`, inbound enrolment `:136-138`,
   dispatch `:261-271`, facts `:293-300`; the sink method at `pipeline/alerts.py:101` and the
   expired case logged at ERROR at `:317-331`.

**Rider 3 makes the load-bearing point in shipped code** (`wiring_runner.py:6791-6795`):
`harden_verify_flags` delegates live revocation to a proxy plus the OS trust store, which is credible
for the API and UI surface, but **an HTTP proxy can terminate neither MLLP framing nor DIMSE**. For
those two listeners the documented delegation does not reach, so the gate raises rather than resting a
control on a premise that is false for that transport.

### 1.6 Three hops crossed with no signal at all (all three guarded since 2026-09-23)

*As drafted:* **TWO CONFIRMED originating hops** had **no guard of any kind** — no refusal, no
warning, no audit line. **The true population is larger.** §7.1 grades its context constructions,
names hops its reads could not see, and holds the counts.
*It read "larger and UNGRADED", with the count "in §4.3", until 2026-09-27.* **All three hops in the
table below are now guarded.** Read "two confirmed hops have no guard" as the state when this was
written. Two of the three carry authentication material:

| Hop | Site | Crosses with |
|---|---|---|
| SMART Backend Services token endpoint | **GUARDED 2026-09-22 (BACKLOG #1498).** No `ssl` usage in the file at all, which is why the row was withdrawn -- over-applied, see §4.3 correction 1. | the signed `client_assertion` |
| OIDC / IdP token and JWKS legs | `auth/oidc_http.py:99-101`. **GUARDED 2026-09-23 (BACKLOG #1887)**, by `_refuse_idp_revocation` in `auth/service.py` | the client secret, the authorization code, the identity assertion (its own comment, `:105-107`) |
| Syslog / SIEM TLS forwarder | `logging_setup.py`, `_build_tls_context` | audit records. **GUARDED 2026-09-22 (BACKLOG #1498)**, and it now calls `harden_verify_flags` -- which per §4.3 correction 2 asserts a flag `create_default_context` had already set, so read the "no `harden_verify_flags` either" clause this cell used to carry as a grep fact and not as a gap |

Measured: a grep for `revocation` in `transports/smart.py` returns **zero**. Positive control on the
same file, same technique: `refuse_cleartext_credential_hop` is imported at `:61` and called at
`:143`, so the file already reaches into `rest.py`'s refusal helpers and the grep was live. *(True
when drafted and false now. The file has carried the guard since BACKLOG #1498, so the same grep
finds it. The line numbers are August's.)*

The SMART module's trust argument (`smart.py:23-28`) does not cover this. It says `token_url` is
operator-pinned with no `.well-known` discovery and gated by `[egress].allowed_http`. **Pinning the
name does not check the certificate's status**, which is the whole point of revocation.

### 1.7 Beta framing (CLAUDE.md §0)

**Nothing above is a live exposure. There are zero deployments.** Stated conditionally: on first
deployment, a partner client certificate revoked this morning **would** keep authenticating to an
mTLS MLLP, HTTP or DIMSE listener until its `notAfter` unless the site sets `tls_crl_file` or
attests; a revoked peer server certificate **would** be accepted on every originating hop; and a
peer that requires a stapled response from an engine-terminated listener **would** fail the
handshake. There is likewise **no migration cost** to anything decided here — nothing to break and
nobody to notify. This never relaxes a control.

## 2. Decision

**Accept the ASVS 12.1.4 gap on both graded directions as a documented, enforced delegation — with
one build rider that the accept reasoning does not reach.**

- **Direction 1 (staple my own status while terminating): ACCEPT, and record it as RUNTIME-BLOCKED.**
  It is not implementable at any effort level on any interpreter this project builds against (§1.2, and see the scoping note there -- there is no pin, only a `>=3.14` floor). This closes it to build
  items until the runtime or the dependency set changes (§6).
- **Direction 2 (check the peer's status while originating): ACCEPT, delegated and enforced.** The
  only mechanism the stdlib offers a client is a file-loaded CRL with no fetch, and where the engine
  can enforce a decision it already refuses the hop rather than crossing it quietly (§1.5).
- **Direction 3 (the shipped opt-in client-certificate CRL): unchanged, and it does not count toward
  either graded direction.** It stays opt-in and default-off. The record must not cite it as partial
  12.1.4 coverage.
- **The unguarded hops in §1.6 are NOT accepted** (the rider: §4.3). §1.6's three are guarded
  now. This rider still reaches every unguarded hop §7.1 grades, and §7.1 holds the counts. One
  row is the exception: the owner accepted the apiclient `cacert` branch on 2026-09-27 (§7.1).
  Accepting the *mechanism* is not accepting *silence*. That owner ruling is the only exception to
  this sentence. Closing them needs no new dependency, no new control and no stapling, so the reasoning
  that justifies the rest does not apply to them. See §4.3.

### 2.1 Why accept rather than build

**Direction 1 has no build to authorize.** The one library that exposes OCSP handshake callbacks is
pyOpenSSL, and it is deliberately excluded from core: `pyproject.toml:160-161` records it as
"maintenance-mode upstream; hard-caps cryptography<51 — kept OUT of core so repo-wide cryptography
upgrades stay uncoupled". It resolves only transitively through the optional `webauthn` extra
(`requirements.lock:738`, `pyproject.toml:169`), and nothing under `messagefoundry/` imports
`OpenSSL.SSL`. Building direction 1 means reversing a recorded dependency decision, then adding a
fetch-and-refresh daemon with a cache, a refresh timer and a fail-open-or-closed ruling — an outbound
network dependency that contradicts the offline-by-default premise stated at `tls_policy.py:18` and
`__main__.py:1713-1716`.

**Honest limit on that claim:** pyOpenSSL is not importable in this venv (`ModuleNotFoundError: No
module named 'OpenSSL'`), so `set_ocsp_server_callback` was not `hasattr`-verified on 26.4.0 and is
not asserted here. The cost above is a floor, not a ceiling.

**And stapling protects the peer, not the engine.** A server that staples gains nothing itself; the
benefit accrues to the client, which is spared a fetch. Without the RFC 7633 must-staple extension on
the certificate, stapling is **soft-fail by design** — a client receiving no stapled response simply
continues. So the engine could staple flawlessly on all four surfaces and the observable delta could
be zero, because the property that makes it load-bearing lives in the peer's configuration, which the
engine cannot see, cannot enforce and gets no signal about. On MLLP and DIMSE those peers are partner
interface engines and modality gateways. Asserting that they consume stapled responses would be a
compensating control resting on an unverified assumption about third-party software, which SDS-3.7
forbids.

> **AMENDMENT 2026-09-22 — BACKLOG #299 BUILT THE CONTROL THE PARAGRAPH BELOW DECLINES. Read this
> before quoting that paragraph or any of its three reasons.** **Reason 1 fell. The cost framing did
> not.** One of the three cost reasons is false at HEAD, so the decline no longer rests on what it was
> written on — but reasons 2 and 3 still carry real cost, so *"on cost rather than on principle"*
> remains the right shape for what is left. **The accept in §2 is unchanged and this amendment reverses
> nothing** — the owner ratified the accept half on 2026-09-22 and chose to restate reason 1 rather than
> reopen the decision. The accept stands on its other legs: direction 1 is RUNTIME-BLOCKED (§1.2), and
> the delegation-and-enforcement reasoning (§1.5) is untouched.
>
> **Every *"at HEAD"* in this amendment was measured at `d3a7ef505`. Re-measure rather than trust it**,
> and note that this document's `3f18051b` code-reference baseline predates #299, so the line numbers
> in the original text below resolve against a tree that no longer exists. Locate by symbol.
>
> **Reason 1's stated limit is false at HEAD, and the shipped prose is where it says so.** The reason
> claims a file CRL *"reaches only hops with a pinned per-connection anchor"* and *"cannot reach the
> HTTP family"*. Neither holds. `resolve_trust_anchor`'s docstring records that the policy CRL *"rides
> along on every non-loopback arm, including the per-connection-CA arm and the `system` default
> (BACKLOG #299)"*. The HTTP family's single opener construction goes through
> `build_anchored_https_handler`, which loads the CRL onto urllib's own context. `[tls].crl_file`'s own
> comment states the rule plainly: every hop that resolves a trust anchor loads the CRL onto its own
> context. So #299 did not merely accept reason 1's narrower coverage — it reached past the limit the
> reason states. Locate each of these by symbol. §1.4's notice carries the call-site reading and this
> amendment does not restate it.
>
> **Two hops carry their own CRL key, because no trust anchor resolves for them:** the OIDC token and
> JWKS legs (`[auth].oidc_tls_crl_file`) and the syslog forwarder (`[logging].forward_tls_crl_file`).
> Read that as *"at least these"*. **The SMART token endpoint is NOT one of them** — it resolves an
> anchor against its own `token_url` and takes the instance-wide key, so it has no CRL setting of its
> own for a reader to go looking for (§4.3 correction 1).
>
> **What remains declined, which is the half still worth having a reason for.** The control is opt-in
> and default-off, so the **default** posture is what §2 accepts and what §7 grades as a delegated
> residual. No fetch of any kind is in scope in either direction (§5). Reason 3's publication-latency
> bound therefore stands, and so does its live-expiry hazard. That hazard is in fact **worse on this
> axis than on the terminating one**: `harden_crl_check` catches a stale CRL only at construction, and
> §1.5 rider 5's expiry monitoring enrols **inbound** CRLs only, so an originating CRL ships with no
> expiry alarm at all. The `capath=` refreshable drop that would answer this is still out (§5). And the
> CRL reaches a hop only where engine code can reach the context. A context engine code never touches
> at all never sees the policy — an `ldap3.Tls` or a `truststore` context, **not** urllib's, which
> `build_anchored_https_handler` does reach and load the CRL onto. And the requests-based client's CRL
> refusal is **pre-armed rather than active**: its own docstring records it as unreachable while those
> callers pass a default policy. So grade a hop by asking its context, not by reading a setting, which
> is what `context_checks_revocation` exists for.
>
> **Reason 2's premise is CONFIRMED, not moved — and reason 2 is NOT amended here.** #299 shipped the
> CRL-plus-system-roots combination reason 2 said would need a hard refusal, and shipped it without
> that refusal. `[tls].crl_file`'s own WARNING carries the premise live: `VERIFY_CRL_CHECK_LEAF`
> refuses a peer whose issuer has no CRL in the store, not only a revoked one. What changed is the
> remedy rather than the hazard — a documented warning, fail-closed, opt-in, loopback exempt. Whether
> reason 2 should say so in its own text is an open owner question this amendment does not settle.
>
> **What this amendment deliberately leaves alone — read it as *"at least these"*.** Reason 2's text
> and reason 3's text, both left standing unedited. And §6 rider 4, whose first trigger, *"the
> HTTP-family hops gain a pinned per-connection trust anchor"*, has already fired at HEAD — so the
> section a reader consults for *when do we revisit this* still reads as pending where it is not.

**Direction 2's buildable half is declined for now, on cost rather than on principle.** ADR 0078's
rejection of an in-engine client attacked **fetching**, and that reasoning does not reach a CRL an
operator drops on disk. A file-based CRL on originating hops is implementable today with the existing
`harden_crl_check`, unchanged. It is declined here for three reasons, and the third is the strongest:

1. **Coverage is narrower than the delegation it would sit beside.** File CRL reaches only hops with a
   pinned per-connection anchor. It cannot reach the HTTP family (REST, FHIR, DICOMweb, SOAP), which
   rides urllib's own context on the OS trust store — the largest group of originating hops. A site
   that terminates outbound at a revocation-checking egress proxy covers all of them. *(Overtaken
   2026-09-22: BACKLOG #299 built this, and wider than the limit stated here — see the amendment
   above. The egress-proxy sentence is unaffected and still true.)*
2. **It is unusable on the default trust posture.** `build_verifying_client_context`
   (`tls_policy.py:1171-1178`) loads the OS roots on the `system` and `augment` postures. With the
   check flag set and a CRL loaded for one CA only, a peer chaining to any other trusted CA is refused
   with `unable to get certificate CRL`. So the build would need a hard refusal of CRL-plus-system-
   roots, which narrows it further. *(Premise CONFIRMED and still live as of 2026-09-22 — but #299
   shipped this combination WITHOUT that hard refusal, so the conclusion in the last sentence no longer
   describes the tree. See the amendment above; this reason is not amended here.)*
3. **It converts a confidentiality gap into an availability hazard on the delivery path.** The engine
   already says so at `tls_policy.py:231-233`: an expired CRL refuses every peer. `harden_crl_check`
   catches a stale file **at construction**, where `check` and dry-run see it — but not the live case,
   where a CRL passes `nextUpdate` while the engine runs and every outbound delivery on that
   connection begins failing at once. The staged pipeline retries and dead-letters rather than losing
   messages, so it is a stall and a growing backlog, not data loss. It is still an outage caused by a
   control the operator installed. Against that, the security gain is bounded by publication latency:
   a CRL is a snapshot, so the revocation window stays days wide.

**This decline is a cost judgment on a currently-buildable control, not an impossibility finding.**
Do not restate it as one. §6 names what would flip it.

## 3. Acceptance Criteria

> Behavioural criteria in EARS form. Criteria 1 to 3 describe **shipped** behaviour this ADR ratifies
> rather than commissions, and link to the tests that already hold it. Criteria 4 and 5 are the §4.3
> build rider and carry no test ref until it lands. *(Stale for AC-4: the rider is built for its three
> named hops, and AC-4 below lists their tests and the OAuth2 hop's.)*

- **AC-1** — WHERE an mTLS listener requires and verifies a client certificate and no `tls_crl_file`
  is configured, on an enforcing production-PHI instance, THE SYSTEM SHALL refuse the wiring rather
  than start
  → `tests/test_hop_refusal_wiring.py::test_mtls_without_a_crl_is_refused_on_an_enforcing_phi_instance`,
  `::test_a_configured_crl_passes`, `::test_tls_without_mtls_is_not_a_revocation_gap`.
- **AC-2** — WHEN a CRL is configured on an mTLS listener, THE SYSTEM SHALL refuse a revoked client
  and SHALL accept a good one, and WITHOUT the CRL SHALL accept the same revoked client
  → `tests/test_tls_policy.py::test_a_revoked_client_is_refused_by_a_crl_checked_context`,
  `::test_a_good_client_is_accepted_by_the_same_context`,
  `::test_without_the_crl_the_revoked_client_gets_in`. **The third is the untouched baseline and is
  the load-bearing one**: without it the pair cannot distinguish enforcement from blanket refusal.
- **AC-3** — IF a configured CRL file is missing, carries no CRL, or is already past `nextUpdate`,
  THEN THE SYSTEM SHALL raise at context construction rather than advertise revocation checking and
  perform none
  → `tests/test_tls_policy.py::test_harden_crl_check_refuses_a_missing_file`,
  `::test_harden_crl_check_refuses_a_file_carrying_no_crl`,
  `::test_harden_crl_check_refuses_an_already_expired_crl`.
- **AC-4** — WHERE an originating hop carries authentication material or audit records over verified
  TLS to a non-loopback host, THE SYSTEM SHALL apply the same posture-keyed revocation disposition the
  other verifying hops apply, and SHALL NOT cross with no refusal, no warning and no audit entry
  → all in `tests/test_hop_refusal_revocation.py`, beside the #201 and #299 arms for the same guard.
  The owner-accepted row in §7.1, the apiclient `cacert` branch, is outside this criterion.
  **The SMART token endpoint**:
  `::test_the_smart_token_hop_is_refused_when_it_checks_no_revocation`,
  `::test_the_smart_token_hop_on_loopback_still_crosses`,
  `::test_the_smart_token_hop_crosses_on_a_per_connection_revocation_attestation`,
  `::test_a_cleartext_smart_token_hop_is_the_200_gates_refusal_not_this_one`,
  `::test_the_smart_revocation_attestation_comes_from_its_own_settings_key`.
  **The OAuth2 client-credentials token endpoint** (BACKLOG #2112):
  `::test_the_oauth2_token_hop_is_refused_when_it_checks_no_revocation`,
  `::test_the_oauth2_token_hop_on_loopback_still_crosses`,
  `::test_the_oauth2_token_hop_crosses_on_a_per_connection_revocation_attestation`,
  `::test_a_cleartext_oauth2_token_hop_is_the_200_gates_refusal_not_this_one`,
  `::test_the_oauth2_revocation_attestation_comes_from_its_own_settings_key`,
  `::test_an_oauth2_token_hop_whose_own_context_checks_a_crl_is_not_refused`.
  **The `[logging]` syslog TLS forwarder**:
  `::test_the_syslog_tls_forwarder_is_refused_when_it_checks_no_revocation`,
  `::test_the_syslog_tls_forwarder_on_loopback_still_crosses`,
  `::test_the_syslog_tls_forwarder_crosses_on_a_crl_that_really_loaded`,
  `::test_a_verify_off_syslog_forwarder_takes_no_revocation_guard`,
  `::test_a_syslog_forwarder_with_no_posture_is_unchanged`,
  `::test_the_forwarder_refusal_names_a_lever_that_exists_for_it`.
  **The OIDC token and JWKS legs** (BACKLOG #1887):
  `::test_the_oidc_legs_are_refused_when_they_check_no_revocation`,
  `::test_the_oidc_legs_on_loopback_still_cross`,
  `::test_the_oidc_legs_cross_on_a_crl_that_really_loaded`,
  `::test_the_oidc_legs_with_no_posture_are_unchanged`,
  `::test_an_unthreaded_oidc_posture_falls_back_to_the_ambient_one`,
  `::test_each_oidc_leg_is_guarded_on_its_own_host`,
  `::test_a_non_enforcing_oidc_instance_warns_on_both_legs`,
  `::test_the_blanket_env_does_not_cross_the_enforcing_oidc_legs`,
  `::test_the_oidc_refusal_names_a_lever_that_exists_for_it`,
  `::test_an_oidc_leg_with_no_host_is_refused_not_treated_as_loopback`.
  **The not-refused arms are the load-bearing ones**, for the same reason AC-2's untouched baseline
  is: a guard that refuses everything passes a refusal arm on its own, and the CRL arm is the only one
  that proves the finished context reached the guard rather than a setting being read. For the OIDC
  legs, `::test_each_oidc_leg_is_guarded_on_its_own_host` is the arm built to tell two guards from
  one keyed on a single host: it puts one leg on loopback and the other off-box, both ways round, and
  asserts that the off-box leg's own cell refuses. The WARN arm also sees both legs, one warning
  each. `::test_an_oidc_leg_with_no_host_is_refused_not_treated_as_loopback` pins that a leg whose
  host cannot be read is refused, whatever the posture.

  **AC-4 WAS PARTIAL UNTIL 2026-09-23, AND THE OIDC LEGS ARE NOW BUILT (BACKLOG #1887).** Under #1498
  it covered two hops of the three, and this notice said the OIDC token and JWKS legs were not built.
  They were held out of #1498 for a coordination reason and not a technical one: the caller change
  lands in `auth/service.py`, which another session held at the time. The wording above still
  deliberately stops short of enumerating hops, because a criterion that names a hop is read as
  covering it, which is the SDS-3.6 defect this ADR was careful about elsewhere.

  **What was built, and where it differs from the recipe this notice used to carry.** The recipe put
  the guard inside `auth/oidc_http.py:build_idp_opener`, where the context is built. It went instead
  to `auth/service.py:_refuse_idp_revocation`, called from `AuthService.__init__` immediately after
  that opener is built. It reads the finished context back out of the opener with
  `transports/rest.py:opener_tls_context`, which #1498 added for exactly that shape, so
  `[auth].oidc_tls_crl_file` still relaxes each leg. Two reasons. The posture is already a live
  local there, so nothing new is threaded through the opener builder. And a concurrent change was
  editing `build_idp_opener`'s import block and return statement, so a guard there would have
  collided with it. The ordering constraint the recipe named is the one that binds, and it holds:
  the context is read after the opener is finished.

  The rest of the recipe stands as written. The posture is **passed** as `AuthService(hop_posture=)`
  and never read ambiently, because the service is built in the API lifespan outside every
  `active_hop_posture` scope. There are **two guards**, one per leg, each keyed on the host of its own
  URL, because the legs may be different hosts with different loopback status. `ways_across=` names
  `[auth].oidc_tls_crl_file`, the lever that exists for this hop, instead of the connection-shaped
  default. `attested=False`, because no per-hop revocation attestation exists for these legs.

  **Known limits of this placement, recorded so they are not rediscovered.** The refusal fires when
  the API lifespan builds `AuthService`, which is after `engine.start()` has run (`api/app.py`), the
  same point the #329 LDAPS clamp fires. `messagefoundry check` does not build the service, and the
  `messagefoundry verify` federation check builds its own opener with no guard, so neither reports a
  would-refuse. On a first deployment an enforcing instance with an off-box IdP and no CRL would
  therefore start the engine and then stop. Moving the check into the lifespan's pre-listener
  preflight, or into `verify`, is not done here.

  **TWO OF THOSE LIMITS WERE CLOSED ON 2026-09-26 UNDER BACKLOG #1923. THE PARAGRAPH ABOVE IS KEPT
  AS THE RECORD OF THE GAP.** The API lifespan now constructs `AuthService` before `engine.start()`,
  so the refusal comes before any connection starts. Only the construction moved. `initialize()`
  and everything else that uses the service still run after the start. Any other refusal the
  constructor raises moved with it, such as a client secret that does not resolve. `messagefoundry
  verify --section federation` now carries a `fed.idp_revocation` row. It captures the engine's own
  guards through `auth/service.py:idp_revocation_guards`, which `_refuse_idp_revocation` now calls.
  It uses the context `fed.idp_tls` built and the posture `serve` derives. The row reads each
  guard's decision and FAILs where the engine would refuse. `messagefoundry check` still does not build the service, so it still does not report a
  would-refuse. Pinned by
  `tests/test_hop_refusal_revocation.py::test_the_lifespan_refuses_the_oidc_legs_before_engine_start`,
  with `::test_the_lifespan_reaches_engine_start_when_the_oidc_legs_cross` as its control, and by
  the `fed.idp_revocation` arms in `tests/test_verify_federation.py`.

  **THE LAST OF THOSE LIMITS WAS CLOSED UNDER BACKLOG #2131. THE TWO PARAGRAPHS ABOVE ARE KEPT AS
  THE RECORD.** `messagefoundry check` now carries a required `oidc-revocation` leg. It reads the
  same guards through `verify/federation.py:idp_revocation_result`, so `check` and `verify` share
  one status mapping. It fails where the engine would refuse, so the gate refuses what `serve`
  refuses. It reads no anchor, because the anchor decides neither leg's refusal and its file, ACL
  and path belong to the host; `idp_revocation_result` says what that leaves MANUAL. The same item moved `initialize()` and the
  notice gate before `engine.start()` too. Both rows read `MEFOR_TLS_REVOCATION_ATTESTED` from
  their own environment; `_revocation_row` records why that cannot move a status, and
  `tests/test_oidc_revocation_check_leg.py::test_the_attestation_env_never_moves_the_status` pins
  it. The leg is pinned by the other arms in that file.
- **AC-5** — THE SYSTEM SHALL NOT assert in code, docstring, error text or documentation that it
  performs certificate revocation checking on either graded direction, and any prose naming the
  shipped client-certificate CRL SHALL state that it is the peer's certificate on a terminating
  listener → review gate; no test. **Re-checked against the #1498 build:** each new guard's
  `description` says the hop "performs no certificate revocation checking", which is the admission
  every sibling makes rather than a claim, and the new `harden_verify_flags` call sites are commented
  as strict validation and explicitly *not* revocation checking. No new prose asserts a check.

## 4. What this decides, hop by hop

One originating hop is accepted outside the three subsections below: the apiclient `cacert`
branch, on an owner ruling of 2026-09-27. §7.1's row records the ruling and its re-score trigger.

### 4.1 Accepted with an enforced refusal in front

The `[api]` in-process bind (`__main__.py:1722`), the mTLS listeners (`wiring_runner.py:6779`), and
the guarded originating hops listed at §1.5 rider 1. *(This read "the seven guarded" until
2026-09-27. That number went stale as hops were guarded. Read §1.5's list as "at least these".)* On a named environment these refuse rather
than warn: `config/settings.py:2338-2342` derives `DataClass.PHI` for `dev`, `staging` **and** `prod`,
and `settings.py:3675` defaults enforcement to `SecurityEnforcement.ENFORCE`. The disposition ladder
at `tls_policy.py:963-973` has no global audited-opt-out arm (`:958-960`), so the only relaxations are
loopback, a proven terminator, an attestation, or a non-PHI posture. *(Note 2026-10-27: on an
outbound hop the "proven terminator" arm is gone; the docstring of `revocation_hop_disposition`
says why. The sentence keeps its original wording.)* *(Note 2026-11-04, BACKLOG #4636: for the
`[api]` in-process bind the sentence is wrong too. That gate reads no posture and no enforcement
level, and no terminator clears it; [SECURITY.md, API revocation gate](../SECURITY.md#api-revocation-gate)
states the rule.)*

**One caveat, stated so nobody reads more coverage into it than exists:**
`RevocationHopGuard.enforce_construction` **no-ops when the posture is unstamped** — a direct test
build, or an embedding that stamps none. `build_check` (`messagefoundry check`, dry-run, reload)
stamps the posture, and so does the runner around its live builds when `serve` starts the graph, so
neither path is unstamped. *(Until 2026-10-26 this caveat named "a live serve build after the
pre-flight" as unstamped, with the `build_check` gate as the authority there; `serve` runs no such
pre-flight. It also said a configuration naming no environment and no data class lands on a not-PHI
ALLOW arm; BACKLOG #1279 removed that arm. Vault BACKLOG #3514.)*

### 4.2 Accepted with no risk to accept

- **The default `[api]` bind** — `config/settings.py:726` (`host: str = "127.0.0.1"  # Phase 1 =
  localhost only`). Loopback short-circuits the refusal. No TLS terminated, no peer certificate,
  nothing to revoke. The web console is same-origin behind it.
- **Any inbound without mTLS** — `wiring_runner.py:6805-6806` returns early. No client certificate is
  requested, so none can be revoked.
- **Raw TCP and X12 inbound** — `wiring_runner.py:6797-6799` records that they have no TLS option.
- **The TLS version prober** — `config/tls_probe.py:97`, which scopes itself out at `:32`: verifying
  real traffic "is a different control (12.1.4 / `harden_verify_flags`)".

### 4.3 NOT accepted — the build rider

> **BUILT FOR ITS THREE NAMED HOPS, 2026-09-22 under BACKLOG #1498 and 2026-09-23 under BACKLOG
> #1887. This section's own premises moved under that build. Read the amendment below before quoting
> anything in the original text that follows it.** #1498 guarded the SMART token endpoint and the
> syslog forwarder. **#1887 guarded the OIDC token and JWKS legs**, as two independent guards called
> from `AuthService.__init__` rather than from `build_idp_opener`. AC-4 records where that differs
> from the recipe and why. "Built" covers the three hops this section names and nothing wider. The
> context constructions §7 once listed as ungraded are graded in §7.1 (2026-09-27, BACKLOG #1498).
> That grading built nothing. It found more hops that need a guard. They belong to the rider's wider
> population (§7), not to the three hops this section names. So read "built" as three hops guarded,
> not as the rider finished. **The rider's number is #1498, not a
> fresh allocation** — the text below says to allocate one when the build starts, and it predates
> #1498, which was filed to be this rider's tracking item. *(Added 2026-10-02.)* The open rows §7.1
> names in the rider's wider population are tracked by BACKLOG #2193 and #2194. The Status says
> what neither tracks.
>
> **Correction 1 — the SMART hop was withdrawn on a ground that does not reach it.** §1.3, §1.6 and §7
> withdrew the SMART row because `transports/smart.py` contains **zero `ssl` usage**. That measurement
> is TRUE and it was over-applied. It removes the file from the `harden_verify_flags` population,
> which is what it was taken for; it does **not** remove the hop, because
> `refuse_unrevoked_verified_hop` takes a **scheme and a url and never a context** — exactly for hops
> that ride urllib's shared opener and build no context of their own, which is the whole HTTP family.
> The hop is real and separately addressable: #1660 resolves this hop's trust anchor against
> `token_url` precisely because *"the authorization server is frequently a different host from the
> FHIR/REST endpoint"*, so the sibling guard on the REST/FHIR destination keys on a different host and
> cannot answer for it. It is now guarded in `SmartBackendTokenProvider.__init__`, one statement,
> beside the cleartext refusal already there. *(Wrong on the place, corrected 2026-09-27. The guard
> #1498 shipped sat below the line that builds the opener, NOT beside the cleartext refusal. Since
> BACKLOG #2115 that code lives in `_TokenEndpointProvider._open_token_hop`. The shipped comment there
> says the first draft's placement was a false-refusal bug: a CRL on the token hop lives in that
> opener's context. Do not move it.)*
>
> **Correction 2 — the `harden_verify_flags` half of this section is an ASSERTION, not a gap, and the
> inference below does not follow.** The grep is right: the call was absent from `logging_setup.py`
> and `auth/oidc_http.py`. The conclusion drawn from it is wrong. Measured 2026-09-22 on CPython
> 3.14.6 / OpenSSL 3.5.7, two arms: `ssl.create_default_context()` sets `VERIFY_X509_STRICT`
> **itself**, while a raw `ssl.SSLContext(...)` does **not**. Both unguarded hops build their context
> through `create_default_context`, so both already had strict path validation; the seven control
> files build raw contexts, where the call is load-bearing. The call #1498 added to the forwarder
> makes the property explicit and survives a future switch to a raw context — it closed nothing, and
> **this correction is the reason no such call was added to `auth/oidc_http.py`**, which would have
> been pure churn in a file with no other change. Both arms are pinned at
> `tests/test_hop_refusal_revocation.py::test_a_default_context_already_carries_the_strict_flag_a_raw_one_does_not`.
>
> **Correction 3 — "no signal at all" was already stale when this was ratified, and BACKLOG #299 is
> why.** #299 limb A landed after this ADR was drafted and gave both remaining hops a real, opt-in,
> in-engine CRL (`[auth].oidc_tls_crl_file`, `[logging].forward_tls_crl_file`), plus
> `context_checks_revocation` and the guard's `crl_checked` relaxation. So the honest statement of the
> gap at ratification was narrower than the one below: an operator had a way to close it and **nothing
> asked them to**, which is what #1498 fixed. §1.3's *"Thirteen originating hops. None checks
> revocation"* and §1.4's *"exactly three call sites, all `PROTOCOL_TLS_SERVER`"* are both false at
> HEAD for the same reason — see the note in §1.4.

The three hops at §1.6 get the same posture-keyed treatment their siblings already have. The helper
exists and the call is one statement: `refuse_unrevoked_verified_hop(scheme, url, connector=,
revocation_attested=)` at `transports/rest.py:656-679`, called in exactly that shape by five
siblings (`fhir.py:370`, `dicomweb.py:261`, `rest.py:1347`, `soap.py:403`, and `email.py:239` via
`RevocationHopGuard.capture`). **The unguarded hops also lack `harden_verify_flags`** -- measured at HEAD, it occurs zero times in `logging_setup.py`, `auth/oidc_http.py` and `transports/rest.py` alike, against a positive control of seven files that do carry it. *(Stale two ways as of 2026-09-22: `logging_setup.py` now carries the call, and **correction 2 above retracts the inference** -- these builders use `create_default_context`, which sets the flag itself. The control is also eight files now, not seven.)* (`transports/smart.py` was in this measured list and is REMOVED: it has no `ssl` usage at all, so it is not a member of the population -- see the withdrawal in §4.3.) An earlier draft of this ADR presented the omission as peculiar to syslog; it is not, and the corrected reading strengthens the rider rather than weakening it -- the gap spans the group.

**Filed by subject, deliberately unallocated** (CLAUDE.md §"Never CITE a `#N` you have not
allocated"): *revocation-guard parity for the SMART token endpoint, the OIDC token and JWKS legs, and
the syslog forwarder*. Allocate a number when the build starts.

**Why this is not folded into the accept.** The accept rests on "the mechanism cannot be built without
reversing a dependency decision". That reasoning does not touch these three at all — the guard is
already written and already wired six times. Leaving them out would also harden a count into the
record: `transports/direct.py:250-253` shows, in a shipped comment, that DIRECT declined a
`RevocationHopGuard` partly because adding it "would make the enumerated count eight and force four
'seven verifying hops' docs to change". That comment gives a real second reason and records the
choice honestly, which is the right instinct. But SDS-3.6 says a completeness claim is a liability,
and an accept-and-document ruling that left the unguarded credential hops outside the count would
write a number a reader treats as coverage. *(Stale since the #1498 build: the shipped DIRECT comment
now withdraws the count reason and declines on the S/MIME argument alone. §7.1 grades DIRECT as an
owner question.)*

**Note, 2026-10-04 -- with an ECH sidecar, the HTTP-family guard is handed no opener (BACKLOG #2169
and #2188).** Correction 1 above says a CRL on the token hop lives in that hop's opener. That holds
only while the engine dials the token host itself. With `ech_sidecar` set, `_post_token` re-addresses
the POST to the loopback sidecar, and the sidecar makes its own TLS connection to the token host
(ADR 0139). The provider's opener then only ever meets the sidecar. A `[tls].crl_file` covering the
token host once landed on that opener, and the guard read it, so the refusal was lifted with no
revocation check behind it. *(On 2026-11-17, BACKLOG #2977 item 5, the ECH arm's opener stopped
carrying the trust anchor and CRL resolved for the token host; it is the plain opener the REST
destination's own ECH hop uses. The guard is still handed no opener there.)*

BACKLOG #2169 offered two ways to close this: pass no opener on the ECH arm, or require the
attestation there. **The first was chosen.** `_open_token_hop` passes
`opener=None if ech_sidecar is not None else self._opener`, one expression serving the SMART and the
OAuth2 token hop. Two reasons:

- It holds by construction. The guard cannot read a context it was never given, so no later change
  to how that opener is built can relax the ECH arm.
- It delivers the second option's outcome without a second rule. With no context `crl_checked` is
  false, and `refuse_unrevoked_verified_hop` has no `proxy_proven` parameter. So on an enforcing
  instance only a loopback token host or the per-connection `tls_revocation_attested` crosses.
  *(Note 2026-10-27: `revocation_hop_disposition` and `RevocationHopGuard` have no `proxy_proven`
  parameter either now, so no hop can declare one.)*

**The refusal on the ECH arm names the attestation alone.** The default text offers
`[tls].crl_file`, which cannot cross an ECH hop. (It also offered an egress proxy, which no call
site could set, until BACKLOG #2987 removed it.) So
`refuse_unrevoked_verified_hop` takes `ways_across`, and both ECH callers pass the fixed text
`ECH_HOP_WAYS_ACROSS`. Where the guard runs, a non-loopback ECH hop on an enforcing instance
crosses on the attestation alone. On the REST destination the guard runs only with `verify_tls`
true, as before. *(Corrected 2026-11-09, vault BACKLOG #2977 item 8: this read "as before; with
`verify_tls=false` the hop is the verify-off gate's (#200), ECH or not". A REST destination with
`ech_egress` and `verify_tls=false` is now refused at construction, before that gate.)*

The REST destination's ECH arm takes the same value, under BACKLOG #2188. That item moved the guard
in the REST, SOAP, FHIR and DICOMweb destinations below the last statement that builds or replaces
the opener, and passed that opener, so a CRL that reaches one of those hops now relaxes its refusal.
REST with a sidecar passes none, for the reason above: the sidecar verifies the destination, not the
engine.

The engine cannot see whether a sidecar checks revocation. On the ECH arm the attestation is the
operator's statement that it does, or that the PKI behind the hop does.

**An opener built with `tls_allow_expired` hands the guard no opener either**, on REST, SOAP and
FHIR. `relax_verify_expiry` sets `X509_V_FLAG_NO_CHECK_TIME` on that context, and OpenSSL applies
the flag to a CRL's validity window as well as the certificate's. Measured on CPython 3.14.6 /
OpenSSL 3.5.7: a CRL past `nextUpdate` refuses the handshake with "CRL has expired" without the
flag, and the same handshake is accepted with it. So that arm stays refused unless attested, as it
was before #2188.
The MLLP destination's guard reads a context built the same way. That hop is not changed here.
*(Note 2026-10-30: it is changed since, with the DICOM C-STORE SCU, by §13.)*

`opener` is now a required keyword, so a new caller cannot omit it and bring back the false
refusal.

**One audit line still over-states.** A hop that crosses because its context checks a CRL, and that
also sets `tls_revocation_attested`, is logged as crossing "without certificate revocation
checking". The record says more than happened and loses nothing. A one-condition fix was built and
reverted on this branch: it also silenced the line for an MLLP hop with `tls_allow_expired`, a CRL
and the attestation, where the line was the only record of the attestation. *(Note 2026-10-31: the
line no longer over-states on a hop whose CRL is a real check; the CORRECTED 2026-10-30 paragraph
below says what changed.)*

**CORRECTED 2026-10-30 (BACKLOG #2193):** the guard's `crl_is_a_check` reads the context's
time-check flag as well as its CRL flag, so a hop whose CRL is a real check no longer logs that
line. A guard handed a context that skips time validity keeps it, because that context's CRL is no
real check. A hop with `tls_allow_expired`, a CRL and the attestation keeps the line too: at least
MLLP and the DICOM SCU (since §13), the REST, SOAP and FHIR hops (§4.3 above) and the FTPS hops
(§7.1's note of 2026-10-28 on the inbound FTPS poll, and §13) hand the guard no context there, so such a hop crosses on its attestation alone. *(Note 2026-11-03: MLLP, the SCU and FTPS now pass their context with `expiry_relaxed=True` instead, which gives the same answer; the note below.)* **The guard's own
disposition does not apply that reading:** it still admits a context that skips time validity on
that context's CRL, with no attestation, so the rule rests on each caller passing no context.
*(Note 2026-11-04: no longer so. `crl_is_a_check` and the `context_skips_validity` field are
gone, and the guard decides on one field, `crl_checked`, which the disposition, the line and the
AI broker all read (vault BACKLOG #5086, owner ruling 2026-11-03). `capture()` sets it True only
when the context checks a CRL, the context does not skip time validity, and the caller did not pass
`expiry_relaxed=True`, so the flag can only take the credit away. [Note 2026-11-17, vault BACKLOG
#4912: `capture()` also gives no credit to a context whose `verify_mode` is `CERT_NONE`. It reads
`crl_no_credit` in `config/tls_policy.py`, whose docstring states the conditions. On such a
context, relaxed or not, the record is worded from `CrlNoCredit.PEER_NOT_VERIFIED` and an omitted
`ways_across` becomes `PEER_NOT_VERIFIED_WAYS_ACROSS`. The relaxed words this paragraph names below,
from `CrlNoCredit.EXPIRY_RELAXED` with `EXPIRY_RELAXED_WAYS_ACROSS`, apply to a relaxed hop with
any other context or none.] A CRL on a context that skips time
validity earns no credit with or without the flag, so such a hop is decided as one with no CRL:
at least, off-box and unattested, it is refused under an enforcing posture, and warned on an
instance that does not enforce unless `MEFOR_TLS_REVOCATION_ATTESTED` is set. Before it, a guard handed such a context without the flag
admitted the hop on that CRL, the case §4.3's note of 2026-11-03 left open. A hop is relaxed for
the record's words and for the remedy when the flag is set or the context skips time validity, so a
caller that passes no `ways_across` there gets `EXPIRY_RELAXED_WAYS_ACROSS` (not on a `CERT_NONE`
context: see the 2026-11-17 bracket above). No shipped call site's
disposition moved: MLLP, the DICOM SCU and FTPS pass their relaxed context with the flag (vault
BACKLOG #5089), and at least REST, SOAP and FHIR hand the guard no context there. Tests in
`tests/test_revocation_guard_census.py` pin the call sites as written:
`test_every_reach_of_relax_verify_expiry_is_a_listed_builder_hop_or_exemption` lists each site in
`messagefoundry/` that reaches the function by name, an import alias included, directly or through
a builder that hands the relaxed context or opener on, such as REST's `_expiry_relaxed_opener`, and
fails on a new site. `test_every_relaxed_hop_is_a_connection_whose_guard_call_cannot_credit_a_crl`
checks that each listed hop is the `__init__` of a connector class, and that each of its guard
calls, at the call or one wrapper down, hands `capture()` its relaxed context, passes
`expiry_relaxed=True`, or hands no context. It reads code as written, not what it evaluates to, and
a context relaxed by other means than `relax_verify_expiry` is outside both tests; such a context
still earns no CRL credit at `capture()`, which reads the flag off the context itself. The rest of
this paragraph is as of 2026-10-30.)* The
choice is made at each call site: at least `RestDestination.__init__` (`transports/rest.py`),
`SoapDestination.__init__` (`soap.py`), `FhirDestination.__init__` (`fhir.py`), FTPS's
`_guard_ftps_revocation` (`remotefile.py`), and the MLLP and SCU sites §13 names.
At least `FhirLookupExecutor` (`fhir.py`) and `DicomWebDestination` (`dicomweb.py`) pass their
opener unconditionally, and neither builds an expiry-relaxed opener today; other guarded hops pass
their context unconditionally too. On a `tls_allow_expired` hop the line's over-statement stands
only in part, since a certificate the CRL lists is still refused at the handshake. This correction
changed no disposition. Where the line no longer fires, the
attestation stays visible elsewhere: `messagefoundry check` lists a connection's, and
`security_loosenings()` names an `[alerts]` pair.

**Note 2026-11-03 (BACKLOG #5089):** on at least the MLLP destination, the DICOM SCU and both
FTPS directions, the kept line on a `tls_allow_expired` hop now says what it lacks. Each passes
`RevocationHopGuard.capture` the context it dials with and `expiry_relaxed=True`. That one flag
settles both halves of §13's rule where the caller passes no remedy of its own: `crl_checked` is
False whatever CRL the context loads, and the record names `EXPIRY_RELAXED_WAYS_ACROSS`. A remedy
the caller does pass is used as given, so it could still name the CRL whose credit the flag
dropped; nothing in `capture` refuses that. Before this note those hops handed the guard no context
instead, which gave the same disposition; where an older passage of this ADR says one of them hands
the guard no context, read this note. The line then reads *crossed without a revocation check the
guard credits*: the chain's signatures are verified, but at least the validity periods of the peer
certificate, the intermediates and the trust anchor are not, and a CRL, where one reaches the hop,
is read without its own validity window. The refusal and the WARNING on such a hop use the same
words. Only the flag sets them. **An open limit, tracked by vault BACKLOG #5086:** a guard handed
a context that skips time validity without the flag still credits that context's CRL, so it can
ALLOW on that CRL. It keeps the unrelaxed words and, by `crl_is_a_check`, the attested line, so on
an attested hop its record says no certificate revocation checking (OCSP/CRL) is performed while
the guard credits a CRL that the handshake still consults. That record and that ALLOW contradict
each other. Whether such a context's CRL should admit the hop is not decided here. The AI broker writes its own records, not the
guard's, and its line keeps the unrelaxed words: no context that skips time validity reaches it,
because neither opener it can dial relaxes: rest.py's shared opener, or, since BACKLOG #5527, the
anchored opener it holds, built by rest.py's `_no_redirect_opener`, which never calls
`relax_verify_expiry`. *(Note 2026-11-17, vault BACKLOG #4912: the AI broker now takes its
crossing line's lead from the guard and words its records from the guard's reason, so a context
that skips time validity, if one reached it, would get the relaxed words, or the
`CrlNoCredit.PEER_NOT_VERIFIED` words if that context's `verify_mode` is `CERT_NONE`.)* *(Note 2026-11-04: the open limit above is closed by
vault BACKLOG #5086. `capture()` reads the time-validity flag off any context it is handed, so a
context that skips time validity earns no CRL credit without the flag either, takes the relaxed
words and, where the caller passes no remedy, `EXPIRY_RELAXED_WAYS_ACROSS`; "Only the flag sets
them" no longer holds. Where that context's `verify_mode` is `CERT_NONE` it takes the
`CrlNoCredit.PEER_NOT_VERIFIED` words instead and, where the caller passes no remedy,
`PEER_NOT_VERIFIED_WAYS_ACROSS`. Its attested line is kept on `crl_checked`, which is now False there, so the
record and the disposition no longer contradict each other. `crl_is_a_check` is gone; §4.3's note
of 2026-11-04 above says what replaced it. CORRECTED 2026-11-18, vault BACKLOG #4912: the
relaxed-words sentence had no `CERT_NONE` exception; it read "takes the relaxed words and, where
the caller passes no remedy, `EXPIRY_RELAXED_WAYS_ACROSS`".)*

The Status paragraph and the two §7.1 rows that called #2188 and #2169 open defects carry a
correction dated 2026-10-04.

Pinned by `tests/test_token_hop_revocation_guard_with_ech_sidecar.py` for the token hop, and by
`tests/test_http_destination_revocation_guard_reads_its_opener.py` for the four destinations. The
cases that carry the ECH claim, that the guard is handed no opener, include
`test_which_opener_the_token_hop_guard_is_handed` and `test_the_rest_ech_arm_hands_the_guard_no_opener`,
which record the opener the guard is handed. `test_an_ech_sidecar_and_a_crl_still_refuse_the_token_hop` and
`test_rest_with_an_ech_sidecar_and_a_crl_is_still_refused` pin the refusal, each with a control in
which the same CRL relaxes the same hop without a sidecar. They read the outcome, not the argument,
so they do not tell no opener apart from the plain opener each ECH hop posts through, which loads
no CRL: the token hop's since vault BACKLOG #2977 item 5, and the sidecar opener that replaces the REST
destination's direct-hop opener. *(CORRECTED 2026-11-26: this read "Two cases there carry the ECH
claim", naming only those two outcome tests.)*

## 5. Consequences

**Positive**

- The 12.1.4 record stops oscillating between "unbuilt" and "impossible" for direction 1. The runtime
  probe in §1.2 is reproducible in under a second, with no engine tree, corpus or network.
- Direction 3 stops being miscounted as partial coverage of directions 1 or 2.
- The unguarded credential hops are named and owned (§4.3) instead of being invisible inside an
  enumeration.
- Nothing in the tree claims a revocation check it does not perform. The refusals name the missing
  check and the two ways to prove it in front (`tls_policy.py:1033-1037`, `__main__.py:1729-1736`).

**Negative and residual**

- **ASVS 12.1.4 stays delegated.** The engine performs no revocation on either graded direction, and
  any scorecard reasoning has to keep saying so.
- **The blanket attestation is coarser than the problem.** `tls_policy.py:327-335` reads one env var
  and `capture` ORs it into every hop (`:1018`), plus the in-process `[api]` listener and every
  inbound mTLS gate. Per-connection flags exist and default `False` (`models.py:269`, `:655`), but the
  env var is the easier reach and both refusal texts offer it by name. The crossing is audited
  (`tls_policy.py:1051-1060`); nothing stops a one-hop need becoming an instance-wide posture.
- **The refusals are a real operator cost, not a free control.** Because all three named environments
  derive PHI and enforcement defaults to ENFORCE, a first deployment wiring any off-loopback partner
  hop hits a construction-time refusal and must either terminate at a revocation-checking egress proxy
  or attest. Some sites will attest without a revocation-checking PKI behind the claim, because
  attesting is one environment variable and standing up a proxy is a project. The control is honest by
  construction — the flag is named an attestation and its use is audited — but the residual risk moves
  into a claim the engine cannot check. *(Note 2026-10-27: a revocation-checking egress proxy does
  not cross the refusal; `docs/DEPLOYMENT.md`, *The ways across*, lists what does. The bullet keeps
  its original wording.)*
- **Direction 3 remains opt-in and default-off**, so a site that configures nothing gets no
  client-certificate revocation and, on an enforcing PHI posture, a start-time refusal telling it so.
- **An operator who enables direction 3 takes on CRL refresh.** The engine alarms on expiry
  (`cert_expiry.py:261-271`, ERROR at `alerts.py:317-331`) but cannot fetch a replacement.
- **The owner accepted a client-side gap on 2026-09-27.** §7.1's row for the apiclient `cacert`
  branch holds the gap, the ruling and its re-score trigger. The ruling names that row and not the
  tray.

**Out of scope**

- Any AIA or CRL-distribution-point fetch, in either direction. ADR 0078's offline-by-default
  reasoning holds here with full force and is not reopened.
- `VERIFY_CRL_CHECK_CHAIN` and `capath=` hashed-directory CRL loading. The chain flag half is no
  longer out of scope on the listeners that require a client certificate: §14 says where it is on. `harden_crl_check`'s own
  docstring (`tls_policy.py:237-247`) records that `capath=` was measured working while
  `cert_store_stats()["crl"]` reports zero for it, so the helper's liveness assertion would reject a
  working configuration. Anyone adding it needs a different proof.
- Any change to `apiclient/client.py:222` or `tray/probe.py:123`, which delegate chain building to the
  OS verifier through `truststore`. Whatever the OS does there, the engine neither configures nor
  observes it. **This bullet reaches the `truststore` branch of each and nothing else** (clarified
  2026-09-27, BACKLOG #1498). Both clients also have a `cacert` branch, which builds a stdlib
  `ssl.create_default_context(cafile=...)` context and is not `truststore`-backed. §7 listed the
  apiclient file as ungraded while this bullet scoped it out; the two spoke of different branches.
  §7.1 grades the apiclient's two branches separately. It grades the tray as one row, because
  neither of its branches carries a credential. The line numbers here are August's. Locate by symbol:
  `_build_verify_context` in `apiclient/client.py`, and `build_verify` in `tray/probe.py`.

## 6. What would trigger revisiting

Any one of these reopens the corresponding direction. None of them is speculative housekeeping; each
names a fact that is checkable.

1. **Any conforming interpreter or its OpenSSL grows a stapling surface.** Re-run the §1.2 probe with its positive controls. The trigger is deliberately not keyed to CPython: the project constrains the Python VERSION, not the implementation.
   A non-empty result on `SSLContext` or `SSLSocket` retires the runtime-blocked finding for
   direction 1 and turns it back into a build question. **Do not retire it on a release note; retire
   it on the probe.**
2. **pyOpenSSL, or an equivalent exposing OCSP handshake callbacks, becomes a declared core
   dependency for an unrelated reason.** The dependency argument in §2.1 is the larger half of the
   direction 1 cost; if something else pays it, only the soft-fail argument remains, and that one is
   about peer behaviour rather than about us.
3. **A deploying site reports a peer that requires a stapled response**, or a partner issues
   must-staple certificates to this engine. That converts the soft-fail objection into a concrete
   interoperability failure and makes an RFC 7633 must-staple **refusal** worth building: it depends
   on no peer behaviour, it needs no network, and `cryptography` is already core
   (`pyproject.toml:64`, resolved 50.0.0, `x509.TLSFeature` and `TLSFeatureType` verified present at
   OID 1.3.6.1.5.5.7.1.24). Note the ordering scar first: `api/tls.py:64-67` warns that a check
   placed beside `harden_verify_flags`, before the CA load, yields a context that refuses every
   client.
4. **The HTTP-family hops gain a pinned per-connection trust anchor**, or the availability objection
   in §2.1 is answered by an in-engine CRL refresh that does not fetch. Either removes a reason
   direction 2's file-CRL build was declined.
5. **A first deployment happens.** CLAUDE.md §0's beta framing is a stated fact with a stated
   expiry. Every conditional in §1.7 becomes a present-tense claim the day an adopter goes live, and
   this ADR must be re-read before that.
6. **The owner-accepted apiclient `cacert` row's re-score trigger fires.** §7.1's row states the
   trigger in the ruling's words.

## 7. ASVS linkage

**Requirement: ASVS 12.1.4 (L3), *certification* revocation** -- the standard's noun, quoted in full
at §1.1. A scorecard cell for 12.1.4 may cite this ADR as the reasoning for both graded directions,
provided it carries §1.1's caveat that those directions are this ADR's axes rather than the
requirement's. The vocabulary CLAUDE.md fixes applies: the subject is the engine, the record lives
elsewhere, and this ADR is neither.

What a cell may take from here:

- **Direction 1** is **runtime-blocked**, evidenced by the §1.2 probe with its positive controls, not
  by an absence of code.
- **Direction 2** is a **delegated residual with an enforced construction-time refusal**, evidenced at
  `config/tls_policy.py:963-973` and `:1040`, wired at **at least nine** sites (§1.5 rider 1; seven
  until BACKLOG #1498). A cell citing this **must also carry the §1.4 correction**: direction 2 is no
  longer *absent* in-engine, because BACKLOG #299 added an opt-in, default-off file CRL on originating
  hops. *Delegated residual* remains the right grade for the **default** posture; *absent* is not.
- **Direction 3** is **present and must not be counted toward either**, evidenced at
  `config/tls_policy.py:215-276`. **Its "exactly three call sites, all `PROTOCOL_TLS_SERVER`" evidence
  is stale** — seven at HEAD, four of them client contexts (§1.4). The three terminating sites that
  make direction 3 what it is are unchanged and still mTLS-only; cite those three by symbol, and do
  not cite the total.
- **The unguarded-hop population is LARGER THAN TWO. §7.1 GRADES ITS CONTEXT CONSTRUCTIONS, AND SOME HOPS ARE STILL UNGRADED** -- corrected 2026-08-23 and 2026-09-27. *This heading read "LARGER THAN TWO AND UNGRADED" until 2026-09-27.* Two hops are confirmed and evidenced below. A third citation, `transports/smart.py:183-184`, is **WITHDRAWN as a `ssl`-usage citation: that file has no `ssl` usage at all.** *The clause that used to follow — "and cannot carry a guard" — is RETRACTED, 2026-09-22.* It does not follow from the measurement and it was wrong: `refuse_unrevoked_verified_hop` takes a scheme and a url, never a context, so a hop riding urllib's shared opener carries the guard exactly as the four HTTP-family cells do. That hop **is** guarded as of BACKLOG #1498 (§4.3, correction 1). What the zero-`ssl` measurement correctly establishes is only that the file is not in the `harden_verify_flags` population. Separately, at least six further unguarded context constructions exist (`apiclient/client.py:214`, `store/postgres.py:729`, `rest.py:275`, `:296`, `soap.py:202`, `tls_policy.py:1218`) and **NONE of them has been graded** -- several are outbound client contexts where the answer may differ. *(Superseded 2026-09-27. §7.1 re-derived the population and graded its context constructions. None of those six anchors still points at a construction, and §7.1 maps each to the symbol it meant. "Unguarded" overstated several of them even then; §7.1 says which.)* **Do not scope this rider as a well-specified three-hop job.** The confirmed two were at
  `auth/oidc_http.py` and `logging_setup.py`; the build rider is §4.3.
  **Both of that confirmed pair are now GUARDED: the syslog forwarder under BACKLOG #1498 and the
  OIDC legs under BACKLOG #1887.** A cell citing this bullet must say *both hops of the confirmed
  pair are guarded*, and must keep this bullet's heading beside it: the wider population is still
  larger, and §7.1 grades several of its hops as needing a guard, so this is not a claim that no
  unguarded hop is known. *It said "one confirmed hop remains ungraded-and-unguarded" until
  2026-09-23, when the OIDC legs were guarded. It said the six further constructions were "untouched
  and still ungraded" until 2026-09-27, when §7.1 graded them under BACKLOG #1498.*

Anchor these to code, not to this ADR's line numbers. **This document is prose and will be edited;
the code is the evidence.** Nothing in this section is scorecard content, and nothing from the
scorecard is reproduced here.

### 7.1 The context constructions, graded (2026-09-27, BACKLOG #1498)

> **Added 2026-09-27 as an in-place amendment, measured at engine `origin/main` `800cb7461`.** The
> two token-endpoint rows were re-read at `50dcdc946`, after PR 1670 guarded the OAuth2 hop. It
> grades the population the bullet above called ungraded. It builds no guard. Each hop graded *needs a
> guard* is a follow-on change of its own, because a new construction-time refusal is a
> security-control change. Like the rest of §7, this is not scorecard content. **This subsection is
> the one place the grading's counts live;** every other section points here. The apiclient
> `cacert` row was re-graded on an owner ruling after this subsection first landed at `ad41441ec`
> (PR 1677). That version had six grades and two owner questions. The re-grade read, at `d8c97fa8a`, the
> `_build_verify_context` docstring in `apiclient/client.py` and `docs/REMOTE-CONSOLE.md`, and no
> other code.

**The six anchors above are stale, so the population was re-derived rather than copied.** None of
them still points at a construction. Checked against `3f18051b`, the commit this ADR's code
references name, they meant:

| §7's anchor | What it meant, by symbol | Graded below as |
|---|---|---|
| `apiclient/client.py:214` | the `cacert` branch of `_build_verify_context` in `apiclient/client.py` (`:222` was the `truststore` branch) | accepted by the owner |
| `store/postgres.py:729` | the `trust_server_certificate` branch of `_build_ssl` | verify-off |
| `rest.py:275` | `_insecure_opener` | verify-off |
| `rest.py:296` | `_expiry_relaxed_opener`, a VERIFYING opener that relaxes the expiry checks: at least the leaf's, the intermediates' and the trust anchor's validity periods, and a CRL's own window (CORRECTED 2026-11-03, BACKLOG #5089: this said only the expiry check) | guarded |
| `soap.py:202` | `_client_cert_opener`, which now builds through `build_verifying_client_context` | guarded |
| `tls_policy.py:1218` | the `verify=False` arm of `build_smtp_tls_context` (`:1216`, the verifying arm, is graded per caller below) | verify-off |

§1.3's table filed `rest.py:296` under the dev-escape openers. That was a mislabel. At `3f18051b`,
`:296` sits inside `_expiry_relaxed_opener`, which keeps verification on. So "six further unguarded"
overstated the list even when §7 wrote it. Two of the six were already guarded then, by the REST and
SOAP destinations' `refuse_unrevoked_verified_hop` calls, and three were verify-off.

**The instrument.** `git grep -n "create_default_context(\|SSLContext(" -- messagefoundry/` returned
48 lines. 21 are prose in docstrings and comments. **27 are constructions, in 13 files.** Positive
control: the same read finds the constructions already known to be guarded (`auth/oidc_http.py`,
`logging_setup.py`, the pinned-CA branch in `store/postgres.py`). So the pattern and the path are
live. Four more reads cover what that pattern cannot see:

1. every caller of `build_verifying_client_context`, which builds the context for the connectors;
2. `ldap3.Tls` in `auth/ldap.py`, where a library builds the context;
3. every user of rest.py's shared opener (`_no_redirect_opener` and `_NO_REDIRECT_OPENER`);
4. every caller of `build_asserted_https_handler`, which asserts urllib's own context.

**A construction shared by several hops is graded per hop.** For a shared construction the guard
lives in each caller, not in the construction. So the shared opener gets one row per caller, and
those rows do not all agree.

**The grades.** Each row gets exactly one of eight grades. *(This read "seven" until 2026-10-02.
The BACKLOG #2494 correction of 2026-09-30 added the eighth in the table but not in this list.)*
Once a hop graded *Needs a guard* has a tracking item, its row reads *Needs a guard, tracked by*
that item. Every such row names BACKLOG #2193. *(Until 2026-10-02 this read "No row names one
yet".)* #2193 lets its builder close a line as "should not be guarded". For any row here, that is a
proposed accept, and only an owner ruling makes it one.

- *Guarded* names the guard.
- *Needs a guard* is the default §4.3 prescribes for an unguarded verifying hop.
- *Verify-off* means the branch disables verification, so there is no verified peer to revoke. The
  control that owns it is ADR 0092's posture-keyed refusal unless the row names another.
- *Not a PHI or credential hop* means no message body and no credential crosses.
- *Scoped out by this ADR* names the section.
- *Owner question* stands where the honest answer might be an accept. **Only an owner ruling moves
  a row to accepted**, because only the owner ratified this ADR's accept half. No reader's grading
  does.
- *Accepted by the owner* means the owner ruled the gap acceptable. The row names the ruling's date,
  where it was given, and the trigger that reopens it. *(Added after `ad41441ec`, where this list had
  six grades and read "No row is graded as accepted".)*
- *Not a separate hop* means the construction builds the context another row's hop handshakes on,
  so that row's grade covers it.

| Construction or hop (file, symbol) | What crosses | Grade | Why |
|---|---|---|---|
| `transports/mllp.py`, `_mllp_ssl_context`, client arm, `tls_verify=true` | HL7 message bodies | **Guarded** | `RevocationHopGuard.capture` in the MLLP destination, taken only when the context verifies |
| `transports/mllp.py`, `_mllp_ssl_context`, client arm, `tls_verify=false` | HL7 message bodies | **Verify-off** | refused on an enforcing instance even with the escape set (#200) |
| rest.py's shared opener and `_expiry_relaxed_opener`; `transports/soap.py`, `_client_cert_opener`, as used by the REST, SOAP, FHIR and DICOMweb destinations | message bodies, and any credential the destination sends | **Guarded** | `refuse_unrevoked_verified_hop` in each destination's `__init__`, on its verifying branch, whichever opener serves the hop. *(Corrected 2026-10-04: BACKLOG #2188 is built. The guard now runs after the opener is built and reads it, so a CRL that reaches the hop relaxes the refusal. A hop behind an ECH sidecar, or one built with `tls_allow_expired`, hands the guard no opener and stays refused unless attested (§4.3). The note this replaces, added 2026-10-02, read: "open defect BACKLOG #2188. The guard runs before the opener is built, so a CRL that reaches the hop cannot relax the refusal.")* |
| `transports/smart.py`, `_TokenEndpointProvider._open_token_hop` (the shared opener, or a per-provider one), as used by `SmartBackendTokenProvider` (the SMART token endpoint) | the signed `client_assertion` | **Guarded** | `refuse_unrevoked_verified_hop`, called in `_open_token_hop` (§4.3, correction 1; one call site for both token hops since BACKLOG #2115). *(Corrected 2026-10-04: BACKLOG #2169 is built, on this row and the OAuth2 row below. With an ECH sidecar set, the guard is handed no opener, so a CRL cannot relax the refusal (§4.3). The note this replaces, added 2026-10-02, read: "open defect BACKLOG #2169, on this row and the OAuth2 row below. With an ECH sidecar set, the guard reads a context that never checks the token peer, so a CRL can relax the refusal.")* |
| the same `_open_token_hop`, as used by `OAuth2ClientCredentialsProvider` in `transports/http_auth.py` (the OAuth2 client-credentials token hop) | the client secret, the access token | **Guarded** | the same `refuse_unrevoked_verified_hop` call (BACKLOG #2112, PR 1670). It was unguarded at `800cb7461`. `http_auth.py` builds no opener of its own since BACKLOG #2115 |
| the shared opener, as used by `FhirLookupExecutor` in `transports/fhir.py` (the `fhir_lookup` read) | a static bearer or basic credential, or a SMART-minted access token; FHIR resources back | **Guarded** | `refuse_unrevoked_verified_hop` in `FhirLookupExecutor.__init__`, on the verifying branch, called after that lookup's opener is built and handed it, so a `[tls].crl_file` that reaches the lookup's own context relaxes the refusal. The attestation is the lookup's typed `tls_revocation_attested`, mirrored into its settings by the runner. *(Graded "Needs a guard, tracked by #2193" until 2026-10-04, when BACKLOG #2193 built it. It read: "the file's only revocation call is in the FHIR destination. A lookup connection is not a destination".)* |
| `transports/ai_broker.py`, `AiBroker.__init__`, through `_ai_endpoint_opener`: the shared opener, or, when the `[tls]` anchor narrows, the anchored opener the app's slot holds (one built for the call where the broker has no slot) | the `[ai]` API key; code sent for assistance | **Guarded** | `_refuse_an_unrevoked_ai_hop`, which `AiBroker.__init__` calls last, after every other refusal. It asks `RevocationHopGuard.capture(...).disposition()` on the context of the opener the broker dials through, and acts on the answer with the hop's own texts. `_ai_endpoint_opener` resolves the instance `[tls]` policy, which the `POST /ai/chat` route hands the broker where the app holds one (the `[ai].endpoint_revocation_attested` entry of [SECURITY-LOOSENING.md](../SECURITY-LOOSENING.md) says which apps do), so there `[tls].internal_ca_file`, under `[tls].trust_anchor_mode` `augment` or `pinned`, and, where it is set, `[tls].crl_file` reach an endpoint whose host does not read as loopback, in the reading `_refuse_an_unrevoked_ai_hop` states, on that anchored opener. Where the resolved anchor narrows nothing, at least with no policy, with neither file set, with `internal_ca_file` alone under `system`, or for a loopback endpoint, it is the shared opener, which loads no CRL. Where the host does not read as loopback it crosses an enforcing posture on that CRL or on `[ai].endpoint_revocation_attested` with its mandatory reason, and an unknown posture counts as enforcing, as on the Vault hops (§12). *(CORRECTED 2026-12-03, BACKLOG #8413: the clause on which apps hold the policy now links to that entry. It read "(an engine started by `messagefoundry serve`; an embedder's `create_managed_app` holds none unless it passes `tls_settings`, and a direct `create_app` none unless its embedder passes `tls_settings` or sets `app.state.tls_settings`)". This row was also changed on 2026-11-25 for BACKLOG #5527 with no record of its text until then. Its first cell read "`_endpoint_opener`: the shared opener, or one held anchored opener when the `[tls]` anchor narrows". Its Why named `_endpoint_opener`, did not name `create_managed_app`, and read "on that anchored opener; with neither, it is the shared opener, which loads no CRL".)* *(Corrected 2026-11-25, BACKLOG #5527: two clauses here named a place rather than the host reading. One read "reach an endpoint that is not loopback on that anchored opener". The other read "Off the box it crosses an enforcing posture on that CRL or on `[ai].endpoint_revocation_attested` with its mandatory reason", which an endpoint on this machine spelled so that it reads as remote, such as `localhost.`, does not meet.)* *(Graded "Guarded by attestation, by owner ruling 2026-10-27; no CRL lever is built" until 2026-11-10, when BACKLOG #5527 threaded the `[tls]` policy to the broker. Its Why read: "on the context of the opener the broker dials through, today the shared opener, which loads no CRL, and acts on the answer with the hop's own texts. Off the box it crosses an enforcing posture only on `[ai].endpoint_revocation_attested` with its mandatory reason". The note of 2026-11-10 below says how.)* *(Graded "Needs a guard, tracked by #2193" until 2026-10-30, when BACKLOG #2193 slice (e) built it. It read: "no revocation call in the file".)* |
| `transports/email.py`, through `build_smtp_tls_context` | message bodies, the SMTP AUTH credential | **Guarded** | `RevocationHopGuard.capture` in the EMAIL destination |
| `auth/oidc_http.py`, `build_idp_opener` | the client secret, the authorization code | **Guarded** | `_refuse_idp_revocation` in `auth/service.py` (BACKLOG #1887) |
| `logging_setup.py`, `_build_tls_context`, `forward.tls_verify=true` | audit records | **Guarded** | `_refuse_forward_revocation` (BACKLOG #1498, §4.3) |
| `logging_setup.py`, `_build_tls_context`, `forward.tls_verify=false` | audit records | **Verify-off** | owned by the #200 `forward_hop_disposition` gate in `serve` |
| `store/postgres.py`, `_build_ssl`, the pinned-CA branch and the system-trust branch (asyncpg built that one's context until BACKLOG #300) | the whole PHI store | **Guarded** | `_refuse_store_revocation` |
| `store/postgres.py`, `_build_ssl`, `trust_server_certificate` branch | the whole PHI store | **Verify-off** | refused on an enforcing instance before any context is built |
| `transports/rest.py`, `_insecure_opener` | message bodies | **Verify-off** | the dev escape, clamped by ADR 0092 |
| `config/tls_policy.py`, `build_smtp_tls_context`, `verify=False` arm | message bodies, alerts | **Verify-off** | EMAIL and DIRECT refuse it through ADR 0092's clamp. The alert sink cannot read that clamp, so on an enforcing instance the serve gate refuses it unless `[security].allow_unverified_alert_smtp_tls` is set |
| `transports/dicom.py`, `_client_ssl_context` (the C-STORE SCU) | imaging objects | **Guarded** | `RevocationHopGuard.capture` in `DicomScuDestination.__init__`, taken whenever TLS is on (this connector has no verify-off arm) and handed the context the association dials with, so a `[tls].crl_file` that reaches it through the trust anchor relaxes the refusal. *(Note 2026-10-30: not on a context that sets `tls_allow_expired`, which hands the guard no context, by §13.)* *(Note 2026-11-03: such a context is now handed to the guard with `expiry_relaxed=True`, which drops its CRL credit instead; §13's note of that date.)* *(Graded "Needs a guard, tracked by #2193" until 2026-10-04, when BACKLOG #2193 built it. It read: "a verifying PHI hop. Its only hop guard is an `InsecureHopGuard`, taken when TLS is off. An opt-in CRL can already reach it through `[tls].crl_file` on the trust anchor".)* |
| `transports/remotefile.py`, `_ftps_ssl_context`, verifying arm, as used by `RemoteFileDestination` (the FTPS upload) and `RemoteFileSource` (the inbound FTPS poll) | message files, the FTP login | **Guarded** | `RevocationHopGuard.capture` in `_guard_ftps_revocation`, which `RemoteFileDestination.__init__` and `RemoteFileSource.__init__` each call after the client is built, handing it that client's own context; taken only when the context verifies. The poll's attestation is the inbound's typed `tls_revocation_attested` pair, which the runner's `_source_config` carries onto its `Source`. *(Corrected 2026-10-28: BACKLOG #2193 slice (a) guarded the poll. Until then this cell graded the upload alone and said the poll still needed a guard; that text is kept below, marked superseded.)* *(Graded "Needs a guard, tracked by #2193" until 2026-10-04, when BACKLOG #2193 built it. It read: "the same shape as the SCU. The file's only hop guard is an `InsecureHopGuard` for anonymous plain FTP". The row named no caller until then.)* *(Superseded 2026-10-28, kept as the record: "`RemoteFileSource`, the inbound FTPS poll, builds its context through the same function and still NEEDS A GUARD. It is not covered by this grade, and it stays tracked by #2193's FTPS line, which is open for the poll. A CRL can reach that context now: on the verifying arm, `[tls].crl_file` loads onto it for any non-loopback host. Nothing refuses the poll when no CRL is set, so the guard is still needed.")* *(Corrected 2026-10-07: engine PR 2065, vault BACKLOG #2370, gave `Source` a `trust_anchor_policy`, which the runner's `_source_config` fills and `RemoteFileSource` passes to `_make_client`. The text this replaces read: "No CRL can reach that context today: the poll passes no trust policy, and `Source` carries none".)* |
| `transports/remotefile.py`, `_ftps_ssl_context`, `tls_verify=false` arm | message files of an anonymous hop | **Verify-off** | refused on an enforcing instance even with the escape set. A credentialed hop is refused outright in every posture, so no FTP login crosses this arm (vault BACKLOG #2636, CORRECTED 2026-10-06: this row listed the FTP login) |
| `auth/ldap.py`, `ldap3.Tls` in `_server`, `ad_tls_verify=true` | the service-account and user passwords | **Guarded** | `RevocationHopGuard.capture` in `_refuse_ad_revocation`, which `LdapAuthenticator.__init__` calls after the `NarrowedTls` is built, handing it a context that `NarrowedTls`'s factory builds, the recipe every bind's `wrap_socket` runs. Its CRL is the hop's own `[auth].ad_tls_crl_file`, which the factory loads on every bind, failing closed on a file it cannot load; `[tls].crl_file` does not reach it. Built outside the connector gate like the OIDC legs, so `AuthService` and the privilege probe pass it the posture. No attestation exists for this hop, by the owner ruling of 2026-10-27. *(Graded "Needs a guard, tracked by #2193" until 2026-10-28, when BACKLOG #2193 slice (b) built it. It read: "a verifying credential hop, built outside the connector gate like the OIDC legs. **No CRL setting reaches it.**" CORRECTED 2026-09-30 before that: "`ldap3.Tls` holds no `SSLContext`, so `harden_crl_check` has nothing to act on". Since BACKLOG #2494 the engine builds that context.)* |
| `auth/ldap.py`, `ad_tls_verify=false` | the same passwords | **Verify-off** | refused in every posture, with no escape (vault BACKLOG #3230, CORRECTED 2026-10-12: this read "refused on an enforcing instance (#329)") |
| `config/tls_policy.py`, `assert_ldap3_tls_suites` | the same passwords | **Not a separate hop** | since BACKLOG #2494 it builds the context the LDAPS row above handshakes on; it was a replica that never handshook (CORRECTED 2026-09-30). Since BACKLOG #2193 it also loads `[auth].ad_tls_crl_file` onto that context |
| `pipeline/alert_sinks.py`, `send_plain_email`, through `build_smtp_tls_context` | alert bodies and per-user security-event notices (`pipeline/security_notify.py` sends through it too), the SMTP AUTH credential | **Guarded when it carries a login; declined without one, by owner ruling 2026-10-27** | `RevocationHopGuard.capture` in `_refuse_alert_smtp_revocation`, which `EmailTransport.__init__` and `SecurityEventNotifier.__init__` each call when `[alerts].email_username` is set, handing it a context built by the recipe every send runs, from the same arguments. `[tls].crl_file` reaches that context through the trust anchor where the caller hands the sink a `[tls]` policy, so a CRL that loads relaxes the refusal; a sink built with none gets no CRL, whatever the file says, and its refusal says so. The other lever is the `[alerts].email_tls_revocation_attested` pair. *(Corrected 2026-11-25, BACKLOG #5527: this read "`[tls].crl_file` reaches that context through the trust anchor, so a CRL that loads relaxes the refusal", with no condition.)* Built outside the connector gate, so the API lifespan, the alerts test send and the offline notifier pass the posture. **Declined: a hop with no login**, which carries no credential, so it takes no guard. *(Graded "Needs a guard, tracked by #2193" until 2026-10-30, when BACKLOG #2193 slice (c) built it. It read: "a verifying credential hop with no revocation guard, built outside the connector gate".)* |
| `pipeline/alert_sinks.py`, `_build_no_redirect_opener`, through `build_asserted_https_handler` (the alert webhook) | alert bodies; a Slack or Teams hook carries its secret in the URL | **Guarded by attestation, by owner ruling 2026-10-27; no CRL lever is built** | `RevocationHopGuard.capture` in `_refuse_webhook_revocation`, which `WebhookTransport.__init__` calls for an https URL, with no context: no CRL can reach the opener. The only lever is the `[alerts].webhook_tls_revocation_attested` pair. *(Graded "Needs a guard, tracked by #2193" until 2026-10-30, when BACKLOG #2193 slice (d) built it. It read: "a verifying credential hop with no revocation guard".)* |
| `transports/direct.py`, through `build_smtp_tls_context` | S/MIME-protected bodies, the SMTP AUTH credential | **Guarded** | `RevocationHopGuard.capture` in `DirectDestination.__init__`, taken when a username is set, called after the context is built and handed it. That is the AUTH credential leg. A DIRECT hop with no username sends no credential and takes no guard: the shipped comment's S/MIME reasoning covers that case, and its wording now says so. *(Graded "Owner question" until 2026-10-04, when BACKLOG #2193 built the credential leg. It read: "a shipped comment declines the guard because S/MIME protects the body. That reason covers the body. It does not cover the AUTH credential when a username is set. (Added 2026-10-02.) #2193 tracks this row with a checklist line: guard the AUTH credential leg, and leave the S/MIME decline as it is. Manager batch 164 chose that line, as #2193 records. Building it reverses the shipped decline for the credential leg, and the grade then moves to Guarded. Declining it is an accept, which needs an owner ruling".)* |
| `apiclient/client.py`, `_build_verify_context`, `truststore` branch | session credentials | **Scoped out by this ADR** | §5 and §9: the OS verifier builds the chain |
| `apiclient/client.py`, `_build_verify_context`, `cacert` branch | the login password, session tokens, message views | **Accepted by the owner (owner ruling 2026-09-27)** | a stdlib context, so §5 does not reach it. `RevocationHopGuard` keys on the engine's hop posture, which a client process does not hold, so no existing guard fits. Pinned to the engine's own self-signed certificate (ADR 0172), it has no issuer to revoke it. Pinned to a CA bundle, a revoked engine certificate would still verify. The owner accepted that CA-bundle gap. The ruling was an AskUserQuestion answer in Manager session `1a2e1f9a-6106-48d4-b09f-4f97d75d8780`. **Re-score trigger, in the ruling's words: "when the engine binds beyond loopback or a CA-bundle pin becomes the documented setup".** Both already exist as opt-ins. Remote access is supported and off by default (`docs/REMOTE-CONSOLE.md`). The `_build_verify_context` docstring says `cacert` takes a CA bundle or a self-signed engine certificate. The ruling does not say whether a site taking an opt-in fires the trigger. *(Graded Owner question at `ad41441ec`.)* |
| `tray/probe.py`, `_pinned_context` and `build_verify` | nothing | **Not a PHI or credential hop** | tokenless `GET /health` and `GET /ui` only |
| `verify/smoke.py`, `live_smoke_ssl_context` | a synthetic message | **Not a PHI or credential hop** | the verifier sends a fabricated ADT to the engine's own inbound |
| `config/tls_probe.py`, `_offer_context` | nothing | **Scoped out by this ADR** | §4.2. It is also verify-off by design |
| `config/tls_policy.py`, the probes in `kex_groups_report`, `validate_tls_ciphers` and the `_STOCK_SECURITY_LEVEL_*` constants; `api/tls.py`, `_why_generated_pair_is_unusable` | nothing | **Not a PHI or credential hop** | each builds a context to read a property and never handshakes |
| `api/tls.py`, `build_api_ssl_context`; `transports/mllp.py`, `_mllp_ssl_context`, server arm; `transports/dicom.py`, `_server_ssl_context` | (terminating) | **Scoped out by this ADR** | the engine is the TLS server. These are directions 1 and 3 (§1.4, §1.5), not the originating question §7 asked |

**What these reads cannot see, and did not grade.** Some hops build no Python TLS context at all. A
driver or a library builds it, so none of the reads above names them. **At least these have that
shape, and none carries a revocation guard:**

- the SQL Server store (`store/sqlserver.py`), whose ODBC connection string asks for a verified
  certificate. It carries the whole PHI store on that backend;
- the DATABASE connector and its `db_lookup` reads (`transports/database.py`), the same ODBC shape;
- the DATABASE reference-sync source (`_load_database_source` in `pipeline/reference_sync.py`), a
  separate dial through the same `_build_dsn` and its own pool;
- the Vault Transit cipher (`store/crypto_transit.py`), which sends message bodies to Vault to
  encrypt;
- the Vault secret provider (`config/secretprovider_vault.py`) and key provider
  (`store/keyprovider_vault.py`), both through `hvac` and `requests`.

Grading them is a separate pass, tracked by BACKLOG #2194 for these hops only. Note one fact the
pass will meet: no CRL reaches the two `requests`-based Vault clients today, because both build a default `TrustAnchorPolicy`, which carries none.
`requests_verify_from_anchor` in `tls_policy.py` would refuse an anchor's `crl_file` if one ever
reached them.

**Note 2026-10-28: the LDAPS AD bind is guarded (BACKLOG #2193 slice (b), owner ruling 2026-10-27).** The LDAPS row of the table above says how. The counts paragraph below names LDAPS as one of its seven hops; it no longer needs a guard. Two facts the row does not carry. A Kerberos sign-in adds no hop: the SPNEGO acceptor reads a ticket the browser sent and builds no TLS context, and the directory lookups a Kerberos or OIDC sign-in makes are binds over this one guarded context, since every bind in `auth/ldap.py` is an ldap3 SIMPLE bind. And `messagefoundry check` has no leg for this guard, where it reports the OIDC legs' through its required `oidc-revocation` leg (BACKLOG #2131). At least `serve`, `provision-admin` and `messagefoundry check-privileges` reach it. This note does not re-check the paragraph's other counts.

**The counts.** At least seven hops need a guard: the FHIR lookup, the AI broker (guarded by
attestation since 2026-10-30, see the note of that date below, and crossing on a set `[tls].crl_file`
too since 2026-11-10 where the `[tls]` section reaches the app and the endpoint host is not
loopback as `is_loopback_hop_host` reads it, BACKLOG #5527), the DICOM SCU,
FTPS, LDAPS (guarded since 2026-10-28, see the note above), the alert and security-notice SMTP hop,
and the alert webhook. BACKLOG #2193 tracks
all seven, one checklist line per hop. No row in this table needs an owner answer now. DIRECT,
the last that did, is graded *Guarded* since BACKLOG #2193 built its credential leg on 2026-10-04.
*(Until 2026-10-11 this read "One row needs an owner answer: DIRECT. #2193 also tracks it, and its
row says what stays open." This paragraph's other counts were not re-checked on 2026-10-11.)* One row is accepted by the owner: the apiclient `cacert` branch
(2026-09-27). *(At `ad41441ec` this read "Two rows need an owner answer".)* At least six
hops fall outside the reads and are ungraded. BACKLOG #2194 tracks grading the hops listed above.
*(Until 2026-10-02 this paragraph read "This ADR names no tracking item for any of them, so they
are named here by subject only. Check the backlog ledger before filing one.")* **Do not read
this table as a count of verifying hops.** Per SDS-3.6, it is "at least these".

**Note 2026-10-28: the inbound FTPS poll is guarded (BACKLOG #2193 slice (a)).** The remotefile row of the table above says how. One fact it does not: a `tls_allow_expired` FTPS hop, either direction, hands the guard no context, so a CRL cannot relax it, as on REST (BACKLOG #2188). *(Note 2026-11-03: it now passes its context with `expiry_relaxed=True`, which drops the CRL credit, so a CRL still cannot relax it; §13's note of that date.)* The counts paragraph above names FTPS as one of its seven hops; both directions of it are now guarded. Of the seven, at least the AI broker, the alert and security-notice SMTP hop and the alert webhook stay open on #2193; LDAPS is guarded too, as the note above says. This note does not re-check the paragraph's other counts.

**Note 2026-10-30: the alert SMTP login and the alert webhook are guarded, and the SMTP hop with no login is declined (BACKLOG #2193 slices (c) and (d)).** The two `pipeline/alert_sinks.py` rows of the table above say how. The ruling is the owner's delegation of 2026-10-27, decided by the batch 453 Manager (decision log `d20261028T002738077-d931ce`): guard every credential-bearing hop, and decline only the credential-free variant. Three facts the rows do not carry.

- **The decline, recorded here as #2193 asks.** An `[alerts]` SMTP hop with no `email_username` sends no SMTP AUTH, so no credential crosses it, and it takes no revocation guard. The security notifier's hop is the same hop and is declined on the same terms. A revoked relay certificate on that hop is still accepted with no refusal; what it would expose is the alert bodies and the per-user notices, not a credential.
- **The webhook follows section 12's lever, and since the same day's alignment its posture rule too.** Its one lever is a typed `[alerts]` pair with a mandatory reason, named by `security_loosenings()`, as on the Vault hops. It decides through `RevocationHopGuard`, as the LDAPS bind and the OIDC legs do and the Vault guard does not. *(Corrected the same day, by the batch 453 Manager's alignment decision: this said a build with no posture, stamped or passed, is the unstamped no-op rather than judged as enforcing.)* Both alert guards now follow section 12's posture rule too: with no posture passed and none stamped they hand the guard an enforcing one (`_alert_hop_posture`), as the AI broker does. `RevocationHopGuard` itself is unchanged, so the FTPS and LDAPS guards of slices (a) and (b) keep their merged behaviour, a no-op with no posture. At least the API lifespan, the alerts test send and the offline notifier (which derives the instance's own posture when its caller passes none) hand it a posture. `tests/test_alert_revocation_guard.py` pins that the engine builds it names pass a posture keyword; a name that is always `None` would still pass that pin.
- **`messagefoundry check` builds neither hop**, so it reports neither refusal. The loosening report names a set pair.

The counts paragraph above names the alert SMTP hop and the alert webhook among its seven. The webhook is now guarded; the SMTP hop is guarded only when it carries a login, and the hop with no login is declined, not guarded. The AI broker, also among the seven, is guarded too, as the next note says. This note does not re-check the paragraph's other counts.

**Note 2026-10-30: the AI broker endpoint is guarded by attestation (BACKLOG #2193 slice (e), owner ruling 2026-10-27, on the §12 pattern).** The AI broker row of the table above says how. The ruling, as the batch 453 Manager recorded it under the owner's delegation: the webhook and the AI broker "get attestation-pair guards on the ADR 0173 section 12 pattern". So the lever is a settings pair, `[ai].endpoint_revocation_attested` with `[ai].endpoint_revocation_attested_reason`, refused at load unless the two travel together; the hop refuses under enforce unless it is set; an unknown posture counts as enforcing; `security_loosenings()` names a set pair with its reason; and no CRL lever is built. *(Superseded 2026-11-10 on the CRL lever, kept as the record: BACKLOG #5527 built it, and the note of 2026-11-10 on the AI broker below says how. The attestation pair and every other fact in this note stand.)* Four facts the row does not carry. The broker is built per request, so the refusal comes at `POST /ai/chat`, answered 503, and not at start; `messagefoundry check` builds no broker and has no leg for this pair. Each crossing line is written once per process for each endpoint host. `MEFOR_TLS_REVOCATION_ATTESTED` does not cross this hop under an enforcing or unknown posture (BACKLOG #299). A later CRL lever could start at the context the guard already reads, but it would need a context of its own: the shared opener is never handed a CRL. *(That later lever is built, 2026-11-10, BACKLOG #5527: the broker dials a held anchored opener whenever the `[tls]` anchor narrows, and the shared opener is still never handed a CRL.)* The counts paragraph above names the AI broker as one of its seven hops; it no longer needs a guard. The alert webhook and the alert and security-notice SMTP hop with a login are guarded too, as the note above says; that SMTP hop with no login is declined there. This note does not re-check the paragraph's other counts.

**Note 2026-11-10: the `[tls]` policy reaches the AI broker endpoint, and `[tls].crl_file` is its CRL lever (BACKLOG #5527).** This is the later CRL lever the note of 2026-10-30 and §12 foresaw. The owner ruling of 2026-10-27 (decision d20261028T002738077-d931ce, recorded by the batch 453 Manager under the owner's delegation) chose the attestation pair and *"no CRL lever is built"*; §12 reads that choice as a statement about that build, not about the hop. The broker used to dial rest.py's shared opener on the OS trust store, so neither `[tls].internal_ca_file` nor `[tls].crl_file` reached the hop. A deploying site that set `[tls].trust_anchor_mode = "pinned"` would have had its AI endpoint verified against every public root, and a site that set `[tls].crl_file` would have had that CRL silently skipped on this hop, refused under enforce and crossed on attestation or warn with the certificate unchecked. What was built, located by symbol:

- `POST /ai/chat` in `api/app.py` hands `ai_broker_from_settings` the `[tls]` policy the app stashes, as the alerts test send does. A direct `create_app` holds none unless its embedder passes `tls_settings` or sets `app.state.tls_settings` (BACKLOG #5527 item 8), and none resolves as the empty policy does.
- `_ai_endpoint_opener` in `transports/ai_broker.py` (named `_endpoint_opener` until BACKLOG #5527 item 22) resolves the anchor through rest.py's `http_family_trust_anchor`, which each HTTP-family hop uses, with no connection CA. An anchor that narrows gets an anchored opener, built through rest.py's `_no_redirect_opener` (since BACKLOG #8413 item 8, by way of its `_verifying_opener`, which chooses between the two openers) and held as the next bullet but one says. One that narrows nothing gets the shared opener, which is never mutated. A loopback endpoint takes neither file, the exemption `resolve_trust_anchor` gives every hop.
- The guard is unchanged. It already read `crl_checked` off the context of the opener the broker dials, so a CRL that reaches that context crosses an enforcing posture with no attestation and logs no attested crossing line. Its refusal text now offers `[tls].crl_file` beside the attestation pair, on the terms the next bullet but one states.
- The broker is built per request, but its anchored opener is held: one slot for each app, keyed on the resolved anchor, which that app's requests share. *(Corrected for BACKLOG #5527 items 3 to 5: this read "one slot for the process, keyed on the resolved anchor, which every request shares". `create_app` now puts an `AiOpenerSlot` on `app.state.ai_opener_slot`, so two apps in one process no longer evict each other's opener. The `_ai_endpoint_opener` docstring says when the slot is emptied, what else can hold the opener, how long a dropped one keeps its `loaded_crls` record, and what a broker built with no slot does.)* *(CORRECTED 2026-12-03, BACKLOG #8413: the note before this one restated that docstring, and its "no process-wide holder keeps the opener" is withdrawn as wider than what is pinned. What is pinned is that the context goes once a finished request's app drops its slot (`test_nothing_outside_the_app_holds_its_anchored_opener`). After "each other's opener" it read ", the next assist call whose anchor narrows nothing empties the app's slot, and no process-wide holder keeps the opener; beyond the app's state, at least the broker of an assist call in flight holds it too, and an opener no longer held keeps its `loaded_crls` record until the cyclic collector frees it; the engine's expiry monitor, and `crl_reload` on a newly changed file, collect before they read that record. A broker built with no slot holds only an opener it built itself, for its own lifetime.")* So its context is a live hop like a connection's: `loaded_crls` records the CRL it holds, the expiry monitor judges that copy, and `crl_reload` brings it current when the file is replaced. A replacement `crl_reload` refuses, and a CA file changed in place, take a restart, as on a connection. A changed `[tls]` policy builds a new one.
- The refusal offers `[tls].crl_file` only to a broker handed a `[tls]` policy, and the warn line names it on the same terms; a direct `create_app` hands none unless its embedder passes `tls_settings` or sets `app.state.tls_settings`, and with none, setting it would change nothing.
- The CRL is instance-wide. `VERIFY_CRL_CHECK_LEAF` refuses a peer whose issuer has no CRL in the file, so once `[tls].crl_file` is set, an AI endpoint it reaches (its host, as `hop_url_host` takes it from the URL, not loopback as `is_loopback_hop_host` reads it, on an app the `[tls]` section reaches, such as one `serve` starts) under a public CA the file does not cover fails its handshake. *(Corrected 2026-11-25, BACKLOG #5527: this read "(off-box, on an app ...". The host is read as spelled, so an endpoint on this machine spelled `localhost.` is not loopback here, and a URL holding `[::1]` is.)* The attestation pair does not change that: it lifts the refusal, not the CRL on the context. That is the trade every hop `[tls].crl_file` reaches makes, and there is no per-hop opt-out. Such a site puts the endpoint issuer's CRL in the file, or leaves `[tls].crl_file` unset and attests.
- `security_loosenings()` still names a set attestation pair. Its text states the three conditions a CRL check needs (`[tls].crl_file` set, the `[tls]` section reaching the app, an endpoint whose host does not read as loopback), and claims no CRL check on at least a loopback endpoint or an app the section never reached, such as a direct `create_app` whose embedder did neither. `tests/test_ai_broker_revocation_guard.py` pins at least the route's threading, the anchor reaching the context, the shared-opener and loopback arms, the held opener and its `loaded_crls` record, the anchored opener's redirect refusal, and both refusal texts. Its section *a real handshake through the broker's own context* drives in-memory handshakes against the context the broker dials with, so at least these are pinned on a handshake: the instance-wide failure above, only for an endpoint whose issuer is trusted as `[tls].internal_ca_file` under `pinned` (`test_a_tls_crl_that_misses_the_endpoint_issuer_fails_the_handshake_closed`); a revoked leaf refused where `[tls].crl_file` lists it and accepted where none is set; and `pinned` refusing an endpoint under an OS root. No handshake test in `tests/test_ai_broker_revocation_guard.py` pins the instance-wide failure for an endpoint under an OS root, the public-CA case, under `augment` or `system`. The lifespan of `create_managed_app` stashes the `[tls]` section it is handed at start, where the route and the alerts test send read it; `test_the_managed_app_hands_the_broker_the_tls_section_it_was_given` pins that for `POST /ai/chat` through the lifespan (BACKLOG #5527 item 8). No test here pins the alerts test send's reading of it.

**Note 2026-11-10: the SMTP decline does not rest on an alert body being PHI-free, and an alert
body is not PHI-free in the shipped code (BACKLOG #5021).** The decline in the 2026-10-30 note on
slices (c) and (d) rests on no credential crossing the hop. What a body carries is in the [PHI.md
logging inventory](../PHI.md#logging-inventory-1611--1623): its row for the `[alerts]` SMTP
transport (row 11) and its row for the security-event notifier (row 12). The owner ruled on
2026-11-09 (decision record `d20261110T081839838-3120c4`, stamped in UTC on 2026-11-10) that the
decline stands, and that alerts are to be made PHI-free by routing every off-box alert through
one key allowlist. That allowlist is not built in the shipped code; it is the off-box alert key
allowlist row, unallocated. The same ruling holds that the PHI-free alert claims in
[ADR 0133](0133-alert-escalation-tiers-schedule-aware-thresholds-and-content-triggered-alerts-the-56-remainder.md)
and [ADR 0044](0044-operator-alert-state.md), false in the shipped code, become true again once
that allowlist is built. A key allowlist filters only the alert copies routed through it, so
those claims can become true only for those copies. The allowlist's own row has to say which
copies it routes. The other copies of an alert's text are not made PHI-free by it, and at least
these stay as the shipped code has them: the stored `alert_instance.reason` and
`connection_event.reason`, which a remote store or an audited reveal can still carry off the box
(a remote store holds both columns ciphered when a store key is set, as their data-at-rest rows
say; BACKLOG #8194 item 5),
and the `LoggingAlertSink` line, which goes into the application log and from there wherever that
log goes, unless the allowlist is built to cover that path too. The PHI.md logging inventory rows
7, 8 and 13 and the [data-at-rest inventory](../PHI.md#2-where-phi-lives--data-at-rest-inventory)
rows for those two columns say what each holds and where it goes. That limit is a reading of
what a key allowlist can do, set by the Manager 30df8519 brief under BACKLOG #5021, and recorded
after this note was first written as class B decision record `d20261110T123522020-1d15e4` (BACKLOG
#8194 item 9); it is not part of the owner ruling. Separately, a Manager decision (class B, Manager 30df8519, decision
record `d20261110T082816880-1913c6`), not the owner ruling, names two exemptions stated beside,
or justified by, a PHI-free alert body, to be re-checked against that allowlist once it is built:
[ADR 0029](0029-email-smtp-destination.md)'s decline to gate the sender domain of the `[alerts]`
sink and the security notifier, and the `[alerts]` sinks sitting outside `[egress]`
deny-by-default ([DEPLOYMENT.md](../DEPLOYMENT.md)). The owner has since accepted the risk of
keeping both exemptions until that allowlist is built, in a record that orders the re-check as a
step on the allowlist's row (decision record `d20261110T123520455-794670`, class C, 2026-11-10;
BACKLOG #8194 item 12). This note does not establish that no other exemption rests on that
premise.

**Note 2026-10-04: the hops outside the reads, graded by name (BACKLOG #2194).** Read at engine
`76355472a`. This note grades the hops the list above left ungraded. It builds no guard, documents
no driver control and records no accept. Each fact carries its source: *code* was read in the
engine at that commit, *measured* was run there, *documentation* was read on the vendor's page on
2026-10-04, and *not established* means none of those settles it.

**At least three statements above need a correction, and this note does not edit them.** It is
appended whole, so the older text carries no marker in place. Read this note beside it.

- "At least six hops" becomes eight rows when graded by name. DATABASE has two dialects that verify
  differently, and `db_lookup` is a dial of its own.
- "Some hops build no Python TLS context at all" no longer holds for the three Vault hops. Since
  BACKLOG #300 the engine builds the context each Vault handshake runs on (*code*). The five ODBC
  hops still build none (*code*).
- "The two `requests`-based Vault clients" are two `_build_client` functions with at least five
  callers (*code*). The Vault rows below name them.

**The instrument.** `git grep -c "RevocationHopGuard\|refuse_unrevoked"` returned no hit in each of
eight files: `store/sqlserver.py`, `transports/database.py`, `config/db_lookup.py`,
`pipeline/reference_sync.py`, `store/keyprovider_vault.py`, `store/crypto_transit.py`,
`config/secretprovider_vault.py` and `transports/strict_requests.py`. Control: the same pattern
returns 3 for `store/postgres.py` and 6 for `transports/rest.py`. A per-file zero cannot see a
guard that lives in a caller, as the OIDC guard does in `auth/service.py`. So the same pattern was
also run over all of `messagefoundry/`. It hits 15 files, and none of them guards a hop in this
note.

**The interim grades.** These rows use two grades that are not among the eight above. The Manager
that dispatched this pass is taking the choice between BACKLOG #2194's outcomes to the owner, so
this note makes none. *(The owner has since ruled on the ODBC rows, so their grade is no longer
interim; see the paragraph below the table. Until 2026-10-11 the table's last column read "Interim grade".)* In the terms
of the list above:

- *Named gap, by owner ruling R6 of `ASVS-OWNER-RULINGS-2026-10-05.md`* is an unguarded hop the
  owner has ruled on. It is **not** an accept, and the paragraph below the table says why. It
  stands where *Owner question* did, with the question answered. *(Until 2026-10-11 this grade
  read "No revocation check in the engine, driver behaviour not established, DECISION PENDING".
  This bullet said it "stands where *Owner question* does: the honest answer might be an
  accept".)*
- *No revocation check, a guard is possible* is an unguarded verifying hop. Section 4.3's default
  for one is *Needs a guard*, and the LDAPS row above carried that grade with no CRL setting
  reaching it either, until BACKLOG #2193 guarded it on 2026-10-28. These rows read *Needs a guard, tracked by* an item once one names them.
  *(Since 2026-10-13 no row in this note carries this grade. The three Vault rows read *Guarded
  by attestation*, which §12 defines.)*
- The weakened arms the rows mention are *Verify-off* in the list's terms, and need no decision.

| Hop (file, symbol) | What crosses | How it verifies the peer | Revocation check | Grade |
|---|---|---|---|---|
| SQL Server store: `store/sqlserver.py`, `connection_string` | the whole PHI store on that backend, and the SQL login under SQL authentication | ODBC Driver 18, named in the string. `Encrypt=yes` and `TrustServerCertificate=no` by default, emitted last (*code*). Microsoft's table says the driver checks the server certificate for that pair (*documentation*). With `ssl_root_cert` set, the string also carries `ServerCertificate=` (*code*), and since 2026-10-17 `Encrypt=strict` in place of `Encrypt=yes`; see the finding below and its amendment. The weakened arm, `trust_server_certificate=true` or `encrypt=false`, is verify-off and is refused on an enforcing instance (*code*) | None in the engine (*code*). The driver's own: *not established*; §7.1's amendment of 2026-11-11 states what BACKLOG #3009's test measured | **Named gap, by owner ruling R6 of `ASVS-OWNER-RULINGS-2026-10-05.md`; no guard built.** The driver test is BACKLOG #3009, and the paragraph below the table holds its limits |
| DATABASE connector, SQL Server preset: `transports/database.py`, `_build_dsn`, reached through `_build_connection` by `DatabaseDestination` and `DatabaseSource` | rows built from messages, rows polled into messages, the SQL login | The same two keywords, emitted last (*code*). The driver is the `odbc_driver` setting, which defaults to ODBC Driver 18 (*code*). This builder emits no `ServerCertificate=` (*code*). The weakened arm is verify-off: it is refused on an enforcing instance unless the connection declares `tls_hop_attested` (*code*) | None in the engine (*code*). The driver's own: *not established*; §7.1's amendment of 2026-11-11 states what BACKLOG #3009's test measured | **Named gap, by owner ruling R6 of `ASVS-OWNER-RULINGS-2026-10-05.md`; no guard built.** The driver test is BACKLOG #3009, and the paragraph below the table holds its limits |
| DATABASE connector, generic dialect: `transports/database.py`, `_build_odbc_dsn`, the other arm of `_build_connection` | the same | The operator's driver and its own keywords. Only a keyword on `_ODBC_PARAM_ALLOWLIST` passes through `odbc_params` (*code*). The engine cannot tell whether a keyword's value verifies the peer, and the builder's docstring says so (*code*). `generic_cleartext_hop_guard` gates a connection that sets no TLS mode, or sets one to a value meaning TLS is not required. On an enforcing instance it refuses that hop off-loopback unless the connection is attested or declares cleartext accepted (*code*). The psqlODBC and MySQL ODBC documentation was not read for revocation. *(CORRECTED 2026-10-30, BACKLOG #2483: this cell read "sets no TLS keyword" and "documentation was not read". The guard now keys on a TLS mode, and the two drivers' TLS-mode keywords have since been read; their revocation behaviour has not.)* | None in the engine (*code*). The allowlist holds no CRL keyword, so a driver's own CRL option could not be set through the engine today (*code*). Each driver's own behaviour: *not established*; §7.1's amendment of 2026-11-11 states what BACKLOG #3009's test measured | **Named gap, by owner ruling R6 of `ASVS-OWNER-RULINGS-2026-10-05.md`; no guard built.** Two limits in the paragraph below the table bear hardest here. This arm counts among the five by the Manager's reading. It can also name a driver other than Driver 18. The list above does not name this arm |
| `db_lookup` reads: `transports/database.py`, `DatabaseLookupExecutor.__init__` | lookup parameters taken from a message, the rows that come back, the SQL login | `_build_dsn(read_only=True)`, so the SQL Server preset row applies. The generic dialect cannot be reached from here (*code*) | None in the engine (*code*). The driver's own: *not established*; §7.1's amendment of 2026-11-11 states what BACKLOG #3009's test measured | **Named gap, by owner ruling R6 of `ASVS-OWNER-RULINGS-2026-10-05.md`; no guard built.** The driver test is BACKLOG #3009, and the paragraph below the table holds its limits |
| DATABASE reference-sync source: `pipeline/reference_sync.py`, `database_source_dsn` and `_load_database_source` | reference rows, the SQL login | `_build_dsn` and a pool of its own, so the SQL Server preset row applies. A reference source takes no dialect (*code*) | None in the engine (*code*). The driver's own: *not established*; §7.1's amendment of 2026-11-11 states what BACKLOG #3009's test measured | **Named gap, by owner ruling R6 of `ASVS-OWNER-RULINGS-2026-10-05.md`; no guard built.** The driver test is BACKLOG #3009, and the paragraph below the table holds its limits |
| Vault key provider: `store/keyprovider_vault.py`, `_build_client`. `store_vault_client`, which `check-privileges` uses, is the same build | the Vault token out, the store's data-encryption key back | `hvac` over `requests`. Each handshake runs on a fresh context from the factory `assert_hvac_tls_suites` returns, set per connection by `_narrowed_pool_classes` in `transports/strict_requests.py` (*code*). The context requires a verified peer and checks the host name (*measured*). It trusts the file `MEFOR_STORE_VAULT_CA_FILE` names. With that unset the engine passes no anchor, and the pinned libraries choose one: hvac reads `VAULT_CACERT` and `VAULT_CAPATH`, requests reads `REQUESTS_CA_BUNDLE` and `CURL_CA_BUNDLE`, and the certifi bundle is last (*code*, in hvac 2.4.0 and requests 2.34.2). `verify=False` is refused, and so is a connection that would verify no peer (*code*). Through an `https://` proxy there is a second verified leg, to the proxy, on its own context from the same factory (*code*). This note does not grade that leg as a row. *(Since 2026-10-26 that leg has a guard of its own, vault BACKLOG #3561; §12 says how.)* | None. The factory never calls `harden_crl_check` (*code*). A context it built had `VERIFY_CRL_CHECK_LEAF` clear and no CRL loaded, and the same read returned true for a control context with the flag set (*measured*, with hvac 2.4.0, requests 2.34.2 and urllib3 2.8.0). A search of those installed `requests` and `urllib3` packages found no CRL or OCSP handling (*code*) | **Guarded by attestation, by owner ruling 2026-10-13; no CRL lever is built.** §12 holds the ruling and its limits. Its `https://` proxy leg is guarded too, since 2026-10-26 (vault BACKLOG #3561) |
| Vault Transit cipher: `store/crypto_transit.py`, which calls the key provider's `_build_client` | the Vault token, and message bodies sent to Vault to encrypt and decrypt | The key provider's row applies: it is the same client build (*code*) | None, as the key provider's row | **Guarded by attestation, by owner ruling 2026-10-13; no CRL lever is built.** §12 holds the ruling and its limits. Its `https://` proxy leg is guarded too, since 2026-10-26 (vault BACKLOG #3561) |
| Vault secret provider: `config/secretprovider_vault.py`, its own `_build_client`. `secrets_vault_client`, which `check-privileges` uses, is the same build | the Vault token out, connector credentials back | The same shape as the key provider, proxy leg included, with `MEFOR_SECRETS_VAULT_CA_FILE` as its anchor (*code*) | None, as the key provider's row | **Guarded by attestation, by owner ruling 2026-10-13; no CRL lever is built.** §12 holds the ruling and its limits. Its `https://` proxy leg is guarded too, since 2026-10-26 (vault BACKLOG #3561) |

**The ODBC hops are a named gap by owner ruling, and the driver test has two recorded results;
the run on the SQL Server test box is still owed.** *(Until 2026-11-11 this lead-in ended "and the
driver test is still owed.")* BACKLOG #2194
names three outcomes for a hop: a guard, a documented driver control, or an accepted gap. The owner
ruled on 2026-10-05, in an AskUserQuestion answer to the batch 191 Manager. The record is R6 of the
vault's `docs/security/ASVS-OWNER-RULINGS-2026-10-05.md`. The answer, verbatim, is
`Named gap, then test it (Recommended)`. The chosen option says three things. Record these hops
here as a known gap. File a row to test ODBC Driver 18 against a revoked certificate. Build no
guard yet. So no guard is built. The rows are not an accept either: the option labelled
`Accept the gap` was not chosen. The test is BACKLOG #3009. At least four limits stand under the
ruling:

- **The question gave four names for five hops.** It listed the SQL Server store, DATABASE,
  `db_lookup` and reference-sync, and said "five". That DATABASE stands for two hops, the SQL
  Server preset and the generic dialect, is the Manager's reading in the rulings file.
- **The ruling rests on Microsoft's driver.** The question cited Microsoft's driver documentation,
  and the test names ODBC Driver 18 only. Another driver can serve these hops, as the second
  bullet of the 2026-10-04 reading below says. No owner answer and no planned test covers one.
- **Only two runs have results, and the run on the SQL Server test box is still owed.** The
  test needs a SQL Server whose certificate can be revoked. A control connection to a
  certificate that is not revoked shows that a refusal comes from the revocation. The amendment of 2026-11-11 below states what
  the runs measured, their limits, and which run is still owed. *(Corrected 2026-11-17, vault
  BACKLOG #3009: this bullet's heading read "Driver 18 was tested on one build on Windows Server
  2022, and other drivers were not tested", which restated the amendment's limits.)*
  *(Until 2026-11-11 this bullet read: "**The drivers' own revocation behaviour is still
  unmeasured.** The ruling's "then test it" half is owed. It needs a SQL Server whose certificate
  can be revoked. A control connection to a certificate that is not revoked shows that a refusal
  comes from the revocation. Until #3009 runs, nothing here says whether Driver 18 checks
  revocation.")*
- **What a result would mean for the grade: R6 does not rule it, and a delegated decision holds
  the grade for now (the note at the end of this bullet).** *(Corrected 2026-11-17, vault BACKLOG
  #3009: the heading read "What a result would mean for the grade is not ruled", which the note
  below it had overtaken.)* If Driver 18 checks, the text can say
  under what conditions. If it does not, R6 does not say whether the gap stands or the owner's
  other two options come back. BACKLOG #3009's third closing step says the gap stands. That is
  the ledger row's wording, not the owner's, so it was the owner's to decide once a result
  existed; the note below records how that was decided.
  *(Note 2026-11-11: two recorded results exist, in the amendment of that date below. That
  amendment does not change the grade. A Manager decided under the owner's delegation of
  2026-11-11 that the five rows keep the grade R6 gives them, that R6's named gap stands as
  named, and that #2194's guard and driver-control options are not reopened now: decision
  d20261112T022118464-c27c39, logged at 02:21 UTC on 2026-11-12, the evening of 2026-11-11 in
  Central time.)*

*(Until 2026-10-11 this paragraph read: "**What is open on the five ODBC hops.** BACKLOG #2194 names
three outcomes for a hop: a guard, a documented driver control, or an accepted gap. This note
chooses none. Per the grades list above, only an owner ruling makes a row an accept. What the
reading found:")* What the 2026-10-04 reading found follows. Its last two bullets are the reason the
chosen option gives for building no guard:

- **No driver control was found to document for the Microsoft driver.** Three Microsoft Learn
  pages for the ODBC Driver for SQL Server were fetched on 2026-10-04: "DSN and Connection String
  Keywords", "Connecting from Linux or macOS" and the Windows release notes. None contains the
  words revocation, CRL or OCSP, and none lists a keyword that turns a revocation check on
  (*documentation*). The first two were read in full. The third was read through a summarising
  fetch. Other Microsoft pages were not read. **So whether that driver checks revocation is not
  established either way.** Three pages that are silent are not evidence that it does not.
- **Other drivers were not read at all.** The generic dialect names any driver, and the preset's
  `odbc_driver` setting can name one other than Driver 18 (*code*). For those, a driver control is
  neither found nor ruled out. On the generic dialect the allowlist would have to admit its
  keyword first.
- **Where the Microsoft driver's TLS runs.** On Linux and macOS it uses the OpenSSL library and the
  platform's certificate store (*documentation*). The three pages do not say what it uses on
  Windows (*not established*).
- **A guard would have no context to read.** `RevocationHopGuard.capture` learns that a hop checks
  a CRL by reading `VERIFY_CRL_CHECK_LEAF` off that hop's own `SSLContext` (*code*). These hops
  have none, so that arm could never fire for them.
- **So on an enforcing instance a guard would have few ways across, and they differ by hop.** The
  loopback carve-out applies to all five. A per-connection `tls_revocation_attested` exists on
  `inbound()` and `outbound()`, so the DATABASE connector could carry one. `DatabaseLookup()` and
  `DatabaseRef()` take `tls_hop_attested` only, and `StoreSettings` has no revocation attestation
  (*code*). A guard on `db_lookup`, reference-sync or the store would therefore refuse every
  off-loopback hop under `enforce`, unless a new lever were built with it. No declared egress
  terminator exists for these hops either.

**Amendment 2026-11-11 -- what the ODBC Driver 18 test measured (vault BACKLOG #3009).** This is a
public summary of two private test records in the vault, each recording one run of the vault's
ODBC revocation runbook that reached a result. Their contents beyond this summary are not repeated
here. It changes no code. For the grade, see the limit headed *What a result would mean for the
grade*, under the ruling above, and its note of 2026-11-11.

- **Where it ran.** Two runs with results. The first run's legs ran from 02:22 to 02:25 UTC and
  the second's from 05:18 to 05:19 UTC, both on 2026-10-17. The records are dated in Central
  time: the first 2026-10-16, the second 2026-10-17. The first run's record says it ran
  on a disposable virtual machine built for the test, not on the SQL Server test box, and that the
  runbook puts the next run there. The second
  run's record says it ran inside a virtual machine, after a revert to checkpoint
  `post-3009-clean-2026-10-16`, a tightening of folder permissions and a new checkpoint,
  `post-3009-acl-2026-10-17`. It writes the machine's name as a placeholder, so it cannot show
  which machine that is. An earlier scripted run stopped at Step 2, as designed, and changed
  nothing. So no record shows a run on the SQL Server test box. *(Corrected 2026-11-17, vault
  BACKLOG #3009: this read "does not say which machine that is" and "Neither record says a run
  took place on the SQL Server test box", which leaned on a name the second record had replaced
  with a placeholder.)* The run there is still owed, and BACKLOG #3009's step 2 stays open for it:
  a Manager decided so under the owner's delegation of 2026-11-11, decision
  d20261112T022119877-2ccc8b, logged at 02:21 UTC on 2026-11-12, the evening of 2026-11-11 in
  Central time.
- **Versions.** ODBC Driver 18 for SQL Server, 64-bit: `msodbcsql18.dll` ProductVersion 18.7,
  build 1, revision 1, reporting driver version `18.07.0001`. Windows Server 2022 Datacenter,
  build 20348, update revision 5256. SQL Server 2022 RTM, 16.0.1000.6. Both records list
  messagefoundry 0.3.2 and pyodbc 5.3.0, and each says beside them "The engine's Python supplies
  only pyodbc." The limit on strings below says what that leaves out.
- **How the revocation was published.** In each run, a throwaway test root issued two server
  certificates and revoked one. An HTTP listener on the same machine served a signed CRL listing
  it. The other certificate was the control. SQL Server ran on each in turn. Before the legs,
  Windows' own chain check reported the revoked certificate as revoked, fetching the list to do
  so, and passed the control.
- **Which shapes were tried.** At least these, as connection strings the runbook carries. The
  first record says they were copied from engine commit `c818a16d5b`, which predates the
  amendment of 2026-10-17 below:
  - the store and the DATABASE SQL Server preset, one string;
  - `db_lookup`;
  - the generic dialect naming Driver 18;
  - the store with a matching `ServerCertificate` pin under `Encrypt=yes`;
  - the store with the other certificate pinned under `Encrypt=yes`.

  The first four ran on both certificates, with the CRL cache cleared and again with the list
  cached; the fifth ran with the cache cleared only. The second run's script added two strings of
  its own, the two pinned strings with `Encrypt=strict` in place of `Encrypt=yes`, run with the
  cache cleared only. The store has not sent the two `Encrypt=yes` pinned strings since that
  amendment (`odbc_connection_string`, `messagefoundry/odbc_dsn.py`, *code*), and neither record
  compares its current string with a tested one.
- **What the driver did.** Every leg of the five `Encrypt=yes` strings connected, on the revoked
  certificate as on the control. The list's listener logged no request during any leg of either
  run. Read by the runbook's own table, for the first four strings the driver did not use this
  list, fetched or cached. The strict string with a matching pin connected on both certificates.
  No strict leg ran without a pin or with the list cached, so this does not show that the pin is
  the reason no list was fetched. The strict string with the other certificate pinned was
  refused on both certificates, with an error that names certificate usage, not the pin. What
  the pin legs mean for the pin is the amendment of 2026-10-17 below. For the strict legs that
  reading is the second record's own, because the runbook's table has no row for them.
- **The limits.** At least these.
  - Only the driver, Windows and SQL Server versions above. Linux, macOS, other Driver 18 builds,
    and other drivers, which the generic dialect and the `odbc_driver` setting can name, were not
    measured.
  - Only a CRL over HTTP. No OCSP responder was offered, so this does not show that the driver
    never checks revocation.
  - Only a same-machine connection: the client ran on the machine SQL Server ran on, so no
    off-box hop was exercised. The server's name resolved to an IPv6 address of that machine,
    link-local in the first record, so both records say the legs probably connected over IPv6.
  - Only strings written out in the runbook and the script. No leg ran any engine builder or
    pool, so the result says nothing about how the engine builds or sends its own strings.
  - Only a throwaway root, with no intermediate CA.

*(Corrected 2026-11-21, vault BACKLOG #3009: the first bullet opened "Two runs with results,
dated 2026-10-16 and 2026-10-17 in Central time. In UTC, the first run's legs ran", and the first
limit opened "Only that driver build, only Windows Server 2022, and only SQL Server 2022 RTM.",
which repeated the versions bullet.)*

*(End of the amendment of 2026-11-11. The next paragraph continues the 2026-10-04 note.)*

**What is open on the three Vault hops.** *(Built on 2026-10-13, under vault BACKLOG #2983;
§12 is the record. This paragraph and its two facts are kept as written. Fact 1 no longer holds:
each caller that holds a posture now hands it down. Fact 2's first sentence still holds. Its
second does not: each hop now has an attestation pair.)* The context exists, so a guard could
read it, as
`_refuse_store_revocation` does for the PostgreSQL store. Two facts shape that build (*code*):

1. **The providers hold no hop posture.** They are built from the environment.
   `_refuse_a_cleartext_vault_hop` in `transports/strict_requests.py` says so, and fails closed as
   if the instance were enforcing. The posture is close by for two of the three: `open_store`
   holds it where it calls `build_store_cipher`, and `capture(posture=...)` exists for a hop built
   outside the gate. The secret provider's callers were not traced.
2. **No CRL can reach the context.** `vault_client_verify_kwargs` builds a default
   `TrustAnchorPolicy`, which carries none, and `requests_verify_from_anchor` refuses an anchor
   that carries a `crl_file`. These hops have no attestation field either. So a guard built before
   a CRL can load would allow a loopback Vault, warn on a non-enforcing instance, and refuse every
   other Vault hop under `enforce`.

BACKLOG #2194 says a hop that can take a guard gets a line in BACKLOG #2193. That line has not been
added: #2193's checklist names none of these three. Until it is, #2194 stays open and is the item
that holds these rows. So the Status line still holds where it says every open row here has a
tracker, #2193 or #2194. *(Since 2026-10-05 the three Vault rows have had a tracker of their
own, vault BACKLOG #2983, and §12 records its build. Whether #2194 can now close is that row's
question, and this file does not answer it.)*

**The store's `ssl_root_cert` pin bears on this grading, and is not fixed here.**
`connection_string` emits `ServerCertificate=` beside `Encrypt=yes`, never `Encrypt=strict`
(*code*). Microsoft's Linux and macOS page says of that keyword: "This option is only available
when using strict encryption." `docs/ASVS-L2-PHASE0-CHANGES.md` is the record of that gap, and
says the pin has not been measured on this posture. What it means for revocation: if the driver
does apply the pin, the exact match replaces the standard checks, the trust chain among them
(*documentation*). That branch would then have no chain for a revocation check to walk.

**Amendment 2026-10-17 -- decision: the store pins the SQL Server certificate under
`Encrypt=strict` (vault BACKLOG #2223).** With `[store].ssl_root_cert` set on the secure posture,
`connection_string` now sends `ServerCertificate=` together with `Encrypt=strict`, in place of
`Encrypt=yes`, and both sit in the TLS tail, which follows every other part (*code*).
*(**CORRECTED 2026-11-11:** this sentence ended "and both stay inside the last-wins tail", tagged
*code*. The code places the tail last, and that is all it does with the position (*code*). Which
occurrence of a repeated keyword a driver uses, how far that was measured, and what guards
against a second TLS keyword are stated in the module docstring of
`messagefoundry/odbc_dsn.py`.)* The reason: on the Driver 18.7 build tested on Windows, the
`ServerCertificate` pin was enforced with `Encrypt=strict` and was not enforced with
`Encrypt=yes`; no other `Encrypt` value was tested. Microsoft's page, quoted above, documents the
keyword for strict encryption (*documentation*). The decision rests on a private test record, vault
BACKLOG #3009, and its contents are not repeated here. Four consequences follow, and they are
decisions too:

1. **No silent fall back.** Strict encryption is TDS 8.0. A server that cannot speak it refuses the
   connection. *(Note 2026-11-15: this said SQL Server 2022 and later speak it; SQL Server 2022 on
   Linux refused the strict pinned login in CI, so the claim is cut.)* The
   engine never retries with `Encrypt=yes`, because that is the shape that left the pin unenforced.
2. **The escaped dev posture is unchanged.** Where `trust_server_certificate` or `encrypt = false`
   is escaped, the string carries no pin and no `strict`, so strict cannot quietly turn
   verification back on.
3. **The pin is an exact match, and the engine does not count it as a revocation control.**
   It does not change the grade of the SQL Server store row in the table above. That row stays a
   named gap by owner ruling R6.
4. **The engine checks the pin's validity period itself.** Under strict the driver's own chain,
   host-name and expiry checks do not apply to a pin match (*documentation*), so the engine refuses,
   at each store open, a pin that is expired or not yet valid, refuses at load a file that is a
   bundle or a CA certificate that signs others, watches the pin's expiry with its certificate-expiry monitor, and, since the pin is
   then the connection's only trust anchor, applies the trust-anchor ACL and path checks to it
   (*code*).

The live Linux test of the pin, `test_server_certificate_pin_is_enforced_under_strict_encryption`,
runs only with `MEFOR_TEST_SQLSERVER_STRICT=1` on a strict-configured server. The 2025
`sqlserver-store` CI leg sets it, against a second container that forces strict encryption, and
runs the test with the server's certificate untrusted and then trusted (vault BACKLOG #3714). The
Linux reading comes from that leg's two `BACKLOG-2223-PIN` lines, once a run is read. **CORRECTED 2026-10-27:** this read *"No
CI job sets it, so it is skipped in CI and the Linux reading is not yet taken."*

The paragraph above is kept as written. Its first sentence, *"`connection_string` emits
`ServerCertificate=` beside `Encrypt=yes`, never `Encrypt=strict`"*, describes the code before this
amendment.
*(Corrected 2026-10-27: the amendment's reason read "on the Driver 18.7 build tested", without
"on Windows". The measurement was taken on Windows only. Vault BACKLOG #3714 item 10.)*

**The counts, after this note.** The counts paragraph above covers the table above, and this note
leaves it as written. *(Corrected 2026-10-11: that paragraph has since been edited once, for
DIRECT; §11 lists the edit.)* Add these rows to it:

- "At least six hops fall outside the reads and are ungraded" is superseded. Those hops are graded
  here by name, as eight rows.
- Five more rows are a named gap by owner ruling R6 of `ASVS-OWNER-RULINGS-2026-10-05.md`, with no
  guard built. The paragraph below the table names the ruling's limits. *(Until 2026-10-11 this
  read "Five more rows wait on an owner answer, beside DIRECT.")*
- Three more hops could take a guard, beside the seven BACKLOG #2193 tracks. *(Since 2026-10-13
  those three, the Vault hops, are guarded by attestation; §12.)*
- Whether the ODBC drivers check revocation is still not established. The amendment of
  2026-11-11 above states what BACKLOG #3009's test measured. *(Until 2026-11-11 this read: "The
  ODBC drivers' own revocation behaviour is still not established. BACKLOG #3009 is the test.")*

The heading in section 7, "SOME HOPS ARE STILL UNGRADED", now holds only in this sense: **read the
eight as "at least these", per SDS-3.6.** This note re-read the hops the list named. It did not
search for other hops of the same shape, and it did not grade the Vault proxy leg. *(§12 records
that leg as a named gap.)* *(Since 2026-10-26 §12 records a guard on that leg instead, under vault
BACKLOG #3561, so it is no longer a named gap.)*

## 8. Sources that are stale, and must not be cited as current

Recorded so the next reader does not re-derive a refuted premise, and so nobody edits these files as
a side effect of reading this ADR.

- **`docs/adr/0078-certificate-revocation-posture.md:30`** — "A grep across the whole tree confirms
  there is **zero OCSP/CRL code anywhere**." **False at `origin/main`.** `harden_crl_check` is at
  `config/tls_policy.py:215` on `origin/main` at `06ef8ec8`, with three call sites. That premise was
  true when ADR 0078 was accepted (2026-07-10) and the #1005 build retired it. ADR 0078's *decision*
  stands; only that one premise line is stale. Correcting it is an ADR 0078 amendment, not an edit
  made in passing.
- **`docs/BACKLOG.md:231`** (repeated verbatim at `:3889`) — "No client-certificate revocation code
  exists anywhere under `messagefoundry/`". **False at `origin/main`**, same evidence.
  **DO NOT edit `docs/BACKLOG.md` from this ADR.** The item's own status is the backlog's business.

## 9. Not addressed

- **Whether any partner actually consumes a stapled response.** That is a question about someone
  else's software and the engine gets no signal about it. The accept in §2 does not depend on the
  answer; the trigger in §6 rider 3 is what would surface one.
- **The `truststore`-backed hops** (`apiclient/client.py:222`, `tray/probe.py:123`). Chain building
  goes to the OS verifier, which may or may not consult revocation depending on the host. **Neither
  half of that is asserted here**, because engine code neither configures nor observes it.
- **`enum_crls`.** Windows-only, returns raw CRL bytes from the OS certificate store, and has zero
  call sites in `messagefoundry/`. Whether it could back a Windows-specific path is not evaluated.
- **A count of "verifying hops".** §1.3's table lists thirteen originating sites and §4.3 explains why
  a fixed count is a liability. Read it as "at least these", per SDS-3.6.

## 10. Amendment 2026-10-02 -- a replaced CRL file reaches a running hop without a restart (BACKLOG #299)

**What changed.** A hop that recorded its CRL load (`harden_crl_check`, `config/loaded_crls.py`) no
longer needs a restart to see a replaced CRL file. `pipeline/crl_reload.py` checks each held CRL file
about once a minute, off the event loop. When the file changed, it adds the new CRL to the live
context. OpenSSL then uses, per issuer, a current CRL with the latest `thisUpdate`. Measured on CPython
3.14 / OpenSSL 3.5.7 with a real handshake against one context: a clean CRL, then a newer CRL revoking
the peer, refuses the peer in either load order. Locate it by symbol: `reload_replaced_crls`.

**It fails closed.** A replacement must pass the start rules (`judge_crl_bytes`), carry no certificate
the hop does not already trust (proved on a scratch context first, because a load cannot be undone),
have each CRL's signature verify against a CA certificate the hop lists for its issuer (OpenSSL
checks it only at the handshake, so without this a badly signed CRL would be applied and then fail
every handshake), and
supersede every CRL the hop holds. Otherwise the hop keeps its copy, an ERROR names the reason, and
the expiry monitor keeps judging the held copy. The start rules now also refuse a file whose only CRL
for some issuer is not in effect yet, at a start and at a reload, because OpenSSL would pick it and
refuse every peer. Both allow five minutes of clock skew (`CRL_CLOCK_SKEW_SECONDS`). The signature
check sees only the hop's own trust store, so a CRL issued by an intermediate the peer sends is
refused, retried every pass, and applied by a restart. A context only gains CRLs, so `[cert_monitor].crl_max_reloads` (default 10,000)
caps the reloads one context takes for one file; past it, a restart applies the file. Nothing is fetched: this reads the configured file
only, so §5's out-of-scope fetch bullet and ADR 0078's offline reasoning are untouched.

**CORRECTED 2026-10-12 (vault BACKLOG #2905, owner ruling 2026-10-05).** The paragraph above said a
badly signed CRL "would load and then fail every handshake". That described a start as well as
OpenSSL, and a start has changed. `harden_crl_check` now checks each CRL's signature against the
hop's own CA list. It refuses one case only: the CRL names a listed CA's key by key identifier, the
engine ran the signature check with that key, and the check failed (corrected under vault BACKLOG
#3506; it read "that key did not sign it", which is also true of a signature of another kind than
the key, and that loads). Anything short of that proof loads with a WARNING, at least an issuer the
hop does not list, a CRL that names no key, and a key the engine cannot check with. Since vault
BACKLOG #4159, that last case loads only where the unchecked key is the one the CRL names, or the
CRL names no listed key: a same-name CA with no subject key identifier no longer stops the
refusal, whether its key verifies the CRL or cannot be checked. `docs/CONFIGURATION.md`,
under "CRL files", is the one place that says how often it is logged and what a refusal stops.
So the reload refuses more than a start does, on purpose. The ruling's reason is a CA that
renewed its key: its CRL can fail the engine's check while handshakes still pass, because OpenSSL
takes a CRL's issuer from the peer's chain. That was measured for one chain shape, not for every one.
There is no setting for this check. Locate it by symbol: `_check_crl_signatures`.

**What this does to §6 trigger 4.** Its second clause names *"an in-engine CRL refresh that does not
fetch"*. A reload from the configured file is that, for every hop whose load is recorded. This note
records the fact and does not re-decide §2. Whether the clause has fired, for the scorecard, is the
ASVS record's question. **Still needing a restart, at least:** a CRL block inside a CA bundle, which
the expiry monitor judges since vault BACKLOG #2319 and the reload does not apply, and a
replacement the reload refused. A reload also reaches only the next full handshake: an established connection, or a resumed session, keeps the verdict it was made with. The §5 bullet that an operator who enables
direction 3 *takes on CRL refresh* still holds: the engine applies a refreshed file, it does not
obtain one.

## 11. Amendment 2026-10-11 -- the ODBC hops are a named gap by owner ruling (BACKLOG #3009)

**What changed.** §7.1's note of 2026-10-04 graded five ODBC hops *DECISION PENDING*. They are the
SQL Server store, the DATABASE connector's SQL Server preset and generic dialect, `db_lookup` reads,
and the DATABASE reference-sync source. The owner ruled on them on 2026-10-05, in R6 of the vault's
`docs/security/ASVS-OWNER-RULINGS-2026-10-05.md`. This amendment edits at least these places in
this file. Where it replaced words, the old words are kept beside the new, except in the five grade
cells, whose old grade is quoted once, in the grades bullet:

1. The five rows' grade, now *Named gap, by owner ruling R6 of
   `ASVS-OWNER-RULINGS-2026-10-05.md`; no guard built*, and that table's column header.
2. The grade's definition in the note's interim-grades list, and the list's lead-in.
3. The paragraph below that table, which now holds the ruling and its limits.
4. The counts list after the note, its lead-in, and the counts paragraph above the note, which
   still named DIRECT as needing an owner answer.
5. The Status paragraph, and the Deciders line in this file's header.

**Where the facts live.** The paragraph below §7.1's ODBC table is where this file states the
ruling's limits and what the test must show. Other places name the ruling and point there. When
BACKLOG #3009 has a result, it goes in that paragraph. *(Note 2026-11-11: the result is in §7.1's
amendment of that date, after the 2026-10-04 reading that follows that paragraph. What the test
must show is still stated in that paragraph's third limit, headed *Only two runs have results,
and the run on the SQL Server test box is still owed*. Corrected 2026-11-17, vault BACKLOG #3009:
this named the limit by its old heading, "Driver 18 was tested on one build on Windows Server
2022, and other drivers were not tested".)*

**What this amendment does not do.** It builds no guard, changes no code and measures nothing.

## 12. Amendment 2026-10-13 -- the three Vault hops refuse unless attested, by owner ruling (vault BACKLOG #2983)

**The ruling.** §7.1's note of 2026-10-04 graded three Vault hops *No revocation check, a guard
is possible*: the store key provider, the Transit cipher and the connector secret provider. On
2026-10-13 the owner chose, in session, the option labelled **"Per-hop attestation
(Recommended)"**. Its description, verbatim: *"New typed settings
[store].vault_revocation_attested and [secrets].vault_revocation_attested, each with a mandatory
reason; the hop refuses under enforce unless set; unknown posture counts as enforcing; reported in
the loosenings list; no CRL lever built. Nothing new is checked on the wire."*

**The new grade.** The three rows now read *Guarded by attestation, by owner ruling 2026-10-13;
no CRL lever is built*. It means the hop runs a revocation guard, and the only way across an
enforcing instance is the operator's own reasoned claim. It is weaker than *Guarded* with a CRL
setting, because nothing new is checked on the wire. The rows' *Revocation check* cells are
unchanged for that reason: the handshake still checks no CRL and no OCSP.

**What was built.** Locate each by symbol.

- The guard is `_refuse_an_unrevoked_vault_hop` in `transports/strict_requests.py`. It decides
  with the shared authority, `revocation_hop_disposition`. It does not use `RevocationHopGuard`,
  whose refusal echoes the host: a Vault refusal is fixed text that names no part of the address.
  So a search for `RevocationHopGuard` does not find this guard.
- It runs when a Vault client is built and again before each send. A hop is on the box only when
  it is a loopback host reached with no proxy, read from the address the client really dials.
- The levers are `[store].vault_revocation_attested` and `[secrets].vault_revocation_attested`,
  each with a mandatory `vault_revocation_attested_reason`. The `[store]` pair covers the key
  provider and the Transit cipher, which share one Vault address.
- The posture is handed down from each caller that holds one. **A caller that holds none is
  judged as enforcing.** That is at least every command that opens a store with no posture. So on
  an instance at `[security].enforcement = warn`, `serve` crosses an unattested off-box Vault
  with a warning, and such a command still refuses it. `docs/SECURITY-LOOSENING.md` names the
  callers. `tests/test_vault_posture_census.py` lists what each caller passes, and is the one
  place that list lives.
- `check-privileges` builds its two Vault clients under the same rule, each with its own
  section's pair.

**No CRL lever is built.** The ruling chose that. It is a statement about this build, not about
the hop: the engine builds the context each Vault handshake runs on, so a CRL could reach it. The
guard already reads whether that context checks a CRL, off the context itself, for a hop that
is not attested. So a later CRL build can start there. It must still change the guard in at
least two places: the refusal text, which offers the attestation alone, and the attested
crossing's line, which is written without reading the context and says no lever is built.

**What the attestation can rest on.** Not on the engine. A short-lived Vault server certificate is
the main honest basis. `docs/SECURITY-LOOSENING.md` holds the operator's version of this, and
says which CA each hop trusts when its CA file is unset.

**The process-wide variable.** `MEFOR_TLS_REVOCATION_ATTESTED` never crosses a Vault hop under an
enforcing or unknown posture. On an instance that is not enforcing it turns the warning into a
silent crossing, as it does on every hop the shared authority decides. No line is logged for that
crossing.

**What "reported" means here.** At least four things, and none is an `audit` table row that
carries the reason, because a Vault hop can be dialled before any store is open.

1. `security_loosenings()` names the set pair with its reason, so `security show` and
   `GET /security/posture` list it, and the serve-time loosening WARNING prints it at each start.
2. The start's `config_loaded` audit row lists the switch name, without the reason.
3. A hop that crosses an enforcing or unknown posture on its attestation logs a WARNING with the
   reason. A hop with no attestation that crosses on a warn posture logs a WARNING that names
   the pair. Each is written once per process for each hop. **Two crossings on a warn instance
   log nothing:** an attested hop, and a hop crossed on the process-wide variable.
4. `messagefoundry check` lists each set pair on its `vault-revocation-attested` line.

**The proxy leg is guarded as of 2026-10-26 (vault BACKLOG #3561).** Through an `https://` proxy
a Vault hop has a second TLS leg, to the proxy. The Vault leg's own TLS, inside the tunnel, still
protects the token. But proxy credentials cross that leg, because a credentialed `https://` proxy
is allowed, and so does the Vault host name in the `CONNECT`. On 2026-10-26 the owner ruled, in
the batch 342 Manager's session, to build a guard on that leg rather than close the row with a
note (decision log `d20261026T140954228-ff8cff`).

- The guard is `_refuse_an_unrevoked_proxy_leg` in `transports/strict_requests.py`. Each
  tunnelled connection runs it in `connect`, before its socket opens, so before `CONNECT` and
  before any proxy credentials cross.
- It reads the CRL flag off that leg's own context and decides with `revocation_hop_disposition`
  on the hop's posture and attestation, as the Vault leg's guard does. *(Note 2026-11-17, vault
  BACKLOG #4912: both legs now read the flag through `crl_credited` in `config/tls_policy.py`, the
  yes-or-no form of `crl_no_credit`, the rule `RevocationHopGuard.capture` reads. The docstring of
  `crl_no_credit` states the conditions.)* For this leg a proxy on
  a loopback address is on the box, decided without DNS, but the Vault leg's guard still counts
  any proxied hop as off the box. A proxy that takes no credentials is judged the same way,
  because the host name still crosses.
- **The hop's attestation now claims the proxy's certificate too.** Both legs are on the one path
  to Vault, so a hop crosses only when both are covered. A second settings pair would let nothing
  new cross. Both legs' refusals ask for a reason that covers both certificates.
- Under `warn` an unattested leg crosses with a WARNING of its own, unless
  `MEFOR_TLS_REVOCATION_ATTESTED` makes it silent. An attested crossing under an enforcing or
  unknown posture logs a line of its own. Each is written once per process for each hop.
- **Under an enforcing or unknown posture the Vault leg's guard refuses first, today.** A proxied
  hop is never on the box, and both legs' contexts come from one factory. So an unattested
  proxied hop is refused before any connection opens. The proxy leg's refusal fires on its own
  only when the two legs' contexts differ, for example a CRL check that reached one leg and not
  the other. It is the guard that reads the proxy leg's own context.
- It adds no check on the wire. `tests/test_vault_revocation_hop_guard.py` holds its tests.

*Until 2026-10-26 this paragraph read:* "**Named gap: the proxy leg.** Through an `https://`
proxy a Vault hop has a second TLS leg, to the proxy. Nothing checks revocation of the proxy's
certificate, no guard judges that leg, and the attestation does not claim it. The Vault leg's own
TLS, inside the tunnel, is what protects the token. This leg has no tracking item."

**What vault BACKLOG #2983's closing items map to.**

1. *Each hop runs the guard on the context it really dials with, under the same posture rule as
   the other guarded hops.* Built, with one difference on purpose: an unknown posture refuses
   here, where `RevocationHopGuard` does nothing.
2. *A CRL can reach that context, or the refusal names the attestation alone.* **The ruling
   decided this one**: the refusal names the attestation alone, and no CRL can reach the context.
3. *A test per hop.* `tests/test_vault_revocation_hop_guard.py`.
4. *§7.1 regrades the three rows, and #2194 is updated.* The rows are regraded here. Updating
   #2194 is a ledger act and is not done in this file.

**Where this amendment edited the file.** At least: the Status paragraph and the Deciders line;
the three grade cells in §7.1, whose old grade is quoted once, at the top of this section; the
note on the interim grade's definition; the "What is open on the three Vault hops" paragraph and
the tracker paragraph after it; the counts list; and the last sentence of §7.1. Where it added
words to older text, the older words are kept.

**What this amendment does not do.** It adds no check on the wire, builds no CRL lever, and does
not grade any hop §7.1 did not already name.

## 13. Amendment 2026-10-30 -- a CRL does not admit an MLLP or DICOM SCU hop with `tls_allow_expired` (vault BACKLOG #2978)

**The ruling.** Owner ruling 2026-10-05: an MLLP destination with `tls_allow_expired` stays refused
unless attested, the same as the HTTP family, "one rule everywhere". **The owner's words name MLLP.**
Reaching the DICOM C-STORE SCU with it is the batch 191 Manager's reading of "one rule everywhere";
the owner may reverse that reading. The FTPS upload and poll already followed the rule.

**The defect it closes.** §4.3 records that `relax_verify_expiry` sets `X509_V_FLAG_NO_CHECK_TIME`,
which OpenSSL applies to a CRL's validity window too, so a CRL past `nextUpdate` is accepted at the
handshake. The MLLP destination and the DICOM SCU handed the guard that relaxed context, so a
`[tls].crl_file` that reached either would have admitted an off-box hop under an enforcing posture,
on first deployment, with no attestation.

**What changed.**

- Both hops now hand `RevocationHopGuard` no context when theirs skips validity-period checks, so a
  CRL cannot admit them and only `tls_revocation_attested` with its reason crosses. The refusal names
  `EXPIRY_RELAXED_WAYS_ACROSS`, the FTPS remedy moved to `config/tls_policy.py` and shared, so it does
  not offer the CRL the hop already has.
- **Where the flag is read:** at the two call sites, off the context the hop dials with
  (`skips_validity_period`), as `context_checks_revocation` reads the CRL flag. The guard and
  `context_checks_revocation` are unchanged. REST, SOAP, FHIR and FTPS read the setting at their call
  sites; on these hops the setting and the flag are set together.
  *(Note 2026-11-03, BACKLOG #5089: both bullets above describe the mechanism as built on
  2026-10-30, and it has changed. The two sites, and both FTPS directions, now pass the guard the
  context they dial with and `expiry_relaxed=True`; FTPS still reads the setting, the two sites the
  flag. `RevocationHopGuard.capture` gained that keyword, which drops the CRL credit and makes an
  omitted remedy `EXPIRY_RELAXED_WAYS_ACROSS`, except on a context whose `verify_mode` is `CERT_NONE`,
  where an omitted remedy is `PEER_NOT_VERIFIED_WAYS_ACROSS` with or without the keyword, and the guard gained a `context_skips_validity`
  field that feeds `crl_is_a_check`. `context_checks_revocation` itself is unchanged. The
  disposition on these hops is the same: refused under an enforcing posture unless attested. §4.3's
  note of 2026-11-03 says what the record now reads. CORRECTED 2026-11-18, vault BACKLOG #4912: this
  said the keyword "makes an omitted remedy `EXPIRY_RELAXED_WAYS_ACROSS`", with no `CERT_NONE`
  exception; that exception exists since #4912.)*
  *(Note 2026-11-04, BACKLOG #5086: the `context_skips_validity` field and `crl_is_a_check` are
  gone. `capture` reads `skips_validity_period` off any context it is handed and, on True, drops
  the CRL credit and treats the hop as relaxed whether or not the caller passed the flag, so these
  call sites are no longer the only place the flag is read. They still pass it. The disposition on
  these hops is unchanged; §4.3's note of 2026-11-04 says what the guard now decides on.)*
- The attested crossing still logs its audit line: with no CRL credit, the attestation is what
  crosses the hop.
- On an instance that does not enforce, these hops used to cross on the CRL without the revocation
  WARNING. They now log it at each build, as any hop without a check does. At least three cases still
  cross there without the revocation WARNING, as on every hop the guard decides: `MEFOR_TLS_REVOCATION_ATTESTED` set
  (BACKLOG #299), the connection's own `tls_revocation_attested`, and a loopback hop.
- Without `tls_allow_expired` both hops are unchanged: a CRL that reaches the context admits them.
- **Two older passages read as before this amendment.** Where the §7.1 row for the DICOM SCU says a
  CRL that reaches the context relaxes the refusal, that now holds only for a hop without
  `tls_allow_expired`; the row carries a dated pointer here. The §7.1 MLLP row says no such thing, and
  §4.3's sentence that the MLLP hop "is not changed here" carries the pointer instead. And the reason §4.3's *One audit line still over-states* gives
  for reverting its one-condition fix, that the fix silenced the line for an MLLP hop with
  `tls_allow_expired`, a CRL and the attestation, no longer holds: that hop now has no CRL credit,
  so the fix would not silence it. This amendment does not revisit that fix, and that fix is not in the code. *(Note 2026-10-31,
  CORRECTED 2026-11-03 under BACKLOG #5089: this note said the effect matched "for every shipped
  caller", unhedged, and put the cause the wrong way round. §4.3's CORRECTED 2026-10-30 paragraph
  records the condition the code applies, `crl_is_a_check`. It is what silences the line on a hop
  whose CRL is a real check, and it keeps the line for a context that skips time validity. At least
  the callers that paragraph names drop the CRL credit when theirs skips time validity: the REST,
  SOAP and FHIR hops hand the guard no context, and MLLP, the SCU and FTPS pass `expiry_relaxed`
  (§4.3's note of 2026-11-03). Either makes `crl_checked` False, so `crl_is_a_check` equals it on
  each of them, and on those callers the effect matches the reverted fix's. A caller that handed
  the guard such a context without that flag would differ only where the context loads a CRL:
  there `crl_checked` is True and `crl_is_a_check` is False. Where it loads none, both are False.)*
  *(Note 2026-11-04: `crl_is_a_check` is gone, and the line's condition is `crl_checked` itself,
  which the disposition reads too (vault BACKLOG #5086). `capture` leaves it False on a context that
  skips time validity with or without the flag, so the difference the note above names for a
  caller that omits the flag is gone.)*

Pinned by `tests/test_revocation_guard_remaining_hops.py`, beside the FTPS arm of the same rule:
refused with a CRL on the relaxed context, admitted and audited on the attestation with no CRL
credit, warned when not enforcing, and admitted by the same CRL without the relaxation, for each
hop.

## 14. Amendment 2026-11-16 -- the client-certificate listeners check the whole chain (vault BACKLOG #5627, #5511)

**What changed.** `harden_crl_check(chain=True)` sets `VERIFY_CRL_CHECK_CHAIN`, so a revoked
intermediate CA refuses the clients under it. The API listener's `[api].tls_client_crl_file` took
it under vault BACKLOG #5627. The MLLP listener, the inbound HTTP listener that shares its builder,
and the DICOM SCP take it on `tls_crl_file` under #5511. With the leaf flag alone, a client whose
intermediate the root's CRL revoked would have completed the handshake on those three.

**The start rule that comes with it.** Under the chain check OpenSSL refuses every client under a
loaded CA that has no CRL of its own in the file. So `harden_crl_check` refuses that file at start,
and the running-hop reload refuses it as a file to fix (`messagefoundry.pki.own_crl_reason`, one
rule and one wording for both). A site that supplies only the issuing intermediate's CRL is refused
at start, naming the root.

**Still leaf only.** At least every outbound hop under `[tls].crl_file`. Such a hop may verify
against the OS trust store, where the start rule is not practical to meet and reads an incomplete
CA list: section 15 gives the reason.
*(CORRECTED 2026-11-23: this said the OS store's roots are ones "no CRL file names, so the start
rule would refuse it". A CRL file can name them; section 15 gives the reason that holds, and makes
this paragraph hold only while `[tls].crl_check_chain` is unset.)*
`capath=` loading stays out of scope, for the reason the out-of-scope bullet gives.

Pinned by `tests/test_inbound_listener_crl_chain.py` and `tests/test_api_tls_client_trust.py`.

## 15. Amendment 2026-11-23 -- an opt-in whole-chain check on the outbound hops (vault BACKLOG #5511)

**What changed.** `[tls].crl_check_chain`, default `false`, turns on the chain check of section 14
on the outbound hops `[tls].crl_file` reaches. Section 14's *Still leaf only* now holds while it is
unset. It is opt-in, not automatic, because turning it on changes which configurations build. A hop
on the `system` or `augment` arm that builds under the leaf check is refused (below), and on a hop
that trusts operator CAs alone a CRL file that serves the leaf check, such as one holding only the
issuing intermediate's CRL, is refused at build, naming the root.

**Where it holds, and where it refuses.** It holds on a hop that trusts operator CAs alone, such as
one whose CA file is a connection's `tls_ca_file`, `[alerts].email_tls_ca_file` or a pinned
`[tls].internal_ca_file`. There `build_verifying_client_context` clears
`VERIFY_X509_PARTIAL_CHAIN`, which `ssl.create_default_context` sets (measured on OpenSSL 3.5.7:
with it set, a CA file holding an intermediate ends the chain there, and every handshake is refused
with `unable to get certificate CRL`), refuses a CA file that loads a CA with no path through that file to a
self-signed root also in it, and applies section 14's start rule, worded for a server chain. An
intermediate beside its root is admitted: the chain runs on through it to the root, and the start
rule then asks for the intermediate's own CRL too. The running-hop reload applies the same start
rule. On the `system` and `augment` arms it refuses the build: the start rule would need a CRL in `[tls].crl_file` from every CA the OS trust store loads, dozens of public roots or more, and the CA list it reads leaves out certificates that are not CAs and the CAs of a hashed CA directory (capath) that no handshake has used yet, so the setting is refused rather than honoured unchecked.
`OS_ROOTS_CHAIN_CHECK_REASON` in `messagefoundry/config/tls_policy.py` is the refusal's own
statement of it, and the refusal names the settings that avoid it. A REST connection that sends through an ECH sidecar checks no `[tls]`
CRL against its partner, leaf or chain, since the sidecar makes the TLS connection to the partner,
and neither does a REST, SOAP, FHIR, FhirLookup or DICOMweb connection whose url is `http`, which
sends to the partner without TLS.
With `verify_tls` on, each still builds an https handler from its trust anchor, so on the `system`
and `augment` arms it is refused too, with wording that says no CRL is checked against the partner
and offers no way to chain-check the partner. An `http` connection whose forward proxy is `https`
does make a TLS connection, to the proxy, on that handler. Each `http` connection's refusal
names its own kind of connection. LDAPS, OIDC, the log forwarder and the Postgres store, which
have CRL settings of their own, keep the leaf check.

Pinned by `tests/test_outbound_crl_chain.py`.

## 16. Amendment 2026-11-26 -- an opt-in whole-chain check on LDAPS and the OIDC legs (vault BACKLOG #5511)

**What changed.** `[auth].ad_tls_crl_check_chain` and `[auth].oidc_tls_crl_check_chain`, each
default `false`, turn on section 14's chain check on the LDAPS bind and on both OIDC legs. Section
15's last sentence now holds for them only while each is unset. Each hop keeps its own CRL setting
(BACKLOG #299, #2193), so each takes its own switch rather than `[tls].crl_check_chain`, which
those hops never read.

**Where it holds.** Each needs the hop's CRL file and its own CA file, `[auth].ad_tls_ca_cert_file`
or `[auth].oidc_tls_ca_cert_file`, and is refused at load without either, so the check never runs
on the OS trust store, for the reason section 15 gives. The builder refuses the same case too.
With it on, `harden_own_crl_check` in `messagefoundry/config/tls_policy.py` applies section 15's
rooted-CA rule and clears `VERIFY_X509_PARTIAL_CHAIN`, and section 14's start rule, each worded
with the hop's own settings (`messagefoundry.pki.OWN_CRL_CHAIN_HOPS`). The LDAPS factory applies
them at every bind; the OIDC context is reloaded under the same start rule.

**Still leaf only.** At least the log forwarder and the Postgres store.

Pinned by `tests/test_own_crl_chain_hops.py`.
