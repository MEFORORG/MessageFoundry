<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
<!-- Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors -->

# Cloud PHI / HIPAA secure-architecture posture

This codifies the **adopter-execution** posture for running MessageFoundry in a cloud account that carries
PHI ([ADR 0047](adr/0047-cloud-kubernetes-ha-deployment-packaging.md), deliverable 5). The engine's own
guards — fail-closed off-loopback bind gates, in-process API/MLLP TLS, AES-256-GCM at-rest, TOTP MFA,
deny-by-default egress, full audit — are **already built** ([`docs/PHI.md`](PHI.md),
[`docs/SECURITY.md`](SECURITY.md), [`docs/DEPLOYMENT.md`](DEPLOYMENT.md)). What this doc adds is the
**cloud-infrastructure process** the adopter owns: a BAA, HIPAA-eligible services, KMS at-rest, region
pinning, private networking, and no public MLLP ingress.

> **Its Kubernetes guidance is not supported for v1.** The pods run the Linux container image
> ([why](SYSTEM-REQUIREMENTS.md#linux-is-not-a-supported-v1-deployment-target)).

> **Standards baseline.** This doc is written against the **currently in-force HIPAA Security Rule** (45
> CFR Part 164, Subpart C — §164.308 administrative, §164.310 physical, §164.312 technical safeguards). A
> **2025 NPRM** proposed a stricter floor (mandatory encryption, network segmentation, asset inventory,
> removing "addressable" flexibility). As of this writing **that NPRM is anticipated, not final** — treat
> everything tagged *(NPRM-anticipated)* below as forward guidance, not an enacted requirement. Confirm the
> rule's status when you deploy.

---

## 0. The trust boundary still applies in the cloud

MessageFoundry is **on-prem-first** ([ADR 0017](adr/0017-consumer-deployment-model.md) Decision 8): every
instance runs **inside the adopter's trusted network**. In the cloud, "your trusted network" is **your VPC
in your cloud account** — private subnets, your perimeter controls — **not** a public endpoint and **not** a
MessageFoundry-operated multi-tenant SaaS (there is none). This reaffirms the on-prem trust boundary for the
cloud case: nothing PHI-bearing is ever placed directly on the public internet.

The cloud deployment is the multi-node HA shape in [`CLOUD-DEPLOYMENT.md`](CLOUD-DEPLOYMENT.md). This doc is
the compliance overlay on top of it.

---

## 1. Business Associate Agreement (BAA) — the gate

- **Execute a BAA with the cloud service provider** before any ePHI lands. AWS, Azure, and Google Cloud all
  offer one; without it the CSP is not a permitted business associate for PHI.
- **Use only HIPAA-eligible services.** A signed BAA covers a **specific list** of services per provider —
  not the whole catalog. Every service in the PHI path (compute, the managed DB, load balancers, KMS,
  logging, secrets) **must** be on that provider's HIPAA-eligible list. Check it explicitly; do not assume
  a service is in scope.
- **Flow the BAA down.** Your BAA with the covered entity / your customers must align with the CSP BAA.

---

## 2. Encryption at rest — KMS CMEK layered with the engine cipher

PHI at rest is protected in **two layers**, and the engine layer is **fail-closed by default**:

1. **Infrastructure layer (the CSP, under a customer-managed KMS key):** enable **KMS CMEK** (customer
   master / customer-managed key) on:
   - the **managed Postgres** store (RDS / Aurora / Cloud SQL / Azure DB at-rest encryption),
   - any **block storage** (EBS / persistent disks) and **backups / snapshots**,
   - the **Secret** store (see §4).
   Prefer a **customer-managed** key (CMEK) over the provider-default key, so you own key rotation and can
   revoke. *(NPRM-anticipated: encryption at rest becomes mandatory rather than "addressable.")*
2. **Application layer (the engine):** MessageFoundry **also** encrypts PHI columns with **AES-256-GCM** in
   the store, independent of the DB's at-rest encryption, so a DB-file or backup exposure does not yield
   cleartext PHI. It is **fail-closed by default**; [PHI.md](PHI.md#3-encryption-at-rest) §3 states the
   keyless refusal and its audited opt-out.
   - Supply the key via **`MEFOR_STORE_ENCRYPTION_KEY`** (base64 of 32 random bytes —
     `messagefoundry gen-key`), sourced from the secret store (§4); **or** via
     `[store].encryption_key_file` (a path, e.g. a mounted secret file).
   - Also set `[store].require_encryption = true` (env `MEFOR_STORE_REQUIRE_ENCRYPTION=true`), so the
     audited opt-out cannot lift that refusal. It encrypts nothing on its own: supply the key too.
   - Rotate the engine key with `messagefoundry rotate-key` (retired keys via `encryption_keys_retired`).

---

## 3. Encryption in transit — no PHI on the wire in cleartext

- **API / WSS:** in-process TLS (`MEFOR_API_TLS_CERT_FILE` / `MEFOR_API_TLS_KEY_FILE`), with or
  without an upstream TLS terminator (`tls_terminated_upstream` + `trusted_proxies`) in front. The
  engine's self-signed placeholder certificate does not count as an operator certificate
  ([ADR 0172](adr/0172-the-engine-always-serves-tls-minting-a-self-signed-certificate-on-first-run.md)).
  [SECURITY.md, Enforcement model](SECURITY.md#enforcement-model) says when `serve` refuses a
  non-loopback bind without one. Behind a terminator with no `tls_cert_file`, the proxy-to-engine
  hop is **plaintext** and not encrypted by the engine; when `serve` accepts that is
  [SECURITY.md, Plaintext proxy hop](SECURITY.md#plaintext-proxy-hop).
- **MLLP data plane:** **MLLP-over-TLS** (`tls=True` per connection). A non-loopback MLLP listener without
  TLS meets the bind guard (`check_mllp_tls_exposure`);
  [`DEPLOYMENT.md`, Bind-guard behavior](DEPLOYMENT.md#bind-guard-behavior-summary) says what it
  refuses, what crosses it and what a refusal stops. For partners that cross a WAN, prefer the
  **edge-relay** topology ([`CLOUD-DEPLOYMENT.md`](CLOUD-DEPLOYMENT.md) §5), so the sender's MLLP ends on
  the LAN, at the relay. Run the relay's hop to the cloud engine as `MLLP()` with `tls=True` on both
  ends, with a certificate on the cloud listener; that section says why a private link alone does not
  do, and what to do with `Tcp()`, which has no TLS option.
- **raw-TCP / X12:** **plaintext-only** (no TLS option), and **exposed-gated** since PR #558 —
  `check_tcp_tls_exposure` is their bind guard, as
  [`DEPLOYMENT.md`, Bind-guard behavior](DEPLOYMENT.md#bind-guard-behavior-summary) says. Keep them
  loopback-bound, with a TLS-terminating TCP proxy on the same host in front where the senders are
  remote. Do not attest a hop that is not secure
  ([Attesting a hop secure](CONNECTIONS.md#attesting-a-hop-secure-tls_hop_attested)). Firewalling and
  segmenting them is still worth doing; the engine cannot see either.
  **Do not** publish them publicly.
- **Store DB connection:** `[store].encrypt = true` (default) + `[store].trust_server_certificate = false`
  (default) — TLS-verified to the managed Postgres. Give the DB a CA-trusted cert; **never** set
  `MEFOR_ALLOW_INSECURE_TLS` in production.

---

## 4. Secrets — the CSP secret store, KMS-wrapped

- Inject `MEFOR_STORE_ENCRYPTION_KEY`, `MEFOR_STORE_PASSWORD`, `MEFOR_API_TLS_KEY_PASSWORD`, and the TLS
  cert/key from the **cloud secret manager** (AWS Secrets Manager / Azure Key Vault / Google Secret
  Manager) or a k8s `Secret` whose backing store is KMS-encrypted — **never** plain manifest values or
  image layers. On k8s, inject via `secretKeyRef` (the manifests do this); enable **KMS envelope
  encryption** for etcd Secrets.
- The `[store].key_provider` seam can source the store key from outside the host. Of its external
  providers only `vault` exists, and it unwraps a wrapped key through HashiCorp Vault Transit. The
  cloud-KMS provider names were removed unbuilt (vault BACKLOG #2595), so source the key from the secret manager into
  `MEFOR_STORE_ENCRYPTION_KEY`. The `key_provider` row in
  [CONFIGURATION.md](CONFIGURATION.md#store--message-store--db) has the details, including a startup
  precondition on `vault`.

---

## 5. Network architecture — private subnets, PrivateLink, no public MLLP

- **Private subnets only** for the engine pods and the managed DB. The DB is **never** publicly reachable.
- **PrivateLink / private endpoints** for the managed-DB and secret-manager connections, so that traffic
  never traverses the public internet even within the provider.
- **No public MLLP ingress.** MLLP is never exposed on a public load balancer. Partners reach it via:
  - the **edge-relay** topology (MLLP terminated on-prem near the EHR, forwarded over a private link;
    the *MLLP data plane* bullet in
    [section 3](#3-encryption-in-transit--no-phi-on-the-wire-in-cleartext) says what that hop needs —
    the recommended path), or
  - an **internal** L4 NLB reachable only from your private network / VPN (`aws-load-balancer-scheme:
    internal`), never `internet-facing`.
- **Segment the management plane** (console/IDE → API) from the data plane; keep the API off general-user
  VLANs. *(NPRM-anticipated: explicit network segmentation between systems handling ePHI.)*
- **Region pinning.** Pin every PHI-handling service to an **approved region** (data residency): the
  managed DB, compute, KMS keys, backups, and secret store all in-region. Disable cross-region replication
  to unapproved regions; KMS keys are regional — keep them in the pinned region.

---

## 6. Identity, access, audit

- **Authentication required + MFA.** Sign-in is always on, and `serve` refuses to start without it
  (vault BACKLOG #2719). `MEFOR_SECURITY_REQUIRE_MFA=true`, the default.
  It covers directory accounts too; [SECURITY.md](SECURITY.md#multi-factor-authentication-totp-wp-14)
  states which accounts owe a factor. An instance is exposed when it has an off-loopback bind, a
  declared TLS-terminating proxy, or a set `[api].trusted_proxies` (vault BACKLOG #2251). An exposed instance with `require_mfa=false` **refuses** to start
  under the shipped `enforce`, unless `[security].allow_single_factor_admin_when_exposed` is set.
- **Deny-by-default egress.** Egress denies by default; populate the `MEFOR_EGRESS_ALLOWED_*` lists
  ([CONFIGURATION.md](CONFIGURATION.md#egress) states the rule), so a transform can only send to approved destinations — a fail-closed exfiltration guard.
- **Full audit, off-box to your SIEM.** Every PHI access (raw view, summary) is audited with the acting
  user ([`docs/SECURITY.md`](SECURITY.md)). Ship audit + operational logs to your SIEM using the
  **native TLS-syslog forwarder** (`[logging].forward_protocol = "tls"`, RFC 5425 — ADR 0080), which
  anchors the collector's cert to `[logging].forward_tls_ca_file` and verifies by default
  ([§7](#7-known-residuals)). A plaintext UDP/TCP forwarder is also available but must **not** carry
  PHI-adjacent log metadata across the wire — pin `forward_protocol = "tls"`.
- **Least-privilege IAM** for the pods (the DB login, the secret-manager reads, the KMS decrypt grant) —
  scope each to exactly what it needs.

---

## 7. Known residuals

- **Off-box syslog is a required input that the HA manifest names but ships commented out.** An enforcing
  `--env prod` start refuses until `[logging].forward_*` is configured with verified TLS
  (`forward_protocol = "tls"`, `SyslogProtocol.TLS`, RFC 5425, ADR 0080) to a collector that is not on
  this host; [`CLOUD-DEPLOYMENT.md`](CLOUD-DEPLOYMENT.md) section 6 says what to set. The HA
  manifest's `log-spool` emptyDir holds the records the collector has not yet taken, as plaintext on
  the node's disk. Their redaction is best-effort, so they may hold PHI, and the engine's at-rest
  encryption does not cover them ([`PHI.md`](PHI.md) §2, the spool row).
- **In-engine TLS revocation is delegated** ([ADR 0002](adr/0002-phase2-transport-security-and-strong-auth.md)).
  For enforced OCSP/CRL revocation, terminate with an **OCSP-must-staple** proxy in front of a
  loopback-bound engine (the same-pod sidecar in [`../docker/README.md`](../docker/README.md)). An
  off-loopback certificate bind meets the [API revocation gate](SECURITY.md#api-revocation-gate)
  whether or not a proxy is in front.
- **API cert rotation needs a pod restart** (uvicorn builds the TLS context once; MLLP certs hot-reload on
  `/config/reload`, except a key the shipped manifests' `copy-tls` copies, which needs a new pod too:
  [`docker/README.md`](../docker/README.md), *Cert rotation*). Plan a rolling restart for API-cert renewal.
- **DB-tier HA is the managed service's job.** MessageFoundry rides the shared store connection; its
  availability follows the DB tier's (Multi-AZ / replication / Always On). Back up + restore-test the DB.

---

## 8. Pre-flight checklist (PHI cloud deployment)

- [ ] **BAA signed** with the CSP; every PHI-path service is on the provider's **HIPAA-eligible list**.
- [ ] **KMS CMEK** on the managed DB, block storage, backups/snapshots, and the secret store.
- [ ] Engine at-rest key: `MEFOR_STORE_ENCRYPTION_KEY` (or `[store].encryption_key_file`) supplied from
      the secret manager, **and** `MEFOR_STORE_REQUIRE_ENCRYPTION=true` so the audited opt-out cannot
      start the engine keyless ([PHI.md](PHI.md#3-encryption-at-rest) §3).
- [ ] **TLS in transit** everywhere: API TLS, MLLP-over-TLS (an edge relay's WAN hop with `tls=True` on
      both ends, [CLOUD-DEPLOYMENT.md](CLOUD-DEPLOYMENT.md) §5), DB `encrypt=true` /
      `trust_server_certificate=false`; **`MEFOR_ALLOW_INSECURE_TLS` is NOT set**.
- [ ] raw-TCP/X12 are loopback-bound, behind a TLS-terminating proxy on the same host where senders are
      remote ([bind guard](DEPLOYMENT.md#bind-guard-behavior-summary)) — none published publicly.
- [ ] **Private subnets + PrivateLink**; DB not publicly reachable; **no public MLLP ingress** (edge-relay
      or internal NLB only).
- [ ] **Region-pinned**: DB, compute, KMS keys, backups, secrets all in the approved region.
- [ ] **MFA** left on (sign-in is always on); egress allow-lists populated (egress denies by default).
- [ ] **Audit + logs to the SIEM** over **TLS** — the native TLS-syslog forwarder
      (`[logging].forward_protocol = "tls"` + `forward_tls_ca_file` + `forward_tls_crl_file`, RFC 5425);
      **not** the plaintext UDP/TCP forwarder as-is.
- [ ] Least-privilege IAM for the pods (DB / secrets / KMS-decrypt grants scoped tight).
- [ ] *(NPRM-anticipated, forward-looking)* mandatory encryption, network segmentation, and an asset
      inventory documented — confirm whether the 2025 Security Rule NPRM has been finalized at deploy time.

---

## Related

- [`PHI.md`](PHI.md) — the full PHI map, threat model, redaction, retention/encryption roadmap.
- [`SECURITY.md`](SECURITY.md) — authn/RBAC, MFA, audit.
- [`DEPLOYMENT.md`](DEPLOYMENT.md) — per-channel bind/TLS posture and the off-loopback gates.
- [`CLOUD-DEPLOYMENT.md`](CLOUD-DEPLOYMENT.md) — the cloud/k8s HA deployment this overlays.
- [ADR 0047](adr/0047-cloud-kubernetes-ha-deployment-packaging.md) — the decision; [ADR 0002](adr/0002-phase2-transport-security-and-strong-auth.md) — transport security.
