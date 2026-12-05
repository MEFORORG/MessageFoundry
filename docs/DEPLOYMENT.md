# MessageFoundry — Deployment & Network Exposure Guide

This is the consolidated reference for **how every MessageFoundry network channel binds, whether it
supports TLS, and how it is authenticated and gated** — the artifact behind the v0.1 "native
off-loopback TLS" gate (Gate #4). If you are about to expose the engine beyond `127.0.0.1`, read the
[checklist](#before-you-expose-off-loopback) and the [channel matrix](#channel--tls-posture-matrix)
first.

Design rationale for the off-loopback posture is in
[`adr/0002-phase2-transport-security-and-strong-auth.md`](adr/0002-phase2-transport-security-and-strong-auth.md);
PHI-in-transit context is in [`PHI.md`](PHI.md) §4; clustering topology is in
[`CLUSTERING.md`](CLUSTERING.md). For the host-level antivirus exclusions and Windows Firewall rules
the engine needs, see [`ANTIVIRUS-FIREWALL.md`](ANTIVIRUS-FIREWALL.md).

---

## Deployment topologies at a glance

Four pictures show which processes would run on which host, and which network hops are encrypted.
They describe the design. Each one links to the section that holds the settings and startup checks.

**How to read them.** A dotted arrow is a network hop. Its label names the protocol and says whether
the hop is encrypted. A solid line stays inside one process or one file system. An arrow points from
the side that opens the connection. A frame is one host, except in the third picture, where each
frame is one case. A cylinder is the message store.

### Single node

This picture answers what runs on the one server and names its main network hops. The engine runs as
the Windows service `MessageFoundry`, which NSSM starts with
`python -I -X disable-remote-debug -m messagefoundry serve`
([`SERVICE.md`](SERVICE.md)). The API and the web console at `/ui` live in that same process and
bind `127.0.0.1` port `8765` by default. The message store is a local SQLite file by default.

```mermaid
flowchart LR
  classDef core fill:#e8f5e9,stroke:#2e7d32,color:#10240f;
  classDef api fill:#ede7f6,stroke:#5e35b1,color:#22103f;
  classDef store fill:#fff3e0,stroke:#ef6c00,color:#3a1d00;
  classDef opstool fill:#e3f2fd,stroke:#1565c0,color:#0d2b45;
  classDef ext fill:#eceff1,stroke:#546e7a,color:#1c2429;

  T1UP(["Sending partner system"]):::ext
  T1DOWN(["Receiving partner system"]):::ext
  T1LOG(["Syslog or SIEM collector<br/>on another host"]):::ext

  subgraph T1HOST["Engine host: one Windows server"]
    T1BROWSER["Operator browser<br/>web console at /ui"]:::opstool
    T1API["Engine API and web console<br/>127.0.0.1 port 8765<br/>sign-in required"]:::api
    T1ENGINE["Engine: messagefoundry serve<br/>Windows service under NSSM"]:::core
    T1STORE[("Message store<br/>SQLite file in WAL mode")]:::store
  end

  T1BROWSER -.->|"HTTPS and WSS on loopback<br/>encrypted"| T1API
  T1API ---|"same process"| T1ENGINE
  T1ENGINE -->|"local file<br/>no network hop"| T1STORE
  T1UP -.->|"MLLP with tls = true<br/>encrypted"| T1ENGINE
  T1ENGINE -.->|"MLLP with tls = true<br/>encrypted"| T1DOWN
  T1ENGINE -.->|"syslog over TLS<br/>encrypted, collector certificate verified"| T1LOG
```

The browser hop uses the engine's own certificate.
[Who terminates TLS for the API](#who-terminates-tls-for-the-api) says which one. The web console is
the separate `messagefoundry-webconsole` package. Without it the engine serves the JSON API alone.

The partner arrows show MLLP with `tls = true` set on the connection. That is a per-connection
setting, not the default, and inbound listeners bind `127.0.0.1` by default. Partner systems may use
other connection types. The [channel matrix](#channel--tls-posture-matrix) gives the TLS posture and
the bind refusals per type. [Revocation-guard behavior](#revocation-guard-behavior) says which TLS
hops also need a revocation setting. [Before you expose off-loopback](#before-you-expose-off-loopback)
has the steps.

The log arrow is there because the shipped posture requires it: `serve` starts only with log
forwarding over verified TLS to a collector on another host
([`SERVICE.md`](SERVICE.md#configure-off-box-log-forwarding-before-the-first-start)). The picture
does not draw every outbound hop. [On-premises by default](#on-premises-by-default) names the others.

### Message store on a remote server database

This picture answers where the message store lives when it is not the local SQLite file.
`[store].backend` selects `sqlserver` or `postgres`, and the engine dials the database on another
host. A deployment uses one backend, not both. By default the hop is encrypted and the server
certificate is verified.

```mermaid
flowchart LR
  classDef core fill:#e8f5e9,stroke:#2e7d32,color:#10240f;
  classDef store fill:#fff3e0,stroke:#ef6c00,color:#3a1d00;

  subgraph T2ENGHOST["Engine host"]
    T2ENGINE["Engine: messagefoundry serve"]:::core
  end

  subgraph T2DBHOST["Database host"]
    T2DB[("Message store<br/>SQL Server or PostgreSQL")]:::store
  end

  T2ENGINE -.->|"SQL Server: ODBC Driver 18 with Encrypt=yes<br/>PostgreSQL: asyncpg over TLS<br/>encrypted, server certificate verified"| T2DB
```

The API, the web console and the partner hops match the single-node picture. The setup steps and
the database grants are in [`DEPLOY-SERVER-DB.md`](DEPLOY-SERVER-DB.md). On the shipped posture the
PostgreSQL hop also needs a revocation setting before it opens.
[Revocation-guard behavior](#revocation-guard-behavior) says which.

### Who terminates TLS for the API

This picture answers which process holds the certificate on the API hop. Each frame is one case, not
one host: the proxy may sit on the engine host or on another one. By default the engine serves TLS
itself. A site may instead declare a reverse proxy in front, with
`[api].tls_terminated_upstream = true` and `[api].trusted_proxies`.

```mermaid
flowchart LR
  classDef api fill:#ede7f6,stroke:#5e35b1,color:#22103f;
  classDef opstool fill:#e3f2fd,stroke:#1565c0,color:#0d2b45;
  classDef ext fill:#eceff1,stroke:#546e7a,color:#1c2429;

  subgraph T3DEFAULT["Default: the engine serves TLS itself"]
    T3CLIENTA["Browser or API client"]:::opstool
    T3ENGINEA["Engine API<br/>operator certificate when tls_cert_file is set<br/>otherwise a self-signed pair minted on first run"]:::api
    T3CLIENTA -.->|"HTTPS and WSS<br/>encrypted"| T3ENGINEA
  end

  subgraph T3PROXY["Declared reverse proxy: tls_terminated_upstream = true"]
    T3CLIENTB["Browser or API client"]:::opstool
    T3RP["Reverse proxy<br/>terminates TLS"]:::ext
    T3ENGINEB["Engine API<br/>mints no certificate<br/>trusts forwarded headers only from trusted_proxies"]:::api
    T3CLIENTB -.->|"HTTPS and WSS<br/>encrypted"| T3RP
    T3RP -.->|"HTTP and WS, plaintext by design, loopback bind only<br/>the site secures this hop<br/>HTTPS when tls_cert_file is set, required off loopback"| T3ENGINEB
  end
```

In the first case an operator-supplied `[api].tls_cert_file` wins. With none, the engine mints a
self-signed pair on first run.
[ADR 0172](adr/0172-the-engine-always-serves-tls-minting-a-self-signed-certificate-on-first-run.md)
has the storage, reuse and renewal rules for that pair.

In the second case the engine mints nothing, and the proxy-to-engine hop is plaintext unless
`[api].tls_cert_file` is also set. When `serve` accepts that hop is stated once, in
[SECURITY.md, Plaintext proxy hop](SECURITY.md#plaintext-proxy-hop).

Both cases carry more startup checks, and a declared proxy triggers some of them even on a loopback
bind. [Before you expose off-loopback](#before-you-expose-off-loopback) has them.

### A proxy in front of the API must refuse the request shapes the engine refuses

**This is a deployment requirement on the proxy or load balancer you run in front of the engine.**
Request smuggling needs two parsers that disagree about where a request ends. The proxy reads each
client request first, so its parser decides for the whole chain. The engine's own parser protects
only the hop it can see, and it cannot see what your proxy accepted from the client.

The engine API parses requests with llhttp, through `httptools`, which `serve` pins (BACKLOG
#1125). Sent in one write, each shape below gets a `400` and a closed connection. For most of
them llhttp refuses the request head before any engine code runs, so the `400` is the only
response. llhttp passes an empty `Transfer-Encoding` that comes before any `Content-Length`, and
the engine refuses it itself.

The two chunk shapes in the last row fail in the body instead. The engine starts handling a request
once its head is read, and its body limit answers a chunked request with no `Content-Length`
with `411` from the head alone, then closes the connection. When the bad body arrives in the same read as
the head, the engine writes only the `400`, and nothing after it. When the head arrives first
and the bad body later, the body limit sends its `411` and closes, so the bad body is never parsed
and no `400` follows. A client still sending its body when the engine closes after a body-limit
refusal gets a connection reset, not the refusal.

llhttp refuses more than this table lists, so treat it
as the shapes that were measured, not as the whole set. `tests/test_api_request_framing_wire.py` sends each one on a real
socket, and its `_REFUSED` and `_APP_REFUSED` tables hold the exact bytes.

| A request that carries | What your proxy must do |
|---|---|
| Both `Content-Length` and `Transfer-Encoding` | Refuse it. Do not forward it with either header removed. |
| `Transfer-Encoding: chunked` on two lines, or `Transfer-Encoding` as a list whose last coding is not `chunked`, or `identity`, or a list ending in an empty element | Refuse it. |
| `Content-Length` twice, even with equal values, or as a list such as `2, 2`, or holding anything but digits, such as `+2` or `0_2` | Refuse it. |
| Whitespace between a field name and its colon, such as `Content-Length : 2` | Refuse it. |
| A header line folded onto the next line (obs-fold) | Refuse it. Do not unfold it and forward the result. |
| Head lines ended by a bare LF, or a bare CR inside a header line | Refuse it. |
| A chunk size that is not hex digits, or chunk lines ended by a bare LF | Refuse it. |

Refuse a request carrying `Transfer-Encoding` on more than one line too. llhttp frames
`Transfer-Encoding: gzip` followed by `Transfer-Encoding: chunked` as chunked, so a proxy that reads
only the first line would disagree with it about where the request ends.

"Refuse" means answer the client with an error yourself, `400` or `501`, and close that client
connection. A proxy that rewrites an ambiguous request into a clean one is the danger: the engine
then reads a request the client did not send.

Your proxy must also meet at least these four rules.

1. **Send each request body to the engine with one `Content-Length`.** Buffer the body first. The
   engine refuses any request carrying `Transfer-Encoding`. nginx buffers by default
   (`proxy_request_buffering on`).
2. **Do not reuse a connection to the engine after an error.** After an engine `400`, or a response
   the proxy could not read to its framed end, drop that connection. The engine closes it after
   its parser's `400` and after every body-limit refusal. One request per connection to the
   engine is the simplest safe setting. nginx works that way unless you configure keep-alive to
   the upstream.
3. **Re-check requests that arrive over HTTP/2 or HTTP/3.** If the proxy speaks HTTP/1.1 to the
   engine, it must refuse such a request when it carries `Transfer-Encoding`, or a `content-length`
   that does not match the body it received. It must also refuse a CR, LF or NUL in any field name
   or value (RFC 9113 section 8.2.1). Then it writes the request to the engine with its own
   `Content-Length`.
4. **Never turn `_` into `-` in a field name.** The engine reads `Transfer_Encoding` as an ordinary
   header and frames the request by `Content-Length`. A proxy that renamed it would create a framing
   header the client never sent. nginx drops field names with an underscore by default
   (`underscores_in_headers off`).

**Check your proxy, because nothing in the engine can.** Replay each shape in `_REFUSED` through the
proxy with a second request appended, in one write, as that test does. The client must get exactly one response,
an error, and the appended request must never be answered. Two responses mean the proxy and the
engine framed the bytes differently. For the two chunk shapes, a `411` instead means the proxy
forwarded a chunked body, which breaks rule 1. Passing this check covers only the shapes in that table. A copy of a reference terminator config (see
[REMOTE-CONSOLE.md](REMOTE-CONSOLE.md#option-b--tls-terminated-upstream-reverse-proxy--load-balancer))
needs the same check.

A forward proxy for the engine's own outbound hops has a separate rule.
[CONFIGURATION.md, `[egress]`](CONFIGURATION.md#a-forward-proxy-must-not-re-frame-what-it-carries)
has it.

### Web console from another machine

This picture answers how an operator on another PC would reach the engine. There is no client to
install: the browser opens `https://<engine-host>:8765/ui`. Remote access is off by default. Treat
this picture as the shape and [`REMOTE-CONSOLE.md`](REMOTE-CONSOLE.md) as the checklist.

```mermaid
flowchart LR
  classDef core fill:#e8f5e9,stroke:#2e7d32,color:#10240f;
  classDef api fill:#ede7f6,stroke:#5e35b1,color:#22103f;
  classDef opstool fill:#e3f2fd,stroke:#1565c0,color:#0d2b45;

  subgraph T4PC["Operator PC"]
    T4BROWSER["Browser<br/>no client to install"]:::opstool
  end

  subgraph T4HOST["Engine host"]
    T4API["Engine API and web console at /ui<br/>non-loopback listen address, port 8765<br/>operator certificate, sign-in required"]:::api
    T4ENGINE["Engine: messagefoundry serve"]:::core
  end

  T4BROWSER -.->|"HTTPS and WSS<br/>encrypted, operator certificate"| T4API
  T4API ---|"same process"| T4ENGINE
```

This picture shows the engine serving TLS itself on an operator certificate. The engine refuses to
serve `/ui` off loopback on only its self-signed pair. A certificate alone does not start an exposed
engine: [`REMOTE-CONSOLE.md`](REMOTE-CONSOLE.md) has the settings and the further startup checks. A
site that fronts the console with a reverse proxy would use the second case in the picture above.

---

## On-premises by default

MessageFoundry runs **on-premises** and binds **loopback (`127.0.0.1`) by default** — the engine API
(`[security].local_access_only = true`), and every inbound listener via `[inbound].bind_host`. In that
posture **no MessageFoundry listener is reachable off-host**.

**That is a claim about listeners only — it is not a claim that nothing PHI-bearing crosses a wire.**
Outbound delivery is **unaffected by the bind posture**: a loopback-bound engine still dials every
configured destination (MLLP, REST/SOAP, FHIR, DICOMweb, SFTP/FTPS, SMTP, Direct, a customer database),
still performs `db_lookup` / `fhir_lookup` reads, and still forwards syslog/SIEM logs and webhook
alerts — all off-box, and the delivery hops carry PHI. So the outbound controls
(§[Channel × TLS posture matrix](#channel--tls-posture-matrix), §[Egress allow-lists](#egress-allow-lists),
and the cleartext-hop authority) apply to a loopback-bound engine **exactly** as they do to an exposed
one. What follows about *binding* is what changes when you deliberately put a listener on a routable
address.

**Fail-closed rule (ADR 0002 §0):** a non-loopback **API** bind is *refused at startup* without a
certificate (`[api].tls_cert_file`), and a certificate alone does not start one;
[SECURITY.md, Enforcement model](SECURITY.md#enforcement-model) states the rule. Every inbound
**listen** type — MLLP, HTTP, DICOM C-STORE SCP, raw TCP/X12 — is refused off-loopback in cleartext
(raw TCP/X12 listeners have no TLS option; only their outbounds do); [Bind-guard behavior](#bind-guard-behavior-summary) says what the
refusal stops.

**The API refusal is not about cleartext.** With no certificate configured, the engine still serves
TLS: it mints a self-signed placeholder on first run
([ADR 0172](adr/0172-the-engine-always-serves-tls-minting-a-self-signed-certificate-on-first-run.md)).
No trust store vouches for the placeholder, so a remote client can authenticate the engine only by
pinning that exact certificate, handed over out of band. That is why
an exposed bind is refused until a real certificate is configured (BACKLOG #1672). The inbound
listeners are different: without `tls` they really are cleartext.

**The bind escapes are clamped shut on the shipped posture** ([ADR 0148](adr/0148-phi-default-posture-and-an-explicit-security-enforcement-level.md),
ADR 0092 decision 2). `serve --allow-insecure-bind` — and its config twin
`[security].require_encryption_for_remote = false` — only warn-and-cross while the instance is **not**
enforcing. For the API, crossing means serving off-loopback on the self-signed placeholder; for an
inbound listener, it means a cleartext bind. `[security].enforcement` defaults `enforce`, so a **stock
instance refuses the bind even with the flag**. Crossing it is a deliberate, recorded loosening: set
`[security].enforcement = warn`. That is now the only way — the synthetic declaration that also did it
was retired in [ADR 0186](adr/0186-retire-the-synthetic-data-declaration-every-instance-carries-patient-data.md), and it is not a supported production setting either.

---

## Container deployment (Docker / Kubernetes)

> **Not supported for v1.** The image runs Linux
> ([why](SYSTEM-REQUIREMENTS.md#linux-is-not-a-supported-v1-deployment-target)).

The **headless engine** builds as an OCI image (ADR 0017 "container fast-follow"), a development and CI
artifact; deploy v1 as a Windows service ([`SERVICE.md`](SERVICE.md)). In a container the code applies
the controls above unchanged. The operator console is the
**browser web console the engine serves in-process at `/ui`** (ADR 0065), but its optional
`messagefoundry-webconsole` wheel is **not in the image** — neither hash-locked profile installs it, so a
stock container soft-degrades to a **JSON-API-only serve** (with a warning) until you add the wheel to a
derived image. Full build/run/ops guide:
[`../docker/README.md`](../docker/README.md); the scoping analysis is in
[`CONTAINER-EXPOSURE-EVALUATION.md`](CONTAINER-EXPOSURE-EVALUATION.md).

Container-specific essentials, for that unsupported image (all detailed in [`../docker/README.md`](../docker/README.md)):

- **Three variants:** slim default (core + SQLite), `-sqlserver` (adds the OS-level MS ODBC Driver 18
  for the SQL Server store / `db_lookup`), and `-postgres` (adds `asyncpg` for the Postgres store, which
  the HA manifest and the compose `ha` profile run). Non-root uid 10001; read-only root fs; per-profile hash-locked deps.
- **Config is executed code:** mount it owned by **root** (safest) or **uid 10001** and not
  group/world-writable, or -- the robust path, and the recommended one on Kubernetes -- **bake it into
  a derived image** (`FROM messagefoundry; COPY config /config`, which writes root-owned files).
- **Store volume must persist** (named volume / PVC, never the ephemeral layer) or the at-least-once
  invariant is void across a restart. Set `MEFOR_STORE_ENCRYPTION_KEY`, the at-rest cipher key:
  `serve` refuses a keyless store by default. Also set `MEFOR_STORE_REQUIRE_ENCRYPTION=true`, as the
  shipped manifests do. It keeps that refusal in force past the audited opt-out
  ([PHI.md](PHI.md#3-encryption-at-rest) §3) and encrypts nothing itself;
  [PHI.md](PHI.md#3-encryption-at-rest) §3 states the rule.
- **Exposure:** Topology A (in-process TLS — the **recommended** of the two) or Topology B
  (reverse-proxy / same-pod sidecar). The engine serves TLS out of the box, on a self-signed pair it
  mints on first run (ADR 0172). `[api].tls_cert_file` defaults unset, and an off-loopback bind refuses
  that placeholder by default, so Topology A needs an operator certificate. Under Topology B with no
  operator certificate, the engine speaks plain HTTP to the proxy, so point the proxy at `http`.
  Reaching a published port means binding off-loopback in the container, so the bind guard requires an
  operator certificate, exactly as on bare metal. Every listen type is guarded (MLLP, HTTP, the DICOM SCP, raw TCP/X12); raw
  TCP/X12 listeners have no TLS to enable, so publishing those ports means firewalling/segmenting them instead.
- **Signals:** PID 1 is `tini`; `SIGTERM` → graceful `engine.stop()`. Allow a stop grace of ≥30s.

---

## Trust boundary — inside your organization's private network

**MessageFoundry's supported deployment is *inside a single healthcare organization's private, trusted
network* (on-prem or the org's private cloud), behind that org's perimeter controls — firewall, network
segmentation, VPN/NAC. It is *never* placed directly on the public internet.** This is the model every
clinical interface engine assumes; state it explicitly in your own runbook, because it is the
assumption every control here depends on and the first thing a security reviewer will ask for.

"Inside the network" is a statement about the **trust boundary**, *not* about which interface the
engine binds. Three planes sit at different exposure levels:

| Plane | What it is | Where it binds | Posture |
|---|---|---|---|
| **Management** | web console (`/ui`) / IDE → engine API | loopback by default (or a restricted management subnet) | auth + RBAC + full audit, **always on**: sign-in is required on any bind, loopback included, and no setting turns it off (vault BACKLOG #2719); smallest surface — keep it off general-user VLANs |
| **Data** | inbound feeds you *receive* (MLLP, TCP/X12, DB-poll) | the **internal network interface** — feeds come from other systems on your LAN, not `127.0.0.1` | **TLS on the wire where the channel has it** (enable MLLP-over-TLS; **TCP/X12 listeners have none** — segment them) + the `[egress]`/ingress allow-lists + your network segmentation. PHI must not cross the LAN in cleartext |
| **Inbound web service** | a partner *calls into* MEFOR (`Http()` source) | its own connector-owned socket | built (ADR 0023) — per-connection TLS + opt-in mTLS + IP allow-list, and partner authentication by `intake_auth` (`api_key`, `bearer` or `mtls_subject`; there is no HTTP Basic mode). An off-loopback listener with no effective peer control is **refused** under the default `[security].enforcement = enforce`, and only warned under `warn`; see the caveat below |

The **management plane** is what you keep most contained; the **data plane is network-bound in any real
install** (an EHR's MLLP feed is not on localhost) — which is exactly why MLLP-over-TLS and the
fail-closed bind-guard exist. Enabling MLLP-over-TLS keeps **MLLP** feeds off the LAN in cleartext.

**"TLS on the data plane" is not a state every data-plane channel can reach**, so do not read that as a
whole-plane property: **TCP/X12 listeners have no `tls` option at all**, though since BACKLOG #311
their outbounds do (`check_tcp_tls_exposure` refuses the
non-loopback bind and says so — they must be firewall-segmented or proxy-terminated); a
`dialect='generic'` DATABASE hop's TLS is the ODBC **driver's** own keyword, which the engine never
verifies and, once a mode outside the no-TLS deny-list is set, does not enforce; and a **Direct** destination with `use_tls=false` submits over cleartext SMTP.
Those three are the exceptions, and they are enumerated under
[No-TLS channels — hazards](#no-tls-channels--hazards) and the outbound matrix below.

### Off-loopback security controls — delegate to your environment (and write it down)

Because the trust boundary is your private network, the controls that only become material once the
engine leaves loopback are **satisfied by your organization's existing infrastructure** — *provided you
document the delegation* and turn on the engine-side floor. This is the delegation pattern **we
recommend** for the deployment-conditional OWASP ASVS items (tracked in the ASVS L3 remediation plan, an
internal security-posture document not published in this repository). ASVS accepts nothing: whether this
satisfies a given item is **your assessor's call**, deployment by deployment, and it is only defensible
if you document the delegation.

**Scoring caveat, before the table** (the table is what gets quoted): that plan's **per-cell** scoring
still reflects the pre-collapse posture columns —
[ADR 0148](adr/0148-phi-default-posture-and-an-explicit-security-enforcement-level.md) collapsed
deployment scoring to `{loopback, off-loopback}`, but the per-cell re-score and the owner's re-signature
are an owner act and remain **pending**.

| Control (ASVS) | Delegate to your environment | Or build into the engine |
|---|---|---|
| **Transport encryption** (12.x) | — *enable* the shipped native API/WSS TLS + MLLP-over-TLS | already built (Gate #4) |
| **MFA / multi-layer admin** (6.3.3 / 8.4.2) | your **directory (AD / Entra)** — healthcare orgs are now *required* to enforce MFA there. MEFOR authenticates against it, but counts its MFA only through a checked OIDC claim (see note below) | **a native second factor is built and required by default** (ADR 0002 WP-14) — RFC 6238 TOTP, `[security].require_mfa = true` with `require_mfa_scope = "every_local_account"` + the step-up gate. A WebAuthn passkey (WP-14b) is another factor, for the browser only, and it needs the optional `[webauthn]` extra. The factor reaches directory accounts too, on the rule [SECURITY.md](SECURITY.md#multi-factor-authentication-totp-wp-14) states |
| **TLS client-cert / mTLS** (12.3.5) | your **PKI**; MF's API mTLS is built (`tls_client_ca_file`, opt-in) | enable mTLS + a console client cert |
| **Certificate revocation** (12.1.4) | your **proxy / PKI** (OCSP/CRL at the terminator) — **still the control for most hops**, and for a named few the engine also makes you say so | **ENFORCED on the API bind + at least nine outbound hops; delegated everywhere else.** The API bind is gated at `serve`, on the rule [SECURITY.md, API revocation gate](SECURITY.md#api-revocation-gate) states, and **at least nine** verifying outbound TLS hops — MLLP-over-TLS, REST, SOAP, FHIR, DICOMweb https, SMTP/EMAIL, the **PostgreSQL** store hop, the **SMART token endpoint**, the **`[logging]` TLS syslog forwarder**, the **OIDC token and JWKS legs** (those three added by [ADR 0173](adr/0173-tls-peer-revocation-checking-and-ocsp-stapling-across-terminating-and-originating-surfaces.md) §4.3), the **OAuth2 client-credentials token endpoint** (BACKLOG #2112), and the **`fhir_lookup` read hop**, the **DICOM C-STORE SCU over TLS**, the **FTPS upload** and a **credentialed DIRECT relay** (BACKLOG #2193) — are refused at construction on an enforcing PHI instance, and so are the **inbound FTPS poll**, an inbound connection that dials out, and the **LDAPS AD bind** when `serve` builds the auth service (BACKLOG #2193; its CRL is `[auth].ad_tls_crl_file`), and the **`[alerts]` SMTP relay when it carries a login** and the **https alert webhook** when `serve` builds the alert notifier, and the **AI-broker endpoint** at `POST /ai/chat`, which crosses on a host that reads as loopback (in the reading the `[ai].endpoint_revocation_attested` entry of [SECURITY-LOOSENING.md](SECURITY-LOOSENING.md) states), on a set `[tls].crl_file` where the `[tls]` section reaches the app serving it, as `serve` hands it (BACKLOG #5527; where it is not checked: [SECURITY-LOOSENING.md](SECURITY-LOOSENING.md)), or on its `[ai].endpoint_revocation_attested` pair (BACKLOG #2193). **An outbound hop has no proven-in-front lever, and `MEFOR_TLS_REVOCATION_ATTESTED` does not clear its refusal; item 1 of *The ways across* says what that variable does.** An outbound hop crosses on loopback, on a CRL loaded on that hop (not on a hop that sets `tls_allow_expired`, ADR 0173 §13), or, on a connection, with that connection's own `tls_revocation_attested`; the Vault hops and the alert webhook take a settings pair instead, and the alert SMTP login takes `[tls].crl_file` or a settings pair, as the AI-broker endpoint does where the `[tls]` section reaches the app serving it (BACKLOG #2193, #5527). For the OIDC legs that CRL is `[auth].oidc_tls_crl_file`. **Other verifying hops are NOT gated and stay fully delegated** — the **SQL Server** store hop, the `dialect='sqlserver'` DATABASE destination, and the `[alerts]` SMTP relay with no login. *(Until 2026-10-30 this listed the webhook and the AI-broker endpoint, which BACKLOG #2193 has since gated.)* "Add OCSP/CRL to the TLS contexts" is **not** an available option anywhere: stdlib `ssl` exposes no OCSP/CRL fetch and the engine deliberately attempts none. See [Revocation-guard behavior](#revocation-guard-behavior) |
| **Off-box log shipping** (16.4.3) | forward the audit + operational logs to your **SIEM/syslog** | **built** — `[logging].forward_*` ships operational logs + audit rows, both with only best-effort PHI redaction ([PHI.md §7](PHI.md#7-logging--phi-redaction)), to a syslog/SIEM collector, over **native TLS** with `forward_protocol = "tls"` (RFC 5425, ADR 0080; port 6514). **Required under the shipped `enforce`**: `serve` and `supervise` refuse to start without verified TLS to a collector on another host, with `forward_tls_ca_file` and `forward_tls_crl_file` set (BACKLOG #1966); `enforcement = "warn"` only warns. A local agent on 127.0.0.1 does not satisfy it. The collector is an egress destination too: [`[egress].allowed_syslog`](CONFIGURATION.md#egress) says when an unlisted one is refused, under either enforcement value. Steps: [SERVICE.md](SERVICE.md#configure-off-box-log-forwarding-before-the-first-start) |

**Write the delegation into your deployment runbook.** "We run MEFOR inside our network behind
\<perimeter / IdP / PKI / SIEM\>" is what turns these from open gaps into *addressed-by-environment* —
for your own risk posture and for any ASVS-scoped review.

**On MFA specifically.** Your **directory (AD / Entra) is the identity provider** and enforces MFA per
your policy, which healthcare organizations are now **required** to do. The engine counts that MFA
only where it can check it. One accuracy point for a security reviewer: a back-channel **LDAP
simple-bind validates the password but does not itself prompt the second factor**, which is why MEFOR
**retired that sign-in outright** (BACKLOG #1137) rather than documenting around it. A **Kerberos /
Windows SSO** ticket carries no factor strength the engine can read, even when the workstation logon
used MFA. So while `[security].require_mfa` is on, a Kerberos user enrolls an engine factor (TOTP or a
passkey) and proves it. A **federated OIDC sign-in** meets the factor when the IdP's signed `amr` or
`acr` claim carries a value the engine accepts: one in `[auth].oidc_mfa_amr_values` (default `mfa`)
or `[auth].oidc_required_acr_values`. That holds while `[auth].oidc_require_mfa_claim` is on, the
default, and it is where your **Conditional Access** counts. With that setting off and
`require_mfa` on, an OIDC session owes an engine factor, as a Kerberos session does. An
**MFA-terminating reverse proxy** in front adds a layer, but the engine does not read it as a second
factor. [SECURITY.md](SECURITY.md#multi-factor-authentication-totp-wp-14) states the full rule.
`require_mfa` is on by default for every account, so leave it on.

### Caveat — accepting inbound web-service calls

If you intend to use MEFOR to **accept** web-service calls (a partner POSTs *into* the engine), the
inbound listener **is built** — `Http(port=...)`, a connector-owned HTTP/1.1 receiver (ADR 0023) that
answers `202 Accepted` once the raw body is durably committed to the ingress stage. It is a **distinct
network surface even inside your LAN**, with its own bind/port in the connector layer, **separate** from
the management API, and it does not inherit the API's auth: harden it deliberately.

- **Built:** per-connection TLS (`tls = true` + `tls_cert_file`/`tls_key_file`), opt-in **mTLS** via
  `tls_ca_file`, a per-connection `source_ip_allowlist`, partner authentication by `intake_auth`
  (`api_key` or `bearer` with an `intake_api_key` read through `env()`, or `mtls_subject` with
  `tls_ca_file` and `intake_client_subjects`, keyed by the CA that issues each partner's
  certificate), DoS caps (`max_connections`, `receive_timeout`,
  `max_body_bytes`, `max_header_bytes`, and the per-address handshake budget
  `max_handshakes_per_host`, which applies only with `tls = true`; see
  [Per-address listener caps behind the VIP](#per-address-listener-caps-behind-the-vip)), the off-loopback exposed-gate (`check_http_tls_exposure`), and
  the peer-control gate (`check_http_intake_auth`).
- **Not built:** an HTTP Basic credential check. Use one of the three `intake_auth` modes, or front the
  listener with an authenticating reverse proxy.
- **Synchronous reply, built (ADR 0154):** by default the listener answers `202 Accepted` on receipt.
  With `reply_from` naming an outbound that captures its response, the HTTP turn instead waits up to
  `reply_timeout` for that captured reply and returns it. A reply the outbound captured as a
  rejection, at least a SOAP fault in a 2xx body, comes back as a `502` that carries the partner's
  body. A delivery that dead-letters captures no reply, so a caller still waiting gets a fixed-JSON
  `502` without the partner's status or body. Most partner `4xx` statuses dead-letter the delivery
  at once.
  `check_http_sync_reply` refuses a `reply_from` it cannot serve safely. Examples are an outbound
  that does not capture its response, and one that would retry forever. See
  [CONNECTIONS.md](CONNECTIONS.md#http-web-service-listener--http-inbound-only-adr-0023).
- **Off loopback, a peer control is required, and TLS alone is not one.** `check_http_tls_exposure`
  checks only that **TLS is on**. `check_http_intake_auth` runs beside it each time the engine starts
  the connection, and again at `messagefoundry check`, a reload and a connection edit, on every
  deployed listener, an `auto_start = false` one included; a `deployed = false` listener is skipped
  there and meets it when it is deployed and started. Under the default `[security].enforcement =
  enforce` it refuses to start an off-loopback `Http()` that has no effective peer control. Under
  `warn` it only logs a warning. The listener then accepts a POST from any peer that can reach it, so
  configure a control anyway. What counts depends on `intake_auth`. With `api_key` or `bearer` it is
  the key, and with `mtls_subject` it is a CA plus a subject list. Once `intake_auth` names a mode,
  this gate judges only that mode, and the allow-list is not consulted here. The listener still
  refuses a peer outside `source_ip_allowlist` on every connection. With `intake_auth = none`, the
  default, a `source_ip_allowlist` counts only when it meets the allow-list rule. The rule judges
  each entry against a prefix floor, judges an IPv6 entry by the IPv4 addresses it can carry, and
  judges the whole list against a cap that caps the IPv4 address count that
  `ALLOWLIST_RULE_TEXT` in netaddr.py defines, which is not every address the list admits, and
  which counts one host more than once when the list names it under more than one range it counts
  apart, at least both as IPv4 and under NAT64 or 6to4, so the cap refuses more than the hosts
  admitted alone would (vault BACKLOG #2622, #5393). The rule is stated once, as `ALLOWLIST_RULE_TEXT` in
  [netaddr.py](../messagefoundry/netaddr.py), and a refusal quotes it and, when a list is set,
  names the part the list failed. So `0.0.0.0/0` does not count, and neither does a list of
  entries that each meet the floor but together pass the cap.
  `tls_ca_file` alone does not count, because it accepts any certificate that CA ever signed.
  `--allow-insecure-bind` does not waive this gate.

---

## High availability — clients reach the engine through a floating VIP / L4 LB

MessageFoundry's HA model is **active-passive clustering** (N engine processes against one shared
server DB; one leader runs the graph, the rest are warm standbys) — full setup in
[CLUSTERING.md](CLUSTERING.md). It changes the network picture in one way that belongs in your
deployment plan:

- **Only the primary binds the inbound listener ports.** So senders must reach "the engine" through an
  operator-provided **floating VIP / L4 load balancer**, not a fixed node. Use **one VIP per inbound
  port with a TCP-connect health check on that port** — the check passes only on the primary, so the VIP
  lands inbound traffic on it and follows the primary across a failover. MLLP/TCP senders see a
  connection drop and reconnect through the VIP (make partners reconnect-on-drop).
- **The engine API is up on every node** (it's a control/read plane over the shared DB), so an API VIP
  can health-check the unauthenticated **`GET /health`** for liveness, or pin operations to the primary
  via **`GET /cluster/status`** (`role`) / **`GET /cluster/nodes`** (`leader_node_id`).
- **DB-tier HA is delegated to the database** (PostgreSQL streaming replication / SQL Server Always On)
  — MEFOR does not replicate the store itself.

MEFOR designs for the VIP and exposes the health-check/role endpoints, but **does not ship a load
balancer** — you stand it up (keepalived, HAProxy, F5, a cloud NLB, …). Single-node deployments need
none of this.

**Cloud / Kubernetes HA** (runs the Linux image, so
[not supported for v1](SYSTEM-REQUIREMENTS.md#linux-is-not-a-supported-v1-deployment-target)): for a multi-replica, Postgres-backed HA deployment on k8s — the copyable
`replicas: 3` manifest, the L4-NLB-per-MLLP-port recipe (primary-only health check, no L7/HPA for MLLP),
and the hybrid edge-relay topology — see [`CLOUD-DEPLOYMENT.md`](CLOUD-DEPLOYMENT.md); for the cloud PHI /
HIPAA posture (BAA, KMS, PrivateLink, region pinning), see [`CLOUD-PHI-HIPAA.md`](CLOUD-PHI-HIPAA.md)
(both per [ADR 0047](adr/0047-cloud-kubernetes-ha-deployment-packaging.md)).

### Per-address listener caps behind the VIP

An L4 load balancer or a source-NAT hop can make every client reach a listener from one source
address. A cap keyed on the peer address then applies to all clients together. That is why
`Http()` ships `max_connections_per_host` **off** (vault BACKLOG #2606): a cap of 32 there would
become the whole listener's capacity for established requests.

The MLLP, raw-TCP and X12 listeners differ: they ship `max_connections_per_host` **on, at 32**
(BACKLOG #1725, vault BACKLOG #2606). Behind a balancer or source-NAT hop that collapses
addresses, those 32 would bound every client's concurrent connections together, and the 33rd
would be refused with an `at_capacity` event whose reason is `max_connections_per_host`. In that
topology set `max_connections_per_host` to `None` or `0` on those listeners. The rest of this
section is about `Http()`.

`Http()` ships `max_handshakes_per_host` **on, at 32** (vault BACKLOG #4888). It counts only the
sockets one address holds a connection slot with while their TLS handshake is still running. A
socket leaves the count when its handshake ends, so the cap does not bound how many requests one
address holds once their handshakes are done. It does bound how many can start at once: `Http()`
answers every request with `Connection: close`, so each request opens a new connection and runs
its own handshake, and one address could have at most 32 requests in their handshakes together.
It applies only on a `tls = true` listener, on every event loop: the engine admits each socket
before its handshake, on uvloop as on the stdlib loop (BACKLOG #2479).

Without it, one address that opens sockets and never finishes a handshake could hold every
`max_connections` slot (256) for up to the 10 s handshake bound each. Any peer that reaches the
port can stall its handshake; on an mTLS listener it needs no client certificate to do so. The
budget is per address, as `max_connections_per_host` is, so a peer with many source addresses gets
32 for each of them. The key is the whole address, with no grouping by prefix, so over IPv6 a peer
that holds a /64, as one site or host commonly does, could use a different address for each socket
and get 32 on every one of them.

**Without a balancer, one busy partner.** The cap can bite with no balancer and no attacker. One
partner that keeps many requests in flight at once, from one address, could reach 32 sockets in
their handshakes by itself, since each request runs its own handshake. Its 33rd concurrent new
connection would then be closed before any TLS byte, so its client would see the connection close
during its handshake rather than get an HTTP answer. Each refusal is passed to `notify_refusal`, which feeds the
security-signal burst detector, so a legitimate burst of refusals could raise a
`peer_refused_burst` alert for the listener once they reach `[alerts].security_peer_refusals`
(100 by default) inside the window. If `at_capacity` events with the reason
`max_handshakes_per_host` name a known partner's address under its ordinary load, raise
`max_handshakes_per_host` on that `Http()` listener, or set it to `None` or `0` to turn it off.

**What it does not bound.** A peer that completes its handshake leaves the count, and on a listener
with no `tls_ca_file` a completed handshake proves nothing about who the peer is. Such a peer, or
any peer on a plaintext listener, can still hold a slot until `receive_timeout` (60 s) by sending
nothing. Of the admission controls, at least `max_connections`, and `max_connections_per_host`
where it is set, bound that, with `source_ip_allowlist` limiting who can try, as before this
budget. The 32 is fixed and does not follow `max_connections`, so on a listener with
`max_connections` at 32 or fewer it adds no bound: one stalling address could again hold every
slot.

**The counter-case, behind a balancer that collapses addresses.** There the 32 bound every client's
handshakes together. A client behind the balancer that stalls 32 handshakes would refuse every
other client's new connection for as long as it keeps them stalled. The budget does not make that
lockout meaningfully cheaper, though: without it, the same client would refuse everyone by stalling
256 sockets instead, which costs it no more. A real client finishes its handshake in one or two
round trips, but it reaches 32 with no attacker at all on a busy enough listener: at 200 requests
a second and a 150 ms handshake, about 30 are in flight at once, since `Http()` answers one request
per connection and so runs a handshake per request. The refusals and the alert they could raise
are the ones *Without a balancer* above describes. If `at_capacity` events with the reason
`max_handshakes_per_host` name the balancer's address under ordinary load, raise
`max_handshakes_per_host`, or set it to `None` or `0` to turn it off.

**`source_ip_allowlist` is a further mitigation, not a replacement.** It refuses an unlisted peer
before any TLS byte, on every event loop. A listed peer with no client certificate passes it. Each
socket it holds in a handshake takes a slot, so this budget, `max_connections` and
`max_connections_per_host` where it is set all bound how many it holds, each for up to the 10 s
handshake bound. Behind a balancer that collapses addresses, the allowlist sees the balancer's address, so
it cannot tell clients apart either.

Two other shapes were weighed and not built:

- Turning `max_connections_per_host` on for TLS listeners. TLS listeners are the off-loopback ones,
  which is where a balancer sits, so this would bring back #2606's counter-case for established
  traffic.
- A listener-wide total of sockets in their handshake. Every new connection needs a handshake, so a
  stalling peer that fills such a total would refuse every newcomer, exactly as a full
  `max_connections` does. It would add no protection.

---

## Before you expose off-loopback

1. **API** — set `[security].local_access_only = false` + `[security].listen_address`, then either
   `[api].tls_cert_file` + `[api].tls_key_file` (in-process TLS) *or* `[api].tls_terminated_upstream = true`
   + `[api].trusted_proxies` + `[api].tls_cert_file` (front it with a TLS terminator that
   re-encrypts to the engine; [SECURITY.md, Plaintext proxy hop](SECURITY.md#plaintext-proxy-hop)
   says why the certificate is needed off loopback). Sign-in is always on: `serve` refuses to
   start without it, and no flag covers that (vault BACKLOG #2719). The legacy `[api].host` key is
   **rejected at load**, since it moved to `[security]` (ADR 0118). `[auth].enabled` and
   `[security].require_sign_in` are rejected at load too, as removed.

   **Neither branch alone starts a stock instance.** Each carries a second, *fail-closed*
   precondition — a refusal (exit 2), not an advisory, and not covered by `--allow-insecure-bind`:
   - **Both branches** also need `MEFOR_TLS_REVOCATION_ATTESTED=1`, on the rule
     [SECURITY.md, API revocation gate](SECURITY.md#api-revocation-gate) states. A proxy you name in
     `[api].trusted_proxies`, in either branch, also owes `[api].proxy_tls_min_version` and
     `[security].web_console_public_address`, which the startup TLS-floor probe dials;
     [SECURITY.md, Plaintext proxy hop](SECURITY.md#plaintext-proxy-hop) says when each one refuses
     (vault BACKLOG #3538).
   - **The terminator branch** also owes `[api].proxy_intra_service_auth`
     (`mtls` / `network` / `shared_secret`) **and** `[api].proxy_tls_min_version` (`1.2` / `1.3`) — the
     engine can verify neither the proxy→engine internal hop nor the proxy's negotiated TLS floor, so
     it asks you to declare both. [SECURITY.md, Plaintext proxy hop](SECURITY.md#plaintext-proxy-hop)
     says when a missing one refuses.
2. **Web console (`/ui`)** — an off-loopback `/ui` **requires** an operator certificate, with or without a
   declared terminator in front: off loopback a terminator alone is refused, as
   [SECURITY.md, Plaintext proxy hop](SECURITY.md#plaintext-proxy-hop) says;
   `--allow-insecure-bind` does **not** cover the browser surface. The console is also on-by-default for
   *loopback* binds only: an exposed instance serves the JSON API alone unless you ask for it explicitly
   with `[security].serve_web_console = true`, and behind a declared terminator it additionally requires
   `[security].web_console_public_address` (the external https origin) or the serve refuses.
3. **MLLP inbound** — set `tls = true` + `tls_cert_file`/`tls_key_file` per connection. A non-loopback
   MLLP bind without `tls` is refused (`check_mllp_tls_exposure`). The DICOM SCP and inbound HTTP
   listeners have the same shape (`check_dimse_tls_exposure` / `check_http_tls_exposure`).
4. **Raw TCP / X12 inbound** — **no transport TLS exists** (these listeners are plaintext-only). They
   are, however, **exposed-gated** (since PR #558): a non-loopback raw-TCP/X12 bind is **refused at
   startup** (`check_tcp_tls_exposure`), parity with the MLLP/DICOM/HTTP guards. Because there is no TLS
   to enable, the only ways past the gate are a loopback bind or OS-level firewall/segmentation — on the
   shipped enforcing-PHI posture `serve --allow-insecure-bind` is clamped inert and the bind still
   refuses. See [no-TLS hazards](#no-tls-channels--hazards).
5. **Outbound connectors** — **defaults split by family, and the split matters.** The HTTP family
   (REST / SOAP / FHIR / DICOMweb) defaults to verified HTTPS (`verify_tls = true`), SMTP/Direct default
   to STARTTLS, and the SQL Server DB hop to `Encrypt=yes` — but **MLLP, raw TCP, X12 and DICOM
   C-STORE SCU default to plaintext** and need `tls = true` per connection, and RemoteFile
   `protocol=ftp` is cleartext. Either way, a
   **cleartext off-loopback hop is refused** on any `enforcement = enforce` instance — the hop authority
   no longer reads the instance's data label, so a *synthetic* box is refused too, and for the HTTP family
   the dial does not soften it either (see the authority note under the
   [matrix](#channel--tls-posture-matrix)). Per-connection, the only
   honest way across is `cleartext_accepted = true` + `cleartext_reason` (ADR 0153: warn + audit at every
   construction, listed by `messagefoundry check` and `GET /security/posture`). Do **not** set
   `MEFOR_ALLOW_INSECURE_TLS` in production: it is not only a verification switch, and
   [the escape hatch](#the-mefor_allow_insecure_tls-escape-hatch) says what it permits and where.
   **At least one hop can still cross outside that refusal** and needs a deliberate decision from you: a
   `dialect='generic'` DATABASE hop, outbound or a `DatabasePoll` inbound (driver-owned TLS: once a mode outside the no-TLS deny-list is set, the engine neither enforces nor verifies it) — see the exceptions under the [matrix](#channel--tls-posture-matrix).
   A Direct outbound connection with `use_tls=false` is decided outside that refusal too, by its own
   gate, which refuses it under `enforce`; neither `cleartext_accepted` nor `tls_hop_attested` reaches
   that gate. CORRECTED 2026-11-14: this listed Direct as a second hop
   that can still cross.
   Separately, **at least nine** verifying TLS outbounds have a revocation gate of their own — and the
   rest do **not**, including the SQL Server store hop: see
   [Revocation-guard behavior](#revocation-guard-behavior). And check every connection for
   [`tls_allow_expired`](#tls_allow_expired--the-weakening-with-no-posture-gate-on-the-setting-itself), which no posture
   gate or escape variable covers — it is **reported** (`security_loosenings()` /
   `GET /security/posture` / `messagefoundry check`) but the setting is never refused, so the list is
   yours to act on.
6. **Lock down egress** — populate the relevant `[egress].allowed_*` allow-lists so **the engine's own
   outbound connectors** (and the sanctioned read-only `db_lookup` / `fhir_lookup`) can only reach
   approved destinations — **all eight**, plus the separate `[alerts]` allow-lists for the
   webhook / SMTP alert sinks, which `[egress]` does **not** cover (see
   [egress allow-lists](#egress-allow-lists)). A PHI instance with *nothing* declared, and
   `block_unlisted_outbound` not written `true`, **refuses to start**. **`[egress]` is not a boundary around Handler code** — see
   the limit stated under [egress allow-lists](#egress-allow-lists).
7. **Off-box logs + MFA** — **both are built** and pair with off-loopback exposure: enable
   `[logging].forward_*` to ship logs + audit to your SIEM. The redaction on that copy is
   best-effort, so treat the collector's copy as potential PHI
   ([PHI.md §7](PHI.md#7-logging--phi-redaction)). Under the shipped
   `enforce` this is required, not optional: set `forward_host` (a collector on another host),
   `forward_port` (usually 6514), `forward_protocol = "tls"`, `forward_tls_ca_file` and
   `forward_tls_crl_file`, or `serve` and `supervise` refuse to start (BACKLOG #1966). A local TLS
   agent on 127.0.0.1 does not satisfy it; [SECURITY.md, *Audit*](SECURITY.md#audit-1) says what else the gate checks. The
   collector is an egress destination too, so list it in
   [`[egress].allowed_syslog`](CONFIGURATION.md#egress), which says when an unlisted one is
   refused. Leave `[security].require_mfa` on. It defaults on for every account,
   directory accounts included ([the rule](SECURITY.md#multi-factor-authentication-totp-wp-14)).

---

## Channel × TLS posture matrix

Legend: **Bind** = default bind/connect posture · **TLS** = transport encryption support · **Auth** =
authentication on the channel · **Egress gate** = the `[egress]` allow-list that confines it ·
**Off-loopback guarded?** = whether a non-loopback bind is refused without TLS (for the Engine API:
without an operator certificate, since the engine otherwise serves TLS on a
self-signed placeholder).

### Inbound (listeners — the engine binds a socket)

| Channel | Bind default | TLS support | Auth | Ingress/egress gate | Off-loopback guarded? |
|---|---|---|---|---|---|
| **Engine API** (FastAPI/uvicorn) | `[security].local_access_only` = true → `127.0.0.1` | **Yes** — in-process via `tls_cert_file`/`tls_key_file`, *or* upstream via `tls_terminated_upstream` + `trusted_proxies`; `tls_min_version` (`1.3` by default, `1.2` by choice); opt-in mTLS via `tls_client_ca_file`; HSTS over https | Bearer token + session RBAC — **always required**; no setting turns it off, and `serve` refuses to start without it on any bind (vault BACKLOG #2719) | — (auth-gated) | **Yes** — refused without an operator certificate; [SECURITY.md, Enforcement model](SECURITY.md#enforcement-model) states the rule and its one dev escape |
| **MLLP source** | `[inbound].bind_host` = `127.0.0.1` | **Yes** — per-connection opt-in `tls=true` + `tls_cert_file`/`tls_key_file`; opt-in mTLS via `tls_ca_file`; ≥TLS 1.2. **Plaintext by default** | None (MLLP has no app auth) | — | **Yes** — non-loopback plaintext refused (`check_mllp_tls_exposure`) |
| **HTTP source** (`Http()`, ADR 0023) | `[inbound].bind_host` = `127.0.0.1` | **Yes** — per-connection opt-in `tls=true` + `tls_cert_file`/`tls_key_file`; opt-in mTLS via `tls_ca_file`. **Plaintext by default** | `intake_auth`: `api_key`, `bearer` or `mtls_subject` (no HTTP Basic mode). Default `none` | per-connection `source_ip_allowlist` — defaults to no restriction | **Yes** — non-loopback plaintext refused (`check_http_tls_exposure`), **and** `check_http_intake_auth` refuses a non-loopback listener with *no* effective peer control under `enforce`, and warns under `warn`. The caveat above lists what counts |
| **DICOM C-STORE SCP** (`DICOM()`, ADR 0025) | `[inbound].bind_host` = `127.0.0.1` | **Yes** — per-connection opt-in `tls=true` + cert/key; opt-in mTLS via `tls_ca_file`. **Plaintext by default** | `calling_ae_allowlist` / `require_called_ae_title` / mTLS (DIMSE has no transport auth of its own) | per-connection `source_ip_allowlist` | **Yes** — non-loopback plaintext refused (`check_dimse_tls_exposure`), **and** a non-loopback SCP with *no* verifiable peer control is refused at construction, on every instance. An IP allow-list counts only when it meets the allow-list rule, stated once as `ALLOWLIST_RULE_TEXT` in [netaddr.py](../messagefoundry/netaddr.py): per-entry prefix floors and a cap on the IPv4 addresses the entries together count (vault BACKLOG #2622, #5393); mTLS counts. A calling-AE allow-list alone does not count (BACKLOG #316) |
| **Raw TCP source** | `[inbound].bind_host` = `127.0.0.1` | **No** — plaintext only | None | — | **Yes** — non-loopback plaintext refused (`check_tcp_tls_exposure`, PR #558); no TLS to enable, so keep loopback / firewall-segment / proxy-terminate |
| **X12 source** (ISA/IEA framed) | `[inbound].bind_host` = `127.0.0.1` | **No** — plaintext only (same socket plumbing as raw TCP) | None | — | **Yes** — non-loopback plaintext refused (`check_tcp_tls_exposure`, PR #558); keep loopback / firewall-segment / proxy-terminate |
| **File source** | local filesystem | n/a (no network) | n/a | — | n/a |
| **Database poll source** | dials an **operator-configured DB host** — its own `server`/`port`, **not** the `[store]` database and **not** `[store]` TLS | **Yes, per connection** — on the default `sqlserver` dialect its own `encrypt` (default true) / `trust_server_certificate` (default false), weakened only by the connection's `tls_hop_attested` with its reason, never by the escape (owner ruling 2026-11-14). On `dialect='generic'` TLS is the ODBC **driver's** own keyword (`SSLmode=verify-full`, …) and is **NOT engine-verified** — a missing mode, **or one pinned to a no-TLS value**, logs a WARNING, and an enforcing instance refuses the hop off-loopback unless the connection declares `tls_hop_attested` with its reason; a hop whose mode is set on the keyword, and at a spelling, its driver family reads is delegated to the driver, not gated, and not on the `generic-db-tls` line; the families are in [CONNECTIONS.md, *The `SSLmode` spelling*](CONNECTIONS.md#the-sslmode-spelling) (BACKLOG #5053), and an `odbc_driver` off [the generic driver allowlist](CONNECTIONS.md#the-generic-driver-allowlist) is refused at build on every posture, whatever its TLS (BACKLOG #5041) | ODBC `sql` / `integrated` / `entra`, per connection | `[egress].allowed_db` | n/a (outbound DB connection) |

### Outbound (the engine dials a destination)

| Channel | Connect | TLS support | Auth | Egress gate |
|---|---|---|---|---|
| **MLLP destination** | dials host:port | **Yes** — per-connection `tls=true`; `tls_verify=true` **default**; client-cert mTLS via `tls_cert_file`/`tls_key_file` + `tls_ca_file`; ≥TLS 1.2 | peer HL7 ACK | `[egress].allowed_mllp` |
| **Raw TCP destination** | dials host:port | **Yes** — per-connection `tls=true`, with MLLP's client settings (`tls_verify=true` default, client-cert mTLS via `tls_cert_file`/`tls_key_file`). **Plaintext by default** | optional client-cert mTLS | `[egress].allowed_tcp` |
| **X12 destination** | dials host:port | **Yes** — per-connection `tls=true`, with MLLP's client settings, as raw TCP. **Plaintext by default** | optional client-cert mTLS (optional TA1) | `[egress].allowed_tcp` |
| **REST destination** | dials URL | **HTTPS by default** — `verify_tls=true` default (downgrade refused without the escape); cleartext-credential `http` refused; 3xx redirects refused | optional `Authorization` (Basic/Bearer), refused over plaintext | `[egress].allowed_http` |
| **SOAP destination** | dials URL | **HTTPS by default** — reuses the REST client + no-redirect opener; per-connection client-cert mTLS; ≥TLS 1.2 in the mTLS context | optional WS-Security `UsernameToken` (Nonce + Timestamp) | `[egress].allowed_http` |
| **FHIR destination** (ADR 0024/0043) | dials URL | **HTTPS by default** — `verify_tls=true` default (downgrade refused without the escape); reuses the REST client | SMART Backend Services bearer (signed `client_assertion`), or static bearer / basic — refused over plaintext | `[egress].allowed_http` — **and the SMART token endpoint host is checked against the same list** |
| **DICOMweb destination** (STOW-RS, ADR 0025) | dials URL | **HTTPS by default** — `verify_tls=true` default (downgrade refused without the escape); reuses the REST client | optional bearer / basic, refused over plaintext | `[egress].allowed_http` |
| **DICOM C-STORE SCU** (`DICOM()`, ADR 0025) | dials host:port (default `104`) | **Yes** — per-connection opt-in `tls=true`; **chain and hostname are always verified** (there is no `tls_verify=false` on this connector), but **expiry checking is relaxable per connection** via `tls_allow_expired`, which skips at least the intermediates' and the trust anchor's validity periods and a CRL's own window, not the leaf's alone — see the note below; opt-in client-cert mTLS. **Plaintext by default** | calling / called AE title (DIMSE has no transport auth of its own) | `[egress].allowed_tcp` (a raw socket) |
| **EMAIL destination** (SMTP, ADR 0029) | dials host:port (default `587`) | **STARTTLS by default** (`use_tls=true`; implicit TLS on `465`). `use_tls=false` must first pass a pre-check, which the clamped `MEFOR_ALLOW_INSECURE_TLS`, `tls_hop_attested` or `cleartext_accepted` satisfies, and then routes through the cleartext-hop authority; SMTP AUTH credentials are refused over cleartext **either way** | optional SMTP AUTH | `[egress].allowed_smtp` (relay) + `[egress].allowed_recipient_domains` (recipients and the sender's domain) |
| **Direct destination** (S/MIME HISP relay, ADR 0085) | dials HISP relay host:port (default `587`) | **STARTTLS by default** (`use_tls=true`); the body is S/MIME signed + encrypted regardless. `use_tls=false` is gated by the clamped `MEFOR_ALLOW_INSECURE_TLS`, read directly — it does **not** route through the cleartext-hop authority, so `tls_hop_attested` and `cleartext_accepted` are not read (AUTH credentials stay refused). CORRECTED 2026-10-13: this row said the raw variable, not clamped | S/MIME cert trust + optional SMTP AUTH | `[egress].allowed_direct` |
| **DATABASE destination** | dials server:port | **Dialect-dependent** — `dialect='sqlserver'` (default): `Encrypt=yes` **default**, `TrustServerCertificate=false` default (weakened only by the connection's `tls_hop_attested` with its reason, never by the escape; owner ruling 2026-11-14). **WARNING:** `dialect='generic'` (ODBC to Postgres/MySQL, through a driver that reads `SERVER`): TLS is the **driver's** own keyword in `odbc_params` and is **never engine-verified** — a hop with no TLS mode, **or one pinned to a no-TLS value** (at least `SSLmode=disable`/`allow`/`prefer`, `Encrypt=no`/`optional`; the full list is in the TLS note under [CONNECTIONS.md, *The `SSLmode` spelling*](CONNECTIONS.md#the-sslmode-spelling)), logs a WARNING naming the connection at construction, is **reported** by `security_loosenings()` / `GET /security/posture` / `messagefoundry check`, and is refused off-loopback on an enforcing instance unless the connection declares `tls_hop_attested` with its reason, or `cleartext_accepted`, which warns and audits; a hop whose mode is set on the keyword, and at a spelling, its driver family reads is delegated to the driver, not gated, and not on the `generic-db-tls` line; the families are in [CONNECTIONS.md, *The `SSLmode` spelling*](CONNECTIONS.md#the-sslmode-spelling) (BACKLOG #5053), and an `odbc_driver` off [the generic driver allowlist](CONNECTIONS.md#the-generic-driver-allowlist) is refused at build on every posture, whatever its TLS (BACKLOG #5041) | ODBC `sql` / `integrated` / `entra` | `[egress].allowed_db` |
| **File destination** | local filesystem | n/a (no network) | n/a | `[egress].allowed_file_dirs` |
| **RemoteFile destination + source** (SFTP / FTPS / FTP) | dials remote host | **Protocol-dependent** — **SFTP** encrypted (SSH host-key verify on by default); **FTPS** explicit TLS; **FTP** plaintext (credentials refused) | username/password or SSH key | `[egress].allowed_remote` |

No escape sends a credential on these rows to a peer the engine has not verified, except on the hops
that rule does not reach yet (the DATABASE login among them). The rule and those hops are in
[SECURITY-LOOSENING.md](SECURITY-LOOSENING.md#no-escape-sends-a-credential-to-an-unverified-peer).

Above and beyond each row: an **off-loopback cleartext outbound hop is decided by one authority** for
every connector **that routes through `InsecureHopGuard`** (ADR 0092, amended by ADR 0153) — loopback
ALLOW, then a per-connection `cleartext_accepted` + `cleartext_reason` WARN (logged + audited at every
construction), then WARN while `[security].enforcement` is not `enforce`, else **REFUSE**. It no longer
reads the instance's data label, and `MEFOR_ALLOW_INSECURE_TLS` no longer reaches it at all. MLLP, raw
TCP, X12, the DICOM SCU, the HTTP family and EMAIL all decide there. EMAIL reaches it only through its
own pre-check, which reads the clamped escape: a `use_tls = false` EMAIL hop is refused before the
authority unless that escape, `tls_hop_attested` or `cleartext_accepted` lets it through.

**The `enforcement` dial does not free the HTTP family, and that is the one asymmetry to carry out of
this paragraph.** ADR 0092 decision 5 floors a would-be WARN back to REFUSE for a cleartext hop, so a
cleartext off-loopback **REST / SOAP / FHIR / DICOMweb** destination is refused at construction on a
**non**-enforcing instance as well. Measured across all four postures (PHI and non-PHI, enforcing and
not): those four refuse on every one, while MLLP, raw TCP and X12 build on the non-enforcing arm in the
same run. So `enforcement = warn` is not a way to stand up a cleartext HTTP destination —
`cleartext_accepted` is the only one, and it is audited at every construction.

**Two channels do not, or not always — and they are the two that reach furthest.** Confirming that MLLP and
REST obey the authority does not settle these:

- **`dialect='generic'` DATABASE** — the connector cannot introspect an arbitrary ODBC driver's TLS, so
  it reports the hop as **non-weakened by construction**, and only what `odbc_params` say can reach the
  authority. A mode counts only on the keyword the named driver's family reads, and for psqlODBC and
  MySQL only at that family's own spellings (BACKLOG #5053; the families are in
  [CONNECTIONS.md, *The `SSLmode` spelling*](CONNECTIONS.md#the-sslmode-spelling)). A driver name off
  [the generic driver allowlist](CONNECTIONS.md#the-generic-driver-allowlist) never reaches the
  authority: it is refused on every posture, and no declaration lifts that (BACKLOG #5041).
  A hop with no counted mode, or with a TLS keyword pinned to a no-TLS value, goes there and is
  refused off-loopback on an enforcing instance, unless a per-connection declaration relaxes it
  (BACKLOG #1178). A hop whose counted mode holds **any other value never reaches it**: if the
  driver ignored or misread that value, plaintext PHI to a Postgres / MySQL / SQL Server ODBC target would
  cross with no refusal, on any posture. **The TLS readers do not name that hop either**: construction logs it at
  DEBUG only, and neither the `generic_odbc_tls_unenforced` entry nor the `generic-db-tls` line lists it. The hops the authority does see are also
  reported: a construction WARNING naming the connection, plus an entry in
  `security_loosenings()` / `GET /security/posture` and a `generic-db-tls` line from
  `messagefoundry check`. The reporting covers **inbound `DatabasePoll` as well as outbound**, and reads
  the keyword's **value**, so `SSLmode=disable` is reported rather than mistaken for TLS ownership. A
  key or certificate keyword alone is not TLS ownership either. TLS
  here is operator-owned: set the driver's keyword in `odbc_params` (`SSLmode=verify-full`,
  `SSLMODE=VERIFY_IDENTITY`, …) and treat it as a deployment requirement.
- **Direct (S/MIME) cleartext SMTP** — `use_tls=false` reads the clamped `MEFOR_ALLOW_INSECURE_TLS`
  escape directly rather than the authority. So `[security].enforcement` reaches it only through the
  clamp: the escape lifts the refusal at `warn` and does nothing at `enforce`. No per-hop declaration
  is read (`tls_hop_attested` and `cleartext_accepted` change nothing here), and no loopback or PHI
  distinction is drawn. (SMTP AUTH credentials are refused over cleartext either way, and the Direct
  body is S/MIME-encrypted — but the SMTP envelope metadata is not.)

### `tls_allow_expired` — the weakening with no posture gate on the setting itself

The `verify_tls` / `use_tls` columns above, the cleartext-hop authority, and the escape-hatch list
below are all about **turning verification off**. There is a **third, narrower weakening** that none of
them covers, and it is one of at least two TLS relaxations whose **setting no posture gate refuses**
(the other is `tls_check_hostname = false`; CORRECTED 2026-10-01, this said "the only") — so
an audit built from those columns alone has a hole. CORRECTED 2026-10-30: the heading said "no posture
gate at all", and this said "no posture gate whatsoever". The setting itself is still not refused, but
in either posture it changes the revocation guard's answer, as the end of this section says:

**`tls_allow_expired = true`** is a **per-connection** setting on **six** outbound connectors, and on
the `Ftp` (FTPS) inbound poller, which dials out through the same context. The six are **MLLP,
REST, SOAP, FHIR, DICOM C-STORE SCU, and RemoteFile FTPS** (a factory parameter, and therefore also a
`connections.toml` `[settings]` key and a GUI field — the connection schema is derived from the factory
signatures). It relaxes the validity-period checks: an **expired** server certificate is accepted
**indefinitely**, and at least the validity periods of the intermediates and the trust anchor, and a
CRL's own validity window, go unchecked too. The **chain's signatures and key usage are still
verified**, and the **hostname** too unless the connection also sets `tls_check_hostname = false`
(ADR 0094). CORRECTED 2026-11-03 (vault BACKLOG #5089): this said it relaxes only the certificate
validity-period check and that the chain is still fully verified.
CORRECTED 2026-10-01: this said the hostname is verified without condition, which is false on an MLLP
or hand-built FTPS hop that also turns the name check off. It is genuinely narrower than `tls_verify=false` — that is the point of it — but:

- it needs **no** `MEFOR_ALLOW_INSECURE_TLS`;
- it is **not clamped** by `[security].enforcement` — `enforce` does not touch it;
- it does **not** route through `InsecureHopGuard`, because verification stays on, so **no
  cleartext/verify-off refusal keys on it**.

It **is reported**: `security_loosenings()`, and therefore `GET /security/posture` on a running engine,
plus a `tls-allow-expired` line from `messagefoundry check` naming each connection and its peer,
alongside the WARNING each construction logs. Like every connection-scoped declaration it is **not** in
the serve-time loosening warning, which fires before the graph is loaded and says so. Reported is not
gated — nothing refuses the setting, and nothing takes it away again. It does take one lever away: on a hop
that sets it, a `[tls].crl_file` does not cross the revocation gate (ADR 0173 §13), so that hop
can cross only by at least one of the other ways in *The ways across*, under
[Revocation-guard behavior](#revocation-guard-behavior). Item 1 there says what the attestations do.

Two consequences worth stating plainly. **(1)** Every connector that takes `tls_allow_expired` today runs the
revocation guard on its verifying hop ([Revocation-guard behavior](#revocation-guard-behavior)), and a CRL earns that hop no
credit there. A PHI hop can still be pinned to a certificate that is **both long-expired and revoked**
with nothing refusing it, at least when the connection combines `tls_allow_expired` with
`tls_revocation_attested` and its reason, on a loopback hop, and wherever another of the ways across
lets the hop through. A CRL that reaches the hop still refuses a leaf certificate it
lists, but a CA may drop an expired certificate from its CRL, which is the certificate this setting
accepts. CORRECTED 2026-10-30: this said the combination arose with "the ungated revocation hops"; no
connector that takes the setting is ungated (vault BACKLOG #2978). **(2)** A two-week bridge set when a
partner's certificate lapses has **nothing that expires it** — it is listed for as long as it is set,
and it stays set until someone removes it. So put the removal **date** in your own risk register; the
engine will keep the list of *which connections* have it, but it has no notion of *until when*.
**DICOMweb is deliberately not in the list above** — it reuses the REST client but does *not* honour
`tls_allow_expired`, so a DICOMweb hop always enforces expiry.

### Internal

| Channel | Transport | TLS |
|---|---|---|
| **Inter-node cluster coordination** (active-passive HA / Track B) | **Rides the shared `[store]` DB connection — no separate node-to-node socket.** Leadership lease, heartbeat (`last_seen`), and config-version bumps are reads/writes against cluster tables on the same pool. | **= the store DB connection's TLS** (`DbCoordinator` on the asyncpg pool for PostgreSQL, `SqlServerCoordinator` on the aioodbc pool for SQL Server). Encrypt the store connection and the cluster traffic is encrypted with it. |
| **Store DB connection** (PostgreSQL / SQL Server) | asyncpg / aioodbc pool | **Yes** — `[store].encrypt` (default true) + `[store].trust_server_certificate` (default false). A weakened setting is refused at every posture, with no escape (owner ruling 2026-11-14); pin a private certificate with `[store].ssl_root_cert` |

---

## No-TLS channels — hazards

These channels have **no transport encryption at all** — there is no per-connection `tls` option as
there is for MLLP:

- **Raw TCP source** — plaintext, arbitrary framing.
- **X12 source** — plaintext ISA/IEA-framed EDI interchanges.
- **Plain FTP** (RemoteFile `protocol=ftp`, as opposed to SFTP/FTPS) — cleartext protocol; file
  contents cross the wire in the clear. A credential is refused (see the rule linked above the
  table); an anonymous hop is governed below.

**Two more channels can carry PHI in cleartext even though they are not "no-TLS" by protocol** — the
engine will not always refuse them for you:

- **`dialect='generic'` DATABASE** (source *or* destination) — TLS is the ODBC driver's own keyword in
  `odbc_params`, which MessageFoundry cannot introspect. An `odbc_driver` off
  [the generic driver allowlist](CONNECTIONS.md#the-generic-driver-allowlist) is refused at build on
  every posture, and no declaration lifts that (BACKLOG #5041). With no mode the named driver's
  family reads (the rule is under
  [CONNECTIONS.md, *The `SSLmode` spelling*](CONNECTIONS.md#the-sslmode-spelling)), or with a TLS
  keyword set to a no-TLS value, the connection logs a construction WARNING naming
  itself, and an enforcing instance refuses it off-loopback unless the connection declares
  `tls_hop_attested` with its reason, or, outbound only, `cleartext_accepted`. With a counted mode at
  any other value the engine neither enforces nor verifies it, and the `generic-db-tls` line does not list the hop. A hop the engine can judge
  **is** reported (`security_loosenings()` /
  `GET /security/posture` / `messagefoundry check`'s `generic-db-tls`), for **both** directions. Set
  `SSLmode=verify-full` (psqlODBC) / `SSLMODE=VERIFY_IDENTITY` (MySQL) / `Encrypt=yes` (Microsoft's
  ODBC Driver for SQL Server), under the driver's registered name, and treat it as
  a deployment requirement rather than a default.
- **Direct (S/MIME) with `use_tls = false`** — the message body is S/MIME signed and encrypted, but the
  SMTP session (envelope metadata, recipients) is cleartext. This path is gated by the
  `MEFOR_ALLOW_INSECURE_TLS` escape only, read through the clamp, so it is refused at
  `[security].enforcement = enforce`, even to a loopback host, and no per-hop declaration lifts it.
  CORRECTED 2026-11-14: this read *"`[security].enforcement` does not clamp it"*, stale since #323.

**Deployment requirement:** run these on **loopback only**, or behind a **TLS-terminating proxy / on a
trusted, isolated network segment**. If PHI flows over one of them off-host without that protection, it
is exposed in cleartext. A Direct outbound connection with `use_tls = false` is the exception: no
network arrangement admits it under `enforce`, loopback included, so keep `use_tls = true`, the
default. It runs only on an instance at `warn` with the escape set, and there it still belongs on
loopback, behind a TLS-terminating proxy or on a trusted, isolated segment. A non-loopback raw-TCP/X12 **bind** is refused at startup (`check_tcp_tls_exposure`,
PR #558) — but because these listeners have no TLS to enable, the gate's only passes are a loopback bind
or OS-level firewall/segmentation (`serve --allow-insecure-bind` is clamped inert on the default
enforcing-PHI posture); choosing one (and keeping PHI off the cleartext wire) is the **operator
responsibility**. On the **outbound** side a raw-TCP or X12 destination with `tls` off is a cleartext
*hop*, so it is governed by the hop authority instead: off-loopback it **refuses** on an enforcing
instance unless the connection declares `cleartext_accepted` + `cleartext_reason`. Set `tls = true`
instead where the peer speaks TLS; the declaration is transitional, as on MLLP.

---

## The `MEFOR_ALLOW_INSECURE_TLS` escape hatch

**What the escape means. This is the one statement of it; other pages link here.** Several
connectors **fail closed** on a weakened-TLS or cleartext configuration. The environment variable
`MEFOR_ALLOW_INSECURE_TLS` lifts that refusal in at least the cells listed below, and only on an
instance at `[security].enforcement = warn`. At `enforce`, the default, it has no effect in any
cell. Where it applies it lifts that one refusal and nothing else: each entry names the other
conditions its hop must still meet, and the credential rule still refuses what it reaches. At least two of
those cells open a **cleartext** hop: Direct SMTP submission, and the Email `use_tls = false`
pre-check. It never reaches the store hop or a SQL Server `DATABASE` connection. The two
non-connection cells below pass it to the cleartext-hop authority, but only at `warn`, where that
authority already WARNs, so it changes neither one's result. It exists for **dev / trusted-lab**
use only. Some of the same cells also
open for a per-connection `tls_hop_attested` or a loopback host, at any posture; the entries below
say which.

What may still reach an unverified peer is stated once in
[SECURITY-LOOSENING.md](SECURITY-LOOSENING.md#no-escape-sends-a-credential-to-an-unverified-peer).
Each entry in the first list below releases a hop with no credential, unless it says otherwise.

With `MEFOR_ALLOW_INSECURE_TLS` set on an instance at `warn`, at least these otherwise-refused
settings are permitted, each under the conditions its entry names (not every one logs a warning):

- REST/SOAP/FHIR/DICOMweb `verify_tls = false`. *(Clamped. Also opened, at any posture, by the
  connection's `tls_hop_attested` with its reason, or by a loopback host. A credential, or a static
  header off the verify-off allowlist, refuses the hop in every case, whatever is set.)*
- MLLP outbound `tls_verify = false`; FTPS `tls_verify = false`. *(Clamped.)*
- RemoteFile SFTP: accepting an unknown host key on a login with no `password`. *(Clamped since
  #329.)*
- Cleartext SMTP submission on a **Direct** (S/MIME) outbound connection, and its
  `tls_verify = false`. *(Clamped, read directly rather than through the authority. CORRECTED
  2026-10-13: this read *Not clamped*.)*
- **Email** outbound connection `use_tls = false` and `tls_verify = false`. *(Clamped. On
  `use_tls = false` it is one of at least three ways past the cleartext pre-check, beside the
  connection's `tls_hop_attested` and `cleartext_accepted`, and the cleartext-hop authority then
  decides the hop.)*

An Email or Direct outbound connection that logs in (`username` set) gets none of the SMTP entries
above: its login over cleartext, over `tls_verify = false` or over `tls_check_hostname = false` is
refused before any of them, whatever is set. This rule does not refuse a login over verified TLS, the
default; the [revocation gate](#revocation-guard-behavior) can still refuse that hop.

**What the escape does not open.** At least these:

- The store hop. `[store].trust_server_certificate = true` or `[store].encrypt = false` is refused
  at every posture, on SQL Server and PostgreSQL, and no setting lifts it, because every store
  connection logs in across that hop (owner ruling 2026-11-14, vault BACKLOG #3533 item 2). Trust
  the server's certificate, or pin it with `[store].ssl_root_cert`.
- A SQL Server `DATABASE` hop with `encrypt = false` or `trust_server_certificate = true`: a poll
  source, a destination, a `db_lookup` connection or a `DatabaseRef` source. It carries the database
  login, so the same ruling refuses it unless the connection declares `tls_hop_attested` with its
  reason; that declaration still opens it, at any posture.
- The non-connection cells: the `[logging]` syslog/SIEM forwarder and the API PHI-read serve hop.
  The escape changes neither one's disposition: under `enforce` it is inert, and at `warn` both
  already WARN an unprotected hop without it. The forwarder's own way across is
  `[logging].forward_hop_attested`, the claim that the hop is secure by other means; it clears the
  hop decision but not the off-box forwarding gate of BACKLOG #1966, so under `enforce` `serve` still
  refuses a forwarder without verified TLS to a separate collector.
- LDAPS `ad_tls_verify = false`, a refusal with no escape since vault BACKLOG #3230.
- The AI-broker `http` endpoint, refused with no escape since vault BACKLOG #3533, since every call
  sends `[ai].api_key`.
- The webhook alert sink: an `http` `[alerts].webhook_url`, which can carry the hop's credential as a
  path token, refuses the start in every posture: settings load refuses it (vault BACKLOG #3533
  items 5 and 14), and no setting turns off the `https` webhook's certificate chain or hostname
  check.
- A SMART or OAuth2 token URL over `http` to a host off this machine: the token request carries a
  credential, so it is refused with no escape, and only a loopback host passes.

LDAPS, the AI-broker endpoint and the webhook were each in the first list until the code change named
beside it, and so were the store hop and the `DATABASE` connection, until the owner ruling of
2026-11-14 named above. The non-connection cells were listed there too, until 2026-11-14. That
date is when this page stopped listing them, not a change to the code; what the escape does to
them now is in their entry above.

**Two limits worth stating plainly.** *(a)* Since [ADR 0153](adr/0153-collapse-the-posture-gradient-no-data-label-may-allow-a-cleartext-hop.md)
this variable has been **unhooked from the cleartext-hop authority** — that decision no longer reads it,
nor the instance's data label — so cleartext MLLP/DICOM/DICOMweb and the
cleartext HTTP family are now governed only by a per-connection `cleartext_accepted` + `cleartext_reason`
(warn + audit) or a loopback hop. An HTTP-family credential over `http` to a host off this machine is
refused with no escape, whatever either declaration says (vault BACKLOG #3533 item 4); the
forward-proxy login is the exception, under `cleartext_accepted` alone, and
[SECURITY-LOOSENING.md](SECURITY-LOOSENING.md#no-escape-sends-a-credential-to-an-unverified-peer) says which owner ruling governs it. (A per-connection `tls_hop_attested` + `tls_hop_attested_reason` makes
the opposite claim, "secure by other means", and ALLOWs the hop. It is reported as a loosening; see
[CONNECTIONS.md](CONNECTIONS.md#attesting-a-hop-secure-tls_hop_attested).) *(b)* Where it does still apply it is
**clamped** (ADR 0092 decision 2 / ADR 0148): it cannot relax a hop while `[security].enforcement =
enforce`. On 2026-11-14 the engine read the variable in one place, `insecure_tls_allowed`, and
called that only from the clamp `hop_insecure_escape_downgrades`; at least
`weakened_tls_escape_permitted` and its `weakened_tls_escape_permitted_here` form build on the clamp,
and each cell in the first list reads the escape through one of those three. A cell that knows no
posture gets no escape either. That clamp once also required the
instance to be PHI; by design every instance is now treated as carrying patient data (BACKLOG
#1279), so that conjunct is gone. Either way, on the shipped posture the escape is inert in every
cell of the first list, and no entry there is marked *not clamped* now. CORRECTED 2026-10-13: the Direct bullet was, and that was wrong.
CORRECTED 2026-11-14: this read *"mostly clamped"*.

**Never set `MEFOR_ALLOW_INSECURE_TLS` in production.** It is inert at `enforce`, the default, but it
is a latent switch: move the instance to `warn` and each setting in the first list is permitted,
under the conditions its entry names, and the SFTP entry takes effect with no other setting. CORRECTED 2026-11-14: this read that it *"turns the remaining fail-closed verification checks
into best-effort"*.

**It is not the only way to weaken TLS, so do not audit for it alone.** Three further families of lever
sit outside this variable entirely, and a config review that greps for `MEFOR_ALLOW_INSECURE_TLS` will
miss all of them: per-connection **`cleartext_accepted` + `cleartext_reason`** (the sanctioned cleartext-hop
declaration — warned, audited and reported); **`[security].enforcement = warn`** (instance-wide, and it
downgrades the gates themselves — its retired companion `handles_real_patient_data = false` silenced
them outright and is now refused at load, [ADR 0186](adr/0186-retire-the-synthetic-data-declaration-every-instance-carries-patient-data.md)); and per-connection
**[`tls_allow_expired`](#tls_allow_expired--the-weakening-with-no-posture-gate-on-the-setting-itself)**, which no
environment variable or posture clamp covers at all — the loosening register **does** report it, so the
posture read-out is where to audit it.

---

## Egress allow-lists

Outbound destinations are confined by per-protocol allow-lists in `[egress]`
([`config/settings.py`](../messagefoundry/config/settings.py)). An **empty** list means unrestricted only
while deny-by-default is off — which, on a PHI instance, it is not (see below). Once a list is
**populated, it is fail-closed**: a destination of that type that
does not resolve to a listed `host:port` makes the config **fail at load / reload / start** (validated
*after* `env()` substitution, so dynamic addresses are checked against the resolved value).

| Setting | Confines |
|---|---|
| `[egress].allowed_mllp` | MLLP destinations |
| `[egress].allowed_tcp` | raw TCP, X12 **and** DICOM C-STORE SCU destinations |
| `[egress].allowed_http` | REST, SOAP, **FHIR**, **DICOMweb (STOW-RS)** destinations, the **SMART token endpoint**, and the read-only `fhir_lookup` |
| `[egress].allowed_db` | DATABASE destination + the DB poll source |
| `[egress].allowed_remote` | RemoteFile SFTP/FTPS/FTP (source + destination) |
| `[egress].allowed_smtp` | **EMAIL (SMTP) destinations** (the relay host) |
| `[egress].allowed_recipient_domains` | **EMAIL recipients** and the EMAIL **sender**, by domain. **Deny-by-default**; see [CONFIGURATION.md](CONFIGURATION.md#egress) |
| `[egress].allowed_direct` | **Direct S/MIME HISP relay destinations** (deliberately separate from `allowed_smtp` — a distinct trust relationship) |
| `[egress].allowed_file_dirs` | File destination directories |
| `[egress].allowed_syslog` | the off-box log forwarder's collector (`[logging].forward_host`). Checked at start, not at config load; see [CONFIGURATION.md](CONFIGURATION.md#egress) |
| `[egress].allowed_proxy` | at least an explicit **forward proxy** address (`proxy_url`). Not a destination list, so it does not satisfy the startup refusal below; see [CONFIGURATION.md](CONFIGURATION.md#egress) |
| `[egress].allowed_ech_sidecar` | the loopback **ECH sidecar** of a `REST` connection with `ech_egress`. Not a destination list, so it does not satisfy the startup refusal below; see [CONFIGURATION.md](CONFIGURATION.md#egress) |

**The alert sinks are *not* on this table and are not covered by `[egress]`.** The webhook and SMTP
*alert* sinks carry no message-body field, though some alerts carry free-text detail (the
[PHI.md logging inventory](PHI.md#logging-inventory-1611--1623) rows for the `[alerts]` webhook
and SMTP transports, rows 10 and 11), and keep their **own** host allow-lists —
`[alerts].webhook_allowed_hosts` and `[alerts].smtp_allowed_hosts`. Populate those separately; an
`[egress].allowed_http` entry does nothing for a webhook alert. *(Note 2026-11-10, BACKLOG #5021:
this exemption was stated beside "carry no PHI bodies", read as the alert sinks carrying no PHI.
That reading is false in the shipped code, and the exemption is to be re-checked against the
off-box alert key allowlist once it is built. That re-check is a Manager decision, not part of
the owner ruling of 2026-11-09 on the allowlist; [ADR
0173](adr/0173-tls-peer-revocation-checking-and-ocsp-stapling-across-terminating-and-originating-surfaces.md)'s
note of 2026-11-10 records both and which part each holds. The owner has since accepted the risk
of keeping this exemption until that allowlist is built, in a record that orders the re-check as a
step on the allowlist's row (decision record `d20261110T123520455-794670`, 2026-11-10; BACKLOG
#8194 item 12).)*

**What `[egress]` does and does not bound — read this before you book it as the exfiltration control.**
The check validates **declared connector settings** at config load / reload / start. It bounds the
**engine's own outbound connectors** and the two sanctioned Handler helpers (`db_lookup` against
`allowed_db`, `fhir_lookup` and the SMART token endpoint against `allowed_http`). It does **not** bound
arbitrary Handler code. **Config is executed code** (see above): a Handler is Python running in the
engine process, so nothing in `[egress]` stops Handler code from opening its own socket or HTTP client
and reaching any address the host can route to — with every list correctly populated and
`block_unlisted_outbound` on. The engine's own wording for the control is precise and worth borrowing:
it exists so a *fat-fingered or hostile **destination*** cannot exfiltrate PHI — a destination, not a
transform.

**The controls that do apply to Handler code**, none of which is an egress boundary:

- **Code review of Handler / Router modules** — the primary control, and the one to keep in your control
  set. `[egress]` does not replace it.
- **The `messagefoundry check` security lint** (ADR 0144) — a static scan for risky patterns in
  config-dir Router/Handler modules. It is **advisory: it prints and never blocks**, and static analysis
  catches a fraction of insecure code. A filter, not a boundary.
- **The opt-in `[sandbox]` subprocess isolation** (ADR 0087) — `mode` defaults to **`off`**. Set to
  `subprocess` it gives an address-space boundary plus a forbidden-import guard, which is real
  blast-radius reduction, but it is **not a network-egress deny**: a worker can still connect sockets
  from inside the child. **It does not stop your config Python executing in the engine process
  either** — the loader runs every `*.py` in the config dir in-process regardless of `mode`. And it
  **fails `db_lookup` / `fhir_lookup` closed**, so a feed needing live enrichment cannot use it —
  and because `mode` is engine-wide rather than per connection, one such feed keeps the whole engine
  process out of the sandbox. A deny-by-default brokered sandbox is **proposed, not built**
  (ADR 0147).

For an off-loopback deployment, populate the lists you use so a **misconfigured or hostile destination**
cannot deliver to an unapproved address — **all eight of them**, not just the transports you happen to
remember. An operator who takes the `block_unlisted_outbound = false` opt-out and then populates only
the rows they recall leaves the rest of the estate's declared egress unrestricted while believing
exfiltration is confined. The **global deny-by-default toggle is built** — `[security].block_unlisted_outbound`
— and it is **on by default** for every entry point, not only `serve`, unless you write it false
(vault BACKLOG #2605), so a transport whose `allowed_*` list is empty refuses *every* destination of
that type. The check reads the host name a connection is configured with, at load. It does not see the
address a connection finally reaches, and a native database driver makes its own connect, so a host
firewall rule for the service account is still the layer that bounds those. Related refusal:
a PHI instance with **no** allow-list populated, and `block_unlisted_outbound` not written `true`,
**refuses to start** under `[security].enforcement = enforce` (it warns at `warn`).

---

## Bind-guard behavior (summary)

- **API** ([`__main__.py`](../messagefoundry/__main__.py)): a non-loopback bind is refused unless
  `[api].tls_cert_file` is configured. Sign-in
  is always on, on every bind, and no setting or flag turns it off. The bind refusal is not a cleartext
  one: without a certificate the engine would serve TLS on its self-signed placeholder, which no trust
  store vouches for. Override (dev only): `serve --allow-insecure-bind`, which serves
  off-loopback on that placeholder — **clamped inert on an enforcing PHI instance**, i.e. on the
  shipped default.
  **This is not the whole API gate.** At least three further `return 2` refusals layer on top of that
  ladder, and **none is covered by `--allow-insecure-bind`**: the
  [API revocation gate](SECURITY.md#api-revocation-gate), the
  [Plaintext proxy hop](SECURITY.md#plaintext-proxy-hop) refusals, and the declarations a proxy in
  front owes: `[api].proxy_intra_service_auth`, `[api].proxy_tls_min_version` and
  `[security].web_console_public_address`. The same Plaintext proxy hop section says when each one
  refuses.
- **MLLP inbound** ([`pipeline/wiring_runner.py`](../messagefoundry/pipeline/wiring_runner.py),
  `check_mllp_tls_exposure`): a non-loopback MLLP source without `tls=true` raises a `WiringError`
  wherever that listener would be bound, and what the refusal stops depends on the path. When the
  engine starts, it stops only that listener: the engine records the listener as failed, leaves it
  unbound and starts the rest ([ADR 0031](adr/0031-startup-connection-fault-isolation.md)), so `serve`
  does not exit over it. At least `messagefoundry check`, a reload and a `messagefoundry connection`
  edit run the same gate through the build check, and refuse the whole config while the listener
  would be bound. Override (dev only): `serve --allow-insecure-bind`, under the same clamp. `check`
  and `connection` take no such flag; in its place they read only its config twin,
  `[security].require_encryption_for_remote = false`, under the same clamp. The per-connection
  `tls_hop_attested` (the clamp bullet below) crosses the refusal on every one of these paths.
- **DICOM C-STORE SCP / HTTP / raw-TCP / X12 inbound** (same module): siblings of the MLLP guard —
  `check_dimse_tls_exposure`, `check_http_tls_exposure`, and `check_tcp_tls_exposure` (raw-TCP **and** X12,
  shipped in PR #558) — each refuses a non-loopback bind without TLS, on the same paths and with the
  same effect as the MLLP guard: all four run through one function, `check_inbound_tls_exposure`.
  All four, HTTP's separate peer-control gate `check_http_intake_auth`, and the DICOM SCP's own
  peer-control check judge a bind host by one predicate, `is_loopback_hop_host` in
  `config/tls_policy.py`, so one spelling cannot pass one gate and be refused by another (BACKLOG
  #6027). It reads all of `127.0.0.0/8` and its IPv4-mapped form (`::ffff:127.0.0.0/104`), `::1`,
  and the name `localhost` in any case as loopback, whatever that name resolves to; it never resolves DNS, so any other name,
  and a spelling such as `localhost.`, `[::1]` or one with surrounding space, is judged off loopback.
  An unset or blank host is judged as the `127.0.0.1` each listener then binds. raw-TCP/X12 are
  plaintext-only, so for them the supported passes include loopback and `--allow-insecure-bind` (or its
  config twin `[security].require_encryption_for_remote = false`) under the clamp below. OS
  firewall/segmentation is still worth doing, but it clears none of these gates. So every inbound
  listen type is now exposed-gated.
- **The clamp, precisely** ([ADR 0148](adr/0148-phi-default-posture-and-an-explicit-security-enforcement-level.md),
  ADR 0092 decision 2): all four inbound gates and the API gate honour `--allow-insecure-bind` only while
  the instance is **not enforcing**. That was a two-part test until
  [ADR 0186](adr/0186-retire-the-synthetic-data-declaration-every-instance-carries-patient-data.md)
  removed the PHI conjunct — `wiring_runner.py` reads `return not posture.enforcing` — and `enforce` is
  the default, so on a stock instance the flag changes nothing. The recorded loosening is
  `[security].enforcement = warn`. These
  refusals also name `tls_hop_attested`: a per-connection attestation, with its mandatory reason, that
  the hop is secured by other means. It ALLOWs the bind on an enforcing instance and is reported as a
  loosening ([CONNECTIONS.md](CONNECTIONS.md#attesting-a-hop-secure-tls_hop_attested)).
- **Browser console (`/ui`)**: an off-loopback `/ui` additionally requires an operator certificate and is refused without it — `--allow-insecure-bind` does not cover it.

### Exit codes — a startup-stage refusal exits **3**, not 2

Every refusal listed above, except the inbound listener gates, happens in `serve`'s pre-flight,
before the web server starts, and exits **2**. The inbound gates do not end `serve`, as the MLLP
bullet says. One refusal happens later and exits **3**: the PHI **security-notice deliverability** gate
([ADR 0167](adr/0167-phi-security-notification-readiness-gates-on-a-deliverable-address-checked-early-in-the-asgi-lifespan.md)).
On an instance under `[security].enforcement = enforce` with security notices switched on and
`[alerts].security_notifications_required = true`, it refuses to start when **no enabled
Administrator has a notification address** — so a configured SMTP transport does not by itself mean
any notice is deliverable. The engine creates no account on its own, so a new store meets this gate
with **no Administrator at all**, and the refusal names `provision-admin`. On a new install, run
`messagefoundry provision-admin --username <name> --email <address>` before the first `serve`; set the
service's store key in that shell first, see
[`SECURITY.md`](SECURITY.md#provisioning-the-first-administrator-asvs-632). An Administrator with no
address is refused with a message naming `messagefoundry admin-set-notify-email`, which fills the
missing address from the host. Or record the pull-only `/me/security-events` feed as accepted in
writing with `[alerts].security_notifications_required = false`; with no Administrator, the engine then
starts and logs one warning naming `provision-admin`. On a new store, nobody can manage the engine
until it runs. A Windows sign-in (Kerberos), where configured, is not refused for want of an
Administrator. On a new store it creates its directory account with no role, because only an
administrator can map a directory group to a role. That session reaches its own account and nothing a
role grants. An OIDC sign-in on a new store is refused, because only an administrator can link it to
an account. On a store that once had an Administrator, the group map and the links it left still apply.

**Why the number differs, since it will look like an inconsistency.** The check needs the user
table, and the pre-flight is synchronous and opens no store — so the only place the store and its
user table are in hand is the ASGI lifespan. A failure there is a
startup failure as far as `uvicorn` is concerned, and `uvicorn` exits **3** for one regardless of
what the refusal asks for. There is no spelling of it from inside the lifespan that keeps exit 2.

**This changes nothing operationally under the shipped service wrapper.** `install-service.ps1` sets
NSSM `AppExit Default Restart`, which restarts on any exit code. The reason to write the number down
is a reader's surprise, not a broken script.

---

## Revocation-guard behavior

**The engine fetches no certificate revocation status, and it will not.** Stdlib `ssl` exposes no
OCSP/CRL fetch, and the engine is offline-by-default on-premises, so it attempts none. A chain is
validated (including strict RFC 5280 path validation), but unless the hop checks a CRL you loaded
(item 3 of *The ways across*, below), a **revoked-but-unexpired** certificate is still accepted. [ADR 0078](adr/0078-certificate-revocation-posture.md) (and its #201 outbound amendment)
turns that from a documented delegation into **two fail-closed refusals**, both layered *after* the
bind-guard ladder above:

- **Listener** — the `[api]` bind, on the rule
  [SECURITY.md, API revocation gate](SECURITY.md#api-revocation-gate) states.
- **Outbound** — at least nine verifying outbound TLS hops are **refused at construction** (`messagefoundry
  check`, dry-run, reload, and the live build when `serve` starts) on an instance under
  **`enforcement = enforce`**, when the hop is off-loopback: **MLLP-over-TLS, REST, SOAP, FHIR,
  DICOMweb (https), SMTP/EMAIL, the PostgreSQL store hop, the SMART token endpoint, and the
  `[logging]` TLS syslog forwarder**. Since BACKLOG #2193 five more are refused the same way:
  **an https `FhirLookup` read, the DICOM C-STORE SCU with `tls = true`, an FTPS upload, the
  inbound FTPS poll, and a Direct destination that sets a `username`** (a Direct hop with no
  SMTP credential is not gated: its body is S/MIME-protected and it sends no login). Since BACKLOG
  #311 **a raw-TCP or X12 destination with `tls = true`** is refused the same way. The poll
  is an inbound connection that dials out, so its lever is the inbound's own
  `tls_revocation_attested` pair, or a `[tls].crl_file` that reaches it. At start a refused
  outbound or FTPS poll is recorded failed and the rest of the graph starts. A refused `FhirLookup` is isolated the same
  way: it is recorded failed, every Handler call to it fails closed, and the other feeds start, on
  a clustered node too (BACKLOG #3008). `check`, dry-run and reload fail as a whole. **The OIDC token and JWKS legs** are refused on the same terms,
  each leg on its own host, when `serve` builds the auth service, and so is **the LDAPS AD bind**
  (BACKLOG #2193). `messagefoundry check` does not build that service: it reports the OIDC legs
  through its required `oidc-revocation` leg (BACKLOG #2131), and has no leg for the LDAPS bind,
  which `serve`, `provision-admin` and `check-privileges` reach. *(Until 2026-10-28 this said
  `check` does not reach the OIDC legs.)* What crosses this gate, and what a changed posture does to
  it, is in *The ways across*, below. Declaring the instance synthetic used to exempt it, and
  [ADR 0186](adr/0186-retire-the-synthetic-data-declaration-every-instance-carries-patient-data.md)
  removed that.

  **Read that as "at least these", not as an estate-wide control** (SDS-3.6). It was written as *the
  whole gated set, not a sample* while the count was seven, and the count has since moved: the SMART
  token endpoint, the syslog forwarder and the OIDC legs arrived with [ADR 0173](adr/0173-tls-peer-revocation-checking-and-ocsp-stapling-across-terminating-and-originating-surfaces.md)
  §4.3 (BACKLOG #1498, #1887). The property worth relying on is that **each gated hop names itself when it
  refuses**; a number on this page is not a coverage guarantee, and the ungated table below is the
  half to act on.

  **Each gated hop's refusal names a lever that exists for that hop.** The non-connection hops
  (at least the PostgreSQL store, the syslog forwarder, the OIDC legs, the LDAPS AD bind and the two `[alerts]` hops) carry their own remediation text,
  because the connection-shaped advice — `[tls].crl_file`, a per-connection attestation — cannot be
  applied to something that is not a connection. The forwarder's refusal names
  `[logging].forward_tls_crl_file` and the loopback topology instead; the OIDC legs' refusal names
  `[auth].oidc_tls_crl_file`; the LDAPS bind's names `[auth].ad_tls_crl_file`, and no attestation
  exists for that hop; the store's names `[store].ssl_crl_file` and loopback. The store's CRL
  loads with or without `[store].ssl_root_cert`, because the engine builds the store's TLS context on
  both verifying branches (BACKLOG #300). Before that, the default store path handed asyncpg
  `ssl=True`, so the CRL needed a pinned CA and the refusal named both settings. Setting
  `[store].ssl_crl_file` on a store hop that verifies nothing is refused at load rather than ignored.

  **The three Vault hops are gated too, by a guard of their own** (vault BACKLOG #2983, owner
  ruling 2026-10-13). They are the store key provider (`key_provider = "vault"`), the Transit
  cipher (`cipher_provider = "vault_transit"`) and the connector secret provider
  (`[secrets].provider = "vault"`). An `https://` Vault that is off the box is refused unless that
  hop is attested. Plan for at least these four differences from the hops above:

  - **The lever is a settings pair, and it is the only one.** Set
    `[store].vault_revocation_attested = true` with a `[store].vault_revocation_attested_reason`
    for the two store hops, or the same pair under `[secrets]` for the secret provider. No CRL
    lever is built for these hops, so `[tls].crl_file` and `[store].ssl_crl_file` do not reach
    them. The attestation adds no check on the wire.
    [SECURITY-LOOSENING.md](SECURITY-LOOSENING.md) is the one place that says what it can
    truthfully rest on.
  - **It refuses later than `check`.** The refusal comes when a Vault client is built, and again
    before each send. That is a store open or a secret read. `messagefoundry check` builds no
    Vault client, so it does not report this refusal. It lists a set pair on its
    `vault-revocation-attested` line.
  - **A Vault behind any proxy is off the box**, a loopback Vault included. A proxy can reach
    these clients from the environment alone; [CONFIGURATION.md](CONFIGURATION.md) says how.
  - **A command that holds no instance posture is judged as enforcing.** So it refuses an
    unattested off-box Vault even on an instance at `[security].enforcement = warn`.
    [SECURITY-LOOSENING.md](SECURITY-LOOSENING.md) names which callers hand their posture to
    the guard. Attest the hop rather than lowering the dial.

  **Two `[alerts]` hops are gated too** (BACKLOG #2193, owner ruling 2026-10-27). When its host is
  off the box, each is refused under `enforcement = enforce` as `serve` builds the alert notifier,
  and builds with a WARNING under `warn`. A host off a non-empty `[alerts].webhook_allowed_hosts`
  or `[alerts].smtp_allowed_hosts` never reaches either guard: that build refuses it first, at
  every enforcement level, `warn` included (BACKLOG #5088; the `smtp_allowed_hosts` row of
  [CONFIGURATION.md](CONFIGURATION.md#alerts) gives the remedy). `messagefoundry check` builds
  neither, so it does not report them; the loosening report names a set attestation.

  - **The SMTP relay, when `[alerts].email_username` is set.** The login password crosses that
    hop, and the per-user security-event notifier sends over it with the same login, so both
    builds are refused, and so is the alerts test send. The levers are a `[tls].crl_file`, which
    reaches this hop's context where the sink is built with the `[tls]` policy, as `serve` builds
    it, or `[alerts].email_tls_revocation_attested = true` with its
    reason. A relay with no login stays ungated (the table below).
  - **The https webhook.** The URL can carry the webhook's path token, and the guard applies
    whether it does or not. Its one lever is
    `[alerts].webhook_tls_revocation_attested = true` with its reason: it dials through one
    shared opener, so no CRL reaches it, as on the Vault hops.
  - **A build with no instance posture is judged as enforcing**, as on the Vault hops and the
    AI-broker endpoint, and unlike at least the LDAPS bind, the OIDC legs and the FTPS hops,
    which do not refuse there.
    `serve` always hands the posture down; an embedding that passes no `[ai]` hands none, and its
    off-box hops above are then refused unless attested.

  **The AI-broker endpoint is gated the same way** (BACKLOG #2193, owner ruling 2026-10-27). An
  `[ai].endpoint` whose host does not read as loopback is refused under `enforce` unless a
  `[tls].crl_file` reaches it, as it can since BACKLOG #5527 on an engine started by
  `messagefoundry serve`, or `[ai].endpoint_revocation_attested = true` is set with an
  `[ai].endpoint_revocation_attested_reason`. The host is not resolved, so a gateway on this
  machine spelled `localhost.` can be refused, while an endpoint URL holding `[::1]` reads as
  loopback; the `[ai].endpoint_revocation_attested` entry in
  [SECURITY-LOOSENING.md](SECURITY-LOOSENING.md) says how it is read. On that engine the broker
  also verifies a non-loopback endpoint against `[tls].internal_ca_file` under `augment` or
  `pinned`. An app built by `create_managed_app` hands the broker no `[tls]` policy unless its
  embedder passes a `TlsSettings` as `tls_settings`, and one built by a direct `create_app` none
  unless its embedder passes `tls_settings` or sets `app.state.tls_settings`, so without that
  neither file reaches the endpoint there. The refusal comes at
  `POST /ai/chat`, not at start, and `messagefoundry check` neither reports it nor lists the
  pair. Unlike a Vault hop, a loopback endpoint is on the box even with a proxy set, because
  every opener dials a loopback host direct.
  [SECURITY-LOOSENING.md](SECURITY-LOOSENING.md) is the one place that says what the pair can
  rest on and what does not cross this hop.

**Every other verifying TLS hop the engine dials is ungated.** It validates the chain — and nothing
asks it for an attestation, warns, or refuses. **Do not book revocation as an estate-wide engine
control**: confirming the refusal on MLLP and REST tells you nothing about these, which cross silently
on the shipped posture.

| Ungated verifying TLS hop | Why it is a verifying hop |
|---|---|
| **SQL Server store hop** | `[store].encrypt` defaults **true** and `[store].trust_server_certificate` defaults **false** — and SQL Server is a documented production store. The PostgreSQL store hop *is* gated; its SQL Server twin is not |
| **`dialect='sqlserver'` DATABASE destination** | `Encrypt=yes` / `TrustServerCertificate=false` defaults |
| **`[alerts]` SMTP sink** and the **per-user security-event notifier**, **with no `email_username`** | `email_tls_verify` defaults **true** ([#323](BACKLOG.md)) — one verifying context, two call sites. With no login the hop sends no credential, so it takes no revocation guard by the owner ruling of 2026-10-27, recorded in ADR 0173. That decline does not rest on what the body holds, and an alert body is not PHI-free in the shipped code: the [PHI.md logging inventory](PHI.md#logging-inventory-1611--1623) rows 11 and 12 say what crosses, and [ADR 0173](adr/0173-tls-peer-revocation-checking-and-ocsp-stapling-across-terminating-and-originating-surfaces.md)'s note of 2026-11-10 records the owner ruling that the decline stands. With a login it is gated (above). Its verify-off / cleartext deviations are gated by `[security].allow_unverified_alert_smtp_tls` at the serve gate instead, for a hop with no login. Beside `email_username` either deviation is refused at settings load, with no escape (vault BACKLOG #3533) |

For every hop in that table, revocation is exactly what the ASVS row above calls *delegated* — **your
PKI's or your egress proxy's job, written into your runbook**. The engine will not make you say so, and
`MEFOR_TLS_REVOCATION_ATTESTED=1` is not consulted for them either. A deployment that runs the SQL
Server store has **no** engine-enforced revocation on that hop. *(Until 2026-10-28 this also named
the inbound FTPS poll, which BACKLOG #2193 has since gated. Until 2026-10-30 it named the webhook
alert sink, every `[alerts]` SMTP hop and the AI-broker endpoint, which the same item gated: the
webhook, the SMTP hop when it carries a login, and the AI-broker endpoint.)*

The two gates compose with — never duplicate — the cleartext gates: a cleartext or `verify_tls=false`
hop is already refused by the [hop authority](#channel--tls-posture-matrix), so revocation only ever
decides a hop that is *already* verifying.

**The ways across.** This list is the outbound gate's; the `[api]` listener gate's are in
[SECURITY.md, API revocation gate](SECURITY.md#api-revocation-gate). There is no
`--allow-insecure-bind` for the outbound gate and `MEFOR_ALLOW_INSECURE_TLS` does not reach it. At
the shipped PHI + `enforce` default an outbound connection crosses only the three ways
[CONNECTIONS.md](CONNECTIONS.md) lists: attest that one connection (item 1's per-connection pair), stay on loopback (item
2), or load a CRL the hop checks (item 3). Item 5 is what a *changed* posture does, and item 4 is
what one did until ADR 0186. Item 5 is the realistic failure mode — a mis-set box, not a missing
attestation. A revocation-checking egress proxy is not on the list: the authority has no input for
one, so routing your egress through it is good practice and does not change the engine's decision.

1. **Attest it** — set the environment variable `MEFOR_TLS_REVOCATION_ATTESTED=1`. **It does not
   clear the OUTBOUND refusal, and this bullet said for a while that it did.**
   BACKLOG #299 clamped it: the env is held apart from a per-connection attestation and ranks *below*
   the refusal, so it crosses **no** outbound hop the gate would refuse. One
   process-wide variable could not say which hop's PKI had been reviewed, and that is the whole reason
   it was demoted. **This bullet is catching up to that rule rather than announcing a new one.** The
   clamp already governed the guard-routed hops; the PostgreSQL store hop was the last one still
   crossing on the env, because it decided its own disposition beside the shared authority instead of
   through it, and routing it through the guard brought it under the rule the others already had. What it does
   on the listener is stated in [SECURITY.md](SECURITY.md#api-revocation-gate). Under any
   non-enforcing posture it lets through **silently** an outbound hop that would otherwise have
   logged the revocation WARNING: nothing is logged for that crossing.
   **The attestation that does cross a hop the gate would refuse is per-connection:**
   `tls_revocation_attested = true` plus a mandatory `tls_revocation_attested_reason`, set on that one
   connection (an `outbound()` or `FhirLookup()` keyword, or a top-level `connections.toml` key, not a `[settings]` key —
   [ADR 0173](adr/0173-tls-peer-revocation-checking-and-ocsp-stapling-across-terminating-and-originating-surfaces.md)).
   It names the hop whose PKI you reviewed, which is what the blanket variable cannot do. Where a
   hop's own attestation, this pair or a non-connection hop's own pair, lets through a hop the gate
   would otherwise refuse, that crossing logs a WARNING carrying your reason. (A Vault hop logs it
   once per process for each hop, because its client is rebuilt on every secret read.) The
   same pair on an `inbound()` mTLS listener clears the listener-side revocation gate
   (`check_inbound_revocation`) in the same way; `tls_crl_file` is still the better fix there,
   because it checks revocation in the engine.
   **A Vault hop is not a connection, so it takes neither key.** It crosses on its own settings
   pair, named in the Vault paragraph above.
2. **Stay on loopback**, which the outbound gate does not reach.
3. **Check revocation in the engine — outbound gate and mTLS listeners.** Load a CRL with
   `[tls].crl_file` where it reaches the hop. The guard reads the CRL check off that hop's own TLS
   context and lets the hop through (BACKLOG #299). This is not a declaration: the engine checks the
   CRL on the wire. A hop that sets `tls_allow_expired` gets no credit from it (ADR 0173 §13). An mTLS listener takes its own `tls_crl_file`, and each non-connection hop names
   its own CRL setting (above). The Vault hops have no CRL lever, and no CRL clears the `[api]`
   listener's gate ([SECURITY.md](SECURITY.md#api-revocation-gate)).
4. **(Retired.)** `[security].handles_real_patient_data = false` used to sit here and **silenced the
   outbound gate entirely** — ALLOW before the refuse arm, on every hop, with no per-hop record. It was
   the widest crossing on this list, the easiest to reach for by accident, and this page claimed it was
   audited in `security_loosenings()`, which it never was. [ADR 0186](adr/0186-retire-the-synthetic-data-declaration-every-instance-carries-patient-data.md) removed it; the key is refused at
   load.
5. **`[security].enforcement = warn`** — lets a hop the outbound gate would refuse proceed,
   wherever the instance posture reaches the guard; item 1 says whether that crossing is logged. It does not reach at
   least one family: a command that opens a store with no posture still refuses an unattested
   off-box Vault (the Vault paragraph above). Also a named loosening in the posture read-out.

Item 5 is **not a supported production setting** and not a per-hop decision: it is instance-wide, and
it leaves the refusal-shaped evidence a reviewer looks for **absent rather than recorded**. Item 4 can
no longer be set. If you are auditing revocation, check `[security].enforcement` *before* counting
attestations.

---

*Maintenance: keep this matrix in sync with `transports/`, `config/settings.py` (`[security]`/`[egress]`/
`[api]`/`[store]`/`[alerts]`), `config/tls_policy.py` (the cleartext-hop authority **and** the revocation
guards), and the bind-guards in `__main__.py` / `pipeline/wiring_runner.py`. Four standing traps:
a connector that does **not** route through `InsecureHopGuard` must be named as an exception rather than
covered by the "one authority" paragraph; **the same discipline applies to `RevocationHopGuard`** — the
gated set is enumerable (grep the constructions, and also the calls to `revocation_hop_disposition`:
the Vault guard in `transports/strict_requests.py` calls that function itself and builds no
`RevocationHopGuard`) and every *other* verifying TLS hop must be named as
ungated, never covered by an "every verifying hop" sentence; a weakening whose setting no posture gate
refuses (`tls_allow_expired`) must be listed even though no
posture gate refuses the setting itself — **reported is not gated**, and the two must never be written as if
either implied the other (a `dialect='generic'` DATABASE hop with a mode outside the no-TLS deny-list is
not gated and not on the `generic-db-tls` line, so name it as that). `tls_allow_expired` is not inert to the revocation guard, though: it also
skips a CRL's own validity window, so a hop that sets it must earn **no CRL credit**. Its call site
says so when the setting is on: at least MLLP, the DICOM C-STORE SCU and both FTPS directions pass
the context they dial with and `expiry_relaxed=True` to `RevocationHopGuard.capture`, which drops the
CRL credit and names `EXPIRY_RELAXED_WAYS_ACROSS` as the remedy, and at least REST, SOAP and FHIR hand
the guard no context or opener (ADR 0173 §13 and its §4.3 note of 2026-11-03). A new call site passes
the flag. A connector that takes the setting and hands the guard its relaxed context without the flag
earns no CRL credit either, since vault BACKLOG #5086 made `capture` read the time-validity flag off
the context itself; it gets the same refusal and remedy. CORRECTED 2026-11-04: this said such a
connector "lets a stale CRL admit the hop (vault BACKLOG #5086)", which stopped being true once
#5086 landed. CORRECTED 2026-10-30:
this said `tls_allow_expired` must be listed "even though no refusal keys on it", which stopped being
true once the call sites handed the guard no context or opener for such a hop, so it earns no CRL
credit (on MLLP and the DICOM C-STORE SCU since vault BACKLOG #2978); and a field with no factory parameter and no `connections.toml`
key must never be offered as an operator lever. No field is on that list today:
`tls_revocation_attested` left it when it gained both, under ADR 0173, and `tls_hop_attested` left it
when it gained both, under the owner ruling of 2026-09-24. `tests/test_hop_refusal_revocation.py` and
`tests/test_hop_refusal_wiring.py` pin that the revocation lever is settable wherever the connection
refusals name it, and `tests/test_hop_attested_not_offered.py` pins the same for `tls_hop_attested`.
Neither checks the other levers those refusals name.
Two more rules of thumb: state a control **with its default and its off-switch** (`require_mfa`,
`enforcement`), and never describe `[egress]` as bounding a *transform* —
it bounds declared **destinations**.
Cross-referenced from `PHI.md` §4, `CLUSTERING.md`, and ADRs 0002 / 0078 / 0148 / 0153.*
