# MessageFoundry — Early-Adopter Installation & Rollout Guide

This guide is for teams piloting **MessageFoundry (MEFOR)** — an open-source, Python healthcare
integration engine — and taking it from a first install to full production use. It is an
**orchestration** document: it ties the existing docs together and adds the install-to-production
**rollout plan** that nothing else covers. Where a topic has a dedicated reference, this guide
links to it rather than repeating it.

> **Read this section first.** MessageFoundry is **pre-1.0** software. It does a small set of
> things well and production-grade today (see §2), and it has clearly-bounded areas that are
> **experimental or not yet built**. Any new integration engine — this one included — *will* have
> bugs you have not hit yet. The whole point of the staged rollout in §11 is to find them where
> they are cheap (a lab, a shadow feed) instead of where they are expensive (a production cut-over).
> If you adopt MEFOR, adopt the rollout discipline with it.

---

## Table of contents

1. [What MessageFoundry is, and who should pilot it](#1-what-messagefoundry-is-and-who-should-pilot-it)
2. [Maturity & honest limitations — read before you plan](#2-maturity--honest-limitations--read-before-you-plan)
3. [Prerequisites & environment checklist](#3-prerequisites--environment-checklist)
4. [Installation](#4-installation)
5. [Minimum viable configuration](#5-minimum-viable-configuration)
6. [Security & PHI hardening before real data](#6-security--phi-hardening-before-real-data)
7. [Reliability configuration — how nothing gets lost](#7-reliability-configuration--how-nothing-gets-lost)
8. [Pre-traffic validation](#8-pre-traffic-validation)
9. [Capacity & load testing on *your* hardware](#9-capacity--load-testing-on-your-hardware)
10. [Backup, restore & disaster recovery](#10-backup-restore--disaster-recovery)
11. [Staged rollout plan with go/no-go gates](#11-staged-rollout-plan-with-gono-go-gates)
12. [Day-2 operations & monitoring](#12-day-2-operations--monitoring)
13. [Upgrade & rollback](#13-upgrade--rollback)
14. [High availability — rollout & VIP standup runbook](#14-high-availability--rollout--vip-standup-runbook)
15. [Getting help & reporting bugs](#15-getting-help--reporting-bugs)
16. [Decommissioning a pilot](#16-decommissioning-a-pilot)

---

## 1. What MessageFoundry is, and who should pilot it

MessageFoundry routes, transforms, and validates messages between **Connections** — HL7 v2.x by
default, with payload-agnostic support for other formats — and its routing and handling are written in
**Python**. The runtime model is a graph wired by name:

- **Connection** — an endpoint that receives (inbound) or sends (outbound) messages (MLLP, TCP,
  File today; REST/SOAP/Database destinations and a Database poll source also ship — see
  [CONNECTIONS.md](CONNECTIONS.md)).
- **Router** — a Python function bound to an inbound connection that decides which Handler(s) see
  each message.
- **Handler** — a Python function that filters → transforms a message and emits `Send`s to outbound
  connections.

The engine is a **headless asyncio service** (FastAPI/uvicorn) that owns a durable message store and
supervises one worker set per connection. A browser **web console** (`/ui`) and a **VS Code extension**
operate it over a localhost HTTP API. See [ARCHITECTURE.md](ARCHITECTURE.md) for the full model.

**Who should pilot it now.** Teams who want a Python-native, open-source alternative to Mirth/Corepoint
and who are comfortable validating a pre-1.0 tool against their own traffic before trusting it. A single
engine node on a trusted network is the simplest pilot; an opt-in
**active-passive failover** cluster on a shared server-DB store (PostgreSQL or SQL Server) is built when you need it (see
§2/§14). One table in §2 says, for at least the main security controls, which are built, which
are on by default and which are missing: the
[security controls table](#security-controls-built-on-by-default-and-not-built).
This section does not repeat it.
What is genuinely *not* there yet is listed in §2 — track those items
and pilot the parts that are ready. (Horizontal *active-active*
scale-out was dropped and is not a planned milestone; active-passive HA is the supported HA model.)

---

## 2. Maturity & honest limitations — read before you plan

MessageFoundry is solid for single-node production, and now also supports **opt-in active-passive
failover** (a leader/standby cluster on a shared server-DB store — PostgreSQL or SQL Server; §14).
[ARCHITECTURE.md](ARCHITECTURE.md) describes the model in full. Use the tables below alongside it
when planning. Security controls have a table of their own, the second one below.

### Built and production-ready

| Capability | Status |
|---|---|
| Code-first Connection/Router/Handler graph | ✅ Built |
| **SQLite (WAL)** store backend | ✅ Production-ready — the default, single-node/dev |
| **PostgreSQL** store backend (single-node) | ✅ Production-ready — full staged pipeline, at-rest encryption, retention; single-node parity with SQLite |
| **Microsoft SQL Server** store backend (single-node) | ✅ Production-ready — full staged pipeline + response capture, at-rest encryption; needs the `sqlserver` extra + OS-level ODBC Driver 18. Engine-enforced retention/purge at full parity with SQLite; only WAL checkpoint / `VACUUM` / the DB-tier `.mfbak` snapshot are DBA-owned there. |
| Transactional staged queue (ingress→routed→outbound), at-least-once, dead-letter, replay | ✅ Built — see [ADR 0001](adr/0001-staged-pipeline-architecture.md) |
| MLLP / TCP / File connectors; REST / SOAP / Database destinations; Database poll source | ✅ Built — see [CONNECTIONS.md](CONNECTIONS.md) |
| Validation & load tooling (`generate`, `check`, `dryrun`, the test harness, the load harness) | ✅ Built — see §8/§9 and [LOAD-TESTING.md](LOAD-TESTING.md) |
| Windows-service deployment via NSSM | ✅ Built — see [SERVICE.md](SERVICE.md) |
| **Active-passive HA / failover** | ✅ Built (Track B) — opt-in leader/standby cluster on a **shared server-DB** store (PostgreSQL or SQL Server): only the leader runs the graph, self-fencing leadership lease, immediate on-promotion recovery. Single-node stays the byte-identical default. See [CLUSTERING.md](CLUSTERING.md) + §14. |

### Security controls: built, on by default, and not built

**This table is where these facts are stated.** `README.md`, §1 and the opening of §6 of this
guide, and two paragraphs of [PHI.md](PHI.md) (in §1 and §12) link here in place of their own
lists. A test reads every row, most of them against the setting behind the row. If another page
disagrees with a row, report it (§15).

It holds at least the controls those pages used to list as built or as missing. It is not a full
security inventory. [SECURITY.md](SECURITY.md) and [PHI.md](PHI.md) go further, and the last column
names the page that documents each control. **Built is not the same as on**, so read the third
column before you plan around a row.

| Control | Status | Shipped default, or what to do instead | Documented in |
|---|---|---|---|
| **Sign-in, RBAC and the hash-chained audit log** | Built | Always on. `serve` always requires sign-in, and no setting turns it off. | [SECURITY.md](SECURITY.md) |
| **At-rest body encryption** (AES-256-GCM) and key rotation | Built | Required. The engine refuses to start without a store key unless you take the audited opt-out. | [PHI.md §3](PHI.md#3-encryption-at-rest) |
| **API TLS** (HTTPS/WSS, TLS 1.3 by default, TLS 1.2 by choice) | Built | Always served, with one exception. With no operator certificate the engine serves a self-signed placeholder ([ADR 0172](adr/0172-the-engine-always-serves-tls-minting-a-self-signed-certificate-on-first-run.md)). The exception is a declared TLS-terminating proxy with no operator certificate: the engine then speaks plain HTTP to that proxy. A non-loopback bind with no operator certificate is refused, and the placeholder does not count. [SECURITY.md, Enforcement model](SECURITY.md#enforcement-model) states the rule and its one dev escape. | [DEPLOYMENT.md](DEPLOYMENT.md) |
| **MLLP-over-TLS** (TLS 1.2 or later) | Built | Off. MLLP is plaintext until you set `tls = true` on the connection. At the shipped `[security].enforcement = enforce`, a non-loopback plaintext MLLP listener is refused. [PHI.md §4](PHI.md#4-data-in-transit) states the exceptions. | [DEPLOYMENT.md](DEPLOYMENT.md) |
| **mTLS** (API clients and MLLP partners) | Built | Off. API mTLS acts only once `[api].tls_client_ca_file` names a CA. An inbound MLLP connection asks for a client certificate only once its `tls_ca_file` names a CA. An outbound one presents a client certificate only once you give it `tls_cert_file`. | [DEPLOYMENT.md](DEPLOYMENT.md) |
| **Certificate revocation checking** | Built | Not on every hop. Where it is built, it reads a CRL file your PKI publishes. You name one per hop, for example `[logging].forward_tls_crl_file`. | [DEPLOYMENT.md](DEPLOYMENT.md#revocation-guard-behavior) says which hops are covered and which are not |
| **Outbound TLS for raw TCP and X12** (TLS 1.2 or later) | Built | Off. A `Tcp()` or `X12()` outbound is plaintext until you set `tls = true` on it, with MLLP's outbound settings. | [CONNECTIONS.md](CONNECTIONS.md#outbound-tls-on-tcp-and-x12) |
| **Inbound TLS for raw TCP and X12 listeners** | Not built | Those two listeners are plaintext only, and a TLS setting on one is refused. Keep them on loopback, or put a TLS-terminating proxy in front. | [DEPLOYMENT.md](DEPLOYMENT.md) |
| **Native second factor** (TOTP and passkeys, local and directory accounts) | Built | On. `[security].require_mfa` enforces a second factor as an access gate on every authorized route. An OIDC session can meet it on the identity provider's MFA claim, which the engine checks while `[auth].oidc_require_mfa_claim` is on, the default. | [SECURITY.md](SECURITY.md#multi-factor-authentication-totp-wp-14) states which sessions owe an engine factor |
| **Off-box log and audit forwarding** | Built | No collector is named, so nothing is forwarded until `[logging].forward_host` names one. `[logging].forward_*` ships operational logs + audit rows, both with only best-effort PHI redaction, to a syslog/SIEM collector, over **native TLS** when you set `forward_protocol = "tls"` (RFC 5425, ADR 0080; port 6514, CA anchor via `forward_tls_*`). The transport **default** is UDP. Under the default `[security].enforcement = enforce`, though, `serve` and `supervise` refuse to start without verified TLS forwarding to a collector on another host. That needs `forward_tls_ca_file` and, for the revocation check, `forward_tls_crl_file`. A loopback collector address does not count. Under `warn` the refusal is only a warning. The collector is an egress destination too: [`[egress].allowed_syslog`](CONFIGURATION.md#egress) says when an unlisted one is refused, under either enforcement value. | [PHI.md §7](PHI.md#7-logging--phi-redaction) |
| **PHI redaction of the logs** | Built | Always on, for every log handler, the forwarder included. It is best-effort, so keep the level at `INFO` or above. | [PHI.md §7](PHI.md#7-logging--phi-redaction) |
| **HL7 v2 de-identification framework** | Built | A tool you run to build test datasets (`python -m tee anonymize-captures`, the test harness). HL7 v2 only; other formats are not covered yet. | [PHI.md §9](PHI.md#9-de-identification) |
| **De-identification on the AI-assist path** | Not built | The AI assistant's `deidentified` scope falls back to `code_only`. | [AI.md](AI.md) |

### Experimental or not yet built — **do not depend on these for a production pilot**

| Capability | Status & implication |
|---|---|
| **`ack_after=delivered`** (defer the ACK until downstream delivery) | ❌ Not built — requesting it is rejected at config load. Only **ACK-on-receipt** exists, so a routing/transform/delivery failure happens **after** the sender was already told `AA` and will **not** NAK back. Operators rely on the message disposition + alerts, not the ACK. |
| **In-place SQLite → server-DB migration** | ❌ Not built. Server-DB deployments are **greenfield only** — there is no automatic carry-over of SQLite history. Drain and cut over deliberately (§13). |
| **A throughput guarantee for your hardware** | **CAUTION:** By design. A baseline + tuning method is **published** ([TUNING-BASELINE.md](benchmarks/TUNING-BASELINE.md), Gate #3) as a two-tier gate — host-independent **conformance** invariants (hard) + **performance** numbers *"as measured on the reference config"*. Because the durable-write path is hardware-dependent, those msg/s are not a promise for your box. **Measure on your own hardware** (§9). |

**The early-adopter bargain, stated plainly:** you get a durable engine, the controls the
[security controls table](#security-controls-built-on-by-default-and-not-built) marks built, opt-in active-passive failover, and a real validation toolchain, in exchange for validating capacity on
your own hardware and working around the pieces §2 lists as not built yet. If that trade is acceptable, the rest of this guide is your playbook.

---

## 3. Prerequisites & environment checklist

Consolidate these before you install anything:

- [ ] **Python 3.14+** on the engine host.
- [ ] **OS:** Windows, the only supported v1 deployment platform (Windows service via NSSM). Linux
      is [not supported for v1](SYSTEM-REQUIREMENTS.md#linux-is-not-a-supported-v1-deployment-target).
- [ ] **Administrator/elevation** on the host if you will install the Windows service.
- [ ] **Outbound network access** for the service installer to download the SHA-256-pinned NSSM
      binary. Offline, pass `-NssmPath` with the win64 `nssm.exe` from `nssm-2.24.zip`. A copy
      on `PATH` counts only if it is that exact binary; a package manager's build is skipped.
- [ ] **Firewall plan:** open your inbound MLLP listener port(s) (the samples use e.g. `2575`/`2600`)
      to senders, and decide who may reach the **API on `127.0.0.1:8765`** (default loopback —
      keep it that way; see §6).
- [ ] **A writable data directory** for the store + logs (service default: `C:\ProgramData\MessageFoundry`).
- [ ] **Backend decision (made here, not later):** **SQLite** (default, zero extra deps) for a
      single-node pilot, or a server DB — **PostgreSQL** (`messagefoundry[postgres]`, no libpq needed) or
      **SQL Server** (`messagefoundry[sqlserver]` + OS-level ODBC Driver 18) — if you want a server
      store or a path toward DB-tier HA. See §2.
- [ ] If you will run the **cluster** path (active-passive failover):
      **NTP time sync** across nodes is a hard prerequisite, every node needs the **same config dir**, and
      `[store].backend = "postgres"` or `"sqlserver"`. (Single-node pilots skip this entirely; see §14.)
- [ ] A **PHI encryption key** plan (§6) and a **backup target + key-escrow** plan (§10) decided
      before any real data flows.

---

## 4. Installation

> **New here? Start with the [Installation Guide](INSTALL-GUIDE.md)** — the focused walkthrough of
> installing the engine and standing up your own private **config repo**, including running multiple
> instances from one repo. This section is the rollout-oriented summary of the same material.

Full reference: the **[Installation Guide](INSTALL-GUIDE.md)** and **[SERVICE.md](SERVICE.md)**. The essentials:

### 4.1 Install the engine

MessageFoundry is a **read-only, version-pinned dependency**
([ADR 0017](adr/0017-consumer-deployment-model.md)): install a published wheel and **pin the exact
version**, the same way you pin any other production dependency. Create a venv and install:

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install "messagefoundry==0.5.3"        # pin the exact engine version (core runtime only)
```

`messagefoundry==0.5.3` pulls only the **core runtime** — what a headless engine needs. Add extras
(§4.2) for the PySide6 test harness, a server-DB backend, or SFTP; the browser web console installs
as its own `messagefoundry-webconsole` wheel.

> **WARNING: Early access.** The current release is an **Early Access** release on public PyPI — feature-complete and
> test-validated, but the external review + pen test that gate a security-certified **v1.0** land after
> launch. The exact-pin command above resolves today; earlier releases, back to the `0.1.0rc1`
> pre-release, remain installable. You can equally install from the engine's **GitHub Release assets** or your
> organization's **private index**.

**Verify the release before you install.** MessageFoundry ships one signed wheel to many PHI-bearing
instances, so verify the artifact's provenance *before* installing — pinning a version (or a hash) proves
you got a *fixed* file, not that it is the one MessageFoundry built. Every release carries **SLSA build
provenance** and a **Sigstore signature**; check both with the **GitHub CLI** (`gh` 2.68.0 or later
is required, and 2.102.0 or later is recommended, because older `gh` gives a weaker pin), and
optionally `sigstore` (`pip install sigstore`). Install **only** the file that passes:

```powershell
$V = "0.5.3"   # the exact version you intend to install, as its wheel spells it
# Its tag's spelling. A pre-release wheel says 0.5.0rc1, while its tag is v0.5.0-rc1.
$TagVersion = $V -replace '^(\d+\.\d+\.\d+)((a|b|rc)\d+)$', '$1-$2'

# Download the wheel + its Sigstore bundle from that release's assets
gh release download "v$TagVersion" --repo MEFORORG/MessageFoundry `
  --pattern "messagefoundry-$V-*.whl" --pattern "messagefoundry-$V-*.whl.sigstore*"
if ($LASTEXITCODE -ne 0) { throw "gh release download failed (exit $LASTEXITCODE)" }

# Verify SLSA build provenance:  artifact -> source commit -> builder workflow
gh attestation verify "messagefoundry-$V-py3-none-any.whl" --repo MEFORORG/MessageFoundry `
  --signer-workflow MEFORORG/MessageFoundry/.github/workflows/release.yml `
  --source-ref "refs/tags/v$TagVersion"
if ($LASTEXITCODE -ne 0) { throw "gh attestation verify FAILED (exit $LASTEXITCODE) — do not install this file" }

# (defense in depth) Verify the Sigstore signature pins the release workflow identity
python -m sigstore verify identity "messagefoundry-$V-py3-none-any.whl" `
  --cert-identity "https://github.com/MEFORORG/MessageFoundry/.github/workflows/release.yml@refs/tags/v$TagVersion" `
  --cert-oidc-issuer "https://token.actions.githubusercontent.com"
if ($LASTEXITCODE -ne 0) { throw "sigstore identity verification FAILED (exit $LASTEXITCODE) — do not install this file" }

# Only if BOTH pass, install the exact file you verified
pip install ".\messagefoundry-$V-py3-none-any.whl"
if ($LASTEXITCODE -ne 0) { throw "pip install failed (exit $LASTEXITCODE)" }
```

**Check every exit code.** PowerShell does not stop a script when a native command like `gh` or
`python` returns a nonzero exit code — it falls straight through to the next line. The block above
checks `$LASTEXITCODE` after every step and `throw`s before `pip install` ever runs, so a failed
check actually stops the install; do not drop those checks when you copy this into your own script.

The same attestation also covers the **public PyPI** copy (it is byte-identical), so you can
download-verify-then-install from the index instead: `pip download` the wheel, resolve the download
folder to **exactly one file** (treat zero matches or several as an error, not a guess), `gh
attestation verify` that one file, then `pip install` that same resolved file path — never a
`--find-links` install of the bare package name, which re-resolves against the whole folder and could
silently pick a different file than the one you verified. See
[INSTALL-GUIDE.md §3](INSTALL-GUIDE.md#verify-the-release-before-you-install-supply-chain-integrity)
for the exact script, exit-code checks included. A registry/mirror substitution or a relabelled file
**fails** the check. Keep `--signer-workflow` and `--source-ref`: with `--repo` alone, the check
accepts an attestation from any workflow in the repository, on any ref. The `--source-ref` and
`--cert-identity` refs must match the tag you install, which `v$TagVersion` gives: a pre-release wheel
says `0.5.0rc1`, while its tag says `v0.5.0-rc1`.

For a **reproducible pinned** deploy, generate a hash-locked requirements file scoped to the extras you
actually run and install it with `--require-hashes`. The scaffolded config repo (`messagefoundry-toolkit init`,
below) already pins the engine in its `requirements.txt` — extend that into a full hash-lock for your
host.

### 4.2 Optional extras

| Extra | Pulls in | When |
|---|---|---|
| `postgres` | `asyncpg` (no OS dep; ships compiled wheels) | Using the PostgreSQL backend (recommended prod path) |
| `harness` | PySide6 | Running the standalone send/receive test harness (the operator console is the separate `messagefoundry-webconsole` wheel) |
| `sftp` | paramiko | SFTP connectors |
| `sqlserver` | `aioodbc` **+ OS-level Microsoft ODBC Driver 18** | The SQL Server *store* backend (`backend=sqlserver`, production) and the DATABASE connector family. |
| `dev` | pytest/ruff/mypy | Development & CI |

The table names the extras an operator reaches for first. The full list, including `fhir`, `dicom`,
`x12`, `xml`, `webauthn`, `vault` and `otel`, is `[project.optional-dependencies]` in the engine's
`pyproject.toml`.

> **WARNING:** There is **no friendly preflight** for the `postgres` extra: if you set `backend=postgres` but
> forgot `pip install 'messagefoundry[postgres]'`, you get a raw `ImportError` at startup instead of a
> clear message. Install the extra with the backend.

### Start your own config repo (`messagefoundry-toolkit init`)

§4.1 installed the **engine**. Now scaffold the other half a deploying organization owns — your **own**
separately-versioned **config repo** ([ADR 0017](adr/0017-consumer-deployment-model.md)) — which holds
your Connections/Routers/Handlers and drives one or more engine instances. **This is the recommended way
to run MessageFoundry:** the `samples/` directory used in older quickstarts ships only in a source
checkout, **not in the installed wheel**, so a wheel install runs against *your* `config/`, not
`samples/`.

`init` is an authoring command, so it runs from the separate toolkit, installed at the engine's own
version on the machine where you author configuration and not on a production host:

```powershell
pip install "messagefoundry-toolkit==<version>"
messagefoundry-toolkit init ./my-config-repo
```

It writes a runnable starter feed (`config/`), `environments/<env>.toml` value stubs, a synthetic
fixture, an instance `messagefoundry.toml` (active environment + posture), a `requirements.txt` pinning
this engine version, a `requirements-dev.txt` pinning the toolkit at the same version for authoring
machines, a CI `check` workflow, and `.vscode` settings — so `messagefoundry check --config
config --messages messages/sets` is green from the first commit. See the generated `README.md` for the
day-to-day workflow.

### 4.3 Run it (foreground, to learn the ropes)

From your config repo (the one `messagefoundry-toolkit init` created), run the engine against its `config/`
directory:

```powershell
cd ./my-config-repo
python -P -X disable-remote-debug -m messagefoundry serve --config config --db ./messagefoundry.db --env dev
```

`serve` flags and their precedence (**CLI > `MEFOR_<SECTION>_<KEY>` env > `messagefoundry.toml` >
built-in default**): `--config` (your graph directory — pass `--config config` for a scaffolded repo;
the built-in default `samples/config` exists only in a source checkout), `--service-config` (default
`./messagefoundry.toml` if present), `--db`, `--host`, `--port`, `--log-level`, `--env`
(a **free-form** environment name, ADR 0017), `--allow-insecure-bind`.

> **WARNING: The active environment is required.** `serve` refuses to start (exit 2) without `--env <name>`
> (or `[ai].environment`) — there is no silent `prod` default, so a missing env can never resolve
> another environment's values/secrets. Built-in names `dev`/`staging`/`prod` carry a default tier;
> a custom name (e.g. `test`, `poc`) must declare `[security].production_instance`. There is nothing
> else to declare beside it — every instance carries patient data
> ([ADR 0186](adr/0186-retire-the-synthetic-data-declaration-every-instance-carries-patient-data.md)),
> and both `[ai].data_class` and `[security].handles_real_patient_data` are refused at load. The active
> environment is logged at startup.

> 🔑 **`dev` now carries the PHI posture ([ADR 0148](adr/0148-phi-default-posture-and-an-explicit-security-enforcement-level.md)) — provide a store key, or take the audited keyless acks.**
> Since ADR 0148 (GIVEN 1) the built-in `dev` env carries patient data like every other, so your first run exercises
> the same at-rest-encryption path production uses (rather than first meeting it in prod). `serve --env dev`
> therefore **refuses to start (exit 2) without a store encryption key**. Two ways forward for a local run:
> - **Recommended — mint a throwaway dev key** (exercises the real encryption path): run `messagefoundry
>   gen-key` and set the printed base64 value as `MEFOR_STORE_ENCRYPTION_KEY` (a dev key is fine; **never
>   commit it**).
> - **Run key-free anyway** — set `[security].allow_unencrypted_phi = true`, plus
>   `allow_unencrypted_phi_under_strict_enforcement = true` under the shipped `enforcement = enforce`
>   (ADR 0140: keyless PHI under strict enforcement is never one flag away). Both are audited at every
>   start. There is no longer a way to declare a box synthetic and skip this — every instance carries
>   patient data ([ADR 0186](adr/0186-retire-the-synthetic-data-declaration-every-instance-carries-patient-data.md)).
>
> The refuse/warn severity of the PHI serve-gate ladder is the `[security].enforcement` dial (default
> `enforce`, byte-identical to the former production behaviour). On a **loopback** dev bind with no proxy
> declared or trusted you hit at least the keyless-PHI refusal above. The exposure rungs that key on an
> exposed instance need one: a non-loopback bind, or a loopback bind behind a declared or trusted proxy
> (`[api].tls_terminated_upstream` or `[api].trusted_proxies`). At least the MFA-at-exposure rung fires on
> each of those. Which other rungs fire depends on which of them you have. A loopback bind can still
> draw exposure warnings: with `[security].web_console_public_address` set and no proxy declared or
> trusted, at least the undeclared-proxy warnings can fire, one of them only while `[security].require_mfa`
> is off (vault BACKLOG #3474). Set `[security].enforcement = warn` to downgrade the PHI refusals to loud warnings during
> local bring-up.

### 4.4 Run it as a Windows service (the supported production run-mode)

Use the elevated installer. It runs the service under a **least-privilege virtual account**. That
is now its default, so `-ServiceAccount` below only makes the choice explicit. `-Environment` is
required:

```powershell
# from an elevated shell
scripts\service\install-service.ps1 -Environment prod -Config D:\hl7\config -ServiceConfig D:\hl7\messagefoundry.toml -ServiceAccount "NT SERVICE\MessageFoundry"
```

The service runs the engine from `C:\Program Files\MessageFoundry\engine`, built from the engine
wheel as [SERVICE.md](SERVICE.md#install-the-engine-where-only-administrators-can-write) shows. The
installer refuses an install anyone but administrators can write, and an editable one, so a service
cannot run from a checkout. It also needs a settings file: pass `-ServiceConfig`, or put
`messagefoundry.toml` in the folder above `-Config`, or it refuses.

The installer is idempotent, auto-downloads a SHA-256-pinned NSSM, bakes absolute `serve` paths into
the service, and (with `-ServiceAccount`) auto-grants config-read + data-dir-read/write to the
account. Service defaults: name `MessageFoundry`, data dir `C:\ProgramData\MessageFoundry`, store
`<DataDir>\messagefoundry.db`, logs `<DataDir>\logs`, bind `127.0.0.1:8765`.

Under that default account the service's token is write-restricted. Grant any other directory the
engine writes, such as a File connection's, to `NT SERVICE\MessageFoundry` by name.
[SERVICE.md](SERVICE.md#restrict-the-service-token) says why.

> **WARNING: Pinned-wheel operational model.** With a pinned-version install (§4.1), the running service
> loads the **installed wheel** — a known, pinned version, not a moving checkout. Picking up a new
> engine version is a deliberate run of the §13 upgrade runbook, which pins the new version, so every
> upgrade is an explicit, reviewable act. The installer refuses an **editable** install, so a service
> never serves whatever branch a checkout has (vault BACKLOG #2626).

### 4.5 Provision the first administrator

Sign-in is **always required**, and **the engine creates no account on its own**. Until you create the
first Administrator, nobody can manage the engine. At the shipped posture a start with no Administrator
is refused. If a start goes ahead without one, a Windows sign-in (Kerberos), where configured, can
still create a directory account, but that account holds no role. Create the
Administrator once per store, at the host:

1. Set the store key in your shell, the same `MEFOR_STORE_ENCRYPTION_KEY` the service runs with,
   unless it comes from `[store].encryption_key_file`, which the command reads too. Do not generate a
   new one.
2. From the repo root, run `messagefoundry provision-admin --username <name> --email <address> --db
   <DataDir>\messagefoundry.db`. The installed service runs with that `--db` (or the `-DbPath` you
   passed the installer), so a command without it provisions a different store. It asks for the
   password at the terminal; there is no password flag.
3. Start (or restart) the service, then sign in as that account.

Run step 2 before the first start, or after a start that was refused. At the shipped posture, once
the earlier start checks pass (the store key and `[alerts]` among them), a start with no
Administrator is refused, and the message names `provision-admin`. In a data directory that
`install-service.ps1` hardened, the service account and the operator who provisions can both open
the store, in either order. See
[SECURITY.md](SECURITY.md#provisioning-the-first-administrator-asvs-632).

### 4.6 Verify it runs

```powershell
curl.exe --cacert <DataDir>\api-generated-cert.pem https://127.0.0.1:8765/health   # -> {"status":"ok"}
# tail <DataDir>\logs\service.out.log for the "wiring started" banner
```

On Windows Server 2019 or Windows 10, `curl.exe` cannot speak TLS 1.3, the API's default floor
(`[api].tls_min_version`), so that line fails the handshake there.
[SERVICE.md, Verify it's running](SERVICE.md#verify-its-running) gives a probe that works.

Then send a synthetic message to confirm the end-to-end path. The scaffolded starter feed listens on
MLLP `2575` and ships a PHI-free fixture at `messages/sets/example_adt.hl7` — send it with any MLLP
client. The convenience senders (`samples/send_mllp.py`, `python -m harness`) ship with the **engine
source checkout**, not the installed wheel; from a checkout you can run:

```powershell
python samples/send_mllp.py samples/messages/adt_a01.hl7
```

If start fails, check `service.err.log` first — the common causes are relative paths resolving to the
system dir under a service account, a busy MLLP/API port, or a data dir the account can't write.

---

## 5. Minimum viable configuration

Full reference: **[CONFIGURATION.md](CONFIGURATION.md)** (service settings) and
**[CONNECTIONS.md](CONNECTIONS.md)** (the graph).

There are two distinct configuration surfaces:

1. **The message graph (Python modules)** in your `--config` directory. The minimum first flow is
   one module: an `inbound()` with a transport spec and a `router=` binding, a `@router` that returns
   handler name(s), and a `@handler` that returns `Send(...)` to a declared `outbound()`. The scaffolded
   repo (`messagefoundry-toolkit init`, §4) gives you a working `config/IB_EXAMPLE_ADT.py` to start from (or,
   from a source checkout, copy `samples/config/IB_ACME_ADT.py`). The loader globs `*.py` (non-recursive;
   skips `_*`-prefixed helper files), then merges an optional `connections.toml`.
2. **Service/operational settings** in `messagefoundry.toml` (+ `MEFOR_*` env + CLI). Keep **all
   secrets out of this file and out of source control** — supply them via `MEFOR_<SECTION>_<KEY>` env
   vars (the loader *warns* if it sees a known secret in the file).

Guidance for a clean first flow:

- **Use the MLLP/File pair** for an initial end-to-end test — both are fully built and need no extras.
  The Database connector family is production-supported but adds the `[sqlserver]` extra + ODBC Driver
  18; MLLP/File keep the first hop dependency-free.
- **Never set a host on an inbound MLLP/TCP connection** (it is a config error). Set the listen
  interface once, service-side, via `[inbound].bind_host` (loopback for dev; a specific NIC behind a
  firewall for prod). Outbound MLLP/TCP *do* take the downstream host.
- **Author anything environment-specific as `env("key")`**, put non-secret values in
  `environments/dev.toml` / `environments/prod.toml` with identical keys, and inject secrets only via
  `MEFOR_VALUE_<KEY>`. A referenced-but-undefined key fails loud at load. Use `current_environment()`
  (not `env()`) inside a handler to branch on the deployment.
- **`connections.toml` (data) is optional** ([ADR 0007](adr/0007-gui-manageable-connections-toml.md)):
  move *transport config* there if you want hand/GUI editing; keep *logic* (routers/handlers) in `.py`.
  A name declared in both a module and `connections.toml` is a hard error (no silent shadowing).
- **The `--config` directory is a trust boundary.** `serve` and `POST /config/reload` **execute** the
  Python in it, in-process, as the service account. On POSIX the loader refuses a group/world-writable
  config dir; **on Windows this is your responsibility** — lock the directory's ACL to admins + the
  service account.

---

## 6. Security & PHI hardening before real data

Full references: **[SECURITY.md](SECURITY.md)**, **[PHI.md](PHI.md)**, and **[DEPLOYMENT.md](DEPLOYMENT.md)**
(network exposure). For at least the main controls, what is built, what is on by default and what
is missing is in the
[security controls table](#security-controls-built-on-by-default-and-not-built) in §2. The steps
below are what you do about it. Complete this checklist **before any real PHI flows**:

- [ ] **API off-loopback requires native TLS.** The API binds `127.0.0.1` by default. To reach it from
      another host, configure **in-process TLS** (`[api].tls_cert_file` + `[api].tls_key_file`,
      `tls_min_version` `1.3` by default, `1.2` only for a client that cannot speak 1.3, opt-in mTLS
      via `tls_client_ca_file`) **or** front it with a TLS terminator
      (`[api].tls_terminated_upstream = true` + `[api].trusted_proxies`). With no `[api].tls_cert_file`
      the proxy-to-engine hop is plaintext, and
      [SECURITY.md, Plaintext proxy hop](SECURITY.md#plaintext-proxy-hop) says which bind that needs.
      Off loopback a certificate also needs `MEFOR_TLS_REVOCATION_ATTESTED=1`
      ([SECURITY.md, API revocation gate](SECURITY.md#api-revocation-gate)). With no operator
      certificate and no terminator the engine serves TLS anyway, on a self-signed placeholder. A
      non-loopback bind **without** an operator certificate is **refused at startup**, terminator or not. **Never use `--allow-insecure-bind` for real PHI.** It is a loud dev-only escape, and it
      works only under `[security].enforcement = warn`. It serves bearer tokens and PHI behind that
      placeholder. No trust store vouches for the placeholder. So an on-path attacker can pose as the
      engine to any client that has not pinned it.
- [ ] **MLLP off-loopback requires native TLS too.** Set `tls = true` +
      `tls_cert_file`/`tls_key_file` per connection (opt-in mTLS via `tls_ca_file`; ≥ TLS 1.2).
      **Keep raw TCP and X12 listeners on a trusted segment, or proxy-terminate them**, and set
      `tls = true` on their outbounds; the §2 table says why. Full matrix: [DEPLOYMENT.md](DEPLOYMENT.md).
- [ ] **Give at-rest encryption its key and make it mandatory:** mint a key with `messagefoundry gen-key`
      (or a Windows DPAPI-protected key file via `messagefoundry protect-key`) and set
      `MEFOR_STORE_ENCRYPTION_KEY`. The §2 table says what a start with no key does. Also
      set `[store].require_encryption = true`, so the audited opt-out
      (`[security].allow_unencrypted_phi`) cannot start it unencrypted either.
- [ ] **Enable volume encryption (BitLocker/LUKS).** App-level encryption protects message *bodies*;
      the `summary` / `control_id` / `message_type` columns and the `-wal`/`-shm`/temp files are **not**
      app-encrypted and rely on volume encryption.
- [ ] **Run under a least-privilege account** (the virtual account from §4.4) and lock down the store
      directory and any File-connector spill directories. **Treat backups as PHI.**
- [ ] **Provision the first administrator** (§4.5) with `provision-admin --email`, then create a
      second administrator from the web console, so one lockout does not leave the instance with none.
- [ ] **For Active Directory:** use **LDAPS** with a trusted CA, never set `MEFOR_ALLOW_INSECURE_TLS`
      in production, and configure the directory's lockout/complexity policy. The engine never takes
      a directory password at sign-in, so it cannot count those guesses. Its own lockout still counts
      a directory account's engine TOTP and recovery codes and its step-up re-binds. A locked
      account cannot sign in by Windows SSO or OIDC ([the lockout rule](SECURITY.md#authentication-pathways--comparative-strength)).
      Keep the engine's **native second factor**
      (`[security].require_mfa`, WP-14) on. It covers directory accounts too:
      a Kerberos session owes an engine factor even when your directory enforces its own MFA
      ([the rule](SECURITY.md#multi-factor-authentication-totp-wp-14)).
- [ ] **Populate the fail-closed `[egress]` allowlist** for REST/Database
      destinations. [CONFIGURATION.md](CONFIGURATION.md#egress) says what `serve` does with an
      empty list.
- [ ] **Keep logging at `INFO` or above** and `expose_docs` off in production. Full payloads are never
      logged at INFO+ by design, and log redaction is best-effort
      ([PHI.md §7](PHI.md#7-logging--phi-redaction)) — **do not raise the service to DEBUG with real PHI**.
- [ ] **Author routers/handlers so they never interpolate raw HL7 into an exception message** (it can
      surface in `last_error`/`detail`).
- [ ] Run **`messagefoundry audit-verify`** periodically (the audit log is tamper-*evident*, not
      tamper-*proof*), and set `[retention]` windows — they are **off by default (kept forever)**.
- [ ] **Have that scheduled job branch on the exit code, not just on nonzero.** `1` is a broken
      chain, `2` is "could not start" (for example the `--db` path is not an audit database: absent,
      zero-byte, or no `audit_log` table — a `touch` in an install script or a failed copy leaves
      exactly that, and the verifier refuses it rather than creating one), `3` is a clean walk over
      an **empty** log. `4` and `5` both mean this shell holds no key while its settings require
      one, so nothing was checked against a key. On `4` the chain's first row names a key; on `5`
      the chain is keyless. Run the job with the settings and environment the engine runs with,
      the key or the keyless opt-out included: the verify reads them to decide its code. Treating
      `2` or `3` as a tamper alarm pages someone for a misconfiguration. **Never treat `4` or `5`
      as a pass.** **A move between `4` and `5` is a sign of tampering**: from `5` the first row
      was changed to name a key, from `4` the chain was rewritten as keyless. Re-run with the
      engine's settings and key before deciding. Do not clear a `5` with the keyless opt-out
      unless the engine runs under it. A job that moves from `0` to `4` or `5` changed, and the
      database may have changed too: find out what changed the job, then re-run it. A `1` whose
      `FAIL` line says a key or key-provider error stopped the walk may be a provider outage, but
      treat it as broken until a run that finishes says otherwise. Treating any
      of `2` to `5` as a pass leaves the real log unchecked. Add `--allow-empty` only
      where an empty log is expected. Exit codes and their reasoning: [`SECURITY.md`](SECURITY.md)
      "Tamper-evidence".
- [ ] **Seal the audit DB across any gap in custody, with an anchor.** A bare `audit-verify` is clean
      after the *newest* rows are deleted — the surviving prefix still chains — so on its own it is
      blind to the attack it is run for. **`messagefoundry audit-anchor`** prints `COUNT:HEAD` (no PHI,
      no secret) and **`messagefoundry audit-verify --expected-anchor COUNT:HEAD`** (or
      `--expected-anchor-file`) checks it back. It is an **exact point-in-time seal**, and that fixes
      how to use it: **stop or quiesce the engine, take the anchor, hold it somewhere the engine's
      operator cannot rewrite, and re-verify while the chain is still quiesced** — around a maintenance
      window, a database move, a backup/restore, or a hand-off between custodians. Whatever happened to
      the DB in that gap is what it detects. **Two ways to get a useless answer:** taking the anchor and
      verifying it in the same breath compares a value to itself, and re-checking a held anchor against
      a **running** engine reports `truncated or rewritten` on every ordinary boot, because a running
      engine writes audit rows. This is **not** a periodic control against a live engine — for that, an
      off-box log forward / tee is still the answer, and it is the stronger one regardless.

---

## 7. Reliability configuration — how nothing gets lost

This is the heart of operating a new tool safely. The durability model is a **transactional staged
queue** (no external broker): each message flows ingress → routed → outbound, with every handoff a
single committed transaction, giving **at-least-once** delivery with crash-safe re-runs. Details in
[ADR 0001](adr/0001-staged-pipeline-architecture.md).

Key semantics to internalize:

- **ACK-on-receipt.** The sender is `AA`'d as soon as the raw message is durably committed (after
  synchronous decode/parse/optional strict-validate, which still NAK). **Any routing/transform/delivery
  failure happens *after* the ACK** and surfaces as an internal **disposition + alert**, never a NAK.
  Operators monitor disposition + alerts, **not** the ACK, for post-ingress failures.
- **Disposition lifecycle:** `RECEIVED` → `ROUTED`/`UNROUTED` → `PROCESSED`/`FILTERED`/`ERROR`. The
  store finalizer is the **sole authority** and never finalizes while any stage row is still in flight.
  Note: a single dead row at *any* stage flips the whole message to `ERROR` **even if a sibling handler
  delivered** — so read the **per-message event trail**, not just the headline status.
- **Failure classification & policy (per outbound):**
  - Permanent partner reject (`AR`/`CR`) → **dead-letter immediately** (still replayable).
  - Transient (`AE`/`CE`) or transport error → **retry per `RetryPolicy`**.
  - Internal/code error → either **STOP** the lane and raise a `connection_stopped` alert, or
    **CONTINUE** (auto-dead-letter the bad message and keep flowing).
  - **`RetryPolicy.max_attempts` defaults to 100 — finite** (about 7 h 50 m under the default
    exponential backoff), then the row dead-letters into the replayable DLQ. Attempts are per row, so
    an outage costs roughly the lane heads, not the backlog. Set `max_attempts=None` to retry forever
    instead; under the default **FIFO** ordering that head then **blocks its lane** until it succeeds
    or is purged.

**Mandatory before go-live:**

- [ ] **Wire real alerts.** Configure the `[alerts]` **webhook and/or email** notifier — do **not**
      rely on the default logging-only sink. The conservative defaults (FIFO head-of-line blocking,
      a ~7 h 50 m retry cap, STOP-on-internal-error) are only safe if a human gets paged when a lane
      stalls.
- [ ] **Set `[delivery]` buildup thresholds** (`max_oldest_seconds` defaults to 300s; set a `max_depth`
      sized to each connection's throughput) so `queue_buildup` fires before a stuck lane silently
      backs up. Buildup detection now covers the ingress and routed stages too, not just outbound.
- [ ] **Choose `RetryPolicy` per outbound deliberately:** the finite default where a replayable
      dead-letter beats a wedged lane, a *shorter* `max_attempts` where stale data is worse still, or
      `max_attempts=None` (retry forever) for partners that must never be advanced past — the last
      one accepts head-of-line blocking and depends on buildup alerts reaching a human.
- [ ] **Choose `InternalErrorPolicy` intentionally:** `CONTINUE` (default) for high-volume feeds where
      uptime matters most; `STOP` for low-volume feeds where ordering/no-loss matters more than uptime.
- [ ] **Code routers/handlers as pure and idempotent.** At-least-once means a message can re-run after
      a crash or a replay. No side-effecting writes mid-transform; the **one** allowed exception is a
      **live, read-only DB lookup**. Downstream connectors/partners must **dedupe** (e.g. on MSH control id).

Recovery tools you should know cold: **`/dead-letters`** (triage) + **`/dead-letters/replay`** (bulk
*outbound* recovery), and per-message **`/messages/{id}/replay`** (for dead ingress/routed rows —
router/transform errors, undecryptable raw, a removed handler). Startup automatically returns stale
in-flight rows to pending (crash recovery) and dead-letters rows whose destination/handler left the
config.

---

## 8. Pre-traffic validation

Prove correctness **before** any network traffic. None of this should ever run against real PHI —
`generate`/`dryrun` can emit full message bodies; never redirect their output to a committed file or
CI log.

1. **Build a synthetic corpus:** `messagefoundry-toolkit generate --type ADT --count 50 --out <fixtures>`
   (conformant HL7 v2.5.1, validated against hl7apy; 13 message types, 57 ADT triggers; PHI-free).
2. **Gate the config in CI / a pre-commit hook:**
   `messagefoundry check --config <dir> --messages <fixtures>`.
   - `validate` (every module loads; every inbound→router reference resolves; no port collisions) is
     **required and blocking**.
   - `dryrun` is **required only when you supply a fixtures dir containing `*.hl7`** — **without
     fixtures the dryrun is silently skipped** and the gate passes on `validate` alone, so a
     transform that errors at runtime is *not* caught. **Build and maintain the fixtures.**
   - `ruff`/`mypy` are advisory (never block).
3. **Inspect the wiring:** `messagefoundry validate --json` (all problems at once) and
   `messagefoundry graph --config <dir>` (confirm the wired graph matches intent).
4. **Confirm dispositions:** `messagefoundry dryrun` runs the same core the live engine runs (no I/O),
   so dry-run and live route identically. Then exercise the **test harness** (`harness/`): its 5
   headless `--scenario` runs (`processed`/`filtered`/`unrouted`/`error`/`dead_letter`) assert
   dispositions over the API for CI, and its GUI can inject delivery faults (delay-then-AA, close,
   fail-N-then-AA) to prove your **retry / dead-letter / replay** behavior before you trust it.

Note: `validate` only catches **literal** port collisions; `env()`-resolved ports are checked at bind
time. A `prod`-only missing `env()` value may not surface during a `dev`-context check — validate
against the target environment before promoting.

---

## 9. Capacity & load testing on *your* hardware

Full references: **[LOAD-TESTING.md](LOAD-TESTING.md)** and the published
**[throughput baseline & tuning reference](benchmarks/TUNING-BASELINE.md)** (Gate #3) — a **two-tier
gate**: host-independent **conformance** invariants (zero loss, bounded drain, low error rate — a hard
release blocker) plus **performance** numbers *"as measured on the reference config"*. Because the
durable-write path is hardware-dependent, those msg/s figures are **not** a promise for your box —
establish your own baseline.

The headless load harness (`harness/load/`) drives an already-running engine over real MLLP and the
HTTP API (it never touches the store), so it is **store-agnostic** — swap the engine's `--db` to
compare SQLite vs Postgres ceilings on identical traffic.

Recommended ramp:

1. **`smoke`** — tiny zero-loss wiring check (no performance claim).
2. **`fanout-baseline`** — warmup → ramp → sustained → spike → recovery; SLOs are evaluated only on the
   measured sustained phases. Reference targets in the profile: ≥200 msg/s sustained, ACK p99 ≤50ms,
   e2e p99 ≤5s, error ≤0.001, drain ≤60s, zero-loss.
3. **`soak`** — ~1-hour steady state watching DB/WAL growth + dead-letter accumulation.

Treat the **zero-loss reconciliation** (`sent == engine_read`, `sink_received == engine_written`,
backlog drained to zero) as the **headline gate** — throughput numbers are meaningless if messages
were lost. Use a **closed-loop** phase (fixed concurrency) to find your true max sustainable
throughput, and the `slow` transform mode to find your per-core transform ceiling. Save the JSON/CSV
reports and use `--baseline` + `--tolerance` to catch regressions over time. Size `correlator_capacity`
above your peak in-flight (watch for correlation-miss notes), and remember a single Python sender
process is the offer ceiling — shard it across processes if it can't saturate your engine.

**Sizing reality:** the staged pipeline has ~**3× write-amplification** on SQLite (3 commits for a
common single-handler message; 2 + H for an H-way fan-out) — see
[the write-amplification benchmark](benchmarks/step-b-write-amplification.md). Plan disk headroom for
`.db` + `-wal`, plan retention/VACUUM (§10), and move to **Postgres** if a single-writer SQLite ceiling
becomes the bottleneck.

---

## 10. Backup, restore & disaster recovery

> Rehearse a full restore before you carry real data. The engine ships the SQLite half of this
> ([`CONFIGURATION.md`](CONFIGURATION.md) `[backup]`); the schedule, the off-box copy, and the drill are
> still yours.

**Back up the store.**

- **SQLite:** use the engine's own DR backup — `messagefoundry backup --destination <local-or-UNC dir>`,
  or the daily `[backup]` schedule. It takes a consistent snapshot, bundles the loaded config dir,
  encrypts the whole thing to one `.mfbak` archive under the store key, and restore-verifies it. Doing it
  by hand instead means capturing three files consistently — `.db`, `.db-wal`, `.db-shm` — with
  `sqlite3 <db> ".backup '<dest>'"` or a quiesced cold copy (graceful stop → copy → restart). A naive copy
  of just the `.db` while the service runs can be inconsistent.
- **PostgreSQL:** use your standard DB backups — `pg_dump` for logical backups and/or WAL archiving /
  PITR for point-in-time recovery. The engine is greenfield-only on server DBs, so the DB tier owns
  store-level DR here. A `.mfbak` taken against a server DB is **config-only** and cannot restore the
  database. A config-only pass with no config file to archive, such as one over an empty config dir, fails instead of writing an archive, so that pass does not take the retention slot of a good one; on a PostgreSQL or SQL Server store, `[backup].enabled = true` with `[backup].config_only_on_server_db = true` and `[backup].include_config = false` is refused when the settings load ([`CONFIGURATION.md`](CONFIGURATION.md) `[backup]` lists at least what each refuses).

**Restore an archive.** `messagefoundry restore <archive> --to <new store path>` verifies the archive,
decrypts it, and writes the store. It **refuses to overwrite** an existing store. Before it decrypts
anything, it refuses a `--to` whose name, or whose `-wal`, `-shm` or `-journal` name beside it, is
already taken by a file, a directory or a link, a dangling link included, and it reads those three
sidecar names again just before it writes the store. A stale `-wal` or hot `-journal` matters because
SQLite replays it over the verified pages on first open. A sidecar created after that last read is not
caught. It also refuses at least a `--to` whose file name holds a `:`, and on Windows one ending in a
dot or a space, because on Windows those spellings make the check read names SQLite never uses; spell
`--to` as the plain file name. Point `--to` at a clean path. To reuse the old store's path, stop the engine,
then move the old store aside together with its `-wal`, `-shm` and `-journal`, as one set. Add
`--config-to <dir>` to restore the config bundle alongside it. A config-only archive carries no store,
so restore its config bundle with `messagefoundry restore <archive> --config-to <dir>` and no `--to`;
an archive that carries a store is refused that way. Check the archive without writing anything
with `messagefoundry restore-verify <archive>`.

**A restore brings back the archive's whole store, accounts and sessions included (BACKLOG
#2614).** So the restore ends every session in the store it
places and writes a marker into it. The first `serve` on that store, wherever it has been moved,
revokes every session again, writes one `store_restored` audit row naming the archive's SHA-256,
its age and the time of its newest audit row, and raises a `store_restored` alert. Every user signs
in again. Other commands that open the store, such as `provision-admin`, leave the marker for that
start.

**What a restore rolls back (BACKLOG #5094).** A restore undoes every change made to the store
after the archive was taken, and the engine does not re-apply any of it. Re-apply by hand at least
these audited changes made after the archive's newest audit row:

- account creations, disables, enables and deletes;
- account locks and unlocks;
- role changes and custom roles;
- password resets and password changes, self-service ones included: force a reset where the
  user's own change cannot be replayed;
- MFA and passkey enrolments and removals. A factor or passkey removed after the archive is live
  again on the restored store;
- recovery codes issued or used: reissue them;
- federated sign-in (OIDC) bindings and unbindings;
- notify-email changes;
- channel scopes;
- AD group-to-role and AD group-to-scope maps;
- dual-control approval decisions: a request decided after the archive is pending again, so
  reject it rather than approve it a second time;
- the vault_transit bound attestation: one withdrawn since (store withdraw-transit-bound) is
  live again, and one recorded since (store attest-transit-bound) is gone, so serve refuses
  under [security].enforcement = enforce until it is recorded again.

The statement this list is drawn from also says how to keep users off the engine while you
re-apply the removals, what a restore can send again (duplicates to a partner), and what else it
leaves out. `messagefoundry restore --help` prints that statement whole, at its end, on any
installed engine, with no config or store. Read the source's audit log, or its off-host copy, for
the changes themselves.

The `restore` summary (its `rollback_notice` under `--json`) carries the statement whole too, and
so does the `store_restored` alert: as its `rollback_notice` key in the webhook JSON and the default
email body, and, with no `[alerts]` transport configured, in the engine log's `ALERT store_restored`
line. A custom email template cannot name that key, and a rule with `transports = []` sends nothing.
For those, the alert's reason in the web console's alert list keeps the archive's age, the count of
sessions ended and a pointer to `messagefoundry restore --help`, all inside the about 200 characters
it keeps.

**Only `messagefoundry restore` onto SQLite is recorded (BACKLOG #5092).** A PostgreSQL or SQL
Server store restored with the database's own tools, or a SQLite store put back by copying its
files, carries no marker: the first `serve` ends no session, writes no `store_restored` row and
raises no `store_restored` alert. Stop every engine process and cluster node on the store before
such a restore. Before the first `serve` after it, run `messagefoundry
admin-revoke-sessions` against the restored store, and re-apply by hand the changes listed above.
[SECURITY.md](SECURITY.md#a-restored-store-brings-its-sessions-back-and-only-messagefoundry-restore-records-it)
says what is and is not recorded, and at least one start-up signal such a restore can raise.

**`restore` refuses an archive older than a week.** The default is `--max-age-days 7`. An archive
whose manifest does not say when it was taken, or that is dated more than an hour in the future,
is refused too, and raising `--max-age-days` does not change that: only `--allow-old-archive`
restores it. The refusal, whose reason opens with `Nothing was written`, prints the time of the
archive's newest audit row and points at `messagefoundry restore --help` for the list above; every
successful restore prints the time and the list. To restore an older archive on purpose, pass
`--allow-old-archive`, or raise `--max-age-days` past its age.

**Escrow the encryption key SEPARATELY.** The `.mfbak` archive and the store are both encrypted with the
same key (§6), so a restored store is **unreadable without the same `MEFOR_STORE_ENCRYPTION_KEY` / DPAPI
key file**. Back the key up in a different location/system from the data, with its own access control.
DPAPI is machine-bound, so a DR box needs the environment variable or an external key provider.

**Restore-and-verify drill (do this in the lab, §11 Stage 0):** `messagefoundry restore` the archive + the
key into a clean host, start the engine against the restored store, confirm `/health`, run
`/status/integrity-check` (SQLite `PRAGMA quick_check`), and spot-check `/messages` and dispositions. A DR
standby (`[dr]`) needs this restore done **before** you activate it: activation verifies the archive, and
refuses when the box's store does not carry it.

**Keep the store bounded.** `[retention]` is **off by default (kept forever)**. Set `max_db_mb` (drives
a `storage_threshold` alert), `messages_days` / `dead_letter_days` (body purge), and the daily VACUUM
so the store doesn't grow unbounded and a full disk doesn't take you down mid-pilot.

---

## 11. Staged rollout plan with go/no-go gates

This is the recommended path from first install to full production. **Do not skip stages** — each one
exists to catch a different class of problem cheaply. Advance only when the stage's **exit criteria**
are met.

### Stage 0 — Lab / standalone

**Goal:** prove wiring, dispositions, and recovery on a throwaway box, with **synthetic data only**.

**Setup:** SQLite, loopback, auth on, a synthetic corpus from `messagefoundry-toolkit generate`.

**Exit criteria (→ Stage 1):**
- [ ] `messagefoundry check --config <dir> --messages <fixtures>` exits 0 (validate **and** dryrun green).
- [ ] All 5 disposition `--scenario` runs pass (`processed`/`filtered`/`unrouted`/`error`/`dead_letter`).
- [ ] You have driven a retry → dead-letter → **replay** cycle via the harness fault injection and
      understand the recovery tools (§7).
- [ ] A **backup + restore** has been rehearsed once (§10).

### Stage 1 — Shadow / parallel run

**Goal:** run MEFOR alongside your **incumbent** engine on **real production traffic** without
affecting any downstream system.

**How:** tee/duplicate the production **inbound** feed to a MEFOR instance whose outbounds point at a
**throwaway/null sink** (the harness correlation sink works well), or use a router that `Send`s only to
a dedicated "shadow" outbound. Compare MEFOR's dispositions and transformed output against the
incumbent's outcomes for the same messages.

> **WARNING: Do not dual-*write* to real partners in shadow.** At-least-once + non-idempotent downstreams
> make a true dual-write dangerous. Keep shadow outbounds pointed at a sink unless the partner dedupes.

**Exit criteria (→ Stage 2):**
- [ ] **Zero-loss reconciliation holds** over a sustained window (e.g. 1–2 weeks) at production volume.
- [ ] MEFOR dispositions/output **match the incumbent's** for the same messages (differences explained).
- [ ] **No unexplained dead-letters**; every `ERROR` understood.
- [ ] A load test on **production-like hardware** meets your own SLO targets (§9).

### Stage 2 — Limited production

**Goal:** MEFOR becomes the system of record for a **small, low-risk subset** of real feeds (one
partner / one low-volume interface).

**Prereqs:** switch to **Postgres (single-node)** if you need a server DB; **encryption on**
(a store key set, and `require_encryption=true` so the audited opt-out cannot lift the refusal); **alerts wired** and **monitoring in place** (§12); **backups automated**;
**upgrade + rollback runbook validated on staging** (§13).

**Exit criteria (→ Stage 3):**
- [ ] e2e p99 within your SLO; **zero unexplained dead-letters** over the observation window.
- [ ] **Alert wiring proven by a deliberate fault-injection drill** — you triggered `queue_buildup` /
      `connection_stopped` and the on-call was actually paged.
- [ ] **Backup + restore rehearsed against the production store** (not just the lab copy).
- [ ] Rollback runbook exercised at least once.

### Stage 3 — Full production

**Goal:** migrate the remaining feeds **in waves** (never big-bang). Keep decommissioning the incumbent
as a **separate, later** step so you retain a fallback.

**Steady-state expectations:**
- [ ] Sustained-load SLO met on production hardware.
- [ ] DR (backup/restore) rehearsed and scheduled.
- [ ] On-call + the failure-drill runbook (§12) in place.
- [ ] If you require HA: stand up the built **active-passive** cluster (leader/standby on a shared
      server-DB store — PostgreSQL or SQL Server) via the **§14 HA rollout runbook** — VIP standup +
      both failover drills passed — and keep HA at the DB tier too. Decided and rehearsed before you
      depend on it.

---

## 12. Day-2 operations & monitoring

**Verify-it-runs (after every start/restart):** `GET /health` → `{"status":"ok"}`, send a synthetic
message, and confirm the **"wiring started"** banner in `service.out.log`.

**Monitoring surfaces (scrape `/metrics`; poll the API and parse logs for what it does not cover):**
- `/metrics` — **Prometheus exposition** (`text/plain`). Gated by `monitoring:read` like `/stats`, so a
  scraper authenticates with a service token. Aggregate counts and latency histograms keyed by
  connection / destination / status only — never PHI (BACKLOG #21). Give the scraper's account the
  all-channels grant: a channel-scoped caller reads only its own inbounds' series and no
  per-destination or latency series (BACKLOG #4346), and an account with no scope set is scoped
  to no channel. **Prefer this to polling `/stats`
  if you already run Prometheus.**
- `/metrics/history` — the same counters over time, for a dashboard without a scraper.
- `/stats` — outbox counts by status.
- `/status` — DB size vs disk free, journal mode, counts. **Scrape db-size-vs-disk-free.**
- `/status/integrity-check` — on-demand store integrity.
- `/ws/stats` — ~1 Hz queue-depth WebSocket.
- `/messages` + `/messages/{id}` — per-message detail and the **event trail** (read this, not just the
  status — see §7).
- `/dead-letters` — **page on dead-letter accumulation.**
- **AlertSink events** to alert on: `connection_stopped`, `queue_buildup`, `storage_threshold` (wire
  these to webhook/email — §7).
- **`service.err.log`** — watch it.

> Note: the browser web console (`/ui`) surfaces dispositions, dead-letters, and alerts; the **CLI/API**
> remain available for scripted dead-letter triage and alert management.

**Log management:** logs land under `<DataDir>\logs` via NSSM. Configure rotation, keep the level at
`INFO` or above (DEBUG can leak PHI — §6), treat `service.out/err.log` as **potential-PHI artifacts**
(ACL them; don't copy these raw files off-box — `[logging].forward_*` sends the collector a copy
instead), and include them in your retention policy. The forwarded copy passes the same best-effort
redaction filters as these files, so treat the collector's copy as potential PHI too.

**Graceful drain for maintenance:** `Stop-Service MessageFoundry` reaches the engine as Ctrl+C,
through NSSM. That, or Ctrl+C on a foreground `serve`, makes the ASGI lifespan call `engine.stop()`
for a clean drain. Always **drain → stop → back up → change → restart
→ verify**.

**Failure-drill runbook — rehearse these in the lab/staging before prod:**

| Symptom | First moves |
|---|---|
| **Stuck FIFO lane** (a head retrying toward the cap) | `queue_buildup` alert → inspect `/messages` for the head → fix-and-`replay`, or `dead_letter_now` to unblock the lane (the dead row stays replayable). |
| **Poison message** | It dead-letters under `CONTINUE` (or stops the lane under `STOP`) → triage via `/dead-letters` → fix the transform → replay. |
| **Full disk / `storage_threshold`** | Free space / tighten `[retention]` / VACUUM → confirm `/status` disk-free recovers. |
| **Crash / unexpected restart** | Startup auto-recovers in-flight rows → verify `/health`, the "wiring started" banner, and that backlog drains. A `[dr]` box that was activated comes back passive, binds no listener, delivers nothing and raises the critical `dr_restarted_passive` alert with an ERROR log line; it never re-activates itself, so once the operator has confirmed the primary is not serving, the operator re-runs `POST /dr/activate`, or runs a successful `POST /dr/release` to record that it stays passive (BACKLOG #5965). |
| **Planned maintenance** | Drain-and-stop (graceful), perform the change, restart, verify. |
| **An inbound reads failed after its stop failed** ("held out") | Its listener may still be live, so the engine does not bind a second one over it: a reload, a DR release and a reload that fails or is cancelled and rolls back all leave it down, recorded failed with a `connection_stopped` alert. A stop by a caller that wanted the inbound down, such as an operator stop or a DR park, that a cancel cut is logged at WARNING with no alert, and the inbound is marked, so an alert rule's restart is refused for it. A DR park's cut stop does not stay silent: once the release fails or the activation rolls back, the inbound still held out raises its `connection_stopped` alert once. A per-connection stop of that inbound retries the stop; a restart retries it and binds the inbound once the stop succeeds (BACKLOG #4684). |

---

## 13. Upgrade & rollback

**Safe upgrade runbook (pinned-wheel model):**
1. **Drain** inbound (quiesce senders or stop accepting new work) and confirm queues are draining.
2. **Stop** the service (graceful).
3. **Back up** the store **and** the encryption key (§10).
4. **Bump the pinned engine version:** update the pin in your config repo's `requirements.txt`
   (`messagefoundry==<new>`) and `pip install "messagefoundry==<new>"` into the deployment venv, the
   service's install root. *(A contributor who builds from a checkout builds a wheel at the target
   commit/tag and installs it there; the installer refuses an editable install, §4.4.)*
5. **Re-validate:** run `messagefoundry check` against your config (and `ruff`/`mypy`/`pytest` too if
   you develop the engine).
6. **Restart** and **verify** (`/health`, "wiring started" banner, `/status`).

**Rollback:**
- **Config rollback** is the cheapest lever: the audited `POST /config/reload` does a quiesce-and-swap
  to a known-good `--config` directory (confined to the allow-listed reload roots). Keep your last
  known-good config dir available.
- **Engine rollback:** re-pin the prior version (`pip install "messagefoundry==<prev>"`) → restart
  (same runbook above). *(Contributors building from a checkout: build a wheel at the prior
  commit/tag → install it into the install root → restart.)*
- **WARNING: Schema/store-level changes are not trivially reversible** against a populated store given the
  greenfield-only posture (no in-place migration). Plan code/config rollback as your primary path;
  use **dead-letter replay** to recover messages that a bad transform stranded before the rollback.

**Pre-1.0 cadence:** pin a released version (`messagefoundry==X.Y.Z`); the **latest release** is the
supported target. Reproduce a problem against the latest release first, and keep
upgrades **small and frequent** rather than large and rare.

---

## 14. High availability — rollout & VIP standup runbook

**Single-node is the default and is genuinely reliable** — the durable staged queue (§7), not
clustering, is what guarantees no message is lost on one node. Reach for HA only when you need
**failover** (an unattended node loss must not stop intake), **not** for throughput (for that, scale
intra-node — see the end of this section). When you do need it, MessageFoundry ships an **opt-in
active-passive cluster** (Track B) — the supported HA model. This section is the operational runbook;
the authoritative topology, lease semantics, and full settings catalog are in
**[CLUSTERING.md](CLUSTERING.md)**.

**The model in one paragraph.** Run N identical engine processes against **one shared server database**
(PostgreSQL or SQL Server) with `[cluster].enabled = true`. Exactly one node — the **leader/primary** —
runs the whole message graph (every listener *and* the router/transform/delivery workers); the rest are
**warm standbys** that only contend for leadership (heartbeat + cache convergence), binding no listeners
and running no workers until they win it. A **self-fencing leadership lease** in the shared DB elects the
one primary and guarantees a partitioned old primary stops before a standby takes over. There is no
separate broker and no node-to-node socket — coordination rides the shared `[store]` connection.

### 14.1 Stand up the cluster

1. **Pick a server-DB backend and make the DB tier itself HA.** `[store].backend = "postgres"` or
   `"sqlserver"` (SQLite is rejected for clustering). MEFOR coordinates the *processing* leader; it does
   **not** replicate your store — delegate store HA to the database (**PostgreSQL streaming replication /
   managed-Postgres HA**, or **SQL Server Always On**) and rehearse a DB failover separately.
2. **Provision every node identically.** Same installed engine version, the **same config dir**, and the
   **same `[store]` target** (server/database/schema) on each host. Set `[store].pool_size ≥ 2`
   (**≥ 3 recommended** — the leader drives the maintenance loop + reclaim sweep + workers concurrently).
3. **Enable the cluster** in the shared `messagefoundry.toml`:
   ```toml
   [cluster]
   enabled = true
   heartbeat_seconds            = 10.0   # keep the invariant: heartbeat < fence < ttl
   leader_fence_timeout_seconds = 20.0   # a leader that can't renew self-fences here (split-brain guard)
   leader_lease_ttl_seconds     = 30.0   # a standby may acquire only once the lease has expired
   ```
   The defaults trade a ~30 s crash-failover for margin; lower all three **proportionally** for faster
   failover at the cost of tolerance for a slow DB / GC pause. **On SQL Server there is a floor:** at
   the stock `[store].acquire_timeout`, config load refuses a fence/TTL pair whose detection margin
   (`leader_lease_ttl_seconds - leader_fence_timeout_seconds - one fence tick`) is 2 s or less, at
   least, and a
   tighter pair above that can step the derived renew clamp down (BACKLOG #5979). Widen the gap
   between the fence and the TTL rather than lowering them in strict proportion; the
   `lease_renew_timeout_seconds` row of [CONFIGURATION.md](CONFIGURATION.md) gives the arithmetic.
4. **Sync clocks (NTP).** Row leases use node wall-clock — keep nodes synced so a lease expiry isn't
   mistimed. (Leadership is evaluated on the *DB* clock, so it's skew-immune; the row leases are not.)
5. **Start the same `serve` command on every node** (run each as its own NSSM service — see
   [SERVICE.md](SERVICE.md)). Confirm membership: `GET /cluster/nodes` lists every node and names exactly
   one `leader_node_id`; each node's `GET /cluster/status` reports `role: "primary"` on one and
   `"standby"` on the rest.

### 14.2 Stand up the VIP / load balancer (required)

Like Rhapsody/Corepoint, senders must reach "the engine" through a **floating VIP / L4 load balancer**,
never a fixed node — because **only the primary binds the inbound listener ports**, the VIP is what makes
a failover transparent (modulo a reconnect). **MEFOR ships the bind behavior and the `/cluster/*`
endpoints, but does not ship a load balancer** — you stand one up (keepalived + IPVS, HAProxy in `tcp`
mode, an F5, a cloud **L4 / network** LB, …).

**Data plane (MLLP / raw-TCP / X12 inbound) — one VIP per listener port:**

- [ ] **Mode = L4 / TCP pass-through.** These are byte streams — do **not** front them with an HTTP/L7 LB.
- [ ] **Health check = a plain TCP connect to that exact listener port** on each backend node. Because
      only the primary binds the port, exactly one backend is ever healthy, so the VIP routes there
      automatically; on failover the old primary's port closes (goes unhealthy) and the new primary's
      opens (goes healthy) and the VIP follows. An application-level (MLLP-message) probe is unnecessary —
      a TCP connect is the correct, sufficient signal.
- [ ] **Tune the probe to your failover budget.** The VIP repoints in roughly
      `check_interval × unhealthy_threshold`; size it well under your acceptable outage and above your
      DB/GC jitter (a 2–5 s interval is typical).
- [ ] **If MLLP-over-TLS is on, keep TLS end-to-end** (TCP pass-through) so the engine's own cert is
      presented; don't terminate TLS at the VIP unless you re-encrypt to the backends.
- [ ] **Don't let the LB reap long-lived MLLP sockets** — set TCP idle timeouts generous enough for
      persistent connections.
- [ ] **Verify every partner reconnects-on-drop.** On failover, connections to the old primary drop and
      senders must redial the VIP. This is standard MLLP client behavior — confirm it per partner.

**Management plane (console / IDE → engine API) — optional VIP:**

- [ ] The API is a control/read plane over the shared DB and is **up on every node**, so an API VIP can
      health-check the unauthenticated **`GET /health`** (liveness); you can point the console at any node.
- [ ] To pin operators to the active leader, read **`GET /cluster/status`** → `role`
      (`primary`/`standby`) or **`GET /cluster/nodes`** → `leader_node_id` / `lease_owner` (the console
      already surfaces the live primary). Both endpoints need only `MONITORING_READ` (VIEWER and up; no PHI).

### 14.3 Rehearse & validate failover (before real traffic)

Failover is **not instantaneous** — quantify *your* window from these drills; don't assume zero-downtime.

- [ ] **Clean switchover** (planned): gracefully stop the primary's service. It **expires its lease**, so
      a standby promotes on its next heartbeat (**≈ one `heartbeat_seconds`**), or after its
      `acquire_delay_seconds` if every standby has one. Watch `leader_node_id`
      move on `/cluster/nodes`, watch the VIP repoint, and keep synthetic traffic flowing throughout.
- [ ] **Crash** (unplanned): hard-kill / power off the primary. Its lease **ages out**, so a standby
      promotes after **up to `leader_lease_ttl_seconds`** (~30 s default); a partitioned old primary
      **self-fences within `leader_fence_timeout_seconds`** so it can't double-process. Confirm the new
      primary's **owner-scoped on-promotion recovery** re-pends the dead primary's in-flight rows
      immediately (delivery resumes without waiting out the per-row lease TTL).
- [ ] **Zero-loss across the failover.** At-least-once means a row interrupted mid-delivery is
      **re-delivered** after its lease expires — so confirm your downstream connectors **dedupe / are
      idempotent**, then reconcile sent-vs-delivered across the drill.
- [ ] **Record the measured window** and, if needed, tune `heartbeat < fence < ttl` down proportionally
      and re-drill. On SQL Server, keep within the margin floor in section 14.1, step 3, or the nodes
      refuse the config at load.

### 14.4 HA go-live checklist

- [ ] Server-DB backend; **DB-tier HA configured and its own failover rehearsed**.
- [ ] Identical engine version + config dir + `[store]` target on every node; `pool_size ≥ 3`; **clocks
      NTP-synced**.
- [ ] `/cluster/nodes` shows all nodes and exactly one `leader_node_id`.
- [ ] **VIP per inbound port** with a **TCP-connect health check**; partner **reconnect-on-drop** verified.
- [ ] **Clean-switchover drill** passed (≈ one heartbeat, VIP follows, zero loss).
- [ ] **Crash drill** passed (failover within the TTL, no double-processing, in-flight rows recovered,
      zero loss).
- [ ] Measured failover window documented; lease timings tuned to your network.
- [ ] **Config changes applied as a coordinated (non-rolling) restart** — all nodes restart together so
      they never run divergent graphs across the change window.
- [ ] `/cluster/status` + `/cluster/nodes` monitored (alert on **no live leader** beyond a failover
      window) alongside the §12 surfaces.

**For throughput (not failover), scale intra-node:** one independent delivery worker per outbound
connection (a slow/failing lane never blocks siblings), and keep retry policies finite where head-of-line
blocking on a shared FIFO lane would otherwise stall throughput. Adding cluster nodes does **not** raise
throughput — only the leader processes.

---

## 15. Getting help & reporting bugs

- **Bugs, feature requests and questions:** not through GitHub Issues. `CONTRIBUTING.md`, section
  "Finding something to work on", names the routes.
- **Security vulnerabilities:** use the repository's **private security advisory** process per
  `.github/SECURITY.md` — do **not** open a public issue for a vulnerability.
- **Before you share a problem:** verify it against the latest engine release (the
  `messagefoundry` package), the only supported version before 1.0 (`docs/SUPPORT-POLICY.md`). Include the engine version, config shape, and relevant **non-PHI** log excerpts.
- **Never attach real PHI** to anything you share, including a log excerpt or a reproduction.
  Redact hostnames, IP addresses and partner names. Reproduce with a synthetic corpus from
  `messagefoundry-toolkit generate`.

---

## 16. Decommissioning a pilot

Ending a pilot is a **PHI-disposal** event. `uninstall-service.ps1` removes the service but
**deliberately leaves the store and logs on disk**. To tear down cleanly:

1. **Graceful drain + stop**, confirm no in-flight work remains.
2. **Uninstall the service** (`scripts\service\uninstall-service.ps1`). Read the inventory it
   prints: removing the registration leaves the data directory, permissions naming the run-as
   account, a user right and more, each with the command that clears it
   ([SERVICE.md](SERVICE.md#uninstall)).
3. **Securely dispose of all PHI-bearing artifacts:** the store (`.db` + `-wal` + `-shm`), any
   PostgreSQL database/backups, **File-connector spill directories**, the `logs` directory, every
   **backup copy**, and the **encryption key / DPAPI key file**.
4. **Revoke credentials** (service account, AD bind account, any API tokens).

Treat backups and the encryption key with the same disposal rigor as the live store — a forgotten
encrypted backup plus its escrowed key is still recoverable PHI.

---

## Appendix — where each topic is documented

| Topic | Reference |
|---|---|
| **Install + your config repo (consumer model)** | [INSTALL-GUIDE.md](INSTALL-GUIDE.md), [ADR 0017](adr/0017-consumer-deployment-model.md) |
| System requirements / sizing by volume | [SYSTEM-REQUIREMENTS.md](SYSTEM-REQUIREMENTS.md) |
| Install + Windows service | [SERVICE.md](SERVICE.md) |
| Network exposure / TLS | [DEPLOYMENT.md](DEPLOYMENT.md) |
| High availability / clustering | [CLUSTERING.md](CLUSTERING.md) |
| Throughput baseline / tuning | [TUNING-BASELINE.md](benchmarks/TUNING-BASELINE.md) |
| Service settings / environments | [CONFIGURATION.md](CONFIGURATION.md) |
| Connections / the graph / `connections.toml` | [CONNECTIONS.md](CONNECTIONS.md), [ADR 0007](adr/0007-gui-manageable-connections-toml.md) |
| Reliability / staged pipeline | [ADR 0001](adr/0001-staged-pipeline-architecture.md) |
| Security / auth / RBAC / audit | [SECURITY.md](SECURITY.md) |
| PHI handling / encryption | [PHI.md](PHI.md) |
| HL7 validation | [HL7-VALIDATION.md](HL7-VALIDATION.md) |
| Load testing | [LOAD-TESTING.md](LOAD-TESTING.md) |
| Write-amplification / sizing | [step-b-write-amplification.md](benchmarks/step-b-write-amplification.md) |
| Built-vs-roadmap (authoritative) | [ARCHITECTURE.md](ARCHITECTURE.md) |
