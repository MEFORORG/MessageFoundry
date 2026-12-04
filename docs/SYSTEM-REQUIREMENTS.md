# MessageFoundry — System Requirements

These are the minimum and recommended requirements for running the MessageFoundry (MEFOR)
engine, its message store, and the administration clients. The engine is a headless
Python/asyncio service; the operator console is a browser page served by the engine itself at `/ui`.

> **On the throughput figures.** MEFOR **does** publish a measured per-node throughput baseline:
> [`benchmarks/TUNING-BASELINE.md`](benchmarks/TUNING-BASELINE.md) is **canonical** for every measured
> figure, with [THROUGHPUT.md](THROUGHPUT.md) as the plain-language guide to reading it. What it
> publishes is a reproducible **method** plus numbers stamped "as measured on the reference config" —
> not a headline capacity number, because the durable-write path makes throughput hardware-dependent.
> The sizing tiers in [Sizing by message volume](#sizing-by-message-volume) are **derived from those
> published measurements**: every tier's peak rate traces to a named measured run, and its daily figure is
> that rate through a **stated duty cycle**, not `× 86,400`. They are still not guarantees — each one
> inherits its source run's hardware, **fan-out** and transform cost. Always establish your own baseline on
> production-like hardware before go-live (see [LOAD-TESTING.md](LOAD-TESTING.md), the synthetic load-test
> profiles in [`harness/load/`](../harness/load/), and [§ Capacity notes](#capacity-notes)).

---

## Hardware

| | Minimum (lab / low-volume pilot) | Recommended (single-node production) |
|---|---|---|
| **CPU** | 2 cores | 4+ cores (transform throughput is per-core; one worker set per connection) |
| **Memory** | 4 GB | 8–16 GB |
| **Disk** | 10 GB free, any disk | **SSD**, 50+ GB or sized to your retention window, on a low-latency local volume |
| **Store volume** | — | Put the message store on a fast local disk (not a network share). Budget for **store + WAL growth**: the staged pipeline writes ~3× per message on the embedded store (see [write-amplification benchmark](benchmarks/step-b-write-amplification.md)). |

> The engine and store may share a host for a low-volume pilot. For production, run a **server
> database** (PostgreSQL or SQL Server) on its own host, sized by your DBA, and keep the engine
> host dedicated. For volume beyond one CPU core, see [Sizing by message volume](#sizing-by-message-volume).

### Hardware memory encryption — required for an ASVS **Level 3** PHI deployment

**Requirement.** A deployment claiming ASVS **Level 3** for PHI **must** run the engine on a host that
provides **full memory encryption** — **AMD SEV-SNP** (EPYC 7003 "Milan" or later) or **Intel TDX**
(5th Gen Xeon Scalable or later) — *and* must actually launch the engine's VM as a **confidential
guest** on that platform. Capable silicon that is not running the guest in confidential mode does not
satisfy it. This is [ASVS 11.7.1](adr/0152-in-use-data-protection-for-phi-platform-memory-encryption-attestation-asvs-11-7-1.md)
(*full memory encryption … protects sensitive data while it is in use*), and it exists because PHI is
**plaintext in process memory** for as long as the engine is parsing, routing and transforming it —
HL7 is `str` end to end, and no application-level control can encrypt the interpreter's heap.

**This is a procurement decision, and we say so plainly.** MessageFoundry cannot provide the property;
only the host can. On a host that does not provide it:

- the engine **still runs** — nothing here is a functional requirement, and every other PHI control
  (at-rest encryption, retention, audit, RBAC, transport) is unaffected;
- ASVS 11.7.1 concerns a **host property**, not a software one — full memory encryption is provided by
  the CPU, firmware and hypervisor. **Assess and disclose it against your own deployment**, on your own
  evidence, rather than working around it. *(Corrected 2026-08-02: this previously told you to
  "disclose 11.7.1 as **Partial**". That was wrong twice over — it put a specific verdict in your
  assessment that you had not reached, and this project no longer holds that verdict either. What
  verdict your deployment warrants is yours to determine; nothing here should pre-fill it.)*
- an **exposed** PHI instance **warns at every start** until the decision is recorded —
  `[security].memory_encryption_operator_declared = true` is the operator's declaration that the host
  provides it. The engine **starts either way**: this is a host property, not a config error, and a
  Windows engine VM is listed as getting it only as an Azure or Azure Local confidential VM (table
  below, verified 2026-07-22), so refusing by default would stop a Windows engine on Windows Server
  Hyper-V over something its operator cannot change. An estate that has standardized on
  confidential-computing hosts can make the missing declaration fatal with
  `[security].require_memory_encryption_declaration = true` (default `false`).
  Unexposed instances ([ADR 0140](adr/0140-two-acknowledged-production-phi-no-loosen-carve-outs-single-factor-admin-at-exposure-keyless-phi-in-production.md)'s
  exposure rule, as amended 2026-10-06) are **silent — but not exempt**, and no instance is spared as
  synthetic ([ADR 0186](adr/0186-retire-the-synthetic-data-declaration-every-instance-carries-patient-data.md)). The warning is keyed on exposure to
  keep startup output off deployments nobody is watching, **not because the risk differs**: hardware
  memory encryption addresses a host / hypervisor / physical-attacker threat that does not care which
  interface is bound, and a loopback-bound engine ingesting real HL7 over an MLLP listener holds exactly
  the same plaintext PHI heap. 11.7.1 applies to it identically. That is why the property is stated for
  **every** instance on `GET /security/posture` (`memory_encryption_note`), which is the artifact an
  assessor reads. See [CONFIGURATION.md](CONFIGURATION.md) `[security]`, and the off-loopback deployment
  runbook — an internal security-posture document **not published in this repository** (request it from
  the vendor; the engine's own refusal messages cite the same path).

**What the engine does and does not tell you.** `GET /security/posture` carries a **report-only**
platform read-out (`memory_encryption_self_reported_capability` / `..._self_reported_active` /
`..._self_reported_mechanism` / `memory_encryption_readout_source`). On Linux it reads `/proc/cpuinfo`
flags for *capability* and `/dev/sev-guest` / `/dev/tdx_guest` presence for *activation*; on **Windows
every field is `null`** (see below). **No value of any of those fields satisfies 11.7.1** — they are
values the host OS emits about itself, and 11.7.1 exists precisely because that host may be the
adversary. Only a CPU-signed attestation report verified against the silicon vendor's root PKI would be
evidence, and **that is not built**. The response states this itself in `memory_encryption_note`, so the
limitation travels with any copy of the posture body. The engine measures and reports; your deployment
determines the verdict.

**Availability on today's on-premises platforms (verified 2026-07-22).** For a **Windows** engine host —
the only supported v1 platform — this requirement is presently **unmeetable on Windows Server Hyper-V**;
ESXi 9.0 does not list Windows as a supported SEV-SNP guest. The blocker is the hypervisor, not the CPU:

| Platform | Confidential guest for a **Windows** engine VM |
|---|---|
| **Hyper-V on-premises** (Windows Server 2019–2025) | ⛔ None. Windows Server 2025 ships no confidential VM; the vNext Insider "Trusted Launch" (Secure Boot + vTPM) is **not** memory encryption. |
| **VMware ESXi 9.0** | **CAUTION:** SEV-SNP is a *Limited Availability* release and its guest requirements are stated in Linux-kernel terms; Windows is not listed as a supported SEV-SNP guest. |
| **Azure / Azure Local confidential VMs** | ✅ SEV-SNP and TDX with Windows Server guests (a Microsoft paravisor supplies what a Windows guest needs). |
| **Linux guests on KVM / AWS / GCP / ESXi 9** | ✅ Where the host is SEV-SNP/TDX-capable and the guest is launched confidential. Linux is [not supported for v1](#linux-is-not-a-supported-v1-deployment-target). |

The Linux row does not apply to v1, so for a v1 deployment the only row this table marks as a route is
Azure / Azure Local. What verdict a Windows engine VM on the other rows warrants is yours to determine
(see the 2026-08-02 correction above). For an Azure Local route, plan hardware refresh accordingly —
SEV-SNP needs EPYC 7003+ and TDX needs 5th Gen Xeon Scalable+, which is newer than much of a typical
5–7-year hospital server refresh cycle.

## Operating systems

| Platform | Status |
|---|---|
| **Windows Server 2022 / 2025** | ✅ Primary supported & serviced platform (Windows-service deployment via NSSM) |
| Windows Server 2019 | ✅ Supported. Its inbox TLS tools cannot reach the API at its default floor ([below](#inbox-tls-tools-on-windows-server-2019-and-windows-10)) |
| Windows 10 / 11 | ✅ Supported (development, pilot, test-harness host). On Windows 10 the inbox TLS tools cannot reach the API at its default floor ([below](#inbox-tls-tools-on-windows-server-2019-and-windows-10)) |
| **Linux** (any distribution, on a host or in a container) | **Not supported for v1 deployment** ([below](#linux-is-not-a-supported-v1-deployment-target)); development and CI use only |
| macOS | **CAUTION:** Development / test-harness use only |

### Inbox TLS tools on Windows Server 2019 and Windows 10

The API listener requires TLS 1.3 by default (`[api].tls_min_version`,
[CONFIGURATION.md](CONFIGURATION.md)). Schannel on Windows Server 2019 and Windows 10 has no TLS 1.3
client, so the tools built on it cannot reach the API at that default: at least the inbox `curl.exe`,
which the installer's printed `/health` check uses, and Windows PowerShell's `Invoke-WebRequest` and
`Invoke-RestMethod`. Whether Windows PowerShell 5.1 reaches the API on Windows Server 2022 or 2025
depends on its .NET Framework TLS settings and has not been measured; PowerShell 7 or the check
below avoids the question. A third-party monitoring agent or probe on those systems that uses Schannel is
affected the same way; check that it speaks TLS 1.3 before you point it at the API.

A current browser, the tray, the test harness, the VS Code extension and the API client library are
not affected; they negotiate TLS 1.3. To check `/health` on those systems, use the engine's own
Python, as the runbooks show beside each `curl.exe` line:

```powershell
& "<install>\Scripts\python.exe" -I -c "import ssl, urllib.request as u; ctx = ssl.create_default_context(cafile=r'<DataDir>\api-generated-cert.pem'); print(u.build_opener(u.ProxyHandler({}), u.HTTPSHandler(context=ctx)).open('https://127.0.0.1:8765/health').read().decode())"
```

`cafile` names the certificate the engine minted on first start; with your own
`[api].tls_cert_file`, name your certificate or CA bundle instead. A client that must use Schannel
on those systems needs `tls_min_version = "1.2"`, which is a named loosening
([SECURITY-LOOSENING.md](SECURITY-LOOSENING.md)).

### Linux is not a supported v1 deployment target

Owner ruling, 2026-10-16: **Windows is the only supported v1 deployment platform** (versions in the
table above). Linux, on a host or in the container image, is not. A Linux deployment would need its
own thorough testing. That covers at least the POSIX branches in the security code, the container
hardening and a systemd unit. It is too much for v1. Linux support may return after v1; no date is
set.

The ruling changes the support statement, not the code:

- The engine keeps its POSIX code paths, and the [`docker/`](../docker/README.md) tree (image,
  compose file, Kubernetes manifests, smoke test) stays as a development and CI artifact.
- CI keeps its Linux legs. A green Linux leg is not evidence that a Linux deployment works.
- Some CI jobs run only on Linux hosted runners, at least the SQL Server store and the load tests,
  and on Windows that leaves a gap. CI exercises the PostgreSQL store on Linux (PostgreSQL 16,
  gating) and, since the ruling, as an advisory leg that does not block a merge, on hosted Windows
  Server 2022 and 2025 against the runner images' preinstalled PostgreSQL 14 and 17. SQL Server is
  exercised on Linux containers only; there is no running Windows SQL Server CI leg.
  `selfhosted-win2025-sql.yml` would be one, but has no runner known to be registered
  ([CI-SELFHOSTED-RUNNER.md](CI-SELFHOSTED-RUNNER.md)). How each leg reaches the merge gate is in
  [CI.md](CI.md#the-ci-gate-roll-up).

## Runtime

| Component | Requirement |
|---|---|
| **Python** | **3.14**, 64-bit (the only supported runtime; CI-validated on Windows Server 2022 + 2025 and on Linux, which is [not supported for v1](#linux-is-not-a-supported-v1-deployment-target)) |
| Service manager (Windows) | **NSSM** (auto-provisioned, SHA-256-pinned, by the installer; or pre-staged). Requires administrator / elevation to register the service. |
| C compiler | Not required for the default install with standard CPython 3.14 on x86-64 Windows, glibc Linux (x86-64 or arm64) or arm64 macOS. The locked runtime dependencies ship wheels there (read from `uv.lock`, 2026-09-30). At least two other interpreters build packages from source. arm64 Windows builds `cryptography` and `httptools`. x86-64 macOS builds `cryptography` and `argon2-cffi-bindings`. Building `cryptography` needs a C compiler, a Rust toolchain and OpenSSL headers. |
| **`httptools`** | **Required by `serve`.** The engine API parses HTTP requests with `httptools` (llhttp) and pins it to the version the request-framing tests measured (BACKLOG #1125). `serve` does not fall back to uvicorn's other parser, h11, because h11 frames some ambiguous requests differently. If `httptools` does not import, `serve` prints an error naming the module and the pinned HTTP parser, ending `refusing to start.`, and exits 2 before it creates any file. `supervise` refuses the same way, ending `refusing to start the fleet.`, before it starts any engine shard. The lock ships a ready-built wheel for x86-64 Windows, glibc and musl Linux (x86-64 or arm64) and macOS (arm64, and x86-64 through the universal2 wheel). arm64 Windows has none, so it builds `httptools` from source, and that needs a C compiler; so does any platform outside that list. |

## Host clock

**Every engine host must keep its clock synchronized to a time reference.** This is a deployment
requirement. The engine reads the host's wall clock and trusts it. It never sets the clock, and by
default it does not check it.

The requirement covers each host that runs an engine process.

### What reads the clock

At least these parts of the engine read the host's wall clock:

| What | Where | What a wrong clock would do |
|---|---|---|
| Session expiry | `messagefoundry/auth/service.py` | A session's expiry is stamped from `time.time()`, and each request checks it and the idle timeout against the same clock. A forward step would end sessions early. A backward step past a session's last use revokes it, because validation fails closed. A smaller backward step would stretch the idle and absolute windows by the step. |
| TOTP codes | `messagefoundry/auth/totp.py`, called from `messagefoundry/auth/service.py` | A code covers a 30-second step (`DEFAULT_PERIOD`). The engine passes `[auth].totp_skew_steps` as the tolerance, and its default is `0`: only the current step verifies. So any offset would refuse correct codes for part of each step, and an offset of 30 seconds would refuse all of them. [CONFIGURATION.md](CONFIGURATION.md) owns that key. |
| OIDC sign-in | `messagefoundry/auth/oidc/claims.py` | The engine checks a token's `exp`, `iat` and `nbf` against the host clock, with `[auth].oidc_clock_skew_seconds` of grace: 60 by default, 300 at most. Past that grace, federated sign-in would fail. At least the `auth_time` plus `max_age` check has no grace, so a smaller offset can refuse a sign-in too. |
| Log time stamps | `messagefoundry/logging_setup.py` | Each log line carries a UTC stamp made from the host clock. A wrong clock would put the engine's lines out of order against a collector's and against other hosts'. |
| Retention | `messagefoundry/pipeline/retention.py` | The retention pass works out its cutoffs from the wall clock. A clock that jumps forward would purge rows before their window has passed. |
| Certificate expiry warnings | `messagefoundry/pipeline/cert_expiry.py` | The monitor counts the days a certificate has left from the host clock, so its warning would come early or late. |
| Cluster row leases and node heartbeats | [CLUSTERING.md, *Operational assumptions*](CLUSTERING.md#operational-assumptions-honor-these) | That page owns the rule for a cluster: keep node clocks well within `[store].lease_ttl_seconds`. Skew between nodes would mistime a lease expiry. |

### This page sets no drift number

The engine has no single tolerance, so this page does not invent one. The numbers above are the
ones the code and its settings hold. For sign-in the tightest is TOTP: with the default of zero
steps of tolerance, every second of offset costs a second of each code's life. The start-up check
below is tighter still where it is turned on: it calls a difference over 2 seconds skewed, by
default.

### Check it on Windows

Run both commands on the engine host. If one answers `Access is denied. (0x80070005)`, run it
again from an elevated prompt.

```powershell
w32tm /query /source
w32tm /query /status
```

A healthy host answers like this:

- `/query /source` names a time server or a domain controller. On a virtual machine it may name
  the hypervisor's time provider instead, such as `VM IC Time Synchronization Provider`.
- `/query /status` shows `Leap Indicator: 0(no warning)`, a `Source` that matches the first command,
  and a recent `Last Successful Sync Time`.

Where the Windows Time service is the host's time agent, at least these answers mean the clock
is **not** disciplined:

- `The service has not been started. (0x80070426)`. The Windows Time service is stopped.
- A source of `Local CMOS Clock` or `Free-running System Clock`. The host follows only its own
  hardware clock.
- `Leap Indicator: 3` in the status output. The service has not synchronized.

### Check it on Linux

Linux is [not supported for v1](#linux-is-not-a-supported-v1-deployment-target); this check is for a Linux
host outside that support, such as a development box. On a systemd host, run `timedatectl`. A healthy host
shows `System clock synchronized: yes` and `NTP service: active`. Where chrony is the time service,
`chronyc tracking` shows the current offset, and a healthy host shows a `Leap status` of `Normal`.

### The engine can check at start, if you ask it to

`[logging].require_time_sync` with `[logging].ntp_peer` makes `serve` compare the host clock with
that peer before any listener starts. It warns when the difference passes
`time_sync_max_skew_seconds`, or when the peer does not answer. With `time_sync_fail_closed` it
refuses to start. It is off by default, because the engine cannot pick a time reference for you.
The keys are in [CONFIGURATION.md, `[logging]`](CONFIGURATION.md#logging).

That check runs once, at start. It does not replace a time service on the host. It sends an SNTP
query to the peer, so the host must be able to reach the peer on UDP port 123.

## Databases (message store)

| Database | Status | Driver / prerequisite |
|---|---|---|
| **SQLite (WAL)** | ✅ Default, bundled — single-node | None (`aiosqlite`, in-process) |
| **PostgreSQL 13+** | ✅ Production ([CI coverage](#linux-is-not-a-supported-v1-deployment-target)) | `messagefoundry[postgres]` extra (`asyncpg` — no OS dependency; ships compiled wheels) |
| **Microsoft SQL Server 2022 / 2025** | ✅ Production ([CI coverage](#linux-is-not-a-supported-v1-deployment-target)) | `messagefoundry[sqlserver]` extra (`aioodbc`) **plus the OS-level Microsoft ODBC Driver 18 for SQL Server** (18.5+ covers both majors). Read-Committed Snapshot Isolation (RCSI) recommended. SQL Server 2025 requires an AVX-capable CPU. |
| MySQL / Oracle | ⛔ Not supported (roadmap) | — |

> The embedded SQLite store needs no setup and suits pilots and single-node deployments. A
> **server database is greenfield-only** — there is no in-place migration from a populated SQLite
> store; drain and cut over. The DB tier owns its own backup, HA, and (SQL Server) TDE / purge
> maintenance. A server database is also the **concurrency / scale substrate** — see below.

## Administration clients

| Client | Requirement |
|---|---|
| **Web console** (the operator UI) | A browser that supports **Content-Security-Policy nonce sources** (CSP Level 2) with JavaScript enabled — **nothing to install on the operator's machine.** A browser that enforces CSP without it runs none of the console's scripts, and one with only partial support can fail without saying so (BROWSER-SUPPORT.md, note 4 under the version table). Most other browser security features it relies on either warn you in the page, fail closed, or degrade to a control that does not need the browser, and BROWSER-SUPPORT.md says what each absence does, including the cases with none of the three. **Nothing refuses a browser for its version**, but at least one refusal depends on which browser you use, read from the code and a compatibility dataset and not measured in a browser: Safari, which sends no `Sec-Fetch-User`, is refused a navigation into the console from a same-site page, which includes the return from an identity provider on the same site. Which features those are, what each absence costs, and the two configurations that suppress three of those warnings: [BROWSER-SUPPORT.md](BROWSER-SUPPORT.md). Minimum browser versions for Chrome, Edge, Firefox and Safari are **derived from those features**: [BROWSER-SUPPORT.md, Supported browser versions](BROWSER-SUPPORT.md#supported-browser-versions). Nothing enforces them. The engine serves the console same-origin under `/ui` from its own FastAPI app ([ADR 0065](adr/0065-web-ops-dashboard.md)), **on by default for loopback binds** since [ADR 0143](adr/0143-web-console-on-by-default-disableable-with-loopback-secure-context-browser-hardening.md) (`[security].serve_web_console`; set it to `false` for a JSON-API-only deployment). On an **exposed** instance — a non-loopback host, a declared TLS terminator, a set `[api].trusted_proxies`, or a set public origin — a default-on console **auto-degrades to JSON-only with a warning**; serving it off-box stays opt-in and needs `[security].serve_web_console = true` **plus** TLS **plus** `[security].web_console_public_address`. It ships as a separate wheel, `messagefoundry-webconsole`, at the engine's version, mounted in-process. This is the **sole operator console** — the PySide6 desktop console was retired ([ADR 0032](adr/0032-console-desktop-launch.md)). |
| **VS Code extension** | Visual Studio Code (current stable) — route wizard, validate-on-save, test bench, stage→promote. |
| Test harness — *optional, not needed to run the engine* | The standalone synthetic send/receive/load harness (`python -m harness`) is the **only** PySide6 (Qt) surface left: `pip install messagefoundry[harness]`, Windows / Linux / macOS, a separate process reaching the engine only over the HTTP API. It is a **testing tool** — an engine host that does not run it needs no Qt and no GUI at all. |

## Network & ports

| Purpose | Default | Notes |
|---|---|---|
| **Engine API** (HTTP + WebSocket) | `127.0.0.1:8765` | **Loopback by default**; under `serve`, **authentication is always required** on any bind, loopback included, and no setting or flag turns it off (vault BACKLOG #2719). An app built in code can opt out, and `serve` never does: see [SECURITY.md](SECURITY.md#enforcement-model). **The engine always serves TLS** ([ADR 0172](adr/0172-the-engine-always-serves-tls-minting-a-self-signed-certificate-on-first-run.md)), loopback included: it terminates TLS in uvicorn, so the API **and** the `/ws/stats` WebSocket serve `https`/`wss`. An operator certificate (`[api].tls_cert_file`, plus `tls_key_file` when the key is a separate PEM; WP-13a, [ADR 0002](adr/0002-phase2-transport-security-and-strong-auth.md)) wins; with none set, the engine mints a self-signed placeholder on first run, in the folder that holds `[store].path`. TLS **1.3 by default** (`tls_min_version`: `1.3`, or `1.2` for an older client) and optional `tls_ciphers`. **Opt-in mTLS** via `tls_client_ca_file` needs an operator certificate: a client certificate is then required and verified. A **TLS-terminating reverse proxy** remains supported (`tls_terminated_upstream` + `trusted_proxies`), and it is the one topology where the engine serves plaintext: with no `tls_cert_file`, it speaks plaintext to the proxy, on the rule [SECURITY.md, Plaintext proxy hop](SECURITY.md#plaintext-proxy-hop) states. When `serve` refuses an off-loopback bind for want of an operator certificate is [SECURITY.md, Enforcement model](SECURITY.md#enforcement-model); a bind that has one is subject to the [API revocation gate](SECURITY.md#api-revocation-gate). [DEPLOYMENT.md](DEPLOYMENT.md) §Before you expose off-loopback works through them. The browser console refuses an unprotected off-loopback bind outright. |
| **Inbound MLLP / TCP listeners** | operator-defined (samples use e.g. `2575`, `2600`) | Open to sending systems via firewall. **MLLP-over-TLS is built and opt-in per connection** (WP-13b, `tls = true`, TLS 1.2+ — see [CONNECTIONS.md](CONNECTIONS.md)): an inbound presents `tls_cert_file`/`tls_key_file` as its server identity and opts into **mTLS** with `tls_ca_file`; an outbound **verifies the partner's certificate by default** (`tls_verify`, `tls_check_hostname`, both `true`). Plaintext is still the **default**, so a non-loopback MLLP listener **must** set `tls = true` — it is refused at wiring time otherwise (`check_mllp_tls_exposure`), before the engine starts. A cleartext MLLP **egress** off loopback is likewise **refused at construction** (`messagefoundry check` / dry-run / reload as a whole; at `serve` start that outbound alone fails and the rest of the graph starts) on any instance where `[security].enforcement = enforce` — the default, and **regardless of data class**: [ADR 0153](adr/0153-collapse-the-posture-gradient-no-data-label-may-allow-a-cleartext-hop.md) removed the data label from that authority, so a *synthetic* box is refused too. The only **per-connection** way across for a hop that is not secure is `cleartext_accepted = true` + `cleartext_reason` (crossed, but warned + audited at every construction); `[security].enforcement = warn` downgrades the refusal to a warning **globally**, which is the operator off-switch. A hop secured by means the engine cannot see, such as a TLS-terminating proxy, takes `tls_hop_attested = true` + `tls_hop_attested_reason` instead, on the listener or the egress connection: it is allowed, and reported as a security loosening. |
| **Outbound** | as configured | Reachability to downstream partners and, for server DBs, to the database host. |
| Installer egress | HTTPS | Outbound access for the service installer to fetch the pinned NSSM binary (or pre-stage it). |

---

## Sizing by message volume

> **Derived from measurement — still not a committed number.** Each tier's peak rate below is a rate we
> have actually measured, named and sourced under *Reading the tiers*, and **no tier projects above a
> measured rate**. They are still not guarantees: every one carries its source run's hardware, **fan-out**
> and transform cost, and throughput depends heavily on **transform cost per message** (the dominant
> factor), message size, fan-out, and strict-validation use. **Measure your own feeds** with the load
> harness before committing (see [Capacity notes](#capacity-notes)).
>
> The measured figures — and the exact conditions they were measured under — live in
> [`benchmarks/TUNING-BASELINE.md`](benchmarks/TUNING-BASELINE.md) (canonical) and
> [THROUGHPUT.md](THROUGHPUT.md); the anchors are restated with their arithmetic under *Reading the tiers*
> below. A tier row is a **sizing starting point**, never a demonstrated capability claim.

### How throughput is bounded (read this first)

A single engine process runs **all** message work — decode → peek → route → transform → re-encode —
on **one CPU core** (one asyncio event loop; the GIL prevents pure-Python parallelism across threads).
So per-process throughput is governed, in order, by:

1. **Transform cost per message** — usually the binding constraint. A comparable vendor benchmark
   the project reviewed showed real transformation cutting pass-through throughput by ~60%
   (≈1000 msg/s → ≈400 msg/s). That review is a maintainer record and is not published in this
   repository, so treat the figure as indicative rather than reproducible from here;
   [THROUGHPUT.md](THROUGHPUT.md) §5 states the same effect without a number. A light/pass-through
   feed sits near the top of a tier; a heavy transform sits near the bottom.
2. **Durable-write cost** — every stage handoff (ingress → routed → outbound → delivered) is a
   committed transaction. In-process **SQLite is fastest per write**; a **server DB is slower per
   single write** (network + MVCC) but is the concurrency substrate (next point).

**To exceed one core today**, scale **intra-node** on a server DB: many connections / lanes / delivery
workers draining **one shared server database** (PostgreSQL or SQL Server) concurrently via
`SELECT ... FOR UPDATE SKIP LOCKED` + row leases. Throughput scales with workers until the **database's
commit capacity** is the wall. (SQLite is single-writer and does **not** scale this way — it is the
single-process / single-node store.) Engine HA is **single-leader active-passive** — the graph runs on
the leader only. A **multi-process, sharded-by-inbound** scale-out (multiple engines, each owning a
disjoint set of inbounds) **is built** — `messagefoundry supervise`
([ADR 0037](adr/0037-multi-process-sharding-l3.md)); with more than one shard it **requires a server
DB** so all shards share **one unified store** ([ADR 0063](adr/0063-no-split-store-unified-store-for-sharding.md)),
and the N-concurrently-active reliability runtime is built by
[ADR 0073](adr/0073-ownership-scoped-recovery-single-consumer-lanes.md): startup/DR crash recovery is
**ownership-scoped** (a restarting shard re-pends only its own lanes' in-flight rows, never a live
sibling's) and each outbound lane has a **single delivery consumer** (deterministic rendezvous
ownership, so per-lane FIFO holds across shards). Sharding and `[cluster]` active-passive are
mutually exclusive (refused at startup); a shard-set change requires a coordinated fleet restart
(reload refuses it). **Certification status:** the mechanism is built and tested in parts, but
N-active on one store is not yet certified as a supported production topology — that flips only after
the clean 4-engine no-loss bench (sustained, zero loss, per-lane FIFO). Until then, treat
multi-engine deployments as **active-passive** (one active writer per store) for production sizing.
More than one engine shard over SQL Server is refused at start (BACKLOG #5984), and the local
certification bench, `harness/load/shardcert.py`, opens only a SQL Server store. So, with that bench
as it is, the engine-shard no-loss and kill-and-recover certification has no live run while that
refusal stands.

> **Connection-count guidance.** On a server-DB store, the pre-ADR-0066 `per_lane` topology ran a
> claim loop per connection per stage against the shared queue; at very high connection counts the
> *store's* claim path saturated on lock contention **independent of message volume** (measured:
> ~1,500 connections pinned an 8-vCPU store box at idle). The **default `pooled` claim mode**
> ([ADR 0066](adr/0066-pooled-stage-claimers.md), the default since #744) **collapses that claim
> storm** — a handful of shared per-stage claimers (`StageDispatcher`) replace the ~1,500 loops — so at
> high connection counts, keep the default `pooled`. If you pin `[pipeline].claim_mode = "per_lane"`,
> size deployments to **no more than a few hundred connections per store** and enable
> `[pipeline].per_lane_wake` so idle connections cost the store ~nothing. Two caveats of running at the
> scale pooled unlocks — **exactly-once degrades under load** (no inbound de-duplication, so receivers
> must be idempotent) and the flip evidence is **single-node** (failover duplicate/ordering paths
> unmeasured; the T17 infra-fault limitation is tracked by ADR 0070) — are documented in the
> "Pipeline claim mode" section of [CONNECTIONS.md](CONNECTIONS.md).

### Tiers

| Tier | Peak sustained ingress | Indicative daily volume | Deployment shape | Store | Suggested hardware (engine host) |
|---|---|---|---|---|---|
| **Pilot / light** | up to ~30 msg/s | up to ~1.0 M/day | 1 process, single node | SQLite | 2 cores / 4 GB |
| **Standard single-node** | ~30–70 msg/s | ~1.0–2.2 M/day | 1 process, single node | SQLite, or PostgreSQL / SQL Server | 4 cores / 8 GB |
| **High single-node** | ~70–100 msg/s | ~2.2–3.2 M/day | 1 process, tuned (lean transforms; low fan-out; the default `pooled` claim mode; finite-retry on hot lanes), many connections / lanes draining concurrently via `SKIP LOCKED` | Server DB on its **own** host (PostgreSQL / SQL Server) | 4–8 cores / 16 GB + a DB host sized to the commit load |
| **Multi-process (engine shards)** | ~165 msg/s measured at 4 engine shards **on per-shard SQLite — a topology that is not supported above one shard** (see the Store cell). The **supported** shape, engine shards on one shared PostgreSQL store, has never been measured; a 4-shard soak at fan-out 8 on one shared SQL Server store sustained **~10 msg/s ingress**, a topology now refused at start. The portable result is the **~0.85 per-shard efficiency**, not the absolute rate: ≈ *N* × your measured single-shard rate × 0.85 | ~5.3 M/day **for the unsupported per-shard-SQLite run only** — not a figure any deployable shape has demonstrated | *N* `messagefoundry supervise` engine-shard processes, partitioned by inbound connection — **not yet certified as a production topology** (see above) | **PostgreSQL** — required above one shard, so all engine shards share **one unified store** whose transform state converges; SQLite and SQL Server are refused above one engine shard ([CONFIGURATION.md](CONFIGURATION.md), BACKLOG #5984) | 8+ cores / 32 GB + a dedicated DB host sized to the commit load |

> **Platform of the source runs.** The Pilot and Standard rows come from the reference config in
> [TUNING-BASELINE.md](benchmarks/TUNING-BASELINE.md), measured on a GitHub-hosted `ubuntu-latest` runner.
> Linux is [not supported for v1](#linux-is-not-a-supported-v1-deployment-target). That file's Windows
> Server 2025 engine-shard run also measured one process on SQLite at ~50 msg/s, inside the Standard band.
> The High single-node and engine-shard rows had a Windows engine host. The High row's run says so in
> its [`environment.txt`](benchmarks/results/2026-07-03-adr0066-pooled-atscale/environment.txt). The
> ~165 msg/s run ran on that Windows Server 2025 box. The shared SQL Server soak ran on the AWS rig that
> [THROUGHPUT-STATUS-2026-07-10.md](benchmarks/THROUGHPUT-STATUS-2026-07-10.md) §8, *Rig sizing*,
> records as all Windows.

**Reading the tiers — and checking the arithmetic**

Every peak figure in the table is a **measured** rate with a named source run — the only extrapolation is
the per-shard multiplier on the last row. Where a tier's *hardware* row was never itself measured, its
bullet says so rather than interpolating. Here is the derivation, so you can check it.

- **Units.** *Peak sustained ingress* is **messages received per second**, at the **low fan-out (~1–2
  destinations per received message)** of every anchor run below. A high-fan-out hub commits and delivers
  several copies per received message and sustains a **much lower** ingress rate — see the last bullet.
- **Daily = peak × 86,400 ÷ 2.7**, i.e. `peak × ~32,000` — **not** `peak × 86,400`. Healthcare feeds are
  bursty: in the production ADT feeds profiled in [THROUGHPUT.md](THROUGHPUT.md) §6 the **busiest hour runs
  ~2.7× the all-day average**, and you must size to the peak hour, so a peak-rate figure carries only
  `86,400 / 2.7` seconds' worth of messages a day. That is the duty cycle assumed in the *indicative daily
  volume* column, and it is the same arithmetic THROUGHPUT.md §6 works through (60 msg/s → ~1.9 M/day, not
  ~5.2 M). Substitute your own peak-hour ÷ daily-average ratio once you have measured one.
- **Pilot / light — ~30 msg/s** is the **lowest** sustainable rate measured across the three backends on
  the published reference config: **~30 msg/s on SQL Server**, conformance-clean, fan-out 2, on a 4-vCPU
  runner with the database co-located ([TUNING-BASELINE.md](benchmarks/TUNING-BASELINE.md) §Results). **No
  2-core point has ever been measured**, so this tier deliberately takes the floor of the measured band
  rather than interpolating a figure for its own hardware row. `30 × 32,000 ≈ 0.96 M/day`.
- **Standard single-node — ~30–70 msg/s** is that same reference config's full measured band: **~30
  (SQL Server) · ~50 (PostgreSQL) · ≥ 70 (SQLite, still not saturated at the top rate step)**. It brackets
  the **~60 msg/s end-to-end** ceiling measured for one strictly-ordered interface against an
  *instant-acknowledging* partner, versus **~450 msg/s at intake** (ACK-on-receipt) — i.e. **~16 ms** of
  engine overhead per message ([THROUGHPUT.md](THROUGHPUT.md) §8). `30–70 × 32,000 ≈ 0.96–2.24 M/day`. The
  ~1000 msg/s pass-through figure quoted above is a **vendor's** self-benchmark, not a MEFOR measurement.
- **High single-node — ~70–100 msg/s** is the highest rate ever measured from **one engine process**:
  **~97 msg/s max sustainable** (zero-loss, bounded backlog) and **~107 msg/s** as a burst that still
  drained — one process, **1,500 inbound connections**, the default `pooled` claim mode, SQL Server 2022 on
  its own box, fan-out 1 ([`benchmarks/adr0066-pooled-claimer-744.md`](benchmarks/adr0066-pooled-claimer-744.md)
  §2). Engine CPU sat at ~2 cores throughout and a 3× larger store pool did not move the ceiling, so this
  is the **ceiling of a single engine process** — the tier above it is not "more concurrency", it is **more
  processes**. `70–100 × 32,000 ≈ 2.24–3.2 M/day`.
- **Multi-process (engine shards) — ~165 msg/s at 4 shards.** Measured 1 → 2 → 4 engine shards at **~50 →
  88.7 → 165.5 msg/s** aggregate, i.e. ~linear scaling at an efficiency **η ≈ 0.85** per added shard
  ([TUNING-BASELINE.md](benchmarks/TUNING-BASELINE.md) §Multi-process sharding scale-out).
  `165.5 × 32,000 ≈ 5.3 M/day`. **Two limits travel with this row.** That run used **per-shard SQLite on a
  consumer 8-core test box**, so the portable result is the **speedup shape**, not the absolute rate:
  multiply η by *your* measured single-shard rate. And a production multi-shard deployment must share
  **one unified server-DB store** ([ADR 0063](adr/0063-no-split-store-unified-store-for-sharding.md)) — a
  shape that run never exercised, and one measured **worse** (next bullet).
- **Where the tiers stop, and why.** Fan-out and the shared store — not the tier label — set the real
  number. On **one shared SQL Server store at a fan-out of 8**, the definitive 900-second soak of a 4-shard
  fleet sustained **10 msg/s of ingress** (80 deliveries/s, 90 total message events/s), and a fixed light
  load scaled cleanly only to **4 engine shards** — N = 8 and N = 16 collapsed
  ([`benchmarks/THROUGHPUT-STATUS-2026-07-10.md`](benchmarks/THROUGHPUT-STATUS-2026-07-10.md) §3). Nor do
  per-interface ceilings **add**: a measured 16-lane run delivered **87/s in aggregate — 5.44/s per lane** —
  where summing the per-lane ceilings would have predicted ~960/s, an **~11× over-report**
  ([THROUGHPUT.md](THROUGHPUT.md) §7). Always take `min(measured concurrent aggregate, Σ per-interface)`,
  and measure a high-fan-out hub rather than sizing it off the low-fan-out rows above.
  **~165 msg/s of ingress is the highest end-to-end rate measured anywhere in this project**; no figure in
  this document may be quoted as more.
- **Do not size on a future per-core lever.** Group-commit and the wider "reduce committed transactions per
  event" lever are **closed, not pending** — group-commit was withdrawn
  ([ADR 0055](adr/0055-group-commit-durable-write.md)) and the pre-registered measurement returned ABANDON
  at an elasticity of −0.115
  ([ADR 0107](adr/0107-phase-4-is-closed-transaction-reduction-is-a-measured-dead-end.md)).

> **Single-stream server-DB caveat.** Because each staged handoff is a committed round-trip, a single
> delivery worker against a server DB drains far slower than in-process SQLite (the published baseline
> measures **~30 msg/s sustainable on SQL Server** vs **≥ 70 on SQLite** for one stream —
> [TUNING-BASELINE.md](benchmarks/TUNING-BASELINE.md) §Results). High volume on a server DB comes from
> **concurrency** — many connections / lanes / processes draining in parallel — not single-stream speed.
> Size the DB host for that concurrent commit load.

### Capacity notes

- Validate with the load harness ([LOAD-TESTING.md](LOAD-TESTING.md)): run the `smoke` →
  `fanout-baseline` → `soak` ramp, exercise the `cheap` / `edit` / `slow` transform modes to find your
  per-core transform ceiling, and compare SQLite vs a server DB on identical traffic. Treat the
  **zero-loss reconciliation** as the headline gate — throughput is meaningless if messages were lost.
- The embedded store has ~3× write amplification and a single-writer ceiling; move to PostgreSQL or
  SQL Server when that becomes the bottleneck.
- Scale **intra-node** on a server DB (one delivery worker per outbound; many connections / lanes
  draining concurrently via `SKIP LOCKED`; keep retry policies finite where head-of-line blocking on a
  shared FIFO lane would otherwise stall a lane). A multi-process **engine-shard** scale-out beyond one
  engine **is built** (`messagefoundry supervise` — [ADR 0037](adr/0037-multi-process-sharding-l3.md),
  [ADR 0063](adr/0063-no-split-store-unified-store-for-sharding.md),
  [ADR 0073](adr/0073-ownership-scoped-recovery-single-consumer-lanes.md)); it needs a server DB so all
  shards share one unified store, and it is **not yet certified as a production topology** — see
  [Sizing by message volume](#sizing-by-message-volume). Engine **HA** is **active-passive failover**
  (opt-in leader/standby cluster on shared PostgreSQL — see [CLUSTERING.md](CLUSTERING.md)); delegate
  **DB-tier** HA to the database + a load-balancer VIP.
