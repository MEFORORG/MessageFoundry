# MessageFoundry — Antivirus Exclusions & Firewall Permissions (Windows Operations Guide)

This guide is for the **Windows server administrator, endpoint-security/EDR administrator, and firewall administrator** standing up MessageFoundry as a Windows service (NSSM). It tells you exactly which **paths and processes** to exclude from antivirus scanning and which **inbound/outbound firewall openings** the engine needs — and, just as importantly, which it does **not**.

## Guiding principle: narrowest exclusions only

MessageFoundry carries **PHI**. Every antivirus exclusion and every firewall opening **widens the PHI attack surface**, so the rule throughout this document is:

- **Exclude the narrowest specific path or process that works — never a whole drive, a whole `C:\ProgramData`, or a whole process tree.**
- **Open the narrowest specific port/program/remote-address that works** — scope outbound rules to the engine program and to the specific partner addresses you actually talk to.
- Ports for HL7/DICOM/X12 listeners are **per-connection** (set by the admin in config), **not** fixed product defaults. Enumerate the real ports from *your* configuration; do not copy sample numbers blindly.

If an exclusion or rule is not justified below for *your* deployment, do not add it.

---

## Key facts at a glance

| Fact | Value |
|---|---|
| Windows service name | `MessageFoundry` (installed via **NSSM** wrapper) |
| Registered service program (`Application`) | `<repo>\.venv\Scripts\python.exe`, started with `-I -X disable-remote-debug -m messagefoundry serve ...` ([SERVICE.md](SERVICE.md#the-service-launch)) |
| **Actual long-running process** (socket owner) | that venv **`python.exe`** |
| Service wrapper process | `nssm.exe` (at `C:\Program Files\MessageFoundry\nssm\nssm.exe` by default, the installer's `-NssmDir`) |
| `DataDir` default | `C:\ProgramData\MessageFoundry` |
| Message store DB | `C:\ProgramData\MessageFoundry\messagefoundry.db` |
| DB sidecars (WAL mode) | `messagefoundry.db-wal`, `messagefoundry.db-shm` (hyphenated suffix on the **full** filename) |
| Rollback journal | **Does not exist** — the store runs `PRAGMA journal_mode=WAL` unconditionally (no setting disables it), so no `-journal` sidecar appears in any supported deployment |
| Logs | `C:\ProgramData\MessageFoundry\logs\service.out.log`, `...\service.err.log` (rotated at ~10 MiB) |
| API bind (default) | `127.0.0.1:8765` (loopback) |

> The service runs the venv **`python.exe`** directly. The `messagefoundry.exe` launcher beside it is not part of the service: it is what you run by hand for the one-off commands (`provision-admin`, `gen-key`). Program-scoped firewall rules below name `python.exe`.

---

## Antivirus / EDR exclusions

Two kinds of exclusion are needed: **path** (so the scanner does not open/lock/quarantine live data files) and **process** (so the scanner does not throttle or false-positive the interpreter).

### Why AV exclusions matter for a healthcare engine

- **WAL corruption / latency (see the dedicated section below).** Real-time scanning of the live SQLite store and its `-wal`/`-shm` files can hold file locks and corrupt the at-least-once delivery queue.
- **Quarantined PHI is unrecoverable.** If the scanner quarantines the store DB, a sidecar, the DPAPI store key, or a connector key/cert, the engine **fails closed** — it will not start and PHI at rest becomes unreadable. There is no "re-download" for your message store.

### Path exclusions

Exclude these specific paths (substitute your real `DataDir`, repo path, and configured key/cert locations). **Scope to the file or the smallest containing folder — not the whole `ProgramData`.**

| Path (default) | What it is | Why exclude | Risk if not excluded |
|---|---|---|---|
| `C:\ProgramData\MessageFoundry\messagefoundry.db` | SQLite message store | Live, constantly-written queue/inbox/outbox | Lock contention, **WAL corruption**, quarantine → engine fail-closed |
| `C:\ProgramData\MessageFoundry\messagefoundry.db-wal` | WAL sidecar | Write-ahead log, written on every commit | Corruption of in-flight messages; lost/duplicated delivery |
| `C:\ProgramData\MessageFoundry\messagefoundry.db-shm` | Shared-memory index | WAL coordination file | WAL breakage; failed opens |
| `C:\ProgramData\MessageFoundry` (DataDir folder) | Data dir | Holds the DB trio, the generated TLS pair, etc. | Misc. data-at-rest quarantine |
| `C:\ProgramData\MessageFoundry\logs\` | Service logs | High-frequency append + rotation | Rotation failures, scan thrash |
| **`[store].encryption_key_file`** (operator-configured path — **may sit outside DataDir**) | DPAPI-wrapped store encryption key (for `key_provider=dpapi`/`auto`) | Decrypted into memory at startup to unlock the store | **Quarantine/lock → `DpapiError` (fail-closed) → store key cannot be provisioned → engine won't start and PHI at rest is unreadable.** Exclude its *actual* path. |
| Connector **key/cert files** referenced by path (operator-configured, **may be anywhere on disk**) | JWS signing key (`signing.py` `private_key`), SMART Backend Services key (`smart_private_key` PEM file path), SOAP mTLS `client_cert_file` / `client_key_file` | Read on demand for outbound signing / SMART token / mTLS | Quarantine → broken outbound **signing / SMART auth / mutual-TLS delivery** to those partners. *(Inline-PEM-via `env()` deployments have no file to exclude.)* |
| File-connector **inbound (source) directory** + its `.processed` and `.error` subdirs | Watched intake dir (default poll **1.0 s**) and move-aside targets | Constant directory polling + file moves | Scan thrash, file-move races, quarantined intake |
| File-connector **outbound (destination) directory** + `*.part` + `*.probe` | Write-temp (`*.part`, `tempfile.mkstemp` suffix), then rename; reachability probe (`*.probe`) | Temp files churned on every delivery | Failed renames → stuck/duplicated delivery |
| `<repo>\.venv\` | Engine Python virtual environment | Interpreter + dependencies, constantly memory-mapped | Import-time scan latency; DLL/`.pyd` false positives |
| `<repo>\samples\config` or your real **config dir** | Connection/Router/Handler modules | Loaded at startup; not data, but scanned on read | Startup latency; spurious quarantine of `.py` |
| `C:\Program Files\MessageFoundry\nssm\nssm.exe` | Service wrapper, in the installer's `-NssmDir` | Long-running supervisor binary | False-positive quarantine kills the service |

> **REMOTEFILE is different.** The directory exclusions above are for the **local File connector only**. If you use the **REMOTEFILE** connector (SFTP/FTP/FTPS), its files live on the **remote** server, not in a local watched directory — there is no local intake dir to exclude. REMOTEFILE instead needs an **outbound firewall rule** (see the firewall section). Do not invent a local-dir exclusion for it.

> **Sharded (L3) deployments.** Each shard runs `<stem>_<shard>.db` plus its own `-wal`/`-shm`. Cover them with the globs `*.db`, `*.db-wal`, `*.db-shm` (equivalently `*.db*`) under the shard data directory.

> **Developer / IDE boxes (out of scope here, noted for completeness).** A workstation running the IDE/test bench additionally has a local **`.mefor/`** dev store directory (with its own DB sidecars) worth excluding. The production NSSM service does **not** write `.mefor/` — it uses the explicit `--db` under `DataDir` — so a server deployment omits it.

### Process exclusions

| Process | Why exclude |
|---|---|
| venv **`python.exe`** (`<repo>\.venv\Scripts\python.exe`) | The real long-running engine process: listeners, connect sockets, store I/O. Interpreters are a frequent heuristic false-positive, and on-access scanning of its memory-mapped modules adds latency to a real-time message path. |
| `messagefoundry.exe` (`<repo>\.venv\Scripts\messagefoundry.exe`) | The command-line launcher. The service does not run it; an operator does, for `provision-admin`, `gen-key` and the other one-off commands. Exclude so those are not blocked or quarantined. |
| `nssm.exe` (`C:\Program Files\MessageFoundry\nssm\nssm.exe`) | The service wrapper. A quarantine here stops the whole service. |

> There is **no** `.venv\Scripts\nssm.exe`. The service always runs the copy in the installer's `-NssmDir`. The installer fills that folder from `-NssmPath`, from an on-`PATH` `nssm`, or by downloading NSSM, and checks each against a pinned SHA-256 first.

### WAL corruption / latency — why the DB trio is the most important exclusion

The store is a **transactional staged queue on SQLite in WAL mode**, providing at-least-once delivery, retries, replay, and dead-lettering **without** a separate broker. Three files are involved on every commit:

- `messagefoundry.db` — the main database,
- `messagefoundry.db-wal` — the write-ahead log appended on each commit,
- `messagefoundry.db-shm` — the shared-memory index coordinating WAL readers/writers.

Real-time antivirus that **opens, locks, or quarantines** any of these mid-write can:

1. **Hold a file lock** the engine needs to commit, stalling intake (the inbound ACK is sent only after the raw message is durably committed — a held lock delays the ACK and backs up the sender).
2. **Corrupt the WAL/SHM pair**, which can lose or duplicate in-flight messages and break the at-least-once invariant.
3. **Quarantine a sidecar**, leaving the DB unopenable → the service fails to start → **PHI at rest becomes inaccessible**.

This is why the DB and **both** sidecars are excluded explicitly, with the exact hyphenated suffixes `-wal` / `-shm` (not `.wal` / `.shm`, not `.db.wal`).

### Sample Microsoft Defender commands

```powershell
# --- Path exclusions (substitute your real DataDir / repo / key paths) ---
Add-MpPreference -ExclusionPath 'C:\ProgramData\MessageFoundry\messagefoundry.db'
Add-MpPreference -ExclusionPath 'C:\ProgramData\MessageFoundry\messagefoundry.db-wal'
Add-MpPreference -ExclusionPath 'C:\ProgramData\MessageFoundry\messagefoundry.db-shm'
Add-MpPreference -ExclusionPath 'C:\ProgramData\MessageFoundry\logs'
Add-MpPreference -ExclusionPath 'C:\Path\To\MessageFoundry\.venv'
Add-MpPreference -ExclusionPath 'C:\Program Files\MessageFoundry\nssm\nssm.exe'
# DPAPI store key + connector key/cert files — exclude their ACTUAL configured paths:
Add-MpPreference -ExclusionPath 'C:\Path\To\store-key.bin'        # [store].encryption_key_file
Add-MpPreference -ExclusionPath 'C:\Path\To\signing-key.pem'      # JWS / SMART / SOAP mTLS keys & certs
# File-connector dirs (only if you use the local File connector):
Add-MpPreference -ExclusionPath 'C:\Feeds\inbound'
Add-MpPreference -ExclusionPath 'C:\Feeds\outbound'

# --- Process exclusions ---
Add-MpPreference -ExclusionProcess 'C:\Path\To\MessageFoundry\.venv\Scripts\python.exe'
Add-MpPreference -ExclusionProcess 'C:\Path\To\MessageFoundry\.venv\Scripts\messagefoundry.exe'
Add-MpPreference -ExclusionProcess 'C:\Program Files\MessageFoundry\nssm\nssm.exe'
```

**Third-party EDR (CrowdStrike, SentinelOne, Defender for Endpoint, Sophos, etc.):** create the equivalent **file/folder exclusions** and **process/executable exclusions** for the same paths and processes through your management console, and ensure any key/cert files are excluded from **cloud sample submission / upload**, not just on-access scanning.

---

## Windows Firewall

### Inbound (the engine *listens*)

Listener ports are **per-connection** — the admin assigns them in config; there is **no product-wide default MLLP/X12 port**. Open only the ports your configured inbound connections actually bind.

| Inbound flow | Port | Notes |
|---|---|---|
| **MLLP inbound** (HL7 v2) | **Per-connection (admin opens the port they assigned)** | No hard-coded default. The shipped samples use *several distinct* ports — e.g. `IB_ACME_ADT` → **2600**, `IB_Test_ADT` → **2575**, `IB_IMMUNIZATION_VXU` → **2620**. (`2575` is also the **verify smoke-test** `--mllp-port` default, not a connection default.) **Enumerate the real ports from your config.** |
| **DICOM C-STORE SCP** (inbound DIMSE) | **Per-connection (admin opens the port they assigned)** — sample/conventional default **104** | No hard-coded default; **104** is the conventional DICOM port (not `11112`). Open the port your `DICOM()` inbound is configured to bind. Behind the `[dicom]` extra. |
| **X12 raw-TCP inbound** (ISA/IEA-framed) | **Per-connection (admin opens the port they assigned)** | No hard-coded default. Open the port your `X12()` inbound binds. |
| **API / WebSocket** | `127.0.0.1:8765` (default) | **Loopback — needs no firewall rule.** Console/IDE reach it over `127.0.0.1`. Only add an inbound rule if you deliberately bind the API to a routable NIC for a **remote console** (the one documented exception), and then give it an operator certificate ([SECURITY.md, Enforcement model](SECURITY.md#enforcement-model) says what else it needs). |

> **Loopback needs no rule.** Windows Firewall does not filter `127.0.0.1` traffic, so the default API bind requires no inbound rule at all. Keep it on loopback unless you have an explicit remote-console requirement.

### Outbound (the engine *connects out*)

Outbound destinations are gated **at the application layer** by the `[egress]` allowlists, at least the ones the *App-layer gate* column below names. [CONFIGURATION.md](CONFIGURATION.md#egress) says what each list gates. **Every outbound firewall rule you open for a flow with an `[egress]` gate in that column should be mirrored by the matching allowlist entry** (and vice-versa, apart from the exceptions the rows below note), so the two layers agree on which partners are reachable.

| Outbound flow | Port | App-layer gate | Notes |
|---|---|---|---|
| **MLLP outbound** (HL7 sender) | Per-connection (partner host:port) | `[egress].allowed_mllp` | Open to each configured downstream MLLP receiver. |
| **Raw-TCP outbound** | Per-connection (partner host:port) | `[egress].allowed_tcp` | Generic TCP destinations. |
| **X12 raw-TCP outbound** | Per-connection (partner host:port) | `[egress].allowed_tcp` | ISA/IEA-framed sender. |
| **DICOM SCU / C-ECHO** (outbound DIMSE) | Per-connection (partner host:port; conventionally 104) | `[egress].allowed_tcp` | `[dicom]` extra. |
| **DICOMweb (STOW-RS) / REST / SOAP / FHIR / SMART** | HTTPS **443** (host:port from each URL) | `[egress].allowed_http` | HTTPS to each service base URL. **FHIR** is a distinct REST-sibling destination; **SMART** Backend Services adds a token endpoint (often a *different* host) — open both. |
| **REMOTEFILE** (SFTP / FTP / FTPS) | **SFTP TCP 22** (default), **FTP TCP 21** (default), **FTPS = explicit TLS over the FTP control port (21 by default; `PROT P` encrypts the data channel)** | `[egress].allowed_remote` | Behind the `[sftp]` extra (paramiko, for SFTP). **Also an inbound *polling source* — but it has no listener; it dials *out* to poll**, so it needs only **outbound** openings to each configured remote file server. |
| **DATABASE connector** (partner DB poll/write) | TCP **1433** (partner SQL Server, `aioodbc`, `[sqlserver]` extra) | `[egress].allowed_db` | **Distinct from the message-store backend.** `DatabaseSource` polls a partner table (leader-gated, no listener — it dials out); `DatabaseDestination` writes to it. Open a *separate* rule from any store-backend rule below. |
| **Email** (SMTP relay, `Email()` outbound) | Per-connection (relay host:port; 587 by default) | `[egress].allowed_smtp` | Open to the relay only. `[egress].allowed_recipient_domains` must also list the recipient and sender domains: an empty list refuses every `Email()` destination. It needs no firewall rule of its own. The alert notifier's SMTP dial is separate: `[alerts].smtp_allowed_hosts` gates it, not `allowed_smtp`. |
| **Direct** (S/MIME over SMTP, `Direct()` outbound) | Per-connection (HISP relay host:port; 587 by default) | `[egress].allowed_direct` | Separate from `allowed_smtp`: an entry on one list does not permit the other connector. |
| **Forward proxy** for HTTP-family connections *(only if they go through one)* | Port from the proxy address | `[egress].allowed_proxy` | Open to the proxy host. A destination sent through the proxy stays on `[egress].allowed_http` but needs no firewall rule of its own; one that goes direct does. `allowed_proxy` gates a proxy that `proxy_url` names. It does not gate `proxy_url = "default"`, or a proxy the engine takes from `HTTP_PROXY`, `HTTPS_PROXY` or the operating system's settings, so those have no entry to mirror. |
| **Syslog / SIEM forwarder** | `[logging].forward_port` (**514** by default; 6514 by convention for TLS) | `[egress].allowed_syslog` | Under `[security].enforcement = enforce`, the default, `serve` refuses to start without a collector on another host over verified TLS, so plan for `forward_protocol = "tls"`. Use `-Protocol TCP` for `tcp` and `tls`, and `-Protocol UDP` for `udp`. |
| **AD / LDAP outbound** *(only if you use AD auth)* | **636** for `ldaps://`. A plain `ldap://` bind on **389** is refused at every posture (vault BACKLOG #3533) | — | Port comes from the `ad_server` URL (e.g. `ldaps://dc1.example.com:636`); it is **not** hard-coded. **Kerberos (88) is *not* an engine outbound** — the engine validates a SPNEGO ticket the *client* already obtained from the KDC (server-side validation), so do **not** open outbound 88 from the engine box. |
| **Message-store backend** *(only if you use a remote store)* — SQL Server **1433** / PostgreSQL **5432** | 1433 / 5432 | — | Open only if the **store** itself is a remote SQL Server / Postgres rather than the default local SQLite. |
| **NSSM download** — `nssm.cc`, then `web.archive.org` if `nssm.cc` fails (HTTPS 443) | 443 | — | **🔧 INSTALL-TIME ONLY.** One-time download of the wrapper; close after install. The installer checks either copy against its SHA-256 pin. |
| **PyPI** — `pypi.org` / `files.pythonhosted.org` (HTTPS 443) | 443 | — | **🔧 INSTALL-TIME ONLY.** Package install; not needed at steady state. |

> Rows marked **🔧 INSTALL-TIME ONLY** are needed once to install the service and its dependencies. They are **not** part of steady-state operation — remove or disable them after install.

### Sample `New-NetFirewallRule` commands

Scope every rule to the **engine program** (`python.exe`, the real socket owner) and to **specific remote addresses** — never "any".

```powershell
# --- Inbound: one MLLP listener (use YOUR assigned port; 2600 = IB_ACME_ADT sample) ---
New-NetFirewallRule `
  -DisplayName 'MessageFoundry MLLP inbound (IB_ACME_ADT)' `
  -Direction Inbound -Action Allow -Protocol TCP -LocalPort 2600 `
  -Program 'C:\Path\To\MessageFoundry\.venv\Scripts\python.exe' `
  -RemoteAddress 10.0.0.0/24      # restrict to the partner subnet(s) that send to you

# --- Outbound: one MLLP partner (mirror with [egress].allowed_mllp) ---
New-NetFirewallRule `
  -DisplayName 'MessageFoundry MLLP outbound (OB_ACME_ADT)' `
  -Direction Outbound -Action Allow -Protocol TCP -RemotePort 6000 `
  -Program 'C:\Path\To\MessageFoundry\.venv\Scripts\python.exe' `
  -RemoteAddress 10.0.50.10       # the specific downstream receiver host
```

> **`-Program` targets `python.exe`, not the `messagefoundry.exe` launcher**, because the venv `python.exe` is the program the service runs.
>
> **Firewall profile:** the samples omit `-Profile` so they apply to all profiles. If you scope by profile, **match the server's actual network profile** — `Domain` on a domain-joined host, but `Private`/`Public` on a workgroup/standalone test box (where there is no domain profile and a `-Profile Domain` rule would never be active).

---

## Loopback & least-exposure

- The **API, console, and IDE** communicate over `127.0.0.1:8765` by default. Loopback traffic is not firewalled and is never exposed to the network — keep it that way.
- The **only** sanctioned exception is a **remote console**, which requires deliberately binding the API to a routable NIC and fronting it with **TLS**. Do not open the API port otherwise.
- Prefer per-partner, program-scoped, address-scoped rules over broad ones. Each open port is PHI attack surface.

---

## Install-time vs runtime

Separate the **one-time install** from **steady-state operation**:

- **Install-time only (close afterward):** outbound HTTPS 443 to **`nssm.cc`** (NSSM download, with **`web.archive.org`** as its fallback) and to **PyPI** (`pypi.org` / `files.pythonhosted.org`) for package install. These are the only install-time openings, for two purposes, and are marked 🔧 in the outbound table.
- **Steady state:** the per-connection inbound listeners, the per-partner outbound connections, the syslog collector, and at least the flows the outbound table marks *only if*. [EXPOSURE-SURFACE.md](EXPOSURE-SURFACE.md#each-outbound-hop-has-its-own-setting-for-the-target) lists more outbound hops, and not all of them have a row here. No PyPI, `nssm.cc` or `web.archive.org` access is required once installed.

---

## Verification checklist

After applying exclusions and firewall rules:

- [ ] **Service starts and stays running** — `Get-Service MessageFoundry` shows `Running`; `service.err.log` is clean of DPAPI/store/open errors.
- [ ] **API health on loopback** — `curl.exe --cacert <DataDir>\api-generated-cert.pem https://127.0.0.1:8765/health` succeeds **without** any inbound firewall rule (proves loopback needs none). On Windows Server 2019 or Windows 10 the inbox `curl.exe` cannot reach the API at its default TLS 1.3 floor ([SYSTEM-REQUIREMENTS.md](SYSTEM-REQUIREMENTS.md#inbox-tls-tools-on-windows-server-2019-and-windows-10)); run the check with the engine's own Python there: `& "<install>\Scripts\python.exe" -I -c "import ssl, urllib.request as u; ctx = ssl.create_default_context(cafile=r'<DataDir>\api-generated-cert.pem'); print(u.build_opener(u.ProxyHandler({}), u.HTTPSHandler(context=ctx)).open('https://127.0.0.1:8765/health').read().decode())"`.
- [ ] **MLLP round-trip** — send a synthetic test message to a configured inbound port and confirm an `AA` ACK and a `PROCESSED` disposition.
- [ ] **DB sidecars intact** — `messagefoundry.db`, `messagefoundry.db-wal`, and `messagefoundry.db-shm` all present and untouched; no `-journal` file (expected — WAL mode).
- [ ] **Clean quarantine log** — AV/EDR quarantine history shows **no** MessageFoundry DB, sidecar, key/cert, or interpreter detections.
- [ ] **Outbound reaches partners** — a test delivery to each configured downstream succeeds, and each is covered by the firewall rule **and** the `[egress]` allowlist entry its row in the outbound table calls for.

---

## Keep it tight

Exclude the **specific files and processes** above — never a drive or a process tree. Open the **specific ports, programs, and remote addresses** above — never "any/any". Every exclusion and every open port is PHI attack surface, so the smallest set that makes the engine work is the correct set. Re-audit after every config change that adds a connection or a partner.
