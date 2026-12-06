# MessageFoundry User Guide

MessageFoundry is an open-source, Python integration engine for healthcare — a modern alternative to Mirth Connect and Corepoint. It **receives, routes, transforms, and validates** messages between systems (HL7 v2.x by default, payload-agnostic for other formats), with routing and handling expressed as **ordinary Python you own and version-control**. This guide is **task-oriented** ("how do I…"): it walks you from a clean machine to a running engine, then through authoring Connections/Routers/Handlers and operating and monitoring the system. It links to the reference docs rather than restating them.

## Contents

- [What MessageFoundry is, and how to use this guide](#what-messagefoundry-is-and-how-to-use-this-guide)
- [Installing and running the engine](#installing-and-running-the-engine)
- [Quickstart: send your first message](#quickstart-send-your-first-message)
- [Authoring Connections](#authoring-connections)
- [Authoring Routers and Handlers](#authoring-routers-and-handlers)
- [Operating with the console and the VS Code extension](#operating-with-the-console-and-the-vs-code-extension)
- [Monitoring dispositions and troubleshooting](#monitoring-dispositions-and-troubleshooting)
- [Where to go next](#where-to-go-next)

---

## What MessageFoundry is, and how to use this guide

MessageFoundry receives, routes, transforms, and validates messages between systems: **HL7 v2.x by default**, and payload-agnostic for other formats (JSON, XML/SOAP, X12 EDI, database records). Unlike a legacy engine's embedded scripting language or a locked-in low/no-code GUI, the routing and handling logic is **ordinary Python you own and version-control** — and connection setup in particular can be pure data (a TOML file, edited by hand or in a VS Code GUI). The engine runs headless as an asyncio service; you operate it from a browser **web console** (served same-origin at `/ui`) and a VS Code extension, both talking to it over a localhost HTTP/WebSocket API.

### The mental model in one read

The configuration is a **graph wired by name** — there is **no "channel" object** that bundles a source, filters, transforms, and destinations the way a legacy engine does. Instead you wire four building blocks, using the project's exact vocabulary:

- **Connection** — an endpoint that **receives** (`inbound()`) or **sends** (`outbound()`) messages: MLLP, TCP, File, REST, SOAP, Database, SFTP/FTP. Every message in or out is counted and logged.
- **Router** (`@router`) — a pure Python function bound to **one** inbound Connection. It sees every received message and returns the **name(s)** of the Handler(s) to forward to (or none, to filter).
- **Handler** (`@handler`) — a pure Python function that takes a message, **filters → transforms**, then returns `Send(...)`s naming one or more outbound Connections.
- **Message store** — durable persistence + the staged queue. SQLite (WAL) by default; PostgreSQL or SQL Server for production.

The edges between these are just names resolved at config load: an inbound names its Router, a Router returns Handler names, a Handler `Send`s to a named outbound. To understand a feed, follow the names; to change it, change a name. (See [samples/config/IB_ACME_ADT.py](../samples/config/IB_ACME_ADT.py) and [samples/config/adt.py](../samples/config/adt.py) for a complete, runnable example of this wiring.)

Under the hood, a received message flows through a **staged pipeline** of three persisted stages — **ingress** (the raw message, committed *before* the ACK) → **routed** (one row per Handler the Router selected) → **outbound** (one row per destination) — each drained by its own asyncio worker. Because nothing is ever silently dropped, every message carries a **disposition** that the store records as it flows: `RECEIVED` → `ROUTED`/`UNROUTED` → `PROCESSED`/`FILTERED`/`NOT_DEPLOYED`/`ERROR`. This is the count-and-log promise; operators read the disposition (and alerts), not the ACK, to confirm a message reached its destination. The full reliability model (at-least-once delivery, why routers/handlers must be pure) is in [ADR 0001](adr/0001-staged-pipeline-architecture.md).

### Who this guide is for

This guide serves two audiences: **operators** who install, run, and monitor the engine, and **config authors** (integration developers and analysts) who wire Connections, Routers, and Handlers. It links out to the reference docs rather than restating them. If you want a lighter, narrative onboarding first, read [EARLY-ADOPTER-GUIDE.md](EARLY-ADOPTER-GUIDE.md) (install-to-production rollout) or [MENTAL-MODEL.md](MENTAL-MODEL.md) (the concepts above, in depth).

**Where the depth lives — the reference map:**

| When you want… | Read |
|---|---|
| The full architecture, modularity standard, and dependency rules | [ARCHITECTURE.md](ARCHITECTURE.md) (diagrams: [architecture-diagram.md](architecture-diagram.md)) |
| Connection types, settings, and the graph (incl. `connections.toml`) | [CONNECTIONS.md](CONNECTIONS.md), [ADR 0007](adr/0007-gui-manageable-connections-toml.md) |
| Translation tables (code sets) — the grid editor + `codeset` CLI | [CODESETS.md](CODESETS.md), [ADR 0033](adr/0033-gui-manageable-code-sets.md) |
| Service settings, environments, and `env()` values | [CONFIGURATION.md](CONFIGURATION.md) |
| Running as a Windows service (NSSM) | [SERVICE.md](SERVICE.md) |
| Auth, RBAC, audit, and TLS | [SECURITY.md](SECURITY.md), [DEPLOYMENT.md](DEPLOYMENT.md) |
| PHI handling and encryption-at-rest | [PHI.md](PHI.md) |
| The staged pipeline / reliability; payload-agnostic ingress; the read-only `db_lookup`; X12 | [ADR 0001](adr/0001-staged-pipeline-architecture.md), [ADR 0004](adr/0004-payload-agnostic-ingress.md), [ADR 0010](adr/0010-handler-callable-db-lookup.md), [ADR 0012](adr/0012-x12-edi-codec.md) |
| What's built vs. planned | [FEATURE-MAP.md](FEATURE-MAP.md), [README.md](../README.md) |

A note on PHI before you run anything: this engine carries PHI, and a few commands (notably `dryrun` and `generate`) print **full message bodies** to stdout. Use **synthetic HL7 only** in examples, and never redirect that output to a committed file, ticket, or CI log. To build *realistic* test data from real traffic, use the built de-identification framework via the standalone tee relay's `python -m tee anonymize-captures` ([ADR 0030](adr/0030-anonymization-test-harness-tee.md)) rather than hand-writing synthetic messages. That command reads real captures, so whoever runs it handles PHI. Its output is de-identified, not guaranteed free of PHI. [PHI.md §9](PHI.md#9-de-identification) says what its fail-closed check refuses and what it lets through. See [PHI.md](PHI.md) for the hard rules.

### How the rest of this guide is laid out

The remaining sections are a **path**, in the order you'll actually work through them:

1. **Install** the engine and scaffold your config repo.
2. Send your **first message** end to end (e.g. [samples/messages/adt_a01.hl7](../samples/messages/adt_a01.hl7) via [samples/send_mllp.py](../samples/send_mllp.py)) against the bundled sample config.
3. **Author Connections** (in Python or `connections.toml`).
4. **Author Routers and Handlers** to route and transform.
5. **Operate** via the browser web console (`/ui`, [messagefoundry-webconsole](../packaging/messagefoundry-webconsole/)) and the VS Code extension ([ide/](../ide/)).
6. **Monitor and troubleshoot** with dispositions, alerts, dead-letter triage, and replay.

Work through them in order the first time; afterward, jump to the task you need.

---

## Installing and running the engine

This section takes you from a clean machine to a running engine and an attached console. It covers the **developer / checkout** path (running the bundled `samples/config`) and points at the **pinned-wheel** consumer path where they differ.

> Two install styles exist. To **try MessageFoundry against the sample config** (this guide's running example), install from a checkout (`pip install -e .`). To **deploy your own interfaces**, install the pinned wheel and scaffold a config repo with `messagefoundry-toolkit init` — the full consumer model is [INSTALL-GUIDE.md](INSTALL-GUIDE.md).

### 1. Check prerequisites

- **Python 3.14+** (64-bit). Everything else (the SQLite store, NSSM for the service) is auto-provisioned or bundled.
- **git** if you are cloning the checkout or standing up a config repo.
- **Administrator/elevation** only for the Windows service step (6).

Full hardware, OS, database, and port details: [SYSTEM-REQUIREMENTS.md](SYSTEM-REQUIREMENTS.md).

### 2. Install the engine

Create a virtual environment and install. For the **checkout / contributor** path (gives you `samples/config`, `samples/messages/`, and `samples/send_mllp.py`):

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1                 # Linux/macOS: . .venv/bin/activate
pip install -e .                             # core runtime + SQLite store
```

For a **deployment**, pin the published wheel instead (and verify its provenance — see [INSTALL-GUIDE.md](INSTALL-GUIDE.md)):

```powershell
pip install "messagefoundry==0.5.3"
```

Add only the extras a host actually needs (each is opt-in and lazy-imported):

```powershell
pip install -e packaging/messagefoundry-webconsole   # the browser web console (/ui) — the operator UI (step 5)
pip install -e ".[harness]"      # the standalone PySide6 test harness GUI
pip install -e ".[postgres]"     # PostgreSQL store backend
pip install -e ".[sqlserver]"    # SQL Server store backend — also needs the OS-level Microsoft ODBC Driver 18
pip install -e ".[sftp]"         # SFTP transport for the REMOTEFILE connector
pip install -e ".[fhir]"         # FHIR codec (R5/R4B/STU3) + FHIR() outbound (ADR 0022)
pip install -e ".[dicom]"        # DICOM C-STORE SCP + codec — headers/SR only, no pixels (ADR 0025)
pip install -e ".[webauthn]"     # browser WebAuthn passkeys for the /ui console (ADR 0068)
pip install -e ".[otel]"         # OpenTelemetry/OTLP export seam (the /metrics endpoint itself needs no extra)
```

(For a deployment wheel, the same extras apply: `pip install "messagefoundry[harness]==0.5.3"`, and the web console installs as its own wheel, at the engine's version: `pip install "messagefoundry-webconsole==0.5.3"`, the console built for engine 0.5.3.) SQLite is the zero-dependency default — you need no extra to run the sample config.

### 3. Run the engine headless (dev)

From the repo root, against the bundled sample config:

```powershell
python -P -X disable-remote-debug -m messagefoundry serve --config samples/config --db ./messagefoundry.db --env dev
```

- `--config` points at the directory of Connection/Router/Handler modules (here `samples/config/`, which includes [IB_ACME_ADT.py](../samples/config/IB_ACME_ADT.py) and its transform [adt.py](../samples/config/adt.py)).
- `--db` is the SQLite message store path (created on first run).
- **`--env` is required** — `serve` refuses to start without it. The active environment is a free-form **name** (`dev`/`staging`/`prod`, or a custom name) that does two things: it selects the value file `environments/<env>.toml` that `env("…")` lookups resolve against, and it sets the instance's **production tier** (`[security].production_instance`). Built-in names carry a default tier; a custom name must declare it. There is no data class to declare beside it — every instance carries patient data ([ADR 0186](adr/0186-retire-the-synthetic-data-declaration-every-instance-carries-patient-data.md)). See [CONFIGURATION.md](CONFIGURATION.md).

When the engine runs from somewhere other than the repo root (e.g. under the service), anchor the value files with `--project-root <repo-root>` so `env()` values don't silently resolve empty — see [INSTALL-GUIDE.md](INSTALL-GUIDE.md).

**Network / auth posture.** The API binds **`127.0.0.1:8765`**, serves HTTPS, and **always requires sign-in**: no setting turns it off. With no `[api].tls_cert_file` configured, the engine mints a self-signed certificate on first run ([ADR 0172](adr/0172-the-engine-always-serves-tls-minting-a-self-signed-certificate-on-first-run.md)). That certificate serves loopback, but it does not satisfy the startup gate for a non-loopback bind. On the shipped posture, exposing the API takes your own certificate (`[api].tls_cert_file`) or a declared proxy in front of a loopback engine, plus the further gates [DEPLOYMENT.md](DEPLOYMENT.md) lists. Details: [SECURITY.md](SECURITY.md).

**Store encryption.** Every instance carries patient data, so `serve` **refuses to start** with no store encryption key configured — on `dev` as much as on `prod`. Mint one with `messagefoundry gen-key` (set it as `MEFOR_STORE_ENCRYPTION_KEY`), or on Windows DPAPI-protect it to a file with `messagefoundry protect-key --generate --out <file>` and point `[store].encryption_key_file` at it. To run keyless anyway, set `[security].allow_unencrypted_phi = true` — and under the shipped `[security].enforcement = enforce`, `allow_unencrypted_phi_under_strict_enforcement = true` as well. The dial alone does not clear this refusal. Both acks are audited at every start. The full key story is in [PHI.md](PHI.md).

Confirm it's up:

```powershell
curl.exe --cacert .\api-generated-cert.pem https://127.0.0.1:8765/health
```

On Windows Server 2019 or Windows 10, `curl.exe` cannot speak TLS 1.3, the API's default floor (`[api].tls_min_version`), so that line fails the handshake there. [SERVICE.md, Verify it's running](SERVICE.md#verify-its-running) gives a probe that works; from a checkout, run it with `.venv\Scripts\python.exe` in place of the installed interpreter, and `.\api-generated-cert.pem` in place of the `<DataDir>` path.

### 4. Scaffold your own config repo

When you're ready to author real interfaces, scaffold a standalone, `check`-green config repo instead of editing the samples:

```powershell
pip install "messagefoundry-toolkit==<version>"   # the authoring commands, at the engine's version
messagefoundry-toolkit init ./my-config-repo
cd my-config-repo
```

It writes a runnable starter feed under `config/`, `environments/dev.toml` + `prod.toml`, a synthetic fixture under `messages/sets/`, a `messagefoundry.toml`, a `requirements.txt` pinning the engine, a `requirements-dev.txt` pinning the toolkit for authoring machines, and a CI `check.yml`. Validate and run it:

```powershell
pip install -r requirements.txt
messagefoundry check --config config --messages messages/sets
python -P -X disable-remote-debug -m messagefoundry serve --config config --env dev
```

Put it under version control with **Set Up Version Control & Checks** in the IDE (or a plain `git init`). During setup you choose **where the repo is stored** — *on this machine only* (fine for a single-box, non-HA engine or local dev) or on a *shared remote* (recommended for HA, a team, or off-machine backup); change it any time with **Config Repo Storage Location**. Choosing local vs. remote storage, and why secrets/PHI never land in the repo, are covered in [VERSION-CONTROL.md](VERSION-CONTROL.md) (with the full deployment model in [INSTALL-GUIDE.md](INSTALL-GUIDE.md)).

### 5. Open the admin console (in a browser)

The console is the **browser web console** served same-origin by the engine at `/ui` (install the `messagefoundry-webconsole` wheel alongside the engine; it is on by default for a loopback bind, so there is no switch to set). With the engine running, browse to:

```
https://127.0.0.1:8765/ui
```

The engine always serves HTTPS. With no `[api].tls_cert_file`, it mints a self-signed certificate on first run, beside the store database as `api-generated-cert.pem`, so the browser warns until you import that file into the trust store or configure your own certificate. The engine renews that certificate by itself at startup once less than a third of its lifetime is left (about 122 of its 365 days), and audits the renewal. The renewed certificate is a new one, so import it again, and replace any copy you pass to `--cacert`.

The web console prompts for sign-in, which is always required. Source: [packaging/messagefoundry-webconsole/](../packaging/messagefoundry-webconsole/). (The former PySide6 desktop console was retired — BACKLOG #103; PySide6 now backs only the standalone test harness.)

### 6. Run as a Windows service (NSSM)

For production on Windows, run the engine as a background service via **NSSM** — it starts on boot, restarts on crash, captures stdout/stderr to rotating logs, and stops with Ctrl+C so connections drain cleanly. From an **elevated** PowerShell:

```powershell
.\scripts\service\install-service.ps1 -Environment prod -Config D:\hl7\config -ServiceConfig D:\hl7\messagefoundry.toml
```

`-Environment` is **required** (it becomes `serve --env`, just like step 3), and so is `-Config`, the config directory the service loads. The service also needs a settings file: pass `-ServiceConfig`, or put `messagefoundry.toml` in the folder above `-Config`. With neither, the installer refuses. An empty file will do when the service sets everything through its environment. The script is idempotent (re-run to reconfigure), and defaults to service name `MessageFoundry`, the engine installed under `C:\Program Files\MessageFoundry\engine`, store + logs under `C:\ProgramData\MessageFoundry`, bind `127.0.0.1:8765`. [SERVICE.md](SERVICE.md#install-the-engine-where-only-administrators-can-write) says how to build that install. The installer refuses an engine install anyone but administrators can write, so the service cannot run from this guide's checkout (`pip install -e .`). Build the install from the engine wheel instead.

The service runs the `nssm.exe` the installer keeps in `C:\Program Files\MessageFoundry\nssm` (the `-NssmDir` flag). Only administrators can write to that folder. The installer checks each copy against a pinned SHA-256 before it uses it (`Resolve-Nssm` in `install-service.ps1`). That covers a copy already in the folder, one from `-NssmPath`, one on `PATH`, and a download. [SERVICE.md](SERVICE.md#prerequisites) item 2 says what happens to a copy that fails. The installer never adds the folder to `PATH`, so a bare `nssm` typed in a shell does not run the checked copy.

Override paths/port/account with flags, e.g.:

```powershell
.\scripts\service\install-service.ps1 -Environment prod -Port 9000 `
    -Config D:\hl7\config -ServiceConfig D:\hl7\messagefoundry.toml -DataDir D:\MessageFoundry `
    -ServiceAccount "NT SERVICE\MessageFoundry"     # least-privilege; auto-grants the needed ACLs
```

Manage and remove it from an elevated prompt. Windows' own service commands need no `nssm`:

```powershell
Start-Service MessageFoundry
Get-Service   MessageFoundry
Stop-Service  MessageFoundry                       # NSSM answers with Ctrl+C, so connections drain
.\scripts\service\uninstall-service.ps1            # elevated; prints what it leaves behind
```

For a setting only NSSM has, run the checked copy by its full path, as in
[SERVICE.md](SERVICE.md#start--stop--status): `& "$env:ProgramFiles\MessageFoundry\nssm\nssm.exe" set ...`.
If you installed with another `-NssmDir`, use that folder.

Removing the service does not undo everything the install did. The uninstaller prints an inventory
of what is still on the host — the data directory, permissions naming the run-as account, a user
right, and more — with the command that clears each one. [SERVICE.md](SERVICE.md#uninstall) has the
full list and the two switches that take back the reversible ones.

The complete procedure — least-privilege accounts, locking down the config/log directories, DPAPI key protection, update-vs-reinstall, and troubleshooting — is in [SERVICE.md](SERVICE.md).

### A note on PHI-emitting commands

`messagefoundry dryrun` and `messagefoundry-toolkit generate` print **full message bodies** to stdout/stderr (`dryrun` only with `--show-phi`; redacted otherwise). Run them against **synthetic HL7 only** — never real PHI — and never redirect their output into a committed file, ticket, or CI log. See [PHI.md](PHI.md).

### Command options that depend on each other

Some `messagefoundry` and `messagefoundry-toolkit` commands refuse a set of options that do not fit together. The rule is about the combination, not about one option's value. The table lists at least the rules a search of the command-line code found. It is not a complete list, so run a command with `--help` for its own options.

| Command | Options | Rule | When the rule is broken |
|---|---|---|---|
| `messagefoundry-toolkit impact` | `--rename-to` and `--delete` | Never both. Either one alone is fine, and so is neither. | An error message and a non-zero exit |
| `messagefoundry-toolkit impact` | `--apply` | Valid only with `--rename-to`. | An error message and a non-zero exit |
| `messagefoundry-toolkit impact` | `--apply` and a kind of `code_set` | Never together, because the code set's file would not move. Use `messagefoundry codeset rename`. | An error message and a non-zero exit |
| `messagefoundry-toolkit lens rewrite` | `--edit` and a `module` of `-` | When the source comes from stdin, the edit must come from `--edit`. | An error message and a non-zero exit |
| `audit-verify` | `--expected-anchor` and `--expected-anchor-file` | Never both, because they carry the same anchor. Neither is required. | The argument parser refuses the command |
| `audit-verify` | `--expected-row` and `--expected-rows-file` | Together they may not give one sequence number two different row hashes. | An error message and exit code 2 |
| `serve` | `--shard` and the `[cluster].enabled` setting | Engine sharding cannot run with active-passive clustering. | An error message and exit code 2 |
| `cert inventory` | `--cert`, `--config` and `--service-config` | At least one of the three. | An error message and exit code 2 |
| `restore` | `--to` and `--config-to` | At least one of the two. `--config-to` alone restores only a config-only archive. | An error message and a non-zero exit |
| `protect-key` | `--generate` and the `MEFOR_STORE_ENCRYPTION_KEY` variable | One of the two supplies the key. | An error message and exit code 2 |
| `backup` | `--destination` and the `[backup].destination` setting | One of the two names the destination. | An error message and a non-zero exit |
| `provision-admin` | `--no-totp` and the `[security].require_mfa` setting | `--no-totp` is refused while MFA is required. | An error message and a non-zero exit |
| `store provision-schema` | `--username` and the `[store].auth` setting | On a SQL Server store, `--username` applies only to SQL authentication. | An error message and a non-zero exit |
| `verify` | `--fed-id-token` and `--fed-jwks` | Both or neither. | With OIDC on, the `fed.replay` row is reported SKIP |

The `messagefoundry` rules are in [`messagefoundry/__main__.py`](../messagefoundry/__main__.py), except `verify`'s, which is in `verify/federation.py`. The toolkit rules are in `messagefoundry_toolkit/__main__.py`. The table leaves out a rule that one action needs one option, such as `service install` needing `--env`. The rules for the engine's API and the web console are in [API-INPUT-VALIDATION.md](API-INPUT-VALIDATION.md#rules-over-two-or-more-items), which also says how the search ran. The rules over two or more items in a message payload are in [INPUT-SURFACES.md](INPUT-SURFACES.md#rules-over-two-or-more-items-in-a-payload).

---

## Quickstart: send your first message

This walkthrough uses only the shipped samples in [samples/config/](../samples/config/) — no editing required. You'll start the engine, push a synthetic HL7 ADT message over MLLP, and watch it get received, routed, and archived to a file.

The sample inbound that does the work is `IB_Test_ADT` in [samples/config/adt.py](../samples/config/adt.py): an MLLP listener on **port 2575** whose Router forwards `ADT` messages to the `archive` Handler, which writes them to `./out/adt/{MSH-10}.hl7` via the `FILE-OUT_Test_ADT` outbound connection. (The config dir also wires other sample feeds — ACME ADT on 2600, X12, immunizations — but this Quickstart only exercises `IB_Test_ADT`.)

### 1. Start the engine

In one terminal, from the repo root, run the engine against the sample config. The active `--env` is **required** — use `dev` for local work:

```
python -P -X disable-remote-debug -m messagefoundry serve --config samples/config --db ./messagefoundry.db --env dev
```

This loads the config modules, opens (or creates) the SQLite store at `./messagefoundry.db`, serves the localhost API, and starts every sample listener. The startup log announces the active environment and posture. Leave it running. The API binds `127.0.0.1` by default; first-run auth/console details are covered in the install guide — see [INSTALL-GUIDE.md](INSTALL-GUIDE.md).

### 2. Send the sample message

In a **second** terminal (also from the repo root), send the shipped synthetic ADT^A01 over MLLP with the helper in [samples/send_mllp.py](../samples/send_mllp.py):

```
python samples/send_mllp.py samples/messages/adt_a01.hl7
```

The script defaults to `--host 127.0.0.1 --port 2575`, which matches `IB_Test_ADT`, so no flags are needed. To be explicit (or to target a different listener), pass them:

```
python samples/send_mllp.py samples/messages/adt_a01.hl7 --host 127.0.0.1 --port 2575
```

The file it sends, [samples/messages/adt_a01.hl7](../samples/messages/adt_a01.hl7), is synthetic — never substitute real PHI here.

`send_mllp.py` sends the whole file as one frame, and an MLLP listener takes one message per frame. A file holding several messages, such as [samples/messages/adt_batch.hl7](../samples/messages/adt_batch.hl7), gets an `MSA|AR` with `more than one MSH in body` and is recorded `ERROR` ([ADR 0206](adr/0206-an-hl7-write-or-re-encode-never-lets-data-become-structure.md) rule 5). Drop a batch file in a `File(...)` inbox instead, which splits it into one message each.

`send_mllp.py` itself refuses, before it connects, a file the engine's own MLLP delivery would refuse to send ([ADR 0205](adr/0205-an-outbound-frame-holds-exactly-one-message.md) rule 1): one holding an MLLP frame byte, which would not arrive as one message. That includes a file saved with its own MLLP framing around it, so strip that first. It prints the reason to stderr and exits 3.

### 3. What to expect

`send_mllp.py` reuses the engine's MLLP framing, waits for the framed ACK, and prints it:

```
--- ACK ---
MSH|^~\&|...|...|...||ACK^A01|...|P|2.5.1
MSA|AA|MSG00001
...
```

An `MSA|AA` is a positive acknowledgement (`AA` = Application Accept). Under the staged pipeline the ACK means **received and durably persisted** (status `RECEIVED` at the ingress stage), *not* final delivery — see the ACK-on-receipt model in [ARCHITECTURE.md](ARCHITECTURE.md). A moment later the message is routed and delivered: because `adt_a01.hl7` is an `ADT^A01`, the Router forwards it to the `archive` Handler, the Handler stamps a downstream facility mnemonic *if one is mapped for the sending facility* (none is for this sample, so its MSH-4 is left unchanged) and sends it on, and the file outbound writes it under `./out/adt/`. Its disposition advances `RECEIVED` → `ROUTED` → `PROCESSED`. (A non-`ADT` message would be logged `UNROUTED`; an `ADT` event the Handler drops would be `FILTERED` — nothing is silently discarded.)

Confirm the delivered file landed (its name is the message's MSH-10 control ID, `MSG00001`):

```
ls ./out/adt/
```

### 4. Where to see it land

Two complementary ways to inspect what happened:

- **The web console Messages page.** Open the web console at `/ui` in a browser, then use **Traffic → Messages** to find the message, its disposition, the original raw body, and the per-destination delivery. The web console talks only to the engine's API — see [packaging/messagefoundry-webconsole/](../packaging/messagefoundry-webconsole/).
- **A dryrun preview (no engine needed).** To see exactly how the config *would* route and transform a message without sending it anywhere, run:

  ```
  python -m messagefoundry dryrun --config samples/config --messages samples/messages/adt_a01.hl7 --inbound IB_Test_ADT
  ```

  Dryrun prints the resolved inbound, disposition, selected handlers, and would-send payloads (`--inbound` names which inbound to evaluate — required here because the sample config wires several). **Its output is PHI-bearing** — message bodies are redacted by default and only included with `--show-phi`. The samples here are synthetic, but never pipe `dryrun` (or `generate`) output to a committed file or a CI log.

### Now change what it does

Once the round trip works, make it yours: edit the Router and Handler in [samples/config/adt.py](../samples/config/adt.py) to change routing and transforms (see [Authoring Routers and Handlers](#authoring-routers-and-handlers)), add or retarget connections in [samples/config/connections.toml](../samples/config/connections.toml) — by hand or via the VS Code editor ([ADR 0007](adr/0007-gui-manageable-connections-toml.md)) — and follow the connection naming convention in [CONNECTIONS.md](CONNECTIONS.md). Run `python -m messagefoundry check --config samples/config --messages samples/messages` before committing config changes.

---

## Authoring Connections

A **Connection** is an endpoint that either *receives* messages (an **inbound** source) or *sends* them (an **outbound** destination). MLLP and File are the two most common transports, both shipped today (plus raw TCP, X12, REST, SOAP, Database, and SFTP/FTP — see the full catalog and per-setting reference in [CONNECTIONS.md](CONNECTIONS.md)). Connections carry only *transport* config; routing/transform *logic* lives in code-first Routers and Handlers (see [Authoring Routers and Handlers](#authoring-routers-and-handlers)).

You author a connection one of two ways — **as code** (a `.py` module) or **as data** (`connections.toml`). Both desugar into the same registry, so they coexist freely.

### Name your connection

Use the convention `[TYPE]_[PARTNER]_[MESSAGE]`:

- **TYPE** — transport + direction code: `IB`/`OB` (inbound/outbound MLLP), `FILE-IN`/`FILE-OUT`, `TCP-IN`/`TCP-OUT`, `X12-IN`/`X12-OUT`, etc. (the full table is in [CONNECTIONS.md](CONNECTIONS.md#connectiontype-codes)).
- **PARTNER** — the system on the other end (`ACME`, `Epic`, `Test`).
- **MESSAGE** — the HL7 message code (`ADT`, `ORU`, `VXU`, …) or `MIXED`/`ALL`.

Example: `IB_ACME_ADT` = inbound MLLP from ACME carrying ADT. Names are plain strings, so hyphens and mixed case (`FILE-OUT_Test_ADT`) are fine. Router/Handler names are *not* connections and don't follow this formula.

### Author a code-first inbound and outbound

In a config module, call the `inbound()` / `outbound()` factories with a transport spec (`MLLP()`, `File()`, …). Here is the shape, drawn from [samples/config/IB_ACME_ADT.py](../samples/config/IB_ACME_ADT.py):

```python
from messagefoundry import MLLP, env, inbound, outbound

inbound("IB_ACME_ADT", MLLP(port=2600), router="acme_adt_router")
outbound("OB_ACME_ADT", MLLP(host=env("acme_adt_host"), port=env("acme_adt_port", cast=int)))
```

Key points the sample demonstrates:

- **Inbound MLLP takes only a `port`** — passing `host` is a wiring error. The listen interface is the service-level `[inbound].bind_host` (loopback in DEV, a specific NIC in PROD), an operator setting, not authored here.
- **Outbound MLLP needs a `host` and `port`.** Anything that differs by environment (a downstream peer, a credential) uses `env("key")`, resolved per instance from `environments/<env>.toml` (and `MEFOR_VALUE_<KEY>` for secrets) — so one module runs unchanged in every environment. A referenced-but-undefined value fails loud at load, never a silent blank host.
- For a **File** endpoint, use `File(directory="./out/adt")` (in) / `File(directory=..., filename="{MSH-10}.hl7")` (out). For non-HL7 bodies, set the inbound's `content_type` so the body routes as a `RawMessage` instead of being HL7-parsed — the shipped set is `hl7v2` (default), `json`, `xml`, `text`, `x12`, `fhir`, `binary`, and `dicom`. `x12` rides any transport (see [samples/config/IB_PARTNER_X12.py](../samples/config/IB_PARTNER_X12.py)); `fhir` ([ADR 0022](adr/0022-fhir-resource-codec-rest-client.md)) and `dicom` ([ADR 0025](adr/0025-dicom-codec-store-connectors.md)) add their own on-demand codecs, and arbitrary bytes carry NUL-safely over the base64 `binary` path ([ADR 0028](adr/0028-base64-binary-carriage-codec.md)). Two of the newer connectors are direction-specific: `FHIR()` is **outbound-only** and the `DICOM()` C-STORE listener is **inbound-only**.
- An **outbound `FHIR()`/`Rest()` destination to a SMART-secured server** (e.g. Epic, Oracle Health) can be wrapped with `with_smart_backend(...)` for OAuth2 client-credentials + signed-JWT authentication ([ADR 0024](adr/0024-smart-backend-services-token-provider.md)). Import it as `from messagefoundry.transports.smart import with_smart_backend` — it is not re-exported from the top-level package.

The complete per-connector settings (TLS, retry, DoS guards, ACK mode, `simulate`, etc.) are documented in [CONNECTIONS.md](CONNECTIONS.md#settings--whats-supported-today); each factory in [messagefoundry/config/wiring.py](../messagefoundry/config/wiring.py) **is the schema** for its transport.

### Bind an inbound to its Router

An inbound names its Router with the `router=` keyword (`router="acme_adt_router"` above). The string must match a `@router` declared in some `.py` module loaded from the config dir; names resolve **globally** across the directory, so the inbound and its router can live in separate files. An inbound with no matching router fails `messagefoundry check`. (The router and handler are authored in code — covered in [Authoring Routers and Handlers](#authoring-routers-and-handlers).)

Validate the wiring before running it:

```bash
messagefoundry check --config samples/config --messages samples/messages/adt_a01.hl7
```

### Author a connection as data: `connections.toml`

A connection's transport config may instead live as **data** in an optional `connections.toml` next to the `.py` modules ([ADR 0007](adr/0007-gui-manageable-connections-toml.md)). The loader merges these into the **same** registry the factories produce, so runtime, validation, and egress gating are identical. **Routing/transform logic stays code-first** — a data-authored inbound still binds a `router` declared in a `.py` module. Here is the shape, from [samples/config/connections.toml](../samples/config/connections.toml):

```toml
[[inbound]]
name      = "IB_ACME_ADT_TCP"      # a second ACME intake, authored as data
transport = "mllp"
router    = "acme_adt_router"      # binds a router registered in a .py module
  [inbound.settings]
  port = 2700                      # inbound MLLP takes only a port
```

- The `transport` maps to the same factory (`mllp` → `MLLP()`), so a TOML connection produces a byte-identical spec and inherits every factory default and guard.
- **Secrets and per-environment peers use `{ env = "key" }`**, never an inline value (e.g. `host = { env = "acme_adt_host" }`, `port = { env = "acme_adt_port", cast = "int" }`). The file is repo-versionable and diffable.
- A name declared in **both** a `.py` module and `connections.toml` is a hard error (no silent shadowing).

Edit the file two ways, same file — by hand, or via the CLI (which is what the VS Code connection editor shells; it does a comment/format-preserving, validate-before-persist write):

```bash
messagefoundry connection list   --config samples/config
messagefoundry connection upsert --config samples/config --data '{...}'
messagefoundry connection remove --config samples/config --name IB_ACME_ADT_TCP
```

An inbound and an outbound may share a name. `remove` then needs `--direction inbound` or `--direction outbound`, and refuses the name without one rather than guess which to delete.

`upsert`/`remove` validate the whole config dir (structure + connector build + the fail-closed `[egress]` allowlist) against a candidate before it replaces the file, so a refused edit never touches it. The allowlist is read from `--service-config <file>`, else from a `messagefoundry.toml` in the working directory if one is there. The VS Code editor passes its `messagefoundry.serviceConfig` setting as `--service-config`; the IDE README's *Settings* section says when it leaves the flag off.

### Try it end-to-end

Run the engine against the dev environment (the active `--env` is required), then send a synthetic message at the inbound's port:

```bash
python -P -X disable-remote-debug -m messagefoundry serve --config samples/config --db ./messagefoundry.db --env dev
python samples/send_mllp.py samples/messages/adt_a01.hl7
```

Use only synthetic HL7 (as in `samples/messages/`) — never real PHI on a test feed.

---

## Authoring Routers and Handlers

A **Router** and a **Handler** are plain Python functions you write against the `messagefoundry` surface and register with the `@router` / `@handler` decorators. The Router sees *every* received message and decides which Handler(s) get it; each Handler filters, transforms the message, and returns `Send`s to outbound connections. Both are wired by name to a Connection — there is no enclosing "channel" object. The end-to-end template is [samples/results_relay/results_relay.py](../samples/results_relay/results_relay.py); the simplest pair is [samples/config/adt.py](../samples/config/adt.py).

### 1. Write a Router (`@router`)

A Router takes the message and returns the **handler name(s)** to forward to — return `[]` to route nowhere (the message is still counted and logged `UNROUTED`, never dropped). It is the place to do fast, tolerant field peeks for routing decisions.

From [samples/config/adt.py](../samples/config/adt.py):

```python
@router("adt_router")
def route(msg):
    if msg["MSH-9.1"] != "ADT":
        return []  # not ADT — routed nowhere (logged UNROUTED)
    return ["archive"]
```

The Router name (`"adt_router"`) is what an inbound Connection binds to: `inbound("IB_Test_ADT", MLLP(port=2575), router="adt_router")`. For the wiring conventions and per-connector settings, see [CONNECTIONS.md](CONNECTIONS.md).

### 2. Write a Handler (`@handler`)

A Handler receives the message from a Router, then **filters → transforms → returns `Send`(s)**. Return `None` to filter the message out (logged `FILTERED`); return one `Send`, or any non-`str` iterable of them, to fan out to multiple outbound connections.

From [samples/config/adt.py](../samples/config/adt.py):

```python
@handler("archive")
def archive(msg):
    if msg["MSH-9.2"] not in EVENT_LABELS:
        return None  # only admit/register/update events are archived (others FILTERED)
    mnemonic = FACILITY_MNEMONICS.get(msg["MSH-4"])
    if mnemonic:
        msg["MSH-4"] = mnemonic
    return Send("FILE-OUT_Test_ADT", msg)
```

The `Send` target (`"FILE-OUT_Test_ADT"`) names an `outbound(...)` Connection declared in the same config. To fan out, return a container of `Send`s — e.g. [samples/results_relay/results_relay.py](../samples/results_relay/results_relay.py) ends with `return [Send(OB_EHR, msg), Send(FILE_ARCHIVE, msg)]`. A **list** is the idiom used throughout these docs, but a tuple, a set, or a generator that `yield`s its `Send`s all deliver the same `Send`s; an **empty** container (`return []` / `return ()`) is the filter, exactly like `return None`. Those are the only shapes a Handler may return (a `SetState` / `SetMeta` write counts as a `Send` here). Return the message itself, `msg.encode()`, or a `dict` and the engine raises, naming your handler and the type, and dead-letters the message as `ERROR` — never a silent `FILTERED` you would have to go looking for.

> **Two caveats on the less common shapes.** Fan-out is delivered in iteration order, and a **`set`** has no defined iteration order — it varies per process, so sibling `Send`s to the same outbound queue in an arbitrary order that a crash re-run can change. Use a list or tuple when order matters. And `dryrun --trace` reports a Handler's per-invocation sends for a single returned value (a bare `return Send(...)`) and for an exact `list`, `tuple`, `set` or `frozenset`; any other iterable return (other than `str`/`bytes`/`bytearray`) — a generator, a `deque`, a custom iterable, a subclass of those four — gets a trace record with no sends, marked `"lazy_result": true` (the run's message-level `sends` are still exact). A **generator** Handler's body also runs after the tracer has detached, so its record shows no executed lines either. Return a list or tuple if you want it traced fully. Both are documented in full in [CONNECTIONS.md](CONNECTIONS.md).

### 3. The `Message` operations you'll use

Routers and Handlers work against the mutable HL7 `Message` in [messagefoundry/parsing/message.py](../messagefoundry/parsing/message.py) — never string-slice raw HL7; read/mutate through `Message` and re-encode. The methods you'll reach for (see the docstrings in that file for full signatures):

- **Peek a field** — `msg["PID-3"]` / `msg.field("OBX-3.1", occurrence=i)`; convenience properties `msg.message_code` (MSH-9.1), `msg.trigger_event` (MSH-9.2), `msg.control_id` (MSH-10).
- **Iterate repetitions / segments** — `msg.repetitions("PID-3")` walks a `~`-list; `msg.count_segments("OBX")` plus `field(occurrence=…)` walks repeating segments.
- **Mutate** — `msg["MSH-4"] = value` / `msg.set(path, value, occurrence=…, repetition=…)`; drop one repeating segment with `msg.delete_segments("OBX", occurrence=i)` (walk the occurrences back to front), or rebuild a whole block with `msg.delete_segments("OBX")` + `msg.add_segment(line, index=…)` + `msg.add_repetition(...)`.
- **Copy a value you read into a whole field with `msg.set_data`, never `msg.set`.** A read of a component or subcomponent, such as `msg.field("PID-3.1")`, is decoded: escaped `^`, `~` and `&` come back as plain characters. `msg.set("PV1-19", msg.field("PID-3.1"))` then writes them into a whole field as live structure, so the sender would choose the components and repetitions of a field you wrote. `msg.set_data("PV1-19", msg.field("PID-3.1") or "")` writes the value as data, and `copy_field` and `split_field` do that for you. `msg.set` on a whole field is still right for text you wrote yourself, such as `msg.set("PV1-19", "A^B")`. `messagefoundry check` flags the unsafe shape as `leaf-to-whole-field` where it can see both paths as literals ([ADR 0206](adr/0206-an-hl7-write-or-re-encode-never-lets-data-become-structure.md)). On an X12 message, `set_data` refuses the component separator in a whole element, so a value holding one raises there. Write each component on its own path, or keep `set` if you mean the separator as structure. Editing such a `set` line's path or value in the Steps view turns it into `set_data`, so change it as text.
- **Read MSH separators** — never hardcode `|^~\&`. Better still, edit through `Message` so you never join delimiters at all: [samples/results_relay/results_relay.py](../samples/results_relay/results_relay.py) drops, remaps and renumbers OBX segments in place, keeping every field, escape and the OBX-to-OBR grouping.
- **Re-encode** — `msg.encode()` (or just pass `msg` to a `Send`, which encodes for you).

A non-HL7 inbound (`content_type` other than `hl7v2`) delivers a `RawMessage` instead — read `.raw` / `.text` / `.json()` / `.xml()` (the XML accessor is XXE-safe via defusedxml: DOCTYPE, external-entity, and billion-laughs payloads raise) and `Send` a built string. For cross-field business-rule checks beyond what schema validation catches, compose the primitives in `parsing/consistency.py`, as [samples/consistency/validated_adt.py](../samples/consistency/validated_adt.py) does (raise `ConsistencyError` → dead-letter, or `return None` → filter). The three validation tiers are laid out in [HL7-VALIDATION.md](HL7-VALIDATION.md).

**Those primitives read an HL7 `Message` only.** Each one calls `msg.field(path)` with an HL7 path. A `RawMessage` has no `field` method, so they do not work on a JSON, XML, FHIR, DICOM or X12 payload.

For such a payload, write the cross-field comparison in your Handler, as plain Python over the value you parsed. Then decide the same way: `return None` to filter the message, or raise to dead-letter it.

You can still raise `ConsistencyError`. It takes any list of `Violation`, and a `Violation` is a rule name plus the paths involved. `Violation("dates_in_order", ("admit", "discharge"))` is one you could build yourself. Put names and paths in it, never a value from the message.

The engine ships validators for some of these formats. All are opt-in: nothing runs one unless your Handler calls it. They include at least these:

| Format | Call | What it checks |
|---|---|---|
| X12 | `check_integrity`, in `messagefoundry.parsing.x12` | Whether the envelope agrees with itself: the control-number pairs (ISA13 with IEA02, GS06 with GE02, ST02 with SE02), the group, set and segment counts, and at least a header or trailer with no partner |
| X12 | `validate`, in `messagefoundry.parsing.x12.validate` | The interchange against an implementation guide. It needs the `[x12]` extra |
| XML | `validate_against`, in `messagefoundry.parsing.xml.schema` | The document against an XML Schema you supply. It needs the `[xml]` extra |
| FHIR | `FhirResource.parse`, in `messagefoundry.parsing.fhir.resource` | The resource's structure and cardinality. It needs the `[fhir]` extra |

Only the first row is a cross-field check this guide can vouch for. The other three check a payload against a guide, a schema or a model. Which cross-field rules that covers depends on the guide, schema or model, so read it before you rely on it. `check_integrity` quotes the control numbers it compared in its problem text, so treat that text as message content when you log.

A schema you pass to `validate_against` as a path may include only files in its own directory and the directories below it, besides the copies of well-known namespaces that `xmlschema` bundles. A bundle whose schemas include across sibling directories, such as HL7 CDA R2, where `infrastructure/cda/POCD_MT000040.xsd`, which `CDA.xsd` includes, includes `../../processable/coreschemas/...`, fails to load until you also pass `schema_root`, the top directory of the bundle: `validate_against(body, "C:/MessageFoundry/schemas/cda/infrastructure/cda/CDA.xsd", schema_root="C:/MessageFoundry/schemas/cda")`. Prefer absolute paths: a relative one resolves against the engine's working directory, which under the Windows service is the engine install root, not your config directory, and on Windows a drive-relative one, such as `C:` or `C:schemas`, is refused. Every schema file under `schema_root` becomes readable, so name the bundle's own top directory, never a parent of it; a filesystem root, such as `C:/`, is refused. The docstring of `_build_schema` in `messagefoundry/parsing/xml/schema.py` says what each file it reads must pass.

**After an XML signature verifies, read the message from `signed_content` only.** `verify`, in `messagefoundry.parsing.xml.signature`, checks an enveloped XML-DSig signature and needs the `[xml]` extra. A `verified=True` result vouches for its `signed_content` bytes and nothing else. Your own parse of the document you passed in can hold content nobody signed while the document still verifies: at least text or an attribute inside the `ds:Signature` element, such as a `ds:KeyName` or an `Id`, and, under an exclusive-C14N signer, a namespace declaration no element or attribute name uses. The [`verify` docstring](../messagefoundry/parsing/xml/signature.py) states what is unsigned and why it is still accepted. Under `[sandbox].mode` `subprocess` or `isolated`, `verify` raises at least `SandboxError` once it reaches its `cryptography` import, which the sandbox worker blocks, though another error can come first; [CONFIGURATION.md](CONFIGURATION.md) `[sandbox]` says what that means and the setting that avoids it.

### 4. Translation tables (code sets)

A Router or Handler often maps a coded value to a downstream one — a sending-facility code to a mnemonic (the `FACILITY_MNEMONICS` lookup in the Handler above), an order code to a partner's code, a bed location to a room. Rather than hand-maintain a Python dict, you can back that lookup with a **translation table** (internally a *code set*): a `codesets/<name>.csv` file in your config dir (the name is the file stem). It **loads with the graph and reloads on promote**, and the lookup is **pure**, so it's safe under the staged pipeline.

`codesets/facility_mnemonics.csv`:

```csv
sending_facility,mnemonic
ACME_MAIN,ACMS
ACME_WEST,ACMW
```

Read it with `code_set("name")`, which returns a frozen, read-only mapping. Capture it once at a module's top level (or call it inline in a handler — both resolve):

```python
from messagefoundry import code_set, handler, Send

FACILITIES = code_set("facility_mnemonics")     # loads with the graph; reloads on promote

@handler("archive")
def archive(msg):
    src = msg["MSH-4"]
    msg["MSH-4"] = FACILITIES.get(src, src)     # translate; pass through unchanged if unmapped
    return Send("FILE-OUT_Test_ADT", msg)
```

- **Missing key — you choose the behavior.** `code_set(...).get(key, default)` returns `default` on a miss (pass-through as above, or `""` to blank it); the subscript `code_set(...)[key]` **raises** on a miss, sending that message to its `ERROR`/dead-letter disposition (the strict "never deliver an unmapped value" path).
- **Single vs. multi-column.** One value column → the value is a scalar string; two or more → it's a `{header: cell}` dict (`code_set("x")["k"]["mnemonic"]`). Keys are exact-match, **case-sensitive** strings.

**Create and edit tables** by hand, or in the **Translation Tables** view of the VS Code extension — a grid editor (*New / Edit Translation Table*) that shells the offline `messagefoundry codeset` CLI (the validation authority):

```bash
messagefoundry codeset list   --config samples/config
messagefoundry codeset upsert --config samples/config --data '{...}'   # validate → atomic write
messagefoundry codeset rename --config samples/config --name old --to new
messagefoundry codeset remove --config samples/config --name old
```

A save is validated against the **same loader the engine uses** (no duplicate keys, no malformed file) and replaces the file only once it loads, so a bad edit never touches it; the change goes live through the usual **promote** (`POST /config/reload`). **After a rename or remove, run `messagefoundry check`** — a handler's `code_set("old_name")` reference resolves at run time, so a plain `validate` won't catch a now-dangling name, but `check`'s dry-run will. Full reference: [CODESETS.md](CODESETS.md) and [CONFIGURATION.md](CONFIGURATION.md#code-sets--reference-lookup-tables-codesets); design record [ADR 0033](adr/0033-gui-manageable-code-sets.md). (For lookup data that lives in an **external** file or database rather than the bundle, see reference sets ([ADR 0006](adr/0006-external-data-lookups.md)) and the live `db_lookup` below.)

### 5. Purity rule (don't break this)

Routers and Handlers **must be pure**: message in → message(s) out, no external side effects. At-least-once delivery re-runs a transform after a crash and relies on the re-run producing identical output. Side effects (network, file, DB writes) belong in outbound Connections, not in your functions.

The **one sanctioned exception** is a Handler making a **live, read-only** `db_lookup(connection, statement, params)` for enrichment/gating — its result may differ on a re-run, and that is accepted by design. It is read-only, gated by `[egress].allowed_db`, runs off the event loop, and is **unavailable on a Router or in dry-run** (it raises). See [ADR 0010](adr/0010-handler-callable-db-lookup.md).

### 6. The authoring dev loop

Run these from your config-repo root as you write — they touch no network and start no server.

```bash
# Static check: structural problems in the config dir
python -m messagefoundry validate --config samples/config

# See the wired Connection → Router → Handler → Connection graph
python -m messagefoundry graph --config samples/config

# Run real messages through Routers/Handlers WITHOUT sending — shows the disposition,
# selected handlers, and would-send payloads. Bodies are redacted unless you pass --show-phi.
# (--inbound selects which inbound to evaluate; it's required when the config wires more than one.)
python -m messagefoundry dryrun --config samples/config --messages samples/messages/adt_a01.hl7 --inbound IB_Test_ADT

# The commit/CI gate: validate + dryrun (+ advisory ruff/mypy). Exit 0 only if every required check passes.
python -m messagefoundry check --config samples/config --messages samples/messages
```

`dryrun --show-phi` prints **full message bodies** (raw + would-send payloads) to stdout — that is PHI. Run it on synthetic HL7 only, and never redirect its output to a committed file, a ticket, or a CI log (PHI is redacted by default for exactly this reason). Wire `check` into your pre-commit hook / CI so a broken Router or Handler can't merge. For depth on connection settings see [CONNECTIONS.md](CONNECTIONS.md); for the validation tiers see [HL7-VALIDATION.md](HL7-VALIDATION.md).

---

## Operating with the console and the VS Code extension

MessageFoundry has two operator-facing UIs, and they do different jobs. The **web console** — the sole operator console, a browser UI the engine serves same-origin at `/ui` — monitors and operates a *running* engine over the localhost API: start/stop connections, browse the message log, watch health, manage users. The **VS Code extension** is for the *config author* — building and testing Connections/Routers/Handlers and promoting them to an engine. Neither touches the database directly; both go through the engine API. (The former PySide6 desktop console was retired — BACKLOG #103; PySide6 now backs only the standalone test harness.)

### Opening and signing in to the console

The console is served by the engine itself, so start the engine first (note the active `--env` is required):

```bash
python -P -X disable-remote-debug -m messagefoundry serve --config samples/config --db ./messagefoundry.db --env dev
```

Then open the web console in a browser. With the `messagefoundry-webconsole` wheel installed, the engine serves it at `/ui` by default; `[security].serve_web_console = false` turns it off:

```
https://127.0.0.1:8765/ui
```

The engine always requires sign-in, so a **Sign in** form appears first:

1. Enter your **username** and **password**. The optional **Authenticator code** box lets you give your TOTP code in the same step instead of in step 2. The form signs in local accounts only. An Active Directory account has no password sign-in here: use **Sign in with Windows (SSO)** or **Sign in with your organization** instead. Each link shows only when the engine has that route available, and the second works once an administrator has linked your account.
2. If your account uses **two-factor (TOTP)**, you are prompted for the 6-digit code from your authenticator app (or a single-use recovery code) before you land on a page. An account with a **passkey** enrolled gets a *Use passkey* button here instead ([ADR 0068](adr/0068-browser-webauthn-passkeys-offloopback.md); it needs the `[webauthn]` extra and a configured `public_origin`, and says so plainly when either is missing).
3. On a forced password change, the console chains a change-password step (local accounts only — AD passwords are changed in Active Directory).

On success the session rides an `HttpOnly` `mf_session` cookie, so navigating between pages doesn't re-prompt until the session expires or is revoked. The nav's **Account** menu leads to **My account**, which holds your **Password** (change it), **Multi-factor authentication** (enroll a TOTP authenticator — it shows a setup key + `otpauth://` URL for manual entry, then your one-time recovery codes — or turn it off), **Passkeys**, and **Active sessions** (inventory/revoke your own sessions); **Sign out** sits in the nav itself. Which pages and actions you can use is governed by RBAC — see [SECURITY.md](SECURITY.md) for roles and per-route permissions.

### A tour of the console pages

The pages hang off a **top nav** of hover/focus dropdowns: **Traffic** (Connections, Messages, Dead letters, Events), **Monitoring** (Status, Alerts, Flow & trends, Audit, Uploaded logs), **Admin** (Users, Configuration, Approvals), and **Account** (My account, My security events). Every item is listed for everyone, but the *pages* are permission-gated server-side, so one you can't use refuses rather than hides. Flush right sit two live glyphs — an alerts bell and a health heart (green healthy, orange degraded, blinking red engine/DB stopped), repolled every ~15 s from every page — then **Sign out**.

- **Connections** — one row per endpoint (each inbound + each outbound). Tick rows and drive them from the dashboard toolbar's action dropdown: **Start / Stop / Restart** (either direction), **Reset stats**, and — for a *stopped and quiesced outbound* only, and on a cluster only on the leader ([CLUSTERING.md](CLUSTERING.md)) — **Purge top** or **Purge all** (a step-up-unlocked, irreversible drain that cancels queued deliveries; it will not retry, and may be held for a second approver). Each row's name links to that connection's pre-filled **Messages** search, and an **ⓘ** link opens its read-only detail page. Columns are *Flag / Connection / Dir / Status / In / Out / Queued / Errors / Alerts / Idle*. A connection that failed to build or bind at startup shows a degraded **`failed`** status rather than taking the engine down ([ADR 0031](adr/0031-startup-connection-fault-isolation.md) — recovery is in [troubleshooting](#monitoring-dispositions-and-troubleshooting)).

- **Messages** — browse the message store (filter by connection, status, type, control ID, and a received-time window) and open one message at a time. The list is paged: a line under the table reads *first-last of total*, and **Previous** / **Next** move a page at a time, carrying your filters with them. Its detail page shows the metadata, the **Raw message** exactly as it arrived (preserved alongside the transformed form), **Deliveries** (per-destination status, attempts, last error), and **Events** (the audit trail), with a **Parse tree →** link to the structured HL7 view (server-parsed via the pure `parsing` library, so no body is ever re-rendered as markup). This is also where you **Replay** a message, or **Edit & resubmit** a copy of it. Viewing raw bodies is PHI access and is audited server-side with your username. A separate **Content search** page searches *inside* bodies by HL7 field path or substring — a bulk-PHI decrypt, so it is step-up gated and audited.

- **Status** — read-only health: engine (version, uptime, PID, inbounds running/total, endpoints in+out, engine-wide msg/s), store (path, size, free disk, journal mode, message/event/audit row counts), the effective security posture, and the active-passive **Cluster** roster + DR state. **Run integrity check** runs `PRAGMA quick_check` on demand, and **Reset statistics** zeroes the counters. When `[service].report_status` is on, a **Hosting service** badge reports the NSSM service's state — a read-out only, with no start/stop controls; manage the service itself per [SERVICE.md](SERVICE.md).

- **Users** (reading needs `users:read`; every change needs `users:manage`) — RBAC administration across three cross-linked pages: **Users** (`+ New user`, then a per-user page with Profile, Roles, Channel scope, and account actions — *Reset password*, *Reset MFA*, *Sign out all sessions*, *Delete user*, plus a *Federated sign-in* card that opens `/ui/users/{user_id}/federated-identity` to link, relink or unlink the account's OIDC identity, each change behind a fresh re-authentication for the action `admin_federated_identity` unless `[auth].require_action_step_up = false`; only a directory account that carries its immutable directory id, the `objectGUID` a Windows SSO sign-in or the API's `POST /users/directory` records, can be linked, and that screen says so where it cannot), **Roles** (user-definable custom roles over the built-in permission catalog, [ADR 0045](adr/0045-custom-rbac-roles.md)), and **AD group mappings**. Each body-carrying form opens inside a fresh step-up window, and every operation is audited server-side. Your own user page is the exception to that per-user list: Roles and Channel scope show what the account holds, read-only, and *Sign out all sessions* is a note. Each of those changes signs the account out of every session, so the engine refuses it on your own account and another administrator makes it; you end your own other sessions from **Active sessions**. Role definitions live in [SECURITY.md](SECURITY.md).

- **Alerts** — the engine's **active alert instances** (open and acknowledged) plus the loaded `[alerts]` rules ([ADR 0044](adr/0044-operator-alert-state.md) refining [ADR 0014](adr/0014-alerting-rules-engine.md)). Each instance carries severity, status, event type, connection, occurrence count, first/last seen, reason, and who acknowledged it, with **Ack** / **Resolve** / windowed **Suspend** / **Resume** actions. The reason shows as `****`, because it can quote an error that carries patient data. With `messages:view_summary`, each masked reason has a **Reveal** link that shows that one reason, as an audited request. Without it, you see no reason and no link, but the alert's type, state and window stay visible. The **Events** page and each connection's detail page mask an event's reason the same way. Rule *editing* stays config-file driven; the rule list is shown read-only (event type, connection, min depth, min age, severity, transports, cooldown — transports reported present-or-not, secrets omitted). The notifications themselves still fan out through the engine's AlertSink (see [Monitoring dispositions and troubleshooting](#monitoring-dispositions-and-troubleshooting)).

**Dead letters and replay.** The nav's **Dead letters** page lists dead-lettered deliveries newest-first — one row per message → destination that exhausted its retries (columns: *Failed / Channel / Destination / Type / Attempts / Last error / Message*) — with bulk **Replay all dead — `<connection>`** buttons, per-destination **Replay `<connection>` → `<destination>`** buttons, and one action to replay every dead delivery across all connections. The list is paged the same way the message log is (*first-last of total*, **Previous** / **Next**). The per-connection and per-destination buttons come from the whole list, not from this page. So paging does not change them. They cover only deliveries replay can still send. A delivery whose body retention has erased gets no button. The buttons follow the page's `channel_id` and `destination_name` filters. On a page filtered to one destination, no per-connection button appears. It would also replay that connection's other destinations. **The every-connection action ignores both filters.** It replays every dead delivery in the store, including connections this page does not show. It appears whenever your scope holds a dead delivery replay can send. A user limited to some connections cannot use it: the engine refuses it and asks for one connection. Viewing the list needs `messages:read`; replay needs `messages:replay` and is step-up (re-auth) gated server-side (and may be held for a second approver). The **Last error** column shows `****`: error text can quote patient data, so each masked value carries a **Reveal** link that opens the message with its error text shown, as an audited request. Each row's **Message** link opens the audited detail page, where the **Deliveries** section shows the per-destination error (masked the same way until you choose **Reveal**) and a per-message **Replay** — a second route to the same action. For diagnosing and clearing stuck deliveries, see the troubleshooting guidance in [EARLY-ADOPTER-GUIDE.md](EARLY-ADOPTER-GUIDE.md).

**Approvals.** When `[approvals]` holds a replay, purge or reload for a second approver, the held page names its approval id and links to **Admin > Approvals** (`/ui/approvals`). That page needs `approvals:approve`. Each request shows the parameters its hold captured, so you can see what approving would run, and offers **Approve** and **Reject**. A different user must approve: on your own request the page offers only **Withdraw**, which rejects it. If dual control was turned off for a request's operation after it was held, the page offers only **Reject** (**Withdraw** on your own request) and says why: the engine will not release it, and running the operation again now needs no second approver. Approving runs the held operation and shows its result. *Interrupted releases* lists the 100 earliest-requested releases at status `interrupted`, less any that fail their integrity check. A release still `executing` is not listed there. Check what the operation did, tick *I checked its effects*, then choose **Effects applied** or **Effects not applied**. That record is final and nothing re-runs. It may ask you to prove it is you again first; if it does, nothing is recorded yet, and you choose the outcome again when you return to the page. The requester cannot record their own.

### The VS Code extension (for config authors)

The extension is a thin TypeScript UI that shells out to the `messagefoundry` CLI; it authors and tests interfaces, and can start/stop/restart a local engine and show its status — but **operating** and **monitoring** traffic is the web console's job. What it gives a config author:

- **Setup / scaffolding** — a **Home** launchpad with a **New Route Wizard** (Inbound → Router → Handler → Outbound generated as one module), **New Connection** (form → generates a `[TYPE]_[PARTNER]_[MESSAGE]` module like `IB_ACME_ADT`), New Router/Handler, **Generate Samples** (writes a synthetic, conformant corpus via `messagefoundry-toolkit generate` — no PHI), and **Set Up Version Control & Checks** (puts the project under git with a `messagefoundry check` pre-commit hook).
- **Validate + graph** — *Validate on save* surfaces problems in the Problems panel; the **Components** view renders the wired graph (`messagefoundry graph`) by convention name, with **Filter** and **Group** controls and a row **⚙ gear** to open a connection's `MLLP()`/`File()` settings in code.
- **Translation tables** — a **Translation Tables** view with a grid editor to create / edit / rename / delete a translation table (code set); it shells the `messagefoundry codeset` CLI (validate-on-save, atomic write) and offers **Promote** to apply. See [CODESETS.md](CODESETS.md).
- **Test Bench** — load `.hl7` files (each may hold many messages, split on `MSH`), **dry-run** them through the config without sending, and see each message's disposition, with a **Before/After** diff and a **Debug** step-through under `debugpy`. The load dialog opens to `messagefoundry.messageSetsDir` (default `samples/messages`).
- **Stage → Promote** — apply local config to a *running* engine: validate, pick a target environment, pre-flight a dry-run `POST /config/reload {dry_run:true}` against that target's `env()` values, confirm, then atomically swap the live graph. The engine requires auth, so the extension signs you in (token cached in VS Code SecretStorage).
- **AI assist** — an `@messagefoundry` chat participant (`/explain`, `/transform`, `/router`, `/review`, `/migrate`, `/test`) that is provider-agnostic and **only ever sends code + the config graph, never message bodies / PHI**.

Full feature and settings reference: [ide/README.md](../ide/README.md).

> PHI note: `messagefoundry-toolkit generate` and `dryrun` (which the Test Bench uses) print full message bodies to stdout/stderr — run them only against synthetic HL7 (e.g. [samples/messages/adt_a01.hl7](../samples/messages/adt_a01.hl7)), and never redirect their output to a committed file, ticket, or CI log.

---

## Monitoring dispositions and troubleshooting

MessageFoundry never accepts-and-drops a message: **every message a connection receives is persisted and counted before it is ACKed**, and its *disposition* is recorded as it flows through the pipeline. This section is how you watch those dispositions, recover failed deliveries, and get paged when a lane stalls. For the underlying guarantees see [ARCHITECTURE.md](ARCHITECTURE.md) and the staged-pipeline rationale in [ADR 0001](adr/0001-staged-pipeline-architecture.md).

### What each disposition means

A message's status moves through the [staged pipeline](adr/0001-staged-pipeline-architecture.md) (`ingress -> routed -> outbound`). The store's finalizer is the **single authority** that sets the final disposition — it only finalizes once every handler's work resolves, so one delivered handler can't mark a message done while a sibling is still in flight:

| Status | What it means to you |
|--------|----------------------|
| `RECEIVED` | Persisted at ingress and ACKed. The count is booked; routing hasn't run yet. |
| `ROUTED` | The Router selected at least one Handler; the message is awaiting transform/delivery. |
| `UNROUTED` | The Router ran but chose **no** Handler. Not an error — logged, kept, not delivered. Check the Router logic if you expected a destination. |
| `FILTERED` | Every Handler ran but delivered nothing (filtered out). Expected for drop-by-design rules; surprising drops mean a Handler filter is too aggressive. |
| `NOT_DEPLOYED` | Every destination the Handlers addressed is present in the config but marked `deployed = false`, so the engine declined the send and queued nothing ([ADR 0111](adr/0111-not-deployed-connections.md)). Not an error, and deliberately *not* `FILTERED` — the Handler did choose to send; the engine declined the destination. Each declined leg also lands as a `not_deployed` event on the message, and that event is in the compliance floor, so it survives even `[diagnostics].message_events = "off"`. A message that still reached a *deployed* sibling therefore finalizes `PROCESSED`, with the skipped leg on the record. To bring the destination up, set `deployed = true`, supply that connection's `env()` values, and reload — start/restart from the console is refused (`409`), because deploying is a config change, not a runtime action. See [CONNECTIONS.md](CONNECTIONS.md#connection-lifecycle--deployed--auto_start). |
| `PROCESSED` | Every selected Handler transformed and **all** destinations delivered. The happy path. |
| `ERROR` / dead-letter | A stage failed. A decode/parse/strict-validate failure is recorded *before* ingress (and NAK'd — see below); a routing/transform/delivery failure is recorded *after* the ACK as `ERROR` plus an [AlertSink](../messagefoundry/pipeline/alerts.py) event. A delivery that exhausts retries becomes a **dead-letter** you can inspect and replay. |

The key operator shift under the staged pipeline: **an `AA` ACK means "received and persisted," not "delivered."** A post-ingress failure is a disposition + alert, not a NAK.

### Where to watch dispositions

- **Web console -> Messages.** The message browser has a **status** filter — type a disposition (e.g. `unrouted`, `error`) to narrow the list, then open a message to see its raw body, parse tree, deliveries, and audit trail. On the Connections page, a connection's name links straight to Messages pre-filtered to that connection.
- **Web console -> Connections.** The dashboard shows each connection's live status plus per-connection counts, including an **errored** column, so a climbing error count on one feed is visible at a glance.
- **API.** `GET /messages?status=error` (and `&channel_id=`, `&message_type=`) is the filter the console uses; `GET /stats` returns outbox-by-status + in-pipeline depth; `GET /status` returns engine uptime, running/stopped channel counts, and DB size/free-disk; `GET /metrics` exposes a Prometheus exposition (aggregate counts/latency keyed by connection + status, no PHI) for an external scraper — it works on a base install, and the `[otel]` extra adds only the optional OpenTelemetry/OTLP export seam. All require the `monitoring:read` (stats/status/metrics) or `messages:read` (the Messages browser) permission — see [SECURITY.md](SECURITY.md).

### The ERROR / dead-letter path: inspect and replay

A delivery dead-letters when its retries are exhausted. Retry behavior is per-outbound (defaults in `[delivery]` — see [CONFIGURATION.md](CONFIGURATION.md)):

- `retry_max_attempts` **defaults to 100 — finite** (about 7 h 50 m under the default backoff). Attempts are counted per row, so a long outage dead-letters roughly the lane heads rather than the backlog, and every exhausted row lands in the replayable dead-letter queue below. Retry forever for a partner that must never be advanced past is still expressible (BACKLOG #1217), and the key differs by surface: a code-first `retry=RetryPolicy(max_attempts=None)`; `retry_max_attempts = "forever"` under `[delivery]` in `messagefoundry.toml` (or `MEFOR_DELIVERY_RETRY_MAX_ATTEMPTS=forever`) for the global default; `max_attempts = "forever"` under `[outbound.retry]` in `connections.toml` for one outbound. Under FIFO that head blocks its lane until it succeeds or is purged.
- A partner **`AR` reject fails fast** (no retry); an **`AE` NAK / transient transport failure is retried** with backoff.

To recover:

1. **Find the dead-letters.** Console: open the **Dead letters** page (or the message itself from **Messages**) and choose **Reveal** beside its delivery row's masked **Last error**. API: `GET /dead-letters` (optionally `?channel_id=&destination_name=`) lists dead deliveries newest-first; each row's `last_error` is masked as `****`, so read the text with `GET /messages/{message_id}?reveal_errors=true` (needs `messages:view_raw`; audited).
2. **Fix the cause** (the downstream endpoint, the transform, the config).
3. **Replay.** `POST /dead-letters/replay` re-queues the dead deliveries (optionally scoped by `channel_id` / `destination_name`); each affected message reverts from `error` to `routed` and re-drains. Already-delivered rows are left alone. Replay requires the `messages:replay` permission and is **step-up (re-auth) gated**, and may be held for a second approver when `[approvals]` is configured. (In the console, the **Dead letters** page lists these and offers the per-connection, per-destination, and replay-everything buttons directly; this API path is the equivalent for scripting and automation.)

> Replaying re-transmits real message bodies — it is audited per acting user. Treat it like any PHI action ([PHI.md](PHI.md)).

### Alerting: fire-and-forward notifications

The engine raises operational alert events — **`connection_stopped`** (a lane halted by the `stop` internal-error policy), **`queue_buildup`** (a backlog past its depth/age threshold), **`storage_threshold`** (the store grew past `[retention].max_db_mb`), **`cert_expiry`** (a monitored TLS certificate nearing expiry), and **`crl_reload_refused`** (the engine refused a replaced CRL file, so running TLS hops keep the copy they hold) — through an [AlertSink](../messagefoundry/pipeline/alerts.py). These are five of them; the `event_type` row under `[[alerts.rules]]` in [CONFIGURATION.md](CONFIGURATION.md) lists the rest. With no `[alerts]` transport configured these are just logged at `WARNING`; configure a transport and they fan out to it ([alert_sinks.py](../messagefoundry/pipeline/alert_sinks.py)).

Configure alerts in the `[alerts]` section ([CONFIGURATION.md](CONFIGURATION.md#alerts)):

```toml
[alerts]
webhook_url = "https://hooks.example.com/mf"   # POSTs each event as JSON (Slack/Teams/PagerDuty)
email_smtp_host = "smtp.example.com"
email_from = "messagefoundry@example.com"
email_to = ["oncall@example.com"]
# Optional per-event routing/severity/suppression rules (first match wins) — ADR 0014:
[[alerts.rules]]
event_type = "connection_stopped"
severity = "critical"
transports = ["webhook"]
```

The SMTP password is a secret — supply it via `MEFOR_ALERTS_EMAIL_PASSWORD`, never the file. Per-event severity, transport routing, thresholds, suppression, and cooldown are tuned with ordered `[[alerts.rules]]` tables ([ADR 0014](adr/0014-alerting-rules-engine.md)); an event matching no rule notifies every configured transport at `warning`.

**Important:** the *notifications* are **fire-and-forward** — once webhook/email delivery is attempted there is no send log, so for the notification itself you rely on your webhook/email target. The engine does, however, keep **alert state**: an alert instance per `(event type, connection)` that you can query with `GET /alerts/active` and act on with `POST /alerts/{id}/ack` · `/resolve` · `/suspend` · `/resume`, which is what the console's **Alerts** page drives ([ADR 0044](adr/0044-operator-alert-state.md)). `GET /alerts/rules` remains a read-only view of the *loaded* transport config and rule set (secrets and recipients omitted).
Instances and payloads have no message-body field, but they are not PHI-free: an alert's
free-text detail or reason can echo transport text, such as a partner's reply, even after any
scrub it passes. The [PHI.md logging
inventory](PHI.md#logging-inventory-1611--1623) says what alert text can leave the box: at least
its rows for the `[alerts]` webhook and SMTP transports (rows 10 and 11), and the
`LoggingAlertSink` fallback (row 13), whose lines fold into the general application log (row 1)
and so go wherever that log goes: at least the off-box forwarder and its spool (rows 4 and 19),
`GET /logs/tail` (row 1) and a support bundle (row 14). Its `alert_instance`
row (row 8) says what an instance holds.

### Common problems

- **Sender got a NAK (AE/AR).** A decode/parse/strict-validate failure rejects *synchronously* at the listener and records `ERROR` **before** any ingress row — the message never entered the pipeline. Fix the inbound HL7 (or relax `validation.strict` on that connection). Treat the message body as untrusted data, not a malformed instruction.
- **Sender got AA but nothing was delivered.** Expected under ACK-on-receipt: routing/transform/delivery failures happen *after* the ACK. Look at the message's disposition (`UNROUTED`/`FILTERED`/`NOT_DEPLOYED`/`ERROR`) and the AlertSink — **not** the ACK — for the outcome.
- **A lane stopped processing.** One cause of a `connection_stopped` alert is a worker that halted on an internal/code error under `internal_error = stop`: an outbound's delivery worker, or an inbound's router or transform worker. (A persistent infrastructure fault under `infra_fault_policy = stop` raises it too; see [CONFIGURATION.md](CONFIGURATION.md).) The rest of this entry covers `internal_error = stop`. The stop dead-letters a row only when its attempts, counting the one that just failed, have reached its retry cap. A WARNING in the engine log says when it does, and names at most 10 of the affected messages. A batched outbound decides for the whole batch from its first row still open, or its first row present if every row is already resolved. When an open row decides and has reached the cap, the dead-letter takes every row of the batch still open, even rows below the cap. A row already delivered, dead-lettered or cancelled keeps its state. Which cap applies is under `internal_error` in [CONFIGURATION.md](CONFIGURATION.md). To recover:
  1. Fix the cause.
  2. Reload or restart the connection.
  3. Replay a dead-lettered outbound row from the **Dead letters** page, or with `POST /dead-letters/replay` (see *The ERROR / dead-letter path* above). Both replay the dead rows in the scope you pick (a connection, a destination, or everything), not only this one. A batch holds outbound rows only, and that page lists dead outbound rows, so look there for batch rows whose messages the WARNING did not name. You can also replay each message, as in step 4.
  4. Replay a dead-lettered router or transform row by replaying its message, because the **Dead letters** page lists outbound rows only. Use **Replay** on the message's page in the web console, or `POST /messages/{message_id}/replay`. When a message has a dead row, replaying it re-queues its dead and pending rows and leaves its delivered rows alone. It never re-queues a row whose body retention has erased.

  Both replays need the `messages:replay` permission and step-up re-auth. `[approvals]` can also hold a **Dead letters** replay for a second approver.
- **A connection shows `failed`.** A connection that can't build or bind **at startup** (bad settings, a port already in use) is isolated as a degraded `failed` status instead of taking the engine down — every other lane keeps running ([ADR 0031](adr/0031-startup-connection-fault-isolation.md)). Fix the config/bind, then recover it: restart an inbound (`POST /connections/{name}/start`), or reload to rebuild a failed outbound. (Reload itself stays fail-fast — a broken config is rejected whole, never partially applied.)
- **Backlog growing.** A `queue_buildup` alert usually means a head is retrying its way toward the cap and blocking its FIFO lane, or the downstream is down. Check the destination, then inspect/purge or replay the blocking row.
- **Console can't reach the engine.** The API binds `127.0.0.1:8765` by default and requires auth; confirm the engine is serving (`python -P -X disable-remote-debug -m messagefoundry serve --config samples/config --db ./messagefoundry.db --env dev`), that the `messagefoundry-webconsole` distribution is installed and `[security].serve_web_console` has not been set to `false`, and that your browser is pointed at `https://` on that host/port's `/ui`.
- **Intake paused.** An `intake_paused` alert means the engine paused intake, because the staged backlog went over `[inbound].max_staged_depth` or free disk fell below `[retention].min_free_disk_mb`. Its `connection` names which, and which engine process paused: `intake:staged_depth` or `intake:disk_floor`, followed by `@node:<node_id>` or `@shard:<id>` when several processes share the store. Each process raises and clears its own alert. One that no process has raised for 20 minutes (longer after a failed check, as [CONFIGURATION.md](CONFIGURATION.md) says under the intake alerts), such as one left by a crashed or renamed node, is resolved by another engine process with an alert sink on the same store, where one runs; otherwise resolve it in the alert list. Not every source honours the pause (the `max_staged_depth` row under `[inbound]` in [CONFIGURATION.md](CONFIGURATION.md) says which), so the backlog can still grow. Nothing already received is lost. Clear the cause (a stalled router or transform, or a full volume) and intake resumes on its own (`[inbound]` in [CONFIGURATION.md](CONFIGURATION.md)). A pause has at least three exceptions, and each also stops a new pause of that kind from starting. A depth read that fails or is slower than its timeout leaves a depth pause as it was (the `max_staged_depth` row under `[inbound]`, which gives that timeout). So does a volume that answers more slowly than the disk probe's timeout, for a disk pause (the `min_free_disk_mb` row under `[retention]` in [CONFIGURATION.md](CONFIGURATION.md), which gives that one). After a WARNING that disk probes are stuck, a disk pause cannot end until a stuck probe returns and a new one succeeds. If none returns, a restart clears it, but a restart can block or be refused, so first read when one can work under `min_free_disk_mb`. CORRECTED 2026-12-05 (vault BACKLOG #8411): this entry said a slow volume holds a disk pause, but not that it also stops one starting, nor that a slow depth read holds a depth pause the same way.
- **A replaced CRL was refused.** A `crl_reload_refused` alert means the engine refused a replaced CRL file, so running TLS hops keep the copy they hold. A revocation added to the new file is not enforced on those hops yet. The alert's `remedy_class` says what to do, and the `crl_reload` ERROR line in the engine log gives the reason. Restart only when the class tells you to (`restart`, `no_issuer` or `retry`, or `unproven_signature` or `uncheckable_signature` once you have checked that every CRL in the file is one its CA signed, since the reload judges none after the one it reports) and the alert does not carry `start_refuses`. A `bad_signature` CRL is proven badly signed: fix the file, since a start that finds the same proof refuses it too, at any time. With any other class, or with that flag, a start can refuse the file too, and then the engine does not come up. That includes `not_provable`, although its remedy names a restart. Before a restart on `retry`, read the ERROR line: if it says the reload could not stage the file, a start can need the same private copy, so first check that the engine's account can write to its temporary directory. The alert resolves itself once the file is applied (the CRL paragraphs under `[cert_monitor]` in [CONFIGURATION.md](CONFIGURATION.md)).
- **An injected script was refused.** A `remote_debug_refused` alert means the engine refused a Python script. Another process on the host tried to run it inside the engine, through the interpreter's remote debugging. Nothing in the script ran. Treat it as a sign that something on the host can attach to the engine's process. Find out what did, and whether it was meant to. The audit log usually has a `remote_debug_refused` row for the same refusals, but a row can be lost, as the entry linked below says. Neither names a script; the engine log usually does, in a WARNING line. Nothing resolves this alert, so resolve it yourself once you know the cause. What the alert and the row carry, and how to count the refusals, is in the `remote_debug_enabled` entry of [SECURITY-LOOSENING.md](SECURITY-LOOSENING.md#remote_debug_enabled-and-remote_debug_unguarded-the-interpreter-accepts-a-script-from-another-process). The same entry says how to start the engine with the interface off.
- **A sandbox worker was refused.** A `sandbox_worker_refused` alert means a `[sandbox].mode = "subprocess"` worker for that inbound loaded a different graph from the one the engine serves. A worker runs the config module bytes the engine loaded, so a `*.py` edited on disk is no longer a cause. The usual cause is config code that reads an environment variable the worker is not given: list it in `[sandbox].pass_environment` and restart, as the alert says, since a reload does not clear it. Then replay the messages that failed meanwhile, and resolve the alert yourself. What you see when a worker ran other module bytes than the engine loaded, which a reload does clear, is under *Edit a config file only as part of a reload* in the `[sandbox]` section of [CONFIGURATION.md](CONFIGURATION.md).
- **Low disk / store growing.** `GET /status` reports DB size and free disk; a `storage_threshold` alert fires past `[retention].max_db_mb`. Tune retention in `[retention]` ([CONFIGURATION.md](CONFIGURATION.md)) — purges null PHI bodies while keeping the message/disposition rows, so counts and audit stay intact. The row is kept; its PHI columns — operator-attached `metadata` included — are blanked.

---

## Where to go next

- **Concepts in depth** — [MENTAL-MODEL.md](MENTAL-MODEL.md), [ARCHITECTURE.md](ARCHITECTURE.md) (diagrams: [architecture-diagram.md](architecture-diagram.md))
- **Narrative onboarding, install to production** — [EARLY-ADOPTER-GUIDE.md](EARLY-ADOPTER-GUIDE.md), [INSTALL-GUIDE.md](INSTALL-GUIDE.md), [SYSTEM-REQUIREMENTS.md](SYSTEM-REQUIREMENTS.md)
- **Connections reference** — [CONNECTIONS.md](CONNECTIONS.md), [ADR 0007](adr/0007-gui-manageable-connections-toml.md) (`connections.toml`)
- **Translation tables (code sets)** — [CODESETS.md](CODESETS.md), [ADR 0033](adr/0033-gui-manageable-code-sets.md)
- **Service settings & environments** — [CONFIGURATION.md](CONFIGURATION.md)
- **Validation tiers** — [HL7-VALIDATION.md](HL7-VALIDATION.md)
- **Run as a service** — [SERVICE.md](SERVICE.md)
- **Security, RBAC, TLS** — [SECURITY.md](SECURITY.md), [DEPLOYMENT.md](DEPLOYMENT.md)
- **PHI handling & encryption-at-rest** — [PHI.md](PHI.md)
- **VS Code extension** — [ide/README.md](../ide/README.md)
- **What's built vs. planned** — [FEATURE-MAP.md](FEATURE-MAP.md), [README.md](../README.md)
- **Design records** — [ADR 0001](adr/0001-staged-pipeline-architecture.md) (staged pipeline), [ADR 0004](adr/0004-payload-agnostic-ingress.md) (payload-agnostic ingress), [ADR 0010](adr/0010-handler-callable-db-lookup.md) (`db_lookup`), [ADR 0012](adr/0012-x12-edi-codec.md) (X12), [ADR 0014](adr/0014-alerting-rules-engine.md) (alerting rules)
