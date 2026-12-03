<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
<!-- Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors -->

# Containerizing the MessageFoundry engine

> **Not supported for v1.** The image runs Linux
> ([why](../docs/SYSTEM-REQUIREMENTS.md#linux-is-not-a-supported-v1-deployment-target)). Deploy v1
> as a Windows service ([SERVICE.md](../docs/SERVICE.md)).

The **headless engine** runs cleanly as an OCI container (ADR 0017 "container fast-follow"). This
directory holds the image, a Topology-A `compose.yaml`, minimal Kubernetes manifests, and a CI smoke.

**Only the headless engine containerizes** (asyncio/uvicorn/SQLite, no GUI dependency). The operator
console is the browser web console at `/ui`, a **separately released optional wheel**
(`messagefoundry-webconsole`) that these images do **not** install — a container serve therefore
soft-degrades to the JSON API only, with a warning (ADR 0143); an **explicit**
`[security].serve_web_console=true` against an image without that wheel is refused at startup instead of
degraded, so bake the wheel in before you turn it on. PySide6 is never in the image either: it
now backs only the standalone test harness, a host-side GUI client that reaches the engine over the
HTTP API.

**Concretely: `/ui` is not available on these images.** The wheel build copies only `messagefoundry/`
into the builder ([`Dockerfile`](Dockerfile)), so `messagefoundry_webconsole` is absent from the
runtime venv and the serve path turns the console off in place — **no `/ui` route is ever registered**,
and a browser pointed at it gets nothing. Operate a containerized engine through the **JSON API**, or
add the console wheel in a derived image (the `FROM messagefoundry:<version>` shape under
*Configuration* below) and turn it on there. That is what the images in this directory ship **today**;
it is not a statement about what a future image may carry.

Read [`docs/CONTAINER-EXPOSURE-EVALUATION.md`](../docs/CONTAINER-EXPOSURE-EVALUATION.md) first — it
establishes that the off-loopback security controls are already built; this is packaging + ops wiring.

## Image variants

| Image | Build | Use |
|---|---|---|
| **slim (default)** | `docker build -f docker/Dockerfile -t messagefoundry .` | Core engine + SQLite store. The build's default target. |
| **`-sqlserver`** | `docker build -f docker/Dockerfile --target runtime-sqlserver -t messagefoundry:sqlserver .` | Adds the OS-level Microsoft ODBC Driver 18 + `[sqlserver]` extra — needed **only** for the SQL Server store or the DATABASE / `db_lookup` connectors. |
| **`-postgres`** | `docker build -f docker/Dockerfile --target runtime-postgres -t messagefoundry:postgres .` | Adds the `[postgres]` extra (`asyncpg`), which the Postgres store needs. The `ha` compose profile and [`k8s/ha-postgres.yaml`](k8s/ha-postgres.yaml) run that store, so they need this variant; the slim default carries no `asyncpg`. |

Each is multi-stage, runs as **non-root uid 10001**, installs from per-profile **hash-locked**
requirements (`docker/locks/*.lock`, kept in sync with `uv.lock` by the DEP-1 step in
`.github/workflows/security.yml`), and is based on `python:3.14-slim-bookworm`, pinned by digest
(see the [`Dockerfile`](Dockerfile) header). The pin freezes the base's OS packages, so rebuilding
an old checkout does not pick up newer Debian fixes; build from a current release. The slim default omits
PySide6, dev tools, and ODBC; the SQL Server layer (the ODBC driver, installed from a Microsoft-EULA apt repo that the build removes again) is only in the `-sqlserver` variant.

## How the image starts the engine

The entry point is `tini -- /opt/venv/bin/python -I -X disable-remote-debug -u -B -m messagefoundry`.
The command you pass (`serve --config /config --env prod`) follows it. It is the interpreter and
not the `messagefoundry` console script, because a console script cannot pass an option to the
interpreter it starts.

- **`-I -X disable-remote-debug`** are the options the Windows service passes too.
  [`docs/SERVICE.md`](../docs/SERVICE.md#the-service-launch) says what each does. For the image it
  means a `PYTHONPATH` set with `-e` or in an orchestrator's manifest cannot decide what the
  engine imports, and the working directory, which is the writable store volume, is off the
  import path.
- **`-u -B`** give unbuffered output and no bytecode files. The engine's Python children repeat
  `-I` and `-B`, and take `-u` because the image sets `PYTHONUNBUFFERED`. The image's
  `PYTHONDONTWRITEBYTECODE` reaches no engine process; it stays for a shell started in the image.
- **The virtual environment is owned by root, and the engine runs as uid 10001.** So the engine's
  own account cannot add a file to `site-packages`, even where the root file system is left
  writable. Code planted there would run at every interpreter start. Uid 10001 owns only
  `/var/lib/mefor`; `/config` is root-owned too.

Two things undo this, and the engine refuses or reports each:

- **Overriding the entry point** (`--entrypoint messagefoundry`, or a `command:` that replaces it
  in Kubernetes) can start the engine without the options. Remote debugging is then on unless
  something turns it off, as at least these do: the start passes `-X disable-remote-debug`; or the start passes
  neither `-I` nor `-E`, as the `messagefoundry` console script does, and the container's
  environment sets `PYTHON_DISABLE_REMOTE_DEBUG` to a non-empty value, such as 1 (some shells
  delete a variable set to an empty value). The interpreter ignores that variable under
  either option, so an override that keeps `-I` and drops only `-X disable-remote-debug` has it
  on. With it on, under `enforce` the start refusal for it stops the engine unless
  `[security].allow_remote_debugging` accepts it (vault BACKLOG #2700). A start that goes on
  reports `interpreter_not_isolated` where the override drops `-I`, and `remote_debug_enabled`
  or `remote_debug_unguarded` while the interface is on. The refusal is stated in full in
  [`docs/SECURITY-LOOSENING.md`](../docs/SECURITY-LOOSENING.md#remote_debug_enabled-and-remote_debug_unguarded-the-interpreter-accepts-a-script-from-another-process),
  and the acceptance, which is for a developer's own start and never a deployment, in
  [its own section](../docs/SECURITY-LOOSENING.md#allow_remote_debugging--true----start-under-enforce-with-the-interpreters-remote-debugging-on).
- **A derived image that leaves the venv owned by uid 10001.** Install extra packages as root and
  switch back: `USER root`, then `RUN /opt/venv/bin/pip install ...`, then `USER 10001`. The engine
  reports `startup_directory_writable` when its account can write there.

`GET /security/posture` carries the reading in its `interpreter` block. The `docker-smoke` CI leg
reads it off a running container and tries the write. What each entry means is in
[`docs/SECURITY-LOOSENING.md`](../docs/SECURITY-LOOSENING.md#interpreter_not_isolated-startup_code_unexpected-and-startup_directory_writable-what-runs-in-the-interpreter-before-the-engine-does).

## Configuration — bake it in (recommended) or mount it carefully

The engine **executes your config `*.py` as its service account**, so `_assert_safe_config_source`
refuses a config dir or module that is **group/world-writable** *or* **owned by any uid other than
root or the engine's own** (uid 10001). **Root-owned is the safer of the two owners**: the engine's own
account then cannot rewrite the code it executes. Two ways to satisfy it. Neither covers trust
anchors: a CA baked into the image is refused at `enforce`, so mount those
([the overlay note under Residuals / gotchas](#residuals--gotchas)).

**1. Bake config into a derived image (recommended; immutable, matches ADR 0017).**
```dockerfile
FROM messagefoundry:<version>
COPY config /config
```
`COPY` writes the files root-owned by default and keeps their modes, so clear any group/world write
bit and make everything readable by the engine in the build context first
(`chmod -R a+rX,go-w config`): a root-owned file the engine cannot read stops the start, and the
engine's own config editors write theirs at 0600. The base image's `/config` directory is
root-owned as well. Deploy that image. It is the recommended path on Kubernetes because it is
immutable and byte-identical across replicas. A ConfigMap or projected volume has not been verified
against the guard: its root owner is accepted, but its directory mode may still be refused.

**2. Mount config read-only (Docker single-host).** The mount must be owned by root or uid 10001 and
not group/world-writable. Root-owned is the safer choice:
```sh
chmod -R a+rX,go-w ./config && sudo chown -R root:root ./config
docker run --read-only --tmpfs /tmp --cap-drop ALL --security-opt no-new-privileges:true \
  -v "$PWD/config:/config:ro" -v mefor-store:/var/lib/mefor ... messagefoundry:<version> serve --config /config --env prod
```
A **Docker-Desktop-on-Windows** bind mount surfaces as `0o777` and **will be refused** — bake instead.
A **Docker Desktop for Mac** bind mount reports an owner and mode the Mac does not enforce. The
key-file check finds a key file, such as the TLS key, not restricted on one that surfaces as a
mount of at least these types: `virtiofs`, `fakeowner`, and `fuse` with its subtypes such as
`fuse.grpcfuse`. Under the default `enforce` the engine then refuses to start; under `warn` the
TLS and connection key-file gates print a warning and it starts. `chown` or `chmod` on the Mac
does not clear the finding. Bake config in there, and
put TLS material on a named volume, as the `./tls` comment in [`compose.yaml`](compose.yaml) shows.
The config-source check reads the owner and mode the container sees, so a config mount that passes
it on a Mac is not thereby shown to be protected.
Under **rootless Docker or Podman, or userns-remap**, a host root owner appears inside the container
as an unprivileged uid and is refused; leave the files owned by your own user there, which maps to
root inside.

**What a root-owned config gives up.** The editors that write into the config directory (at least
the connection, code-set and `impact` rename editors on the command line) cannot write a root-owned
one, just as they cannot write a read-only mount. The web console's connection toggle is not one of
them: the store holds the flag, so it needs no write access to the directory.

**Pass `--read-only` on a plain `docker run`.** [`compose.yaml`](compose.yaml) and both Kubernetes
manifests set a read-only root file system; a bare `docker run` does not. The engine writes only
`/var/lib/mefor` (a volume) and `/tmp` (a tmpfs). Without `--read-only` the image is still safe
against one case that matters, described under
[How the image starts the engine](#how-the-image-starts-the-engine) above.

`env()` value files resolve under `/config/environments/<env>.toml` (the image sets
`MEFOR_ENVIRONMENTS_BASE_DIR=/config`), so mount/bake your whole config repo at `/config`.

## Run

- **Docker single host:** [`compose.yaml`](compose.yaml) — Topology A (in-process TLS). Copy
  `secrets.env.example` → `secrets.env`, drop a cert/key under `./tls`, point `./config` at your repo,
  and read topology A below for the revocation attestation `docker compose` requires. Like the
  Kubernetes manifests, the `engine` and both `ha` engines carry a block *what an enforcing start
  needs* of commented entries (the alert channel, verified-TLS log forwarding and the retention
  bounds, and for the `ha` engines the store CRL); as shipped `serve --env prod` refuses to start,
  so uncomment each with your value and put the trust files it names under `./config/pki/`, which
  is on a bind mount, as [the overlay note under Residuals / gotchas](#residuals--gotchas) needs. Each
  `ha` engine also mounts its own named log-spool volume, live as shipped.
- **Kubernetes (single-node):** [`k8s/statefulset.yaml`](k8s/statefulset.yaml) + [`k8s/secret.example.yaml`](k8s/secret.example.yaml)
  — in-process TLS, a PVC for the SQLite store, secrets via `secretKeyRef`. Set every `image:` field (at least `revocation-attestation-check`, `tls-dir`, `copy-tls` and
  `engine`) to your config-baked image.
  An enforcing start needs more than the bind, and the manifest's block *what an enforcing start
  needs* names at least the alert channel, verified-TLS log forwarding and the retention bounds as
  commented entries. As shipped the engine refuses to start; uncomment each entry with your value. **Mount** the syslog CA and CRL it names at `/config/pki/`,
  through the manifest's commented `pki` Secret volume, and with them every other trust anchor you
  would have baked, such as a connection's `tls_ca_file`: a CA baked into the image is refused
  ([the overlay note under Residuals / gotchas](#residuals--gotchas) says why), and that mount hides
  anything baked under `/config/pki/`. And
  add the Secret's `tls-revocation-attested` key, without which the pod does not start: the kubelet
  refuses the pod with `CreateContainerConfigError`, at the first container that reads it. The HA manifest below,
  `k8s/ha-postgres.yaml`, requires the same key. Set it only
  if your PKI enforces revocation ([SECURITY.md, API revocation gate](../docs/SECURITY.md#api-revocation-gate)),
  and to a value that reads as true (`1`, `true`, `yes` or `on`). A value such as `0` passes the
  kubelet, and each manifest's `revocation-attestation-check` initContainer then exits 1 naming the
  gate: the pod stays in `Init:CrashLoopBackOff` and the engine never starts, rather than the engine
  itself crash-looping. Every value in `k8s/secret.example.yaml` ships commented out, so applying it
  unedited creates a Secret the kubelet refuses the pod over, not one whose placeholders crash-loop
  the engine.
- **Kubernetes (multi-node active-passive HA):** [`k8s/ha-postgres.yaml`](k8s/ha-postgres.yaml) — a
  Postgres-backed `replicas: 3` Deployment with `[cluster].enabled`, a PodDisruptionBudget, and
  lease-TTL-aware grace (ADR 0047). Read [`docs/CLOUD-DEPLOYMENT.md`](../docs/CLOUD-DEPLOYMENT.md)
  (the Postgres-led cloud guide, MLLP L4-LB recipe, and edge-relay topology) and
  [`docs/CLOUD-PHI-HIPAA.md`](../docs/CLOUD-PHI-HIPAA.md) (the cloud HIPAA posture) before deploying it.
  Like the single-node manifest it carries a block *what an enforcing start needs* of commented
  entries, which adds the store CRL, and it mounts a writable `log-spool` volume, since these pods
  have no PVC.
  For a local taste of the HA shape: `docker compose --profile ha up` (adds a Postgres + a PAIR of
  clustered engines — `engine-ha` + `engine-standby` — that share one leader lease, so you can stop the
  leader and watch the other promote; the default `docker compose up` stays single-node SQLite, unchanged).
  The local Postgres serves TLS from `./pg-tls`, and the engines pin its CA as
  `./config/pki/store-ca.pem`; `compose.yaml` says what each file must hold and how to own it. The
  default `engine` has no profile, so it starts beside the pair; `compose.yaml` says how to run the
  pair alone, and which host port publishes the pair's MLLP, and when.
  Build the `runtime-postgres` variant first, beside the slim default and from the same checkout
  (see *Image variants*): at least the `ha` engines, `schema-provision` and
  `revocation-attestation-check-ha` run `messagefoundry:postgres`,
  and compose has no `build:` key to make it for you.

## Exposure topologies (see the evaluation §1)

- **(A) In-process TLS — default shipped posture.** Engine binds `0.0.0.0:8443` with `tls_cert_file`/
  `tls_key_file`; MLLP runs `tls=True`. Self-contained, fewest moving parts. Off loopback it also
  needs your revocation attestation, `MEFOR_TLS_REVOCATION_ATTESTED=1`, on the rule
  [SECURITY.md, API revocation gate](../docs/SECURITY.md#api-revocation-gate) states.
  `compose.yaml` passes it by compose substitution with no default, so `docker compose` refuses to
  start until you export it or put it in a `.env` beside `compose.yaml` (an `env_file:` does not
  feed substitution, and passing `--env-file` reads the named file instead of that `.env`, so keep
  every substituted value, at least this one and the Postgres password, in the file substitution
  reads; the `ha` engines read the same `MEFOR_STORE_PASSWORD` substitution the Postgres service
  does, so a `MEFOR_STORE_PASSWORD` line in `secrets.env` feeds only the default `engine`; the
  `x-ha-engine-env` comment in `compose.yaml` names at least some of what can still split
  them). The
  `revocation-attestation-check` service refuses a value that does not read as true, such as `0`.
  `docker compose up` and `docker compose --profile ha up` run that check before they start the
  default `engine`, and `docker compose logs revocation-attestation-check` shows why it refused. The
  `ha` engines run `messagefoundry:postgres`, so they wait instead on
  `revocation-attestation-check-ha`, the same check in that image; read its logs for them. Not
  every command runs either check: at least `docker compose up --no-deps <engine>` and
  `docker compose run --no-deps` skip it. Never start a serving engine with `--no-deps`; the
  comment on that service in `compose.yaml` says why. Set it only if your PKI enforces revocation;
  the file never sets it for you.
- **(B) Reverse-proxy / same-pod sidecar — k8s-preferred.** Engine stays on loopback behind the
  sidecar, declared with `tls_terminated_upstream=true` + `trusted_proxies=[…]` +
  `plaintext_upstream_hop_acknowledged=true`, because with no `tls_cert_file` that hop is
  plaintext; the sidecar does TLS + mTLS + OCSP-must-staple revocation. The engine bound to
  `127.0.0.1` never trips the exposed-bind gate. A proxy in front still owes the declarations
  [SECURITY.md, Plaintext proxy hop](../docs/SECURITY.md#plaintext-proxy-hop) lists, among them
  `[security].web_console_public_address`, and a terminator in another pod or on another host
  needs more, as the same section says.

Reaching the engine through a published port requires binding **off-loopback inside the container**
(Docker NAT forwards to the container interface, not its loopback). Startup then requires an operator
certificate (A) and its revocation attestation, or it **refuses to start** — by design.

## Volumes & secrets

- **Store (PHI at rest):** a **named volume / PVC**, never the ephemeral layer — the at-least-once
  invariant only holds if the store survives a restart. Mount the writable **directory** holding
  `messagefoundry.db` (WAL writes `-wal`/`-shm` siblings beside it). The image defaults
  `MEFOR_STORE_PATH=/var/lib/mefor/messagefoundry.db`. Set `MEFOR_STORE_ENCRYPTION_KEY` (base64 32 bytes,
  `messagefoundry gen-key`): `serve` refuses a keyless store by default. The manifests also set
  `MEFOR_STORE_REQUIRE_ENCRYPTION=true`, which keeps that refusal in force past the audited opt-out
  and encrypts nothing itself; [PHI.md](../docs/PHI.md#3-encryption-at-rest) §3 states the rule.
- **Log spool (possibly PHI at rest):** the compose `ha` engines' `mefor-spool-ha` and
  `mefor-spool-standby` volumes, the `log-spool` emptyDir in `k8s/ha-postgres.yaml`, and the
  `log-spool` directory the other engines keep on the store volume hold the off-box forwarder's
  unsent log records. `MEFOR_STORE_ENCRYPTION_KEY` does not cover them, so put them on an
  encrypted volume or node disk that only the engine's account can read;
  [PHI.md §2](../docs/PHI.md#2-where-phi-lives--data-at-rest-inventory), *Off-box forwarder
  spool*, is the inventory row.
- **Secrets** (`MEFOR_STORE_ENCRYPTION_KEY`, `MEFOR_API_TLS_KEY_PASSWORD`, `MEFOR_STORE_PASSWORD`, …):
  the engine reads these from **env vars**. On k8s inject via `secretKeyRef` (clean). On Docker use
  `env_file` (gitignored), except the `ha` engines' `MEFOR_STORE_PASSWORD`, which `compose.yaml`
  sets from the substitution the Postgres service reads (the Topology A note above) — note plain env is visible in `docker inspect`; prefer a secrets manager for
  production. At least the engine's own secret settings other than the store key, and every
  `MEFOR_VALUE_*` value, can instead come from a **secrets directory**, one file per setting,
  mounted read-only and named by `MEFOR_SECRETS_DIRECTORY`, which `docker inspect` shows as a path
  only. Which settings it supplies, and which it does not, are listed in
  [CONFIGURATION.md](../docs/CONFIGURATION.md#the-secrets-directory-mefor_secrets_directory).
  `compose.yaml` carries it commented out, with the ownership and modes the engine requires.
  On the `ha` profile, `engine-ha`, `engine-standby`, `schema-provision` and `postgres` always
  carry the store password in `environment:`, so `docker inspect` shows it on them whatever
  secrets source you use; a secrets-directory file of that name still wins over the variable
  inside an engine.
- **TLS cert/key:** mount **read-only**; never bake into an image layer. The API key may be
  passphrase-encrypted (`MEFOR_API_TLS_KEY_PASSWORD`). Under the default `enforce` the engine
  refuses a group-readable key file ([PHI.md](../docs/PHI.md) §2, *Key files*, which also says what
  the Kubernetes manifests do about it). A Compose bind mount keeps the host's owner and mode, so own
  the files by uid 10001 at mode `0600`; `compose.yaml` gives the commands.

## Healthcheck, signals, rotation

- **Healthcheck:** `GET /health` is tokenless and always 200 — a **liveness** signal (it answers before
  the engine finishes starting; there is no unauthenticated readiness endpoint). The image probe uses
  `curl -k https://127.0.0.1:${MEFOR_API_PORT:-8765}/health`, which is 8443 under compose and the k8s
  manifests (the container presents its own, often self-signed, cert on loopback, so `-k`/`--cacert`
  is **mandatory**). It has no cleartext fallback, so a container whose TLS is broken reports
  unhealthy (BACKLOG #1179).
  **CORRECTED 2026-10-20:** this said the probe then fell back to `http://127.0.0.1:8765/health`.
- **Graceful shutdown:** PID 1 is `tini`, which forwards `SIGTERM` → uvicorn lifespan → `engine.stop()`
  (drains MLLP clients within the `_CLIENT_SHUTDOWN_GRACE` bound). Give the orchestrator a stop grace of
  **≥30s** (`stop_grace_period` / `terminationGracePeriodSeconds`) to cover the ordered teardown — the
  budget grows with the graph (≈10s graph-quiesce + ~5s per MLLP listener + store-close margin, drained
  serially), so raise it for many-listener graphs. A fully graceful shutdown exits **0**; **143**
  (128+SIGTERM) is also fine; **137** means it was SIGKILLed (grace exceeded = ungraceful).
- **Cert rotation:** the **API** TLS context is built once at startup, so an API-cert renewal needs a
  **container restart** (rolling restart across instances). On the Kubernetes manifests it needs a new
  **pod**, such as `kubectl rollout restart`: `copy-tls` copies the Secret only when a pod starts, so
  a restart of the engine container alone reads the old copy. **MLLP** certs reload on `POST /config/reload`,
  but on the Kubernetes manifests a reload re-reads the old copy too, so a rotated connection key
  copied through `copy-tls` also needs a new pod.

## Residuals / gotchas

- **MLLP-over-TLS is effectively mandatory.** A non-loopback MLLP listener without `tls=True` is refused
  at wiring time. Set `tls=True` + cert/key on each `MLLP()`. The MLLP key must be **unencrypted** unless
  the connection sets **`tls_key_password`** (env-sourced — added with this work, parity with the API key).
- **Do not publish raw-TCP / X12 ports without TLS.** Those two listeners are **plaintext-only** (they
  have no `tls=` option), but they **are** exposed-gated since PR #558: `check_tcp_tls_exposure` refuses a
  non-loopback raw-TCP/X12 bind at startup — the same exposed-gate that already covers MLLP, the DICOM
  C-STORE SCP, and HTTP (`check_mllp_tls_exposure` / `check_dimse_tls_exposure` / `check_http_tls_exposure`).
  Because raw-TCP/X12 have no TLS to enable, the only way past the gate is a loopback bind, OS-level
  firewall/segmentation, or `serve --allow-insecure-bind` (a loud dev-only escape) — keep them
  loopback-bound or front them with a TLS-terminating TCP proxy.
- **Keep `require_mfa=true`, the default.** It covers directory accounts too
  ([the rule](../docs/SECURITY.md#multi-factor-authentication-totp-wp-14)). An exposed instance with
  `require_mfa=false` is **refused at startup** under the shipped `enforce`, unless
  `[security].allow_single_factor_admin_when_exposed` is set.
- **Never bake `MEFOR_ALLOW_INSECURE_TLS`.** It is a dev / trusted-lab switch;
  [the escape hatch](../docs/DEPLOYMENT.md#the-mefor_allow_insecure_tls-escape-hatch) says what it
  means.
- **Below an overlay `/`, keep every trust anchor on a mount of its own** (vault BACKLOG #8509).
  `/` is an overlay mount in nearly every Docker or Kubernetes container. The Linux path check reads
  the file system type of every directory from `/` down, and does not vouch for overlay (the
  `POSIX_TRUSTED_FS` comment in `messagefoundry/auth/anchor_path.py` says why). It passes over an
  overlay at `/` itself, and nowhere else, only under the overlay root rule, which
  `posix_path_verdict` in that file states. For a deployment that comes to this:
  - **What can pass.** An anchor whose file is on another mount of type ext2, ext3, ext4, xfs, btrfs
    or tmpfs, with no link on its path on the overlay and no other kind of mount on the way. Examples
    are a bind mount of a folder or of the one file from such a disk, a named volume on one, and a
    Kubernetes Secret volume, which is a tmpfs. Every other check still applies, at least to the
    owner and mode of the file and of each folder on its path, the overlay's own folders included.
  - **What cannot.** A file baked into the image, since it is on the overlay, and a file on any other
    mount type, such as NFS, CIFS, FUSE, 9p or virtiofs. That includes a Docker Desktop bind mount
    from the Mac or Windows host, and a container whose `/` is `fuse-overlayfs`, as rootless
    ones can be. Such a file answers *could not settle*. At `enforce` that is refused, unless the
    refusal offers a pin, naming the setting and the file's digest, and you set that pin; check the
    digest against the CA first. An anchor the engine reads again by path
    (`loads_verified_bytes=False` in `messagefoundry/auth/trust_anchors.py`) takes no pin escape.
    That includes `[logging].forward_tls_ca_file`, and an enforcing PHI start needs verified-TLS log
    forwarding, which needs that file.
  - **What is refused whatever the mount or the pin.** A file the engine cannot read is refused
    first, in either mode. Of the files it reads, at least these have a definite finding: one where
    another account owns the file or a folder on its path, one whose path others can write, an entry
    missing from a shared sticky folder such as `/tmp`, and a type or write-bit finding on a file
    the path continues past. At `enforce` each of those is refused whatever the pin; at `warn` each
    only warns.
    [How the trust-anchor path check judges a POSIX path](../docs/CONNECTIONS.md#how-the-trust-anchor-path-check-judges-a-posix-path)
    states the last two, with the fix for each and where a location passes.
  - **`[security].enforcement = warn` is no substitute for a mount.** That dial is not scoped to this
    check: it downgrades the serve-gate refusals to warnings, at least the cleartext off-box bind,
    open-egress and single-factor-at-exposure ones, and honours `--allow-insecure-bind` and
    `MEFOR_ALLOW_INSECURE_TLS` again (`security_loosenings()`, and `enforcement = warn` in
    [SECURITY-LOOSENING.md](../docs/SECURITY-LOOSENING.md)).
  - **What the overlay root rule does not judge.** It trusts whoever supplies the root file
    system, because that party supplies the engine's own code too. So a lower layer of that overlay
    on a network or FUSE file system is not judged. The rule covers any host whose `/` is overlay,
    not only a container. Where the engine's code comes from somewhere else, such as a volume, or
    another disk on a live or `overlayroot` host, that reason does not hold, so use the rule there
    only if you trust every layer of `/`. The kernel is asked about the anchor's own mount alone;
    each mount between it and `/` is typed from the mount table. The kernel claims behind the rule
    are not measured, at least what a mount detached from another namespace, or a lower layer
    changed while mounted, would show the check.
  - **What was measured.** On a local Docker container, the check passed an anchor on an ext4
    volume, on a tmpfs and on a single-file mount, and refused one on the overlay and one reached by
    a link on it. The `docker-smoke` CI leg (below) starts the engine both ways. The Kubernetes
    shapes are derived from the code, not measured on a cluster.
- **Cert-expiry monitor skips `env()`-referenced cert paths.** Use literal paths for any cert you want the
  built-in expiry alert to watch (the `[api]` cert is always literal and covered).
- **In-engine TLS revocation is delegated** (ADR 0002). For enforced revocation use Topology B with an
  OCSP-must-staple terminator.

## CI

The `docker-smoke` job in [`.github/workflows/ci.yml`](../.github/workflows/ci.yml) builds the slim image
and a baked test image ([`smoke/`](smoke/)), serves it loopback + signed in, sends one synthetic ADT^A01
over MLLP, asserts it finalizes to **PROCESSED** (not merely RECEIVED), and verifies a graceful
`docker stop`. It is the engine's first non-Windows runtime gate. Its container's `/` is an
overlay mount and it starts at `enforce`, with the forwarding CA on a bind mount. Before that start
it makes one on an empty store with the CA copied onto the overlay, which must be refused, naming the
overlay mount ([the overlay note under Residuals / gotchas](#residuals--gotchas)).
