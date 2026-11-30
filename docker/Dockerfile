# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
# syntax=docker/dockerfile:1
#
# MessageFoundry headless ENGINE image (ADR 0017 "container fast-follow").
#
# This image is the headless ENGINE only: a pure asyncio/uvicorn/SQLite service with no GUI dependency
# (see docs/CONTAINER-EXPOSURE-EVALUATION.md). The browser ops console is a separately released optional
# wheel (messagefoundry-webconsole) that is NOT installed here, so a container serve soft-degrades to the
# JSON API only with a warning (ADR 0143). PySide6 is never in the image either — it now backs only the
# standalone test harness, a host-side GUI client that reaches the engine over the HTTP API.
#
# Build the slim default (core + SQLite store):
#     docker build -f docker/Dockerfile -t messagefoundry .
# Build the SQL Server variant (adds the OS-level MS ODBC Driver 18 + the [sqlserver] extra, for the
# SQL Server store OR the DATABASE / db_lookup connectors):
#     docker build -f docker/Dockerfile --target runtime-sqlserver -t messagefoundry:sqlserver .
# Build the Postgres variant (adds the [postgres] extra, asyncpg, for the Postgres store that the `ha`
# compose profile and docker/k8s/ha-postgres.yaml run; the slim default carries no asyncpg):
#     docker build -f docker/Dockerfile --target runtime-postgres -t messagefoundry:postgres .
#
# Each installs from per-profile, hash-locked requirements (docker/locks/*.lock) — NOT the all-extras
# requirements.lock, which would drag the harness's PySide6 + dev tools into a runtime image. The locks
# are kept in sync with uv.lock by the DEP-1 step in .github/workflows/security.yml.

# Pinned to Debian 12 "bookworm": a mature base whose Microsoft ODBC repo (the -sqlserver variant) is
# well-supported. Debian 13 "trixie" signs its MS repo with a key absent from the legacy microsoft.asc
# bundle, which trixie's strict `sqv` then rejects — bookworm avoids that. Bump deliberately, not by
# floating the tag.
#
# The ONE registry base, pinned BY DIGEST (BACKLOG #1193). A tag alone is mutable: the registry can
# serve a different image under the same name tomorrow. The digest is the multi-arch index digest for
# the tag beside it, so each platform pulls its own image under one pin. Every other stage descends
# from this one, directly or through builder-base or runtime-base, so there is a single line to move.
# It is written out literally, not through an ARG, because Dependabot cannot follow an interpolated
# tag; its `docker` entry in .github/dependabot.yml moves the digest when the tag gets a security
# rebuild. The pin also freezes the base's Debian packages: a fix reaches the image only when that
# digest moves, and a build from an older checkout keeps that checkout's digest.
#
# CA STORES (BACKLOG #3905, GHSA-6q48-6c7w-9gw2). The base holds at least three CA bundles no
# lock controls: Debian's ca-certificates in /etc/ssl/certs, the certifi the system pip vendors,
# and the same inside the ensurepip pip wheel, which is where the pip that `python -m venv` puts in
# /opt/venv comes from. The certifi installed into /opt/venv is the locked one in docker/locks/.
#
# INSPECTED 2026-10-26, linux/amd64 ONLY (engine PR 2558): under the index
# sha256:9974e24551f9e7ca172cf284d85b8ab3e031d22d945f7026ede7a8279118c9f1, the amd64 manifest
# (recorded only as 0a8fba2d...) carried "emSign ECC Root CA - G3" in none of the three
# (ca-certificates 20250419~deb12u2, pip 26.2.2). Under the index it replaced,
# sha256:48b13b003dda20b16f9442b8475aa05fe21bf6579a8c881db92ffb4d8fd20f83, the amd64 manifest
# sha256:a66d3a463d0be3cc537c269b0d3418746dda512417a975559a0eaa8a6406baaf carried it in all three.
# No other platform under either index was inspected.
#
# Any digest on the FROM line that no INSPECTED paragraph above names is uninspected, whatever the
# paragraphs below say: each records the pin one PR set, and the FROM line can move to a digest none
# of them names. Nothing checks this: tests/test_container_build_pins.py refuses only the known-bad
# digests, so check this block against the FROM line when it moves.
#
# NOT INSPECTED, THE PIN ENGINE PR 2778 SET: the index
# sha256:516b51cb9db2ef061e465c803e50f64361b82cefd91e525b889b967b83e83527, set by that PR
# (Dependabot, opened 2026-11-04). The Lander's review of that PR recorded on 2026-11-04, in its
# hold comment (issuecomment-6629228552): the tag python:3.14-slim-bookworm unchanged, 516b51cb
# the official image for that tag that day, built from the same docker-library revision, with
# Python 3.14.10 and the same 69 Debian packages at the same versions on linux/amd64,
# ca-certificates 20250419~deb12u2 among them. That record holds no CA-bundle reading, and a
# Debian package list cannot show the two pip-vendored certifi bundles at all. It is a record of
# 516b51cb only.
#
# NOT INSPECTED, THE PIN ENGINE PR 2943 SET: the index
# sha256:3fe1a0b6c2d6b2ebb572906cdabeca75aeb558c0c17db5ffefbcf8094871c32b, set by that PR
# (Dependabot, opened 2026-11-14). Neither this header nor that PR's hold comment records a
# CA-bundle reading or a package comparison of this digest, on any platform, so neither says which
# CA roots any of its bundles trusts, the three bundles named above or any other. The 516b51cb
# package list does not carry over to it. The Lander's hold comment on that PR
# (issuecomment-6872517695, 2026-11-14) recorded that 3fe1a0b6 is the digest Docker Hub served for
# the unchanged tag that day, with Python 3.14.10, and that its Debian base moved from 2026-10-27 to
# 2026-11-04. Its "supply chain checks out" covers which digest the tag served and that the bump
# changes one line, not what the image trusts.
FROM python:3.14-slim-bookworm@sha256:3fe1a0b6c2d6b2ebb572906cdabeca75aeb558c0c17db5ffefbcf8094871c32b AS python-base

# ---- builder-base: build the engine wheel from source (shared by every profile) -----------------
FROM python-base AS builder-base
ENV PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PIP_NO_CACHE_DIR=1
WORKDIR /src
# The build frontend comes from the SAME hash-pinned lock that ci.yml's packaging job and release.yml's
# build steps install, so the image builds its wheel with the tooling the release uses. The base
# image's bundled pip installs it; no unpinned pip is fetched. The lock is the whole release-tools
# group (sigstore and the SBOM tools too), installed into this throwaway stage's system Python; none
# of it reaches /opt/venv or the runtime image. It needs a wheel for the build platform for every
# package in it; CI builds amd64 only. `--require-hashes` covers that lock. PEP 517 isolation then
# installs the backend from pyproject.toml's [build-system] `==` pin, with no hash, exactly as CI and
# the release do (BACKLOG #1546).
COPY ci/locks/release-tools.lock /tmp/release-tools.lock
RUN python -m pip install --require-hashes -r /tmp/release-tools.lock
# Only what the wheel build needs (version is single-sourced from messagefoundry/__init__.py; PEP 639
# license-files are LICENSE, NOTICE and messagefoundry/_vendor/defusedxml/LICENSE, the last copied
# with the package). Copying these before the package keeps the layer cache warm. CORRECTED
# 2026-11-26 (BACKLOG #5472): this read "license-files are LICENSE + NOTICE".
COPY pyproject.toml README.md LICENSE NOTICE ./
COPY messagefoundry ./messagefoundry
RUN python -m build --wheel --outdir /wheels .

# ---- builder (core / SQLite): venv = core deps (hash-locked) + the engine wheel ------------------
FROM builder-base AS builder
COPY docker/locks/requirements-core.lock /tmp/req.lock
RUN python -m venv /opt/venv \
 && /opt/venv/bin/pip install --require-hashes -r /tmp/req.lock \
 && /opt/venv/bin/pip install --no-deps /wheels/messagefoundry-*.whl

# ---- builder-sqlserver: venv = core+sqlserver deps (hash-locked) + the engine wheel --------------
FROM builder-base AS builder-sqlserver
COPY docker/locks/requirements-sqlserver.lock /tmp/req.lock
RUN python -m venv /opt/venv \
 && /opt/venv/bin/pip install --require-hashes -r /tmp/req.lock \
 && /opt/venv/bin/pip install --no-deps /wheels/messagefoundry-*.whl

# ---- builder-postgres: venv = core+postgres deps (hash-locked) + the engine wheel ----------------
FROM builder-base AS builder-postgres
COPY docker/locks/requirements-postgres.lock /tmp/req.lock
RUN python -m venv /opt/venv \
 && /opt/venv/bin/pip install --require-hashes -r /tmp/req.lock \
 && /opt/venv/bin/pip install --no-deps /wheels/messagefoundry-*.whl

# ---- runtime-base: hardened common runtime (no venv yet — copied by the final stages) ------------
FROM python-base AS runtime-base
# tini = a real PID 1 that forwards SIGTERM, so `docker stop` triggers uvicorn's graceful shutdown ->
# the ASGI lifespan -> engine.stop() (drains MLLP clients within _CLIENT_SHUTDOWN_GRACE). Without it a
# shell PID 1 would swallow SIGTERM and the stop would be ungraceful. curl = the HEALTHCHECK probe.
RUN apt-get update \
 && apt-get install -y --no-install-recommends tini curl \
 && rm -rf /var/lib/apt/lists/*
# Non-root, fixed UID. /var/lib/mefor is the ONLY path the engine writes under a read-only root fs:
# the SQLite store lives there, and WAL writes -wal/-shm SIBLING files next to the DB, so it must be a
# writable DIRECTORY (a single writable file mount is not enough). /config is the read-only config-repo
# mount. Everything else stays read-only; /tmp is provided as a tmpfs at run time.
#
# THIS STEP GIVES THE RUNTIME UID /var/lib/mefor ONLY (vault BACKLOG #2701): the engine writes it.
# /config stays root-owned: the config-source guard trusts root as an owner (vault BACKLOG #2759),
# and a root-owned config directory is one the engine's own account cannot add a module to. The
# venv is NOT owned by the runtime uid either: the final stages copy it root-owned, so the engine's own
# account cannot add a .pth file or a sitecustomize module to site-packages even where the root
# file system is left writable (a plain `docker run` with no --read-only).
#
# OWNER-ONLY (BACKLOG #6181): at least the store and its WAL siblings live here, and by default the
# minted TLS pair and the log spool too, so no other unprivileged account in the container may list
# or enter it. A new, empty Docker volume mounted here, named or anonymous, copies this mode. A
# mount that does not copy it keeps its own: at least a bind mount, an existing volume, and a
# Kubernetes volume, which the kubelet sets under fsGroup, so this line does not reach the shipped
# manifests' store volume. The engine makes a MISSING state directory 0755 so another account can
# read the certificate it pins (messagefoundry/api/tls.py, _make_state_dir); this one exists, so it
# keeps 0700. In the container, read that certificate as uid 10001, which `docker exec` uses by
# default. ROOT IS NOT KEPT OUT: it can enter, or change the mode or owner, with any one of at least
# CAP_DAC_OVERRIDE, CAP_DAC_READ_SEARCH, CAP_FOWNER, CAP_CHOWN or CAP_SETUID; the shipped compose
# file and Kubernetes manifests drop all capabilities. An engine run as any unprivileged uid other
# than 10001 can no longer reach anything below this directory, a volume mounted there included,
# such as the log-spool emptyDir docker/k8s/ha-postgres.yaml mounts with nothing at this path
# itself.
RUN useradd --uid 10001 --create-home --shell /usr/sbin/nologin mefor \
 && mkdir -p /var/lib/mefor /config \
 && chown -R 10001:10001 /var/lib/mefor \
 && chmod 0700 /var/lib/mefor
# The engine is started in isolated mode by the ENTRYPOINT below, which ignores every PYTHON*
# variable, so it gets unbuffered output and no bytecode from -u and -B there. Its Python children
# (an engine shard under `supervise`, the sandbox worker) repeat -I and -B, and take -u because
# PYTHONUNBUFFERED is set here (messagefoundry/childenv.py). PYTHONDONTWRITEBYTECODE reaches no
# process that reads it; it stays for a shell started in the image.
ENV PATH="/opt/venv/bin:$PATH" \
    PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    # Absolute store path on the writable volume — independent of WORKDIR, so a read-only root fs is fine.
    MEFOR_STORE_PATH=/var/lib/mefor/messagefoundry.db \
    # Anchor per-environment env() value files at the mounted config repo (env()s resolve under
    # /config/environments/<env>.toml) regardless of WORKDIR — avoids silently-empty env() values.
    MEFOR_ENVIRONMENTS_BASE_DIR=/config
# WORKDIR is writable so a relative File-output / store path still lands on the volume, not a read-only layer.
WORKDIR /var/lib/mefor
USER 10001
# API (TLS; plaintext only to a proxy on the engine's loopback) + MLLP data plane. Documentation only; publish per topology.
EXPOSE 8443 8765 2575
# Liveness probe: GET /health is tokenless and always 200 (it answers even before the engine finishes
# starting, so it is a pure liveness signal, not readiness; there is no unauthenticated readiness
# endpoint).
#
# ONE ARM, https ONLY. There is deliberately NO cleartext fallback: it would downgrade the probe to
# http on any TLS failure, so a container with broken TLS still reported healthy. Why that is a
# defect on a shipped artifact is recorded once, in BACKLOG #1179.
#
# PORT: this reads ONE of the four precedence layers. load_settings resolves CLI > env > file >
# default; the probe reads MEFOR_API_PORT (the env override for [api].port) and falls back to the
# engine's own default, 8765. compose and docker/k8s/*.yaml both move the port to 8443 that way, so
# the probe follows them. THE OTHER TWO LAYERS ARE INVISIBLE TO IT: `serve --port 9443` in an
# overridden command, or [api].port in the mounted /config, leaves a working engine behind a
# permanently failing probe. Move the port either of those ways and override this HEALTHCHECK too
# (a compose `healthcheck:` block, or `docker run --health-cmd`). Under `supervise --shards` each
# shard binds <base>+offset, so this probe covers the base shard only. The k8s manifests declare
# their own probe and never consult this one.
#
# -k IS NOT THE FALLBACK. Since ADR 0172 an engine with no configured certificate mints a
# self-signed pair and serves https, so the container presents an untrusted cert on its own
# loopback. -k skips VERIFICATION on a hop that never leaves the container's network namespace; it
# does not skip encryption and it cannot reach a cleartext socket.
#
# NOT COVERED, deliberately: [api].tls_terminated_upstream with no [api].tls_cert_file, where a
# proxy terminates TLS in front and the engine speaks plaintext to it. ADR 0172 mints nothing there, so that deployment must
# override this HEALTHCHECK rather than have the image infer a plaintext hop from a TLS failure.
HEALTHCHECK --interval=30s --timeout=5s --start-period=30s --retries=3 \
  CMD curl -fsS -k "https://127.0.0.1:${MEFOR_API_PORT:-8765}/health" || exit 1
# tini reaps + forwards signals; the rest is the engine CLI, run as `python -m messagefoundry` so the
# interpreter options reach the interpreter (the `messagefoundry` console script cannot pass one).
# Default prints serve usage; real deployments override the command, e.g.:
#     serve --config /config --env prod
#
# THE OPTIONS (vault BACKLOG #2701, #2700) are kept in step with the Windows installer by
# tests/test_isolated_launch.py, and docker/README.md says what each does. Particular to the image:
#   - `-m` would search the working directory first, and WORKDIR is the writable store volume. -I
#     keeps it off the import path.
#   - -u and -B stand in for the two PYTHON* variables above, which -I makes the engine ignore.
#   - The interpreter is named by its full path, so a PATH set at run time cannot choose another.
ENTRYPOINT ["tini", "--", "/opt/venv/bin/python", "-I", "-X", "disable-remote-debug", "-u", "-B", "-m", "messagefoundry"]
CMD ["serve", "--help"]

# ---- runtime-sqlserver: the default runtime + the OS-level Microsoft ODBC Driver 18 -------------
# pyodbc (pulled transitively by the [sqlserver] extra's aioodbc) needs the OS-level msodbcsql18 +
# unixODBC, which are NOT pip-installable. Same Microsoft apt repo the CI sql-server leg and
# scripts/dev/sqlserver-docker.ps1 use. Only adopters using the SQL Server store or the DATABASE /
# db_lookup connectors need this variant; the slim default avoids the Microsoft EULA layer + bloat.
FROM runtime-base AS runtime-sqlserver
USER root
# The prod.list pins `signed-by=/usr/share/keyrings/microsoft-prod.gpg`, so the key must be DEARMORED
# to exactly that path (a key in trusted.gpg.d is ignored when signed-by is set; modern apt's `sqv`
# then can't verify the repo). $VERSION_ID resolves to the pinned Debian release (12).
# curl comes from runtime-base; gnupg is only needed to dearmor the key, so purge it afterward to keep
# it out of the final image.
#
# THE KEY AND THE LIST ARE REMOVED IN THIS SAME LAYER (BACKLOG #6181), so the image keeps no
# configured Microsoft repo and no trusted Microsoft key: an `apt-get` run later in this image, or
# in one built FROM it, reads only the base's Debian sources. NOT PINNED: the key is trusted as
# fetched over HTTPS and is not checked against a fingerprint, because this repository records no
# expected value for one. That check is still open.
RUN apt-get update \
 && apt-get install -y --no-install-recommends gnupg ca-certificates \
 && curl -fsSL https://packages.microsoft.com/keys/microsoft.asc | gpg --dearmor -o /usr/share/keyrings/microsoft-prod.gpg \
 && curl -fsSL "https://packages.microsoft.com/config/debian/$(. /etc/os-release; echo "$VERSION_ID")/prod.list" \
      -o /etc/apt/sources.list.d/mssql-release.list \
 && apt-get update \
 && ACCEPT_EULA=Y apt-get install -y --no-install-recommends msodbcsql18 unixodbc \
 && apt-get purge -y gnupg && apt-get autoremove -y \
 && rm -f /etc/apt/sources.list.d/mssql-release.list /usr/share/keyrings/microsoft-prod.gpg \
 && rm -rf /var/lib/apt/lists/*
# Root-owned, like the slim stage below: see the note at the useradd step.
COPY --from=builder-sqlserver --chown=0:0 /opt/venv /opt/venv
USER 10001

# ---- runtime-postgres: the default runtime + asyncpg, for the Postgres store ----------------------
# asyncpg ships manylinux wheels, so unlike the SQL Server variant there is no OS-level layer. The
# Postgres store (MEFOR_STORE_BACKEND=postgres, the `ha` compose profile, docker/k8s/ha-postgres.yaml)
# imports it at store open, so the slim image below cannot run that store.
FROM runtime-base AS runtime-postgres
# Root-owned, like the slim stage below: see the note at the useradd step.
COPY --from=builder-postgres --chown=0:0 /opt/venv /opt/venv

# ---- runtime (slim default) — LAST stage, so a bare `docker build` produces the slim image -------
FROM runtime-base AS runtime
# ROOT-OWNED (vault BACKLOG #2701): see the note at the useradd step. The files stay
# world-readable, as pip wrote them, so uid 10001 still reads them.
COPY --from=builder --chown=0:0 /opt/venv /opt/venv
