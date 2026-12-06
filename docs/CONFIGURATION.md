# Service configuration & settings

> **Status: the catalog is built.** The `ServiceSettings` model + loader
> ([config/settings.py](../messagefoundry/config/settings.py)) and the **CLI > env > file > default**
> precedence are built and wired into `serve`, along with `--service-config`. Every bracketed `[section]`
> catalogued below is a real, validated section on the `ServiceSettings` model — **`[store]`** (SQLite
> **and** the server-DB keys), **`[api]`**, **`[inbound]`**, **`[delivery]`** (the retry policy, queue
> ordering and alert thresholds an outbound inherits when it declares none), **`[environments]`** (`dir`;
> active env = `[ai].environment`), **`[logging]`**, **`[auth]`**, **`[ai]`**, **`[retention]`** (enforced
> by the retention/purge + SQLite-maintenance pass), and the rest. **`[engine]` is not one of them**: it
> has no model, so it is refused at load like any other unknown section ([`[engine]`](#engine)). The four sections that used to be built-but-uncatalogued now have their own entries:
> **`[tls]`** (client trust anchors, [ADR 0093](adr/0093-pinned-internal-ca-trust-anchor.md)),
> **`[reference]`**, **`[backup]`** ([ADR 0049](adr/0049-turnkey-dr-backup-restore-verify.md)) and
> **`[dr]`** ([ADR 0048](adr/0048-third-tier-disaster-recovery-standby.md)).
>
> **An unrecognized KEY in `messagefoundry.toml` is REFUSED at load** — a key its section does not
> define fails the start, naming the section, the key and the nearest real field name. It used to be
> accepted silently, which left the setting it was meant to apply un-applied with nothing anywhere
> reporting a problem. **An unknown top-level SECTION, or a key written above the first `[section]`
> header, is refused the same way**, naming it and, when one fits, the section it was probably meant
> for. So is a top-level section written as anything but one table (`[[integrity]]`). A misspelt section
> used to drop every key under it at once: `[integrty]` with `fail_closed_on_drift = true` loaded clean
> and left the tripwire alert-only. So a file that adds a section from newer docs no longer loads on an
> engine that does not model it. The refusal never repeats the offending value, because this file can
> carry secrets.
>
> **A decimal setting refuses `nan` and an infinity at load, naming the key** (BACKLOG #5769). That holds at
> least for every top-level key of a section. The exception is a key that documents `inf` as its spelling
> of off, such as the `[delivery]` age keys `buildup_max_oldest_seconds` and `stall_max_oldest_seconds`,
> which loads `inf` as no limit and still refuses `nan`. On every other decimal key neither value has a
> meaning, and each slipped past the usual range check: `nan` compares false against every bound, and
> `inf` is greater than zero, so a timeout, interval or cadence could load as one that never arrives, such
> as a WAL checkpoint that never runs.
>
> **The refusal covers the FILE, and the CLI refuses an unknown flag too. Env is covered in part —
> check the SECTION part of a `MEFOR_*` spelling yourself.** An unknown `serve` flag stops the
> command: argparse prints `unrecognized arguments` and exits 2. Its default prefix matching still
> applies, so an unambiguous prefix of a real flag (`--service-conf`) is read as that flag.
>
> **A `MEFOR_<SECTION>_<KEY>` variable that names a real section and no setting in it is REFUSED at
> load** (vault BACKLOG #2600). `MEFOR_STORE_REQUIRE_ENCRYPTON=true` used to be dropped with no
> warning, so the instance started without the hardening its environment asked for. The refusal
> names the variable and, when one fits, the nearest real one. When that nearest setting is a list
> or dict one string cannot fill, it names the `[section].key` to set in the file instead. It
> never repeats the value, because
> the environment is where secrets belong. Unset the variable or fix its spelling.
>
> **A variable aimed at a section with no env layer is refused too**, even when its key is real.
> `MEFOR_SECRET_ROTATION_WARN_DAYS=0` used to change nothing and say nothing. The four sections
> are listed under [Mechanism](#mechanism). Set them in the file.
>
> **A name that is a section and nothing else is refused too**, such as `MEFOR_UPDATE_CHECK=false`,
> `MEFOR_STORE` or `MEFOR_STORE_`. No setting has that name. The refusal names the variable, never
> its value, and says how a setting in that section is spelled, or that the section is set in the
> file. The same variable is also logged as a WARNING before the load refuses an unknown key, so a
> refused file key does not hide it until the next start. A settings file that cannot be read or
> parsed is refused before that WARNING.
>
> **A variable that names no section is not refused. Some are warned about, and the rest are
> dropped with no message.** The loader cannot tell a typo in the SECTION part from the `MEFOR_*`
> variables that belong to no section, such as `MEFOR_ALLOW_INSECURE_TLS`, or from a name another
> tool owns. So it logs a WARNING, naming the variable and never its value, for at least this
> shape, and the load goes on without the setting:
>
> - a name whose first part is close to a section and whose remainder is a real setting of the
>   closest such section, such as `MEFOR_STOER_PATH`, or the rest of a documented variable read
>   outside the settings model, such as `MEFOR_STOER_VAULT_ADDR`. The warning offers the name you
>   probably meant. For a setting one string cannot fill, such as a list of tables or a dict, it
>   names the `[section].key` to set in the file instead.
>
> At least these are still dropped with no message: a name close to no section, a name with a
> typo in both parts (`MEFOR_STOER_PATHH`), and a name whose remainder is a setting of a section
> other than the closest one (`MEFOR_SECURE_REQUIRE_MFA`, where `secure` is closest to
> `[secrets]`). Nothing checks a key in the CLI layer of
> `load_settings` either; the `messagefoundry` command builds that layer from its own flags.
>
> **A typo that makes the leading parts of a name another real section is read as that section.**
> `MEFOR_SECRETS_ROTATION_WARN_DAYS`, typed for `MEFOR_SECRET_ROTATION_WARN_DAYS`, is refused as an
> unknown `[secrets]` key, and the refusal does not point toward `[secret_rotation]`.
> `MEFOR_AI_HOST`, typed for `MEFOR_API_HOST`, is refused as an unknown `[ai]` key.
>
> **A secret reference names a variable of your choosing, and that variable is spared.** Under
> `[secrets].provider = "env"`, spelled exactly so, the value of a reference setting is the name
> of an environment variable: at least `[auth].ad_bind_password_secret`,
> `[auth].oidc_client_secret_ref`, `[auth].oidc_client_private_key_ref` and
> `[alerts].email_password_secret`. The variable such a setting names is spared from the
> unknown-variable refusal and from the warning above. Three limits apply:
>
> - The spare covers that refusal only. A name that is a moved or removed key, an unknown
>   `[security]` key or a renamed `[logging]` key is still refused by its own check. A name that
>   is also a real setting is still applied as that setting. Pick a name that is none of these.
> - The name must match the reference. Elsewhere than Windows that means letter for letter. On
>   Windows, where environment names ignore letter case, the match ignores it too.
> - Under any other provider nothing is spared this way.
>
> **The check reads the whole process environment.** A platform that injects variables can trip
> it. Kubernetes service links are the known case. For each Service with a cluster IP in the pod's namespace
> the kubelet injects `<NAME>_SERVICE_HOST`, `<NAME>_SERVICE_PORT`, `<NAME>_PORT` and more, with the
> Service name in upper case and each `-` turned into `_`. At least these Service names collide:
>
> - **`mefor`.** It gives the pod `MEFOR_SERVICE_HOST` and `MEFOR_SERVICE_PORT`. Those read as
>   the `[service]` section, which has no env layer, so the load is refused.
> - **`mefor-<section>`**, such as `mefor-auth`, `mefor-api` or `mefor-store`. It gives the pod
>   `MEFOR_AUTH_SERVICE_HOST` and the like, which name a section and no setting, so the load is
>   refused. Some injected names are also real settings, such as `MEFOR_STORE_PORT` from
>   `mefor-store`. They always arrive beside names the loader refuses, so the start stops before
>   any of them applies.
>
> The shipped manifests under `docker/k8s/` set `enableServiceLinks: false` on the pod, so the
> kubelet injects none of these. Their own Services have names that start `mefor-engine`, and
> `engine` is not a section. Kubernetes is
> [not supported for v1](SYSTEM-REQUIREMENTS.md#linux-is-not-a-supported-v1-deployment-target). In
> your own manifests set `enableServiceLinks: false` too. The
> engine reads no service-link variable, and cluster DNS still resolves Services with it off.
>
> **Variables that are not settings are spared by name.** Their consuming module reads them itself,
> and they are not fields here: at least `MEFOR_STORE_VAULT_ADDR`,
> `MEFOR_STORE_VAULT_TOKEN`, `MEFOR_SECRETS_VAULT_ADDR`, `MEFOR_TLS_REVOCATION_ATTESTED` and the two
> phase-timing variables. The two Vault tokens are read from the
> [secrets directory](#the-secrets-directory-mefor_secrets_directory) before the environment, and on
> Windows are supplied only there. The list is `_OUT_OF_BAND_ENV` in
> `messagefoundry/config/settings.py`. A name on it is spared only as spelled there, in upper case.
>
> An unrecognized `[security]` posture switch is refused from **env as well as the file**, with a
> message that names the section and key. So are the renamed `[logging]` keys described below, by a
> message that names the replacement.
>
> A handful of keys are **declared but not yet read** — they load, they just do nothing yet:
> `[retention].audit_days` (**reserved/keep-forever by design**), `[reference].max_staleness_seconds`,
> `[ai].baa_attested`, and `[update_check].index_url`/`index_allowed_hosts`. The former
> "accepted-but-ignored" keys that were never fields at all — `[delivery].outbox_workers`/`dead_letter`
> and `[logging].max_bytes`/`backups` — now **refuse**. **`[logging].file` is no longer one of them:**
> #122 / ADR 0162 made it a real, engine-owned field, and the two legacy spellings beside it refuse.
> **They refuse on BOTH layers, and only one of those is the general rule.** In the file they hit the
> unknown-key refusal above (`max_bytes` is even suggested onward as `file_max_bytes`; `backups` is
> refused naming nothing). From **env** they hit a dedicated `[logging]` validator that names the
> replacement for both; the env unknown-key refusal above leaves these two to it.

## Principle — two kinds of configuration

MessageFoundry deliberately separates them:

1. **The message graph's logic is code-first.** Routers and Handlers are authored as Python
   ([config/wiring.py](../messagefoundry/config/wiring.py)) and loaded from `--config`. Connections are
   Python by default too. A Connection's transport config (its type and settings, an inbound's
   router binding, and delivery knobs) may instead live in an optional `connections.toml` in the same
   directory ([ADR 0007](adr/0007-gui-manageable-connections-toml.md)). Not every transport can be
   declared there: an unsupported one is refused at load, and the error lists those it accepts. The loader builds each entry
   through the same transport factories into the same registry entries `inbound()`/`outbound()`
   produce, so the file is a flat list of endpoints, not a channel. None of this is a service setting —
   no YAML, no declarative channel config.
2. **Service/operational settings are deployment config**, not code: where the store lives and its
   credentials, the API bind address, logging, retention, retry defaults, etc. These are what this
   document covers. They're set by whoever *operates* the service (ops/admin), not by the interface
   author, and must keep **secrets out of source control**.

## Mechanism

A single **`messagefoundry.toml`** (TOML — consistent with `pyproject.toml`; **not** YAML, and not
channel config) with one section per group, plus **environment-variable overrides** for secrets, plus
**CLI flags** for the common knobs. Precedence (highest first):

```
CLI flag  >  environment variable  >  messagefoundry.toml  >  built-in default
```

A secret-class setting can also come from a file in a secrets directory, which then wins over its
environment variable: see [The secrets directory](#the-secrets-directory-mefor_secrets_directory).

- File location: `./messagefoundry.toml` by default, or `--service-config <path>`. **Under the
  Windows service, `serve` and `supervise` refuse to start without an absolute `--service-config`**,
  so the service never reads a settings file from its working directory. A relative one under
  `--project-root` counts, since it resolves under the root. A start from a shell keeps the
  default. [SERVICE.md, *Install*](SERVICE.md#install) says how to register the file.
- **Secrets** (e.g. a DB password) should come from **env** (or a secret reference), never plaintext
  in the file — env wins over the file so a deployment can inject them.
- Env naming: `MEFOR_<SECTION>_<KEY>` (e.g. `MEFOR_STORE_PASSWORD`, `MEFOR_API_PORT`). The parser splits
  the name at the **first** `_` after the prefix and matches that against a known-section list, so four
  built sections have **no env layer** and a `MEFOR_*` var aimed at one is refused at load:
  `[service]`, and the underscored `[cert_monitor]`, `[secret_rotation]`, `[update_check]`. The reasons
  differ. `[service]` would work if the known-section list named it, but it just isn't listed. The other
  three fail a different way: that same first-underscore split turns `MEFOR_CERT_MONITOR_ENABLED` into
  section `cert`, not `cert_monitor`, so no list entry can rescue it. Set those four in the file.
- Loaded once at startup into a typed `ServiceSettings` (pydantic) model; the engine + store read from
  it. `serve` keeps its existing flags as the CLI layer.

## Settings catalog

### `[store]` — message store / DB
The keys are **implemented in `StoreSettings`**. **All three backends are built and selectable:**
SQLite is the zero-dependency default; **Postgres** and **SQL Server** are production server-DB
backends behind their extras. What each one supports is the
[capability matrix](#per-backend-capability-matrix) below — read it before assuming a feature is
backend-limited.
| Key | Type | Default | Notes |
|---|---|---|---|
| `backend` | enum | `sqlite` | `sqlite` · `postgres` · `sqlserver` · (later `mysql`/`oracle`) — all three implemented; see the [capability matrix](#per-backend-capability-matrix) |
| `path` | str | `./messagefoundry.db` | The SQLite store file. A server backend opens no file here, but the engine keeps at least the API TLS pair it generates, when it generates one, in the parent directory of this path once it is anchored and resolved. Resolving follows a symlink, so for a symlinked store file that is the target's directory, and for `:memory:` it is the process working directory, not the root. A relative value is anchored as the `[environments].base_dir` row says. For a SQLite store, at least these values are refused, by their spelling, when the settings load (BACKLOG #5926): one whose last part is empty, `.` or `..`, such as an empty path, `data/` or `..`, which names a directory; and on Windows, one whose last part ends in a dot or a space, and one with a colon anywhere except right after the drive letter of a fully-qualified path, such as the drive-relative `C:mf.db` or the file stream `mf.db:x`. The refusal does not test the disk, so a plain name such as `data` that is an existing directory is not refused. SQLite's `:memory:` is accepted. |
| `synchronous` | enum | `normal` | SQLite: `normal`/`full` |
| `secure_delete` | bool | `true` | **SQLite only** (vault BACKLOG #2619). Sets `PRAGMA secure_delete` on the writer connection, so SQLite overwrites a deleted row or a purged body with zeros. With it off, a retention purge or a consumed queue row leaves the old bytes in the file's free space, readable by anyone holding the file and, for a sealed body, the key. The cost is extra write I/O for each page a delete frees: measured on one Windows machine, a 6 KB insert-then-delete went from about 0.15 ms to about 0.20 ms in a bare SQLite loop. Pages freed before it was on keep their bytes until a `VACUUM`. Off on a file-backed store is a loosening that `security_loosenings()` names; see [SECURITY-LOOSENING.md](SECURITY-LOOSENING.md). Ignored by the server-DB backends. |
| `group_commit_window_ms` | float (ms) | `0.0` | **SQLite only** ([ADR 0055](adr/0055-group-commit-durable-write.md)). When `> 0` a dedicated committer coroutine **coalesces** the grouped stage-handoff mutations (`enqueue_ingress`, `route_handoff`, `transform_handoff`, `mark_done`, `complete_with_response`, `dead_letter_now`, `mark_failed`) into **one** durable commit, amortizing the per-commit fsync (a large win under `synchronous = full`, muted under the default `normal`). A member waits up to this window for siblings to join before the batch commits; the claim / reference-snapshot / audit writes stay **standalone** (never grouped — the hash chain must not batch). `0` (the default) = **off**, byte-identical to the inline-commit path. Ignored by the server-DB backends, which coalesce through their connection pool instead. |
| `group_commit_max_batch` | int | `64` | **SQLite only.** Flush threshold for the group-commit committer: once this many members are enrolled in the open batch it commits immediately rather than waiting out the rest of `group_commit_window_ms`, bounding batch size + latency under load. Ignored when group-commit is off (`group_commit_window_ms = 0`). |
| `fifo_claim_batch` | int | `1` | all backends (ADR 0058). Max rows the **INGRESS/ROUTED** FIFO claim takes per commit. `1` = **OFF** (the workers claim one row per commit — byte-identical to before). `> 1` (clamped `1..64`) claims the **contiguous due head-prefix** in one commit and then processes each row in strict FIFO order with its own off-loop route/transform + separate handoff, amortizing the standalone claim commit toward 1/N. A not-due or producer-locked head still blocks the lane (strict per-lane FIFO, #285). The **outbound/delivery** claim is never batched. Opt-in throughput tuning (recommend `8`–`16`); size against worst-case message size, since N decrypted bodies are resident per lane between the claim and the N handoffs. |
| `fifo_claim_fold_reset` | bool | `false` | **SQL Server only** ([ADR 0114](adr/0114-phase-4-claim-path-call-complexity-reduction-driver-interface-redesign-ingress-routed-reset-fold.md) sub-lever C). Folds the pooled claim's session `LOCK_TIMEOUT` reset into the claim batch on the **clean success path at INGRESS/ROUTED** (the write-less commit#2 disappears; the shielded finally-guard still runs on every non-clean exit — 1222, kept≠claimed, cancellation, any error). OUTBOUND/RESPONSE are never folded. `false` = **byte-identical** shipped batch + guard. Flip only after its own ADR 0114 §8 bench gate (AC-14). |
| `fifo_claim_proc` | bool | `false` | **SQL Server only** (ADR 0114 sub-lever A). Executes the pooled claim via the two lane-family versioned procs `mefor_claim_fifo_heads_cid_v2` / `_dst_v2`, deployed and called in the store's schema ([`DEPLOY-SERVER-DB.md`](DEPLOY-SERVER-DB.md) §1.1 says which) (fixed-arity `{CALL}`, one JSON lanes parameter) instead of the ~3 KB ad-hoc batch. Needs database `COMPATIBILITY_LEVEL >= 130` (SQL Server 2016); **fails safe to the batch, loudly**, whenever the startup gate cannot verify both deployed bodies against this build — at least: a missing proc, a body matching no form this build deploys (hand edit, hand deploy, or a body changed without bumping the proc version), a definition this principal cannot read (no `VIEW DEFINITION`, or `WITH ENCRYPTION`), or compat < 130 — never a lane outage. A hardened split-principal deployment must `GRANT EXECUTE ON OBJECT::` and `GRANT VIEW DEFINITION ON OBJECT::` on each of the two called procs to the runtime principal, both again for each new proc version; the gate reads the bodies it verifies through that `VIEW DEFINITION`. Grant it on each proc and by no wider route: under `schema_management = "external"` the startup privilege preflight counts `VIEW DEFINITION` that reaches the login's default schema or `dbo` by any route as an over-grant, at least a grant on the schema, the database or the server, schema ownership, or a role or group membership ([`DEPLOY-SERVER-DB.md`](DEPLOY-SERVER-DB.md) §1.1; §1.3 says when an over-grant refuses the start). `false` = byte-identical. Flip only after its own §8 gate (AC-14). |
| `fifo_claim_prepared` | bool | `false` | **SQL Server only** (ADR 0114 sub-lever B). Stabilizes the pooled claim's statement text (one JSON lanes parameter) and retains a prepared claim cursor on store-owned dedicated connections (INGRESS/ROUTED; the non-DDL fallback lane to `fifo_claim_proc`). **Logs + no-ops unless `fifo_claim_fold_reset` is on** (without the fold the finally-guard's reset would evict the one-slot prepare cache every call). `false` = byte-identical. Flip only after its own §8 gate (AC-14). |
| `encryption_key` | secret | — | **env only** (`MEFOR_STORE_ENCRYPTION_KEY`); base64 32-byte **active** key — when set, PHI columns (`raw`/`payload` + `error`/`last_error`/`detail`) are AES-256-GCM-encrypted at rest. Mint one with `messagefoundry gen-key`. **Not in a Windows service's environment lists:** `serve` and `supervise` refuse it there, so use `encryption_key_file` ([SERVICE.md](SERVICE.md#protect-the-store-encryption-key-at-rest-wp-11d)). Empty = off, unless `encryption_keys_retired` is set: then it is refused, as that row says. See [PHI.md §3](PHI.md#3-encryption-at-rest). |
| `encryption_keys_retired` | secret | — | **env only** (`MEFOR_STORE_ENCRYPTION_KEYS_RETIRED`); comma-separated base64 **decrypt-only** keys kept available during a rotation until `messagefoundry rotate-key` finishes re-encrypting under the active key (ASVS 11.2.2). No engine start after it needs them for the secret-rotation watcher ([PHI.md §3](PHI.md#3-encryption-at-rest), BACKLOG #3472). Retired keys with no active key are **refused, not run keyless** (BACKLOG #5310, #5308): that is a rotation missing its new key, and a keyless store would write new rows unencrypted. Under `cipher_provider = "vault_transit"` Transit encrypts the rows, and the refusal names the DR backup and restore instead, which read the local keys and would find no active one. An `encryption_key` of blanks only counts as no active key. Under a built-in `key_provider` with no local active key configured, `serve`, `supervise` and `provision-admin` refuse before opening; an external provider such as `vault` supplies the active key itself, so the retired local keys stay decrypt-only beside it. At least a store open, a DR backup, `restore-verify`, `restore` and `rotate-key` refuse whenever no active key resolves. Under `cipher_provider = "vault_transit"` the store open reads no local key, so it does not refuse: a key that is configured but that the pinned `key_provider` ignores passes the start gate there, and only the DR paths refuse. Not under the Windows service: `serve` and `supervise` refuse a store key in the service's environment lists ([SERVICE.md](SERVICE.md#protect-the-store-encryption-key-at-rest-wp-11d)). |
| `encryption_key_file` | path | — | Windows **DPAPI-protected** key file (WP-11d, ASVS 13.3.1) — a path produced by `messagefoundry protect-key`. When `encryption_key` is unset and this is set, the active key is `CryptUnprotectData`'d from this file at store open, so the plaintext key never sits in the service environment. Windows-only, and the **env key takes precedence** when both are present. A **path, not a secret** — it may live in the file. Unset = use `encryption_key`. **Under the Windows service, use this file:** `serve` and `supervise` refuse the store key in the service's environment lists ([SERVICE.md](SERVICE.md#protect-the-store-encryption-key-at-rest-wp-11d)). `protect-key` creates the file restricted and refuses to replace an existing one. When the provider reads this file, `serve` first checks that no broad account can read it, and refuses to start under `[security].enforcement = "enforce"` if one can ([PHI.md](PHI.md), "Key files"). |
| `aad_bind` | bool | `true` | **not a secret** (`MEFOR_STORE_AAD_BIND`); cell binding (ASVS 11.3.3, [ADR 0019](adr/0019-pluggable-keyprovider-hsm-kms-vault.md)). New at-rest AES-256-GCM writes use the cell-bound writer, `mfenc:v4` (`mfenc:v2` before [ADR 0196](adr/0196-a-fresh-or-rewound-store-must-not-restart-a-store-key-s-aes-gcm-invocation-count.md), which seals each store under its own HKDF data sub-key) — each value is bound to its `(table, column, row)` cell via GCM Associated Data, so a ciphertext cut-and-pasted into another cell **fails the auth tag** (dead-lettered `CipherError`) instead of silently decrypting. **On by default** (ADR 0148 GIVEN 1: the shipped configuration runs the hardened path). Setting it `false` selects the frozen `mfenc:v1` writer (byte-identical at rest) and is a **loosening** — `security_loosenings()` names it, so the opt-out is never silent. No effect without an `encryption_key` (the identity cipher has nothing to bind). Legacy `v1` rows still decrypt (dual-read); `messagefoundry rotate-key` upgrades them `v1` to `v4`, so the default is safe and reversible on an existing store. |
| `allow_unmarked_ciphertext` | bool | `false` | **not a secret** (`MEFOR_STORE_ALLOW_UNMARKED_CIPHERTEXT`); refuse unmarked values (ASVS 11.3.3, BACKLOG #1169). On a keyed store, a non-blank value with no `mfenc:` marker in an encrypted column is **refused** (`CipherError`, plus an `integrity_drift` alert with subject `store-cipher` naming only the table and column) instead of being read back as plaintext: it is a stripped marker or a planted row. A purged `''` is never refused. The keyed open seals legacy plaintext only on a `(table, column)` that is still unsealed, one transaction per column. A column is sealed once it holds ciphertext, or once the store has recorded it in its `keyed_surface` table (BACKLOG #3383). A writable keyed open that finishes its sweep records every column. So a plant into a recorded column is refused even when the column holds no ciphertext. Setting it `true` restores the old behaviour (plaintext passthrough, and the open seals every unmarked value, recorded column or not) and is a **loosening** — `security_loosenings()` names it. No effect without an `encryption_key`. **It covers the uploaded-file store too** (owner ruling 2026-09-23): on a keyed store a plaintext upload under `uploads_dir` is refused on every read, and `messagefoundry rotate-key` seals it where it can (not every one: [PHI.md](PHI.md) §3 says which it leaves, and what removes them), alerting under its own subject `upload-cipher`, and `serve` logs the count of such uploads at startup. Setting this `true` restores the upload passthrough as well. Under `cipher_provider = "vault_transit"` uploads keep the passthrough either way; [PHI.md](PHI.md) §3 says why. |
| `key_provider` | enum | `auto` | selects **how** the active/retired DEK bytes are *sourced* — never how they are used (the cipher, keyring, and `mfenc:v1` format are unchanged; ADR 0019, ASVS 13.3.3). `auto` (default) is the env-then-DPAPI ladder, **byte-identical** to the pre-seam behavior; `env` pins `MEFOR_STORE_ENCRYPTION_KEY` and `dpapi` pins `encryption_key_file`, and each ignores the other source. A key set only in the source the pinned provider ignores is **refused, not used as keyless** (BACKLOG #2077): `serve`, `supervise` and `provision-admin` refuse before opening, whatever the audited opt-out says, and `open_store` refuses for every other command. Set `auto` or the source the provider reads. Under `cipher_provider = "vault_transit"` the gate still counts any local key, because the store never resolves `key_provider` there; DR backups do, and refuse the ignored key. `vault` **is built** ([store/keyprovider_vault.py](../messagefoundry/store/keyprovider_vault.py)): it envelope-decrypts a wrapped DEK through HashiCorp Vault **Transit** and needs the optional `[vault]` extra. Its wiring comes from the environment. `MEFOR_STORE_VAULT_TRANSIT_KEY` (the KEK name; not the next row's `MEFOR_STORE_TRANSIT_KEY`) and `MEFOR_STORE_VAULT_WRAPPED_DEK` are required. The KEK name must be in the shape Vault gives Transit key names: ASCII letters, digits and underscores, with dots or hyphens only between them. Any other name is **refused**, naming the variable (BACKLOG #6010). The wrapped DEK must unwrap to base64 of exactly 32 bytes; any other plaintext is **refused** (BACKLOG #6710). `MEFOR_STORE_VAULT_ADDR` and `MEFOR_STORE_VAULT_TOKEN` are required too: an unset or empty one is **refused**, naming the variable, and hvac's own `VAULT_ADDR`, `VAULT_TOKEN` and `~/.vault-token` are never read (BACKLOG #2851). The token may come from the [secrets directory](#the-secrets-directory-mefor_secrets_directory) instead of the environment; on Windows, supply it only there. A Vault Agent sink can write it there except under the default virtual account or any other Windows account but a dedicated engine account the site already chose. `MEFOR_STORE_VAULT_CA_FILE` is optional. The unwrap runs wherever the key is resolved, at least at every store open and every DR backup pass. It reads the KEK's metadata to check its type before decrypting, so the token needs both. A missing required variable or extra, a KEK of an unsuitable type, a Vault that is off the box with no `vault_revocation_attested` (two rows below), or a failed unwrap **fails closed**: the store does not open, or that backup pass fails. Only the **active** key comes from Vault; retired keys still come from `encryption_keys_retired`, in plaintext. The unwrapped DEK feeds the in-process cipher, so unlike `cipher_provider = "vault_transit"` it does enter engine heap. **The keyless-PHI gate counts it as a key** (BACKLOG #1998). `_store_key_configured` in [`__main__.py`](../messagefoundry/__main__.py) treats every external provider as a configured key without resolving it, because the gate runs before the store opens and must not need the network. So a PHI instance set to `vault` with no local key passes the gate, and a provider that cannot resolve fails closed when the store opens. Under `cipher_provider = "vault_transit"` the store never resolves `key_provider`; DR backups still do, and fail closed there. The four external names ADR 0019 declared and nobody built, `aws_kms`, `azure_kv`, `gcp_kms` and `pkcs11`, were removed (vault BACKLOG #2595). The setting is not checked when the settings load, so an unknown name **fails closed** wherever the key is resolved: at store open, or, under `cipher_provider = "vault_transit"`, at the first DR backup pass. Never a silent downgrade. Names a *provider*, not key material, so it is **not** a secret. |
| `cipher_provider` | enum | `aesgcm` | selects the at-rest **cipher itself** — distinct from `key_provider`, which only *sources* DEK bytes for the in-process cipher ([ADR 0138](adr/0138-transit-bulk-crypto-provider-dek-out-of-engine-heap-for-asvs-13-3-3-demand-gated.md), ASVS 13.3.3). `aesgcm` (the default) is that in-process AES-256-GCM cipher, byte-identical to today. `vault_transit` performs the bulk encrypt/decrypt **inside** Vault/OpenBao Transit, so the plaintext DEK never enters engine heap; at-rest values then carry the `mfenc:v3:` marker, the local `encryption_key`/`key_provider` go unused (Transit holds the key), and the audit chain is keyed by Transit's `generate_hmac` — computed inside the vault, so no HMAC key enters heap either. Threaded through **all three** backends. Vault address / token / data-key name come from `MEFOR_STORE_VAULT_ADDR`, `MEFOR_STORE_VAULT_TOKEN` and `MEFOR_STORE_TRANSIT_KEY` (optionally `MEFOR_STORE_TRANSIT_AUDIT_KEY`). Each key name must have the KEK name's shape (previous row) and is **refused** otherwise, one refusal naming each variable to fix (BACKLOG #6010). All three are required: an unset address or token is refused as the previous row says, with no fallback to `VAULT_ADDR`, `VAULT_TOKEN` or `~/.vault-token` (BACKLOG #2851). The token is read as the previous row says, from the secrets directory before the environment, and on Windows supplied only in that directory. This cipher reads it once, when the store opens, so a token replaced later takes effect only at the next start. Names a *provider*, not key material, so it is **not** a secret. Any other value **fails closed** at `open_store` — never a silent downgrade to plaintext. **Needs the optional `[vault]` extra** (`pip install 'messagefoundry[vault]'` — hvac); lazy-imported, so a base install pulls no Vault SDK and an absent extra fails closed at `open_store` rather than degrading. **At least four preconditions before you plan a deployment on this — read the three here, and the `vault_revocation_attested` row below for the fourth: a Vault that is off the box is refused without it.** (1) *The keyless-PHI serve gate does not treat this setting as a key.* [`__main__.py`](../messagefoundry/__main__.py)'s gate tests `encryption_key` / `encryption_key_file` and an external `key_provider` (previous row). It consults `cipher_provider` only to count a local key that a pinned `key_provider` ignores (BACKLOG #2077). All three built-in environment names derive PHI, so a PHI instance configured for `vault_transit` **with no local key and no external `key_provider` still refuses to start (exit 2)** and points you at `messagefoundry gen-key`. Forcing past it with `[security].allow_unencrypted_phi` (+ `…_under_strict_enforcement`) makes `security_loosenings()` and `GET /security/posture` publish the instance as *PHI stored UNENCRYPTED at rest* while it is in fact encrypted inside Transit — a false read-out, not a real posture. Until the gate learns `cipher_provider`, **also configure a local `encryption_key`**, with a `key_provider` that reads it (`auto` or `env`): the Transit cipher never reads it, but it satisfies the gate, and it remains the key `.mfbak` DR archives actually use (`resolve_active_key` never consults `cipher_provider`, so Transit does **not** cover backups). (2) *Greenfield stores only.* The Transit cipher **fails closed** (`CipherError`) on any pre-existing `mfenc:v1`/`v2`/`v4` value, and `rotate-key` refuses to run in this mode — so there is **no in-place migration** off an already-encrypted store today. Flipping this on a populated store makes its historical PHI unreadable. (3) *The AES-GCM bound is yours, and `serve` needs your recorded attestation of it* (BACKLOG #2337). The engine counts no encryptions on this cipher, so rotate the Transit data key (`MEFOR_STORE_TRANSIT_KEY`) before any one key version seals 2^32 values; plan to rotate by 2^31, sized from the peak encrypt rate (Vault's `auto_rotate_period`, or a manual schedule). Then run `messagefoundry store attest-transit-bound --reason "<your rotation policy>"` once, on the host, or `serve` **refuses to start** under `[security].enforcement = enforce`. What the record holds, what keeps or voids it, and what it does not check are in [SECURITY.md](SECURITY.md), *On vault_transit, a recorded attestation stands in for the AES-GCM count*. |
| `vault_revocation_attested` | bool | `false` | attests that revocation of the **store Vault's** server certificate is covered outside the engine (vault BACKLOG #2983, owner ruling 2026-10-13). It covers both store hops to that Vault: `key_provider = "vault"` and `cipher_provider = "vault_transit"`. The engine verifies that certificate, and its handshake checks no CRL and no OCSP. So each client build **refuses** a Vault that is off the box unless this is `true`. On the box means a loopback host reached with no proxy, decided on the address the client will really dial. The refusal applies under `[security].enforcement = enforce`, and wherever a client is built without a known posture, which counts as enforcing. A caller that hands its posture down crosses with a WARNING on an `enforcement = warn` instance, and a command that holds none refuses; [`SECURITY-LOOSENING.md`](SECURITY-LOOSENING.md) names the callers. **Under `enforce` this flag is the only way across:** no CRL lever is built for these hops, and the process-wide `MEFOR_TLS_REVOCATION_ATTESTED` does not cross an enforcing hop. Setting it adds no check on the wire. It never lifts the cleartext or proxy-credential refusals. Through an `https://` proxy it also claims the proxy's certificate, whose TLS leg is judged under the same rule (vault BACKLOG #3561). A loosening, named as `store.vault_revocation_attested`: read [`SECURITY-LOOSENING.md`](SECURITY-LOOSENING.md) for what the attestation can truthfully rest on. Not a secret. Env: `MEFOR_STORE_VAULT_REVOCATION_ATTESTED` |
| `vault_revocation_attested_reason` | str | — | **required** with `vault_revocation_attested = true`: what covers revocation of the store Vault's certificate, for example its short lifetime, and of an `https://` proxy's in front of it. The flag without it, a blank one, one holding a control character or a lone surrogate, or a reason without the flag is refused at load. It is printed in the loosening report and the serve-time warning, so put no secret in it. Env: `MEFOR_STORE_VAULT_REVOCATION_ATTESTED_REASON` |
| `transit_bulk_workers` | int | `2` | the threads of the **Transit bulk pool** (BACKLOG #3929). Under `cipher_provider = "vault_transit"`, a store call that makes many Transit round trips in one go runs there: at least an audit chain walk, a Postgres or SQL Server reference cache decode, SQL Server's state cache load at open, and the at-open seal batches. A load that makes one call per cell stays on the seal pool, at least the SQLite store's reference and state cache loads and the Postgres store's state cache load. The row seal checks on the sign-in and session path, and single cell and audit calls, run on a separate pool of 8, so a long walk does not hold their threads. Past this bound a bulk call waits for a free bulk thread, with no deadline. Read each time the Transit cipher is built, so at the store open; a value changed while the engine runs takes effect at the next start. The pool is process-wide, so where a second Transit store opens in the same process with another value, the later value wins if the pool is not yet built; if it is, the built pool keeps its size until the pools are next built, after the last engine in the process stops, and a WARNING says so. When the last engine in the process stops, or its start fails, the two pools are detached and shut down: their queued calls are cancelled, and a later Transit call builds new pools, sized by the last value applied. The stop waits up to 2 seconds, or what is left of its stop budget but never less than 0.1 seconds, for the calls still running, then leaves them to finish, and logs a WARNING only when it waited and they were still running; a cancelled stop and a failed start do not wait. From `1` to `64`; `0`, a negative number or a larger one is refused when the settings load. The default is a judgement, not a measurement. Ignored under `aesgcm`. Not a secret. Env: `MEFOR_STORE_TRANSIT_BULK_WORKERS` |
| `require_encryption` | bool | `false` | keeps the keyless refusal in force past the audited opt-out. It does not create that refusal, which is the default; [PHI.md](PHI.md#3-encryption-at-rest) §3 states the rule and the opt-out. It encrypts nothing itself, so a key is still needed. |
| `allow_unencrypted_phi` | | | **→ moved to `[security].allow_unencrypted_phi`** (ADR 0118) — set it there; no longer accepted in `[store]`. |
| `server`, `port` | str/int | — / 1433 | server DBs (required for `sqlserver`, where at least a blank value, a bare `:1433`, `[]`, an empty entry beside a comma, and a host made only of brackets, colons and digits that is neither all digits nor an IPv6 literal (such as `[,]` or `:1433:`) are refused at load, while a plain number such as `1433` or `12:34`, `::` and `[::]` are accepted, and a protocol prefix with no host, such as `tcp:`, is not caught; on `postgres` a value of spaces is refused, and an empty one reads as `PGHOST`, then asyncpg's local default, with the hop judged off-box). `port` must be from `1` to `65535` (BACKLOG #5769) |
| `database` | str | — | server DBs (required for `sqlserver`) |
| `auth` | enum | `sql` | `sql` · `integrated` · `entra` (SQL Server). `integrated` connects `Trusted_Connection=yes` — the **service account's** Windows identity authenticates (no SQL password); the turnkey **gMSA** walkthrough (grant the gMSA a SQL login + run the service under it) is [`DEPLOY-SERVER-DB.md` §1.1](DEPLOY-SERVER-DB.md). |
| `username` | str | — | server DBs (required when `auth = sql`) |
| `password` | secret | — | **env only** (`MEFOR_STORE_PASSWORD`) |
| `require_managed_identity` | bool | `false` | delegated-identity precondition (#203, ASVS 13.2.1/13.3.2): when `true`, `serve` **refuses to start (exit 2)** unless the store authenticates via a managed identity — SQL Server `auth = integrated`/`entra`. SQLite is exempt; Postgres cannot satisfy it. Off by default. **The refuse/warn split is `[security].enforcement`, not the production tier** — the gate reads `enforcing` ([`__main__.py`](../messagefoundry/__main__.py), the `managed_identity_precondition` block), and `enforce` is the shipped default on `dev` and `staging` as much as on `prod`, so a staging box that turns this on and leaves `auth = "sql"` is **refused**, not warned. It downgrades to a warning only under `enforcement = warn`. **It covers the STORE hop and nothing else** — the check is a `StoreSettings` method, so the graph's own `Database` / `DatabasePoll` / `DatabaseLookup` / `DatabaseRef` hops are outside its reach by construction and each defaults to a static SQL login; `messagefoundry check`'s advisory `static-credentials` line names that set, and the opt-in `[security].require_nonstatic_credentials` refuses it (BACKLOG #1182, [`CONNECTIONS.md`](CONNECTIONS.md) §*Static database credentials*) |
| `require_least_privilege` | bool | `false` | least-**privilege** precondition on the store principal (#1008, ASVS 13.2.2) — the privilege sibling of `require_managed_identity` above, which constrains the credential's *kind* and never what it may do (a `sysadmin` gMSA satisfies that one clean; never grant one — [`DEPLOY-SERVER-DB.md` §1.1](DEPLOY-SERVER-DB.md)). **The probe itself is NOT gated by this setting:** it runs at every start regardless, logs what it observed, writes a `store_privilege_preflight` audit row, and reports any excess grant in `security_loosenings()` / `GET /security/posture`. **With it left `false`, an OBSERVED over-grant already refuses** under `[security].enforcement = enforce` ([ADR 0199](adr/0199-an-over-granted-store-login-refuses-start-under-enforce-with-an-audited-opt-out.md), owner ruling 2026-09-27), unless `[security].allow_over_granted_store_principal = true` accepts it (audited); an **unobservable** probe only warns. Setting this flag `true` is the stricter declaration: `serve` also refuses when **the probe could not run at all**, since a declared refusal that passed an unobservable principal would be the fail-open shape it exists to prevent, and it outranks the opt-out, so with both set an over-grant still refuses. Refuse/warn splits on `[security].enforcement` exactly like `require_managed_identity`: under `warn` every arm here only warns. SQLite is exempt (a local file has no server principal). |
| `schema_management` | enum | `external` on `sqlserver`/`postgres`; always `auto` on `sqlite` | who runs the store's schema DDL (BACKLOG #305, ASVS 13.2.2). **`external`** (the server-DB default): `serve` runs **no** DDL. It reads the `schema_meta` marker and **refuses to start** when it does not match this build, naming the fix: a DBA runs `messagefoundry store provision-schema` as a DDL-capable principal before the first start and before the first start of any upgrade whose schema moved. The runtime login then needs row access only, and the startup privilege probe counts `db_ddladmin` (SQL Server) or `CREATE` on the store schema (Postgres) as excess. **`auto`**: the engine builds and upgrades its own schema at open, so its runtime login needs standing DDL rights; on a server DB this is reported by `security_loosenings()` as `schema_management`. An explicit `external` on `sqlite` is refused at load. [`DEPLOY-SERVER-DB.md`](DEPLOY-SERVER-DB.md) §2 |
| `encrypt`, `trust_server_certificate` | bool | `true`/`false` | TLS to the DB |
| `ssl_root_cert` | path | — | server DBs — verify the DB server by a **file** you supply, **without** a machine-wide trust import, on the **secure** posture only (`encrypt = true`, `trust_server_certificate = false`). It is never applied on a weakened posture. **Postgres:** a CA bundle for a private/self-signed DB CA, loaded into an asyncpg `SSLContext` (chain + hostname still checked). In `serve` the file also takes trust-anchor checks, after the store has opened with it; [SECURITY.md](SECURITY.md#outbound-tls-trust-anchor--pinned-internal-ca-tls-190-adr-0093), under *The PostgreSQL `[store].ssl_root_cert` CA is checked in `serve` too*, states which checks, when they run and when they refuse (vault BACKLOG #4203). **SQL Server:** the server's **own certificate**, not its CA, sent as the ODBC Driver **18.1+** `ServerCertificate` keyword with `Encrypt=strict`. The match is exact. Strict, because on the Driver 18.7 build tested on Windows the pin was enforced with `Encrypt=strict` and not with `Encrypt=yes` (vault BACKLOG #2223, measured under #3009). The Linux driver has not been measured. Strict encryption is TDS 8.0. CI measures the pin against SQL Server 2025 on Linux. A server that does not take a strict login refuses the connection rather than taking an unenforced pin. Under strict the driver's own chain, host-name and expiry checks do not apply to a pin match (Microsoft documents the exact match as done instead of them), so the engine checks the pinned certificate's validity period itself at each store open, refusing a pin that is expired or not yet valid. At a settings check, such as a reload, a pin the store open would refuse for its content warns with an audited row instead of refusing, except a private-key label, which refuses; see item 11 of the [trust anchors module](../messagefoundry/auth/trust_anchors.py) docstring for the rule (vault BACKLOG #3714). The engine also watches its expiry with `[cert_monitor]` as `store.ssl_root_cert`. A store opened before the pin expires keeps connecting until restart, so act on that alert. A file holding several certificates, or a CA certificate that signs others (keyCertSign), is refused at load. So is a file whose text names a PEM encryption header (`Proc-Type` or `DEK-Info`) after its first `-----BEGIN`, because the driver loads it with its own TLS library (BACKLOG #3090). The pin is then the connection's only trust anchor, so it takes the trust-anchor ACL and path checks: a pin file or folder a broad principal can write refuses at `[security].enforcement = enforce` and warns at `warn`. Replace the pin when the server certificate is renewed. **Never pin the self-signed certificate SQL Server makes for itself.** SQL Server on Windows generates this fallback certificate during startup when it has no trusted or valid certificate ([Microsoft](https://learn.microsoft.com/en-us/sql/database-engine/configure-windows/configure-sql-server-encryption#certificate-precedence)). It then logs `A self-generated certificate was successfully loaded for encryption.` ([Microsoft](https://learn.microsoft.com/en-us/sql/database-engine/configure-windows/configure-sql-server-encryption#sql-server-generated-self-signed-certificates)). If a restart generates a new one, a pin of the old one stops matching, and the store refuses every connection. Microsoft also lists an installed certificate as a prerequisite of strict encryption ([Microsoft](https://learn.microsoft.com/en-us/sql/relational-databases/security/networking/connect-with-strict-encryption#prerequisite)). So a strict connection to a server with only the fallback certificate may fail at once, before any restart. Neither outcome has been measured. Check the server's error log for that line, install a certificate the server uses, and pin that one. Do not count the pin as a revocation control. Rejected for SQLite (no TLS); a missing file fails loud at load. A path, not a secret — may live in the file. See [`DEPLOY-SERVER-DB.md` §5](DEPLOY-SERVER-DB.md). |
| `ssl_crl_file` | path | — | **Postgres only** — a PEM file of CRLs checked against the **DB server's** certificate (BACKLOG #299). The store builds its own context and resolves no trust anchor, so `[tls].crl_file` never reaches it; this is its own knob rather than a silent inheritance. It loads on **both verifying branches**: with `ssl_root_cert` (the pinned CA) and without it (the system trust store). The engine builds the `SSLContext` asyncpg uses on both, so both narrow to the approved suites and both can carry a CRL (BACKLOG #300; before that, the default path handed asyncpg `ssl=True` and this setting required `ssl_root_cert`). It is also what crosses the #201 revocation refusal on a production-PHI remote store hop: a blanket `MEFOR_TLS_REVOCATION_ATTESTED` no longer suffices there ([`DEPLOYMENT.md` §Revocation-guard behavior](DEPLOYMENT.md#revocation-guard-behavior)). Setting it on SQL Server or SQLite, or on a hop that verifies nothing (`encrypt = false` or `trust_server_certificate = true`), is **refused at load** rather than silently ignored — it could not be checked on any of them. A missing path is refused at load; one that is unloadable or past `nextUpdate` is refused at store open, not at the first DB handshake. So is one carrying a certificate the store did not already hold (BACKLOG #1890), so give it a bare CRL. The engine re-reads the file for every new pool connection, so a refreshed CRL applies to each new connection. Connections already open keep the CRL they were made with until the pool replaces them, so restart the engine to apply a revocation at once. If the file goes missing or expires while the engine runs, the next new connection fails with an error naming this setting. Refresh it by writing a new file and renaming it into place: a connection opened while the file is half-written fails. |
| `multi_subnet_failover` | bool | `false` | **SQL Server only** — emit the ODBC `MultiSubnetFailover=Yes` keyword so a client connecting to an Always On Availability Group **listener** reaches the current primary promptly across subnets, instead of serially waiting out each replica subnet's DNS/TCP timeout on failover. A no-op for Postgres/SQLite (they never see the ODBC string). Off by default — only a multi-subnet AOAG needs it. |
| `pool_size` | int | 40 | server DBs — **server-DB only** (no-op on SQLite). At least `1` (BACKLOG #5769). The inverted-U optimum (raised from 5; do **not** set higher — over-provisioning is catastrophic, [ADR 0062](adr/0062-default-store-pool-size.md)). **Per engine:** `engines × pool_size` share one `max_connections` — see [`DEPLOY-SERVER-DB.md`](DEPLOY-SERVER-DB.md) §3 |
| `connect_timeout`, `command_timeout` | int (s) | 15 / 30 | server DBs — the **login** and **statement** bounds respectively. `connect_timeout` must be at least `1` (asyncpg reads `0` as already expired), and `command_timeout` takes `0` as no limit and refuses a negative value (BACKLOG #5769); neither bounds the wait for a free pooled connection (that is `acquire_timeout`). The long open-time schema work is exempt from `command_timeout`: on SQL Server the whole DDL batch; on Postgres only the FIFO covering-index rebuild and `ix_messages_received`, while every other Postgres DDL statement at open, index builds included, keeps it. Another open's wait for the schema lock while that work runs takes `schema_lock_timeout` instead (BACKLOG #1726). Outside that schema work and that lock, a writable SQL Server open under `schema_management = auto` that finds `READ_COMMITTED_SNAPSHOT` off runs `ALTER DATABASE ... WITH ROLLBACK IMMEDIATE` with no statement limit: it waits at least for the transactions it ends to roll back. The same open's `ALLOW_SNAPSHOT_ISOLATION` ALTER keeps `command_timeout`, and a timeout there is a warning. `provision-schema` runs both with no limit (BACKLOG #5666) |
| `schema_lock_timeout` | num (s) | 600 | server DBs — upper bound on a store open's wait for the schema lock that serializes the open-time DDL batch across engine shards and cluster nodes (BACKLOG #1726). The holder's long schema work is exempt from `command_timeout` (the row above), so on a first upgrade that builds an index over a large table it can hold the lock far longer than a statement; size this above that build. Must be `> 0` and at most 2147483 (the largest `sp_getapplock` wait), so the WAIT is always bounded: on SQL Server nothing else ends it, and a service stop cannot interrupt the driver thread waiting in it, so a stop that arrives during the wait can take up to this long. It also bounds the holder's own DDL lock waits: once an open holds the schema lock, no DDL statement waits longer than this for its table lock (SQL Server `SET LOCK_TIMEOUT`; Postgres a transaction-local `lock_timeout`, which keeps a stricter role or database setting), so an index build queued behind an open transaction on its table cannot hold the schema lock forever, and on Postgres cannot leave its queued lock request blocking every later write to that table for longer. A Postgres statement that keeps `command_timeout` gives up at that shorter bound first, with the driver's timeout. It never bounds how long a build runs once it has its lock. At the limit the open fails with `SchemaLockTimeout`, naming the lock and this setting, or, when the holder's DDL statement waited it out, with its subclass `SchemaDdlLockTimeout`; either way its transaction rolls back with nothing applied, and the next start retries the idempotent batch. Other store locks keep their `command_timeout`-derived wait. No-op on SQLite. |
| `acquire_timeout` | num (s) | 30 | server DBs — upper bound on **one pooled-connection borrow**, and on the throwaway pool a `DatabaseRef` reference sync opens. Must be a finite number `> 0`, so `inf` and `nan` are refused (BACKLOG #5979); there is no "0 disables" value. On a SQL Server cluster this value also caps the lease claim's pool wait, so it feeds the renew-clamp check: a claim whose pool wait plus statement timeout reaches the detection margin steps a derived `[cluster].lease_renew_timeout_seconds` down, or refuses the config (the `lease_renew_timeout_seconds` row says how). At the limit the borrow raises `StoreAcquireTimeout`, an ordinary `Exception` the stage worker handles like any other transient store failure (the row stays claimable, the handoff re-runs idempotently) — and a connection the pool hands over after the borrower gave up is released back when the abandoned borrow ends holding it; the driver shapes where the cancel can strand it instead are listed in [`CONNECTIONS.md`](CONNECTIONS.md) ("Behaviour at the store-pool acquire limit"). 30 s sits far above a healthy wait; read p95/p99 from the `pool_status()` acquire-wait histogram before lowering it. No-op on SQLite. **The two backends reach this differently** — read the scope note in [`CONNECTIONS.md`](CONNECTIONS.md) ("Behaviour at the store-pool acquire limit") rather than assuming it is uniform. |
| `warm_pool` | bool | `true` | server DBs — pre-open pooled connections in the background on graph start/promotion so a connection burst (the post-promotion delivery workers, or a cold start) finds them warm instead of paying cold connects (TCP+TLS+login). Best-effort, self-releasing, **no-op on SQLite**. On by default (it touches no commit/correctness seam); set `false` to opt out on a connection-constrained/licensed site. |
| `warm_pool_timeout` | num (s) | 15 | server DBs — upper bound on the background warm-up; on expiry it logs and continues with a partially warm pool. Must be `> 0`. A **clustered** server-DB node also rejects an **explicit** value `>= [cluster].leader_fence_timeout_seconds` (a warm should finish within the leadership term that started it); the default (15 < the 20 fence) never trips this. |
| `warm_pool_target` | int | — | server DBs — how many connections to pre-open. Unset (default) = a safe fraction of the pool (`min(pool_size-1, pool_size//2)`), so the warm never pins more than half the pool; an explicit value is clamped to `pool_size-1`. A pool of 1 is never warmed. At the default `pool_size = 40` this is `min(39, 20) = 20` pre-opened per server-DB engine at startup. |
| `db_schema` | str | — | **Postgres only** (env `MEFOR_STORE_DB_SCHEMA`). Postgres points the pool's `search_path` at it, so each schema gets its own tables and its own cluster election. **Refused at load on `sqlserver` and `sqlite`**, because neither store reads it. The SQL Server store resolves every table against the login's default schema, so two installs on one SQL Server database share all their tables whatever this says. Give each SQL Server install its own database. |
| `application_name` | str | `messagefoundry` | optional |
| `lease_ttl_seconds` | num (s) | 60 | server DBs — the **in-flight row-lease TTL**. A worker that claims a row stamps owner + `lease_expires_at = now + this`; a renew timer extends it while processing, and the `[cluster]` leader's reclaim sweep recovers only rows whose lease has **expired**, so a crashed node's work comes back without stealing a live sibling's in-flight rows. The lease is **wall-clock across nodes**, so set it comfortably above expected clock skew + the renew interval. A shared server-DB field: SQL Server and SQLite don't lease and ignore it. |
| `uploads_dir` | path | — | **Off unless set.** Enables the opt-in **uploaded-logs** surface (POST `/uploads` + the `/ui/uploaded-logs/upload` delegate, [ADR 0134](adr/0134-offline-uploaded-logs-viewer-connection-decoupled-upload-browse-resend-deletion-phi-at-rest-posture-stdlib-multipart.md)); a filesystem dir for operator-uploaded diagnostic logs. A storage **path**, not a secret. Unset = no PHI-at-rest upload surface exists. See [CONNECTIONS.md §"Uploaded-logs file policy"](CONNECTIONS.md#uploaded-logs-file-policy-asvs-511). |
| `max_upload_bytes` | int (bytes) | `26214400` (25 MiB) | Hard cap on a single uploaded file (`ge=1`, `le=512 MiB`). Bounds the multipart upload buffer and the offline whole-file split; the global 1 MiB HTTP body cap is raised to this value **only** on the two upload routes. |
| `max_upload_files_per_user` | int | `100` | Max number of uploaded diagnostic files one uploader may retain at once (ASVS 5.2.4, `ge=1`). A would-be 101st upload is refused **HTTP 409** (`upload.reject_quota`). **Default-on** once `uploads_dir` is set — the control cannot ship disabled. |
| `max_upload_total_bytes_per_user` | int (bytes) | `262144000` (250 MiB) | Max aggregate bytes of uploaded files one uploader may retain (ASVS 5.2.4, `ge=1`). An upload pushing the uploader's total over the cap is refused **HTTP 409**. Default-on. |
| `uploads_retention_days` | int (days) | `30` | Age after which an uploaded file (blob+meta pair) is pruned (ASVS 5.2.4, `ge=1`) — swept opportunistically at save time and by a periodic task; every prune audited (`upload.prune`, id + uploader only). Default-on. |

> Selecting `backend = "sqlserver"` validates that `server`/`database` (and `username` when
> `auth = "sql"`) are present. The backend is **production** (full staged pipeline, response capture,
> at-rest encryption): it needs the `sqlserver` extra (`pip install 'messagefoundry[sqlserver]'`) plus
> the Microsoft ODBC Driver 18, and is exercised against a real SQL Server by the CI service-container
> job. SQLite remains the zero-dependency default.

#### Per-backend capability matrix

Each row is a `supports_*` capability flag on the `QueueStore` protocol
([`store/base.py`](../messagefoundry/store/base.py)); each cell is the value the backend's store class
actually declares. The engine reads these flags to **fail closed at startup** — an unsupported feature is
refused before any message is accepted, never a silent degrade and never a post-ACK surprise.

| Capability flag | SQLite | Postgres | SQL Server |
|---|---|---|---|
| `supports_ingest_stage` | yes | yes | yes |
| `supports_response_capture` | yes | yes | yes |
| `supports_pt_reingress` | yes | yes | yes |
| `supports_streaming_attachments` | yes | yes | yes |
| `supports_fused_sync_handoff` | no | no | **yes** |
| `supports_reference_sets` | yes | yes | yes |

**Request/response capture ([ADR 0013](adr/0013-query-response-orchestration.md)), PT/`Loopback()`
re-ingress, and [ADR 0006](adr/0006-external-data-lookups.md) reference sets work on ALL THREE
backends** — including SQL Server, which has shipped `capture_response` + `reingress_to` at full parity
since #249 and the reference-snapshot store since [BACKLOG #235](BACKLOG.md) (2026-07-16, CI-proven
against real SQL Server 2022 + 2025). Do not read a backend limitation into any of those rows. (The
reference-set gate itself stays: a graph declaring a `Reference(...)` on a *future* backend that leaves
the allow-list default `False` is still refused at `messagefoundry check`, at engine start, and on
reload/promote.)

The one row that *does* vary:

- **`supports_fused_sync_handoff` — SQL Server only.** The fused synchronous handoff twins
  ([ADR 0071](adr/0071-cut-executor-round-trips-b5.md) B5) collapse a multi-statement handoff into one executor
  completion. The profiled wall is aioodbc's per-statement thread crossing, which only SQL Server pays:
  asyncpg is loop-native and SQLite's handoff lock is loop-affine, so neither has anything to fuse. SQL
  Server is the *most* capable backend here.

> **This table is pinned by `tests/test_store_capability_matrix.py`,** which parses it and asserts every
> cell against the live store-class attributes. Flip a flag or add a new one and you must update this
> table **in the same commit**, or the test fails. That is deliberate: the stale "backend X doesn't
> support Y" prose this table replaced once sent a team off to build a feature that already existed.

### `[api]`
| Key | Type | Default | Notes |
|---|---|---|---|
| `host` | | | **→ moved to `[security].local_access_only` / `listen_address`** (ADR 0118) — set it there; no longer accepted in `[api]`. |
| `port` | int | 8765 | from `0` to `65535`, refused at load outside it (BACKLOG #5769); `0` asks the OS for a free port |
| `expose_docs` | bool | `false` | serve `/docs`, `/redoc`, `/openapi.json` (off by default — widens surface) |
| `config_reload_roots` | list[str] | `[]` | extra directories `POST /config/reload` may load from, besides the startup `--config` dir. The loader **executes Python** from these, so list only admin-owned, trusted roots (e.g. an IDE staging dir). Any reload path outside the startup dir + these roots is rejected (403). The path is compared with the roots **as text first**, before any filesystem call on it, then resolved and compared again. A subdirectory of a root is allowed. A network share or a device-namespace path is refused unless it lies under a root that is itself spelled that way. Name the path the way the root is written here, or the way it resolves: another spelling of the same directory (a link to it, an 8.3 short name) is refused. |
| `tls_cert_file` | str | _unset_ | **`[BUILT]` (WP-13a, ADR 0002):** PEM server-certificate path. **Setting it serves your certificate in place of the generated self-signed placeholder** ([ADR 0172](adr/0172-the-engine-always-serves-tls-minting-a-self-signed-certificate-on-first-run.md)) — the API serves `https`/`wss`, HSTS engages, and a non-loopback bind needs no `--allow-insecure-bind`. It does meet the [API revocation gate](SECURITY.md#api-revocation-gate). |
| `tls_key_file` | str | _unset_ | PEM private-key path (omit if the key is in the cert PEM). Requires `tls_cert_file`. Under `[security].enforcement = "enforce"` a key file, or a cert PEM holding the key, that a broad group can read would refuse the start ([PHI.md §2, *Key files*](PHI.md#2-where-phi-lives--data-at-rest-inventory)). |
| `tls_key_password` | secret | _unset_ | passphrase for an encrypted key — **env only** (`MEFOR_API_TLS_KEY_PASSWORD`), never the file. |
| `tls_min_version` | str | `1.3` | minimum TLS version the API listener negotiates: `1.3` or `1.2`. **The default is `1.3`** (BACKLOG #8725), per NSA advisory PP-26-4956 (December 2026, version 1.0), which asks that TLS 1.2 be kept only where 1.3 is not possible. NIST SP 800-52r2 asks a server to support TLS 1.2, so a site bound to that guideline sets `"1.2"`. At least these clients in this repository speak TLS 1.3: the Python API client, the tray, the harness and the VS Code extension, and so do current Chromium and Firefox browsers. Set `tls_min_version = "1.2"` only for a client that cannot, and it is then a [named loosening](SECURITY-LOOSENING.md#apitls_min_version--12--the-api-also-accepts-tls-12). At least these cannot: a re-encrypting proxy, or any other client, that uses the Windows TLS stack (SChannel) on Windows Server 2019 or Windows 10, which has no TLS 1.3. That includes `curl.exe`, and `Invoke-WebRequest` in both Windows PowerShell and PowerShell 7, there; [SERVICE.md](SERVICE.md#verify-its-running) gives a probe that works. The floor governs only the hop this listener terminates: behind a proxy it is the proxy-to-engine hop, and `proxy_tls_min_version` declares the browser-facing one. |
| `tls_ciphers` | str | _unset_ | optional OpenSSL cipher string (unset = the approved AEAD suites, the default on every hop the engine builds, BACKLOG #300). **Validated against a strict positive allow-list at config load** ([BACKLOG #1317](BACKLOG.md), ASVS 12.1.2): every suite the string resolves to must be forward-secret, must actually encrypt, must authenticate the peer, **and** must be named in `_APPROVED_TLS_SUITES`. The list is AEAD-only, so it excludes the six CBC-SHA2 suites the interpreter default enables, and since BACKLOG #300 so does the unset default. Since BACKLOG #2042 (owner ruling of 2026-09-26) it also excludes the three AES-128-GCM TLS 1.2 suites, so `ECDHE+AESGCM` refuses and `ECDHE+AESGCM+AES256:ECDHE+CHACHA20` passes. TLS 1.3's `TLS_AES_128_GCM_SHA256` stays on Python 3.14, a recorded gap, and goes on a Python that has `SSLContext.set_ciphersuites` (expected in 3.15). **So at the default `tls_min_version = "1.3"` this setting changes no handshake on Python 3.14**: it narrows only the TLS 1.2 suites, which that floor refuses (BACKLOG #8725). The three property checks exist because forward secrecy alone admitted `ECDHE-RSA-NULL-SHA` (plaintext) and `ADH-AES256-GCM-SHA384` (authenticates nobody). Needing a suite that is not listed is a change to that set, not a configuration override. |
| `tls_client_ca_file` | str | _unset_ | CA bundle to **require + verify client certs** (opt-in mTLS, e.g. the console). Requires `tls_cert_file`. **The engine reads the file once, checks those bytes, and loads the same bytes** (BACKLOG #1142), so a file swapped after the check is not trusted. It loads at least `CERTIFICATE` PEM blocks and the legacy `X509 CERTIFICATE` label, and the mTLS issuer map reads both (BACKLOG #4948). A file the TLS library will not load refuses at start and at reload. That includes at least a `TRUSTED CERTIFICATE` block, a file with no PEM block, a file holding only a CRL, and a block at which the TLS library would stop reading without an error and keep only the certificates before it (BACKLOG #5229). The engine also refuses a file holding the certificate it appends to test for that stop, though the TLS library loads that file. Not every damaged block refuses: at least an `X509 CRL` block whose base64 decodes to bytes that are not a CRL still loads. The full marker `-----BEGIN TRUSTED CERTIFICATE-----` refuses anywhere on a line, even outside a block, as in a comment. The engine also refuses a file whose text names a `Proc-Type:` or `DEK-Info:` encryption header anywhere after the first `-----BEGIN ` of the text it hands the TLS library, whether or not it sits inside a block, before the TLS library reads it (BACKLOG #2270). A private key encrypted in that legacy header format carries such a header. The text the engine hands the TLS library is the file with each non-ASCII byte replaced by `?` where it stands, so every line break stays where it is, and on OpenSSL 3.5 and later it drops a UTF-8 byte-order mark only where OpenSSL's own reader drops one, as measured on OpenSSL 3.5.7 (BACKLOG #5229); a different OpenSSL may differ. On an OpenSSL older than 3.5, a file where it would drop a mark in front of a `-----BEGIN ` line refuses instead. At least a non-ASCII byte inside a PEM block refuses, and so does a NUL byte anywhere in the file. This follows OpenSSL's reader as measured on OpenSSL 3.5.7, and it refuses at least some files that `cafile=` reads. **The engine also refuses a file whose text names a PEM label ending in `PRIVATE KEY` anywhere after its first `-----BEGIN `**, such as `PRIVATE KEY`, a PKCS#8 `ENCRYPTED PRIVATE KEY`, `RSA PRIVATE KEY` or `EC PRIVATE KEY`, whether or not it sits inside a block (BACKLOG #3745). A trust anchor is public trust material, so keep the key in its own file. The refusal names the setting, never the content. This check reads the raw file. A well-formed CRL beside a certificate is ignored: put it in `tls_client_crl_file`. The same rules hold for `[auth].oidc_tls_ca_cert_file`, `[auth].ad_tls_ca_cert_file` and an inbound listener's `tls_ca_file`. An inbound `Ftp` poller's `tls_ca_file` is not covered: like an outbound connection's, it takes the pin, permission and change checks too, and of these PEM rules only the private-key refusal, since its hop still loads the file by path ([CONNECTIONS.md](CONNECTIONS.md#the-engine-checks-the-file-at-every-start-and-reload-tls_ca_pin), vault BACKLOG #2371). **For this file, `[auth].oidc_tls_ca_cert_file` and `[auth].ad_tls_ca_cert_file`, a changed file takes effect at the next restart, not at a reload** (BACKLOG #2185). A reload re-checks each of the three and refuses one that breaks the rules above. It does not load the new bytes. While a file differs from the bytes in use, each reload that passes this check logs a WARNING. It also writes an `auth.trust_anchor` audit row with `event` set to `restart_required`. A reload that applies and answers in time also names the setting in its response's `restart_required` list. A dry run leaves that `null`, because it skips this check. A reload refused after this check, or one that outlives its request deadline, answers no list, though its WARNING is already logged (BACKLOG #3015). An empty list does not mean no restart is needed: [SECURITY.md](SECURITY.md#outbound-tls-trust-anchor--pinned-internal-ca-tls-190-adr-0093), *What a reload's `restart_required` list covers*, says what it leaves out. A file nothing loaded gets no warning, since a restart would apply nothing. AD over plain `ldap://` is one such case. **A path that is set is still checked when nothing loads it** (BACKLOG #2269). So `[auth].ad_tls_ca_cert_file` with AD off or on plain `ldap://`, or `[auth].oidc_tls_ca_cert_file` with OIDC off, still refuses the start, and every reload that is not a dry run, if the file breaks the rules above or cannot be read. Unset a path nothing uses. The pins are read at start too. So after you rotate a pinned file and change its pin, each reload that is not a dry run is refused until you restart. |
| `tls_client_crl_file` | str | _unset_ | **Opt-in revocation checking for mTLS client certificates** (BACKLOG #1005). A PEM file holding the CRL for the client CA. Requires `tls_client_ca_file`, and so `tls_cert_file`: set without it, the load refuses, because no client certificate would be verified for the CRL to check (BACKLOG #5315). A missing or blank path is still refused at load in every configuration, naming this setting (BACKLOG #1997). **Unset, a revoked but chain-valid client certificate is accepted**, because `tls_client_ca_file` checks the chain and RFC 5280 conformance only. Set, a revoked client certificate fails the TLS handshake. **It checks every certificate in the client's chain**, so a revoked intermediate CA refuses the clients under it (vault BACKLOG #5627). So the file needs the CRL of every CA in the chain: with a root and an intermediate, the root's CRL and the intermediate's. A client whose chain has a CA with no CRL in the file is refused, so the engine refuses to start when a CA loaded from `tls_client_ca_file` signed no CRL in the file, a root that only signs intermediates included. A CA's CRL must carry its name, compared the way the engine models OpenSSL's name comparison, and be verified by its key, or name that key and carry a signature the engine cannot check. Every other CRL under its name that its authority key identifier does not rule out must be its too, since OpenSSL may judge its clients by any of them. So in a key rollover that keeps the CA's name, each loaded key needs its own CRL, with an authority key identifier that rules the other CA out. One naming the signing CA's key does that where both CAs carry a subject key identifier; one naming the signing CA's issuer and serial number does it unless the two CAs share both. A CA with no subject key identifier fits every CRL whose authority key identifier names a key alone, so beside another CA of its name it is refused until that CA's CRLs also name their signer's issuer and serial number, or it is reissued with a subject key identifier. A CA whose certificate the engine cannot read well enough to make that match is refused too. So on this hop a start refuses at least some CRLs that other hops load with a warning; *A start checks each CRL's signature too* says which. The refusal names each CA with its certificate's serial number, and the running-hop reload refuses a replaced file on the same rule, keeping the copy it holds. Source of record: `cas_without_own_crl` in [`pki.py`](../messagefoundry/pki.py). An intermediate only the client sends is not loaded, so its own CRL cannot be checked at start. There is no OCSP. **The engine reads the file at start, and again when you replace it.** It refuses to start on a bad file: at least a missing file, a file with no CRL, and an expired CRL. **An expired CRL would refuse every client, not only revoked ones.** So replace the file before its `nextUpdate`. When the new file passes the start rules and supersedes the old one, new handshakes check it within about a minute, without a restart. The [`[cert_monitor]`](#cert_monitor) section says what that takes, and what it does not reach (BACKLOG #299). The scan warns before that date. The engine refuses to start if the file carries a certificate the client trust store does not already hold (BACKLOG #1890). Loading one would make it a trusted client CA, outside the pin. Give this setting a bare CRL, and put the client CA in `tls_client_ca_file`. The CRL file has no pin, since it is refreshed, but at start it takes the permission and path checks `tls_client_ca_file` takes, without that file's audit row or its re-check at a reload (vault BACKLOG #5627): whoever can replace it could put back an older CRL from before a revocation. Under `[security].enforcement = enforce` at least a file a group or world principal can write, one another principal can replace through its path, and one whose permissions or path cannot be read refuse the start; under `warn` each warns and loads. A replacement picked up while running is not re-checked. Source of record: `harden_crl_check` in [`config/tls_policy.py`](../messagefoundry/config/tls_policy.py). |
| `tls_client_ca_pin` | str | _unset_ | optional pin (*Trust-anchor pin syntax* under [`[api]`](#api)) over the corresponding CA anchor PEM (`tls_client_ca_file`); a mismatch refuses at load + reload (ASVS 6.7.1); unset = no pin (dormant); set but empty or whitespace refuses at load; set without `tls_client_ca_file` refuses at load, since there is no anchor for it to pin (BACKLOG #5315). What a matching pin does not clear on POSIX: [How the trust-anchor path check judges a POSIX path](CONNECTIONS.md#how-the-trust-anchor-path-check-judges-a-posix-path). |
| `tls_client_cert_identities` | map issuer DN → (map str→str) | `{}` | **(#200, ADR 0002; activated by [ADR 0083](adr/0083-mtls-client-certificate-identity.md)):** mTLS client-cert → MessageFoundry principal map. Meaningful only with in-process mTLS (`tls_client_ca_file` set, so uvicorn `CERT_REQUIRED`-verifies the peer): a **verified** peer cert's issuer and subject CN / SAN are resolved to an existing account through this **allow-list** — a service-to-service identity that carries no bearer token. **The map is nested by issuer (BACKLOG #2237).** The outer key is the subject DN of the CA certificate, loaded from `tls_client_ca_file`, that signed the client's certificate. The inner keys are the qualified cert name `CN:<commonName>` or `SAN:<type>:<value>` (e.g. `SAN:DNS:svc.internal`). **Each value is the target account's id, not its username (BACKLOG #2238)**: the 32 lowercase hex characters in the `id` field of `GET /users`. A rename can hand a username to another account, and a map keyed by name would then follow it; the id never moves. A value that is not an id is refused at load. Write the issuer as a TOML literal (single-quoted) key, so any backslash in it stays as written: `[api.tls_client_cert_identities.'CN=Acme Service CA,O=Acme,C=US']` followed by `"CN:svc.internal" = "<the account's id>"`. A subject maps only under the CA named for it, so when `tls_client_ca_file` holds several CAs, the same subject from another of them reaches nothing. **The engine finds the issuer by signature, not by the client certificate's issuer field**: a loaded CA counts only when its subject equals that field exactly and its key verifies the certificate's signature. **An intermediate the client sends never counts**, since any trusted CA could mint one carrying another CA's name. If an intermediate signs your client certificates, load it in `tls_client_ca_file` with its root, and name the intermediate. **Two loaded CA certificates with the same subject DN and different keys name no issuer at all**, because the map cannot tell them apart, and a CA beside a self-signed certificate that is not a CA, with its DN and another key, names none either; a CA re-issued under the same key counts as one issuer. Mid-rollover to a new key, the old and new CA name no issuer until the old one is removed. `serve` logs a WARNING at start for any issuer key that can never match. **`serve` also refuses the start when the CA certificates the map reads from `tls_client_ca_file` are not the ones the TLS library loaded from it, matched by identity; certificates that are not CAs are compared only by count.** This map is the one the inbound listeners use, so its rules for a loaded certificate that is not a CA, such as a pinned client certificate, and its start checks and warnings are stated once, under *The issuer map's start checks* in the HTTP intake row of [SECURITY.md](SECURITY.md#table-b--data-plane-ingest-listeners). **Write the issuer DN in RFC 4514 form**, most specific attribute first, exactly as `cryptography` prints the CA certificate's subject: `python -c "import sys; from cryptography import x509; print(x509.load_pem_x509_certificate(open(sys.argv[1], 'rb').read()).subject.rfc4514_string())" ca.pem`. `openssl x509 -noout -subject -nameopt RFC2253` prints the same string after its `subject=` prefix when the name is plain ASCII and uses only CN, OU, O, DC, L, ST and C. **Refused at load:** a flat entry with no issuer, an issuer key that `cryptography` cannot parse unless it has the exact shape `cryptography` renders (its parser refuses some names its renderer prints, such as a three-letter `C=`), a name `cryptography` reads but writes differently (the error names the form to write), an issuer with no names, a name no certificate can carry (`CN:` or `SAN:<type>:<value>` with every part filled in), and a value that is not an account id. The loader cannot check attribute ORDER: a DN written in certificate order parses and never matches, and the start warning names it. **Only a certificate whose extended key usage names `clientAuth` maps** (vault BACKLOG #5628). The TLS library refuses one whose extended key usage leaves `clientAuth` out, but admits one with no extended key usage at all, so such a certificate maps to no principal. **A certificate presented by a peer named in `trusted_proxies` maps to no principal either** (vault BACKLOG #5628): that proxy forwards other callers, so its certificate would let each of them act as the principal it maps to. `serve` logs a WARNING at start when both are set. **Deny-by-default:** an unmapped verified cert, a spoofed CN, or a listed subject from an unlisted, unloaded or ambiguous CA, or an unknown or disabled account, resolves to no identity and is denied. A structured map, so **TOML-only** (no env-string form). Empty (the default) disables cert-identity. **LIVE, not inert (ADR 0083).** Stock uvicorn does not surface the peer cert to the ASGI scope — so `serve` swaps in a scope-populating uvicorn HTTP-protocol subclass ([`api/tls_client_cert.py`](../messagefoundry/api/tls_client_cert.py)) **whenever `tls_client_ca_file` and this map are both set** ([`__main__.py`](../messagefoundry/__main__.py), the `ssl_context_factory` block), and that shim is why a `CERT_REQUIRED`-verified peer cert reaches the resolver. Both conditions are required: a mutual-auth-only bind (client CA, empty map) keeps the stock protocol. **What a cert identity can reach — narrower than "the request".** It is admitted **only** on routes declared with `require_service_cert` — today exactly one, `GET /service/identity` (`monitoring:read`). That plane is cert-**only** and never crosses the bearer/session plane (a cert-only caller gets 401 on every bearer route, a bearer-only caller gets 401 here); it carries **no session, no second factor and no step-up**; and it is **PHI-fenced** — `require_service_cert` raises at app construction if asked to gate a PHI-view permission. So mapping a cert to a privileged principal does **not** confer general API access, and can never reach the interactive or patient-data surface. |
| `tls_client_cert_files` | list[str] | `[]` | **(ASVS 6.4.5):** PEM paths of **inbound service callers'** client certs you hold a copy of. Folded into the [`[cert_monitor]`](#cert_monitor) scan, so a caller's cert expiry is caught **even while that caller has stopped connecting** — the handshake-time check can only see a cert still being presented. These are certs the engine *verifies*, not ones it *presents*, so the served-cert scan cannot see them. Public certificates only (never a key); empty = off. |
| `trusted_proxies` | list[str] | `[]` | **`[BUILT]` (WP-15):** reverse-proxy IP(s) whose `X-Forwarded-For`/`-Proto` are trusted (uvicorn `forwarded_allow_ips`), so the audit/rate-limit source IP is the **real client**, not the proxy. **Empty = trust nothing** (the direct TCP peer is used). Set ONLY to the proxy's address(es), or XFF spoofing returns — every host inside an entry may declare its own source address, so a broad range (e.g. `10.0.0.0/8` on a LAN numbered out of 10/8) makes every workstation a trusted spoofer. Any entry covering more than one address, a `/31` or `/127` included, is a named loosening that the load still accepts ([SECURITY-LOOSENING.md](SECURITY-LOOSENING.md), BACKLOG #1131). `"*"` and unparseable entries are **refused at load** (uvicorn would silently treat the latter as a never-matching literal, collapsing every client to the proxy). So is a CIDR with host bits set, such as `10.0.0.1/24`: uvicorn parses it strictly and it would match no peer. The error names the single address (`10.0.0.1`), then the network the entry spans (`10.0.0.0/24`) (BACKLOG #2488). An IPv6 entry with a zone, such as `fe80::1%eth0`, parses in uvicorn and would match no socket peer, so it is refused too: a peer is reported without its zone, so list `fe80::1`. That host entry does not match a hop an inner proxy writes into `X-Forwarded-For` with its zone, such as `fe80::1%eth0`, because uvicorn compares a host entry's zone. That hop is untrusted and becomes the client address. No hop the list does not name is trusted, but every client behind the host at that zoned address is then seen as that address: by the audit source IP, by the per-IP login limiter, and by `[security].allowed_client_networks`, which would admit all of them if it lists that address (BACKLOG #3764). uvicorn ignores the zone on a network such as `fe80::%eth0/64`, which would trust the prefix on every interface, so list `fe80::/64` (BACKLOG #3042). **An IPv4 entry is handed to uvicorn in both spellings**, plain and IPv4-mapped, so `10.0.0.1` and `::ffff:10.0.0.1` each trust a hop written either way, as a dual-stack inner proxy may write it. uvicorn matches a hop only in the spelling it is written in. Both spellings name the same hosts, so a mapped range counts as its IPv4 range in this row's loosening and allow-list rules, and an IPv6 range holding the whole mapped block, such as `::/80`, counts as every IPv4 address (BACKLOG #3042). The loosening check also counts the reverse, an IPv4 entry toward IPv6; [SECURITY-LOOSENING.md](SECURITY-LOOSENING.md) says how (BACKLOG #3393). With `[security].allowed_client_networks` set, any entry covering more than one address is refused as well. This row is where the refused entry forms are listed. Env: `MEFOR_API_TRUSTED_PROXIES`, **comma**-separated on every platform. **A non-empty list also needs `tls_terminated_upstream = true` or your own `tls_cert_file`, or it is refused at load (BACKLOG #2055).** A trusted proxy's `X-Forwarded-Proto` sets the request scheme. Without either key, a proxy that forwards `http` would make the web console issue its session cookie without `Secure`. Either key forces `Secure`, whatever the proxy forwards. Use `tls_cert_file` when the proxy re-encrypts to the engine; the generated placeholder does not count. **A non-empty list also counts the instance as exposed, on a loopback bind too** (vault BACKLOG #2251), so at least the MFA-at-exposure, dual-control and ADR 0152 memory-encryption arms of `serve` then apply to it, as they do to an off-loopback bind ([SECURITY-LOOSENING.md](SECURITY-LOOSENING.md), `allow_single_factor_admin_when_exposed`). **That re-encrypting shape owes `proxy_tls_min_version`, and under `enforce` it is probed at start (vault BACKLOG #3538).** `serve` refuses (exit 2) without `[security].web_console_public_address`, on a loopback bind too. The ASVS 12.1.1 probe dials that address at start. `serve` also refuses when the proxy there cannot be reached, accepts TLS 1.0 or 1.1, or does not negotiate TLS 1.3. **The engine assumes browsers reach it through the proxies you list here.** If browsers connect to the engine directly, and the listed proxy serves other clients only, the probe dials the engine before it listens, and the start refuses under `enforce`. |
| `tls_terminated_upstream` | bool | `false` | **`[BUILT]` (WP-15):** declare that a reverse proxy / load balancer terminates TLS in front of the engine. Requires `trusted_proxies` (else refused at load). The pairing runs both ways: `trusted_proxies` without this key is refused too, unless you set `tls_cert_file` (previous row). Without `tls_cert_file` the proxy-to-engine hop is plaintext, on the rule [SECURITY.md, Plaintext proxy hop](SECURITY.md#plaintext-proxy-hop) states. |
| `plaintext_upstream_hop_acknowledged` | bool | `false` | **The acknowledgement [SECURITY.md, Plaintext proxy hop](SECURITY.md#plaintext-proxy-hop) requires (BACKLOG #1179):** `true` records that your site has taken the plaintext proxy-to-engine hop on. It secures nothing. |
| `proxy_intra_service_auth` | enum | `none` | **Posture-B operator attestation (#200, ADR 0002)** — *how* the proxy→engine hop is authenticated, so a rogue peer on the internal segment cannot impersonate the proxy. `none` (the default) is **undeclared**; declare `mtls` (the proxy presents a client cert), `network` (an isolated proxy↔engine segment / host firewall allow-list) or `shared_secret` (a pre-shared header the proxy injects). **Attestation only — the engine enforces nothing at run time**; it is the record that the hop was considered. Left undeclared under `tls_terminated_upstream` on a PHI instance, `serve` **refuses** when `[security].enforcement = enforce` **and** the bind is non-loopback, and **warns** otherwise (including the recommended loopback-behind-proxy topology). **One coherence check (BACKLOG #1181, ASVS 12.3.5):** declaring `mtls` on a PHI instance while `[api].tls_client_ca_file` is unset **warns**. The engine is the far end of that hop and verifies a client certificate only with a client CA configured, so with none its own configuration contradicts the declaration. It stays a warning because a sidecar in front of the engine can legitimately terminate the proxy's mTLS, and it changes nothing on the wire — the setting is still an attestation. To have the engine itself require and verify the proxy's certificate, set `tls_cert_file` **and** `tls_client_ca_file`; both are valid alongside `tls_terminated_upstream`, because an operator-supplied certificate wins ahead of the no-mint branch. |
| `proxy_tls_min_version` | str | _unset_ | the operator-**declared** TLS version floor the reverse proxy negotiates with browsers: `1.2` or `1.3` (NIST SP 800-52r2) — any other value is refused at load. The engine terminates no browser TLS in Posture-B, so it cannot inspect the proxy's negotiated version (ASVS 11.6.2); this is the attested floor, validated only for coherence. Unset = undeclared, gated exactly like `proxy_intra_service_auth` above. **It is also required of a proxy named in `trusted_proxies` with no `tls_terminated_upstream`**, a proxy that re-encrypts to your `tls_cert_file` (vault BACKLOG #3538). The browser's TLS ends at that proxy too, and `tls_min_version` governs only the proxy-to-engine hop. Unset there, `serve` refuses when `[security].enforcement = enforce` and the bind is non-loopback, and warns otherwise. That shape does not owe `proxy_intra_service_auth`. |
| `proxy_tls_ciphers` | str | _unset_ | an **optional** declared OpenSSL cipher list for that proxy floor. When set it must resolve to suites that are forward-secret (ASVS 11.6.2), that encrypt, and that authenticate the peer — so a declared floor can't itself name a non-forward-secret key exchange, a NULL cipher, or an anonymous one. It uses the same validator as `tls_ciphers` but **deliberately without the approved-suite allow-list** ([BACKLOG #1317](BACKLOG.md)): this field *declares* what a proxy the engine does not operate already speaks, and refusing an unlisted-but-sound suite would not harden anything — it would stop an operator describing their proxy accurately. Unset = no cipher declaration; it is **not** required to satisfy the Posture-B gate (only `proxy_intra_service_auth` + `proxy_tls_min_version` are). |
| `serve_ui` | | | **→ moved to `[security].serve_web_console`** (ADR 0118) — set it there; no longer accepted in `[api]`. |
| `serve_ui_explicit` | | | **Removed, and refused at load** in the file or as `MEFOR_API_SERVE_UI_EXPLICIT` (BACKLOG #2000). It was an internal marker, never an operator setting. `serve` now checks whether you set `[security].serve_web_console` yourself, at either value. With the console wheel absent, an explicit `true` refuses to start. The default-on posture serves JSON only, with a warning. To request the console explicitly, set `[security].serve_web_console`. |
| `public_origin` | | | **→ moved to `[security].web_console_public_address`** (ADR 0118) — set it there; no longer accepted in `[api]`. |
| `ws_allowed_origins` | list[str] | `[]` | browser `Origin` allowlist for the **native/bearer** `/ws/stats` path only — NOT the `/ui` browser WebSocket (that authorizes via the cookie + a match against `[security].web_console_public_address`, falling back to the `Host` header when unset). Don't conflate the two knobs. Env: `MEFOR_API_WS_ALLOWED_ORIGINS`, **comma**-separated on every platform (BACKLOG #3042). The handshake compares each entry to the `Origin` header exactly. So each entry must be spelled as a browser sends `Origin`: `scheme://host[:port]`, with `http` or `https` and no path, query or fragment. Anything else is **refused at load** (BACKLOG #3764). There is no wildcard, so `*` and `null` are refused. Also refused, at least: a `;`, a `,`, whitespace or a control character in an entry; userinfo; a bad port or port 0; an IPv6 zone; a non-ASCII host (list its `xn--` form); a host character such as `%`, `\` or `<`; and an IPv4 address in any form but four decimal parts from 0 to 255 with no leading zeros. A real origin in another spelling is refused too, and the message names the spelling to list. That covers upper case, a trailing `/`, a default port (`:443` for `https`, `:80` for `http`), and an IPv6 literal not in the hex form a browser writes. A refusal names the entry by its position and never quotes it whole, since a pasted URL can carry a credential. Only the other-spelling refusal quotes anything: the scheme, host and port to list. The position counts the list as loaded, and the env form skips an empty or blank field. |

> **Trust-anchor pin syntax** (BACKLOG #3425). It holds for every trust-anchor pin, at least `[api].tls_client_ca_pin`, `[auth].ad_tls_ca_cert_pin`, `[auth].oidc_tls_ca_cert_pin`, and the `tls_ca_pin` of a connection or a `FhirLookup`. A pin is the SHA-256 of the CA file in hex. Any case works, and `:` may separate the hex pairs. A pin may name its digest with a `sha256:` prefix, such as `sha256:3f9a...`. A pin with no prefix is read as SHA-256. The engine refuses a prefix it does not support, such as `md5:` or `sha1:`. It refuses one at the latest when it checks the anchor, at start or reload, as it does a malformed pin. Each `auth.trust_anchor` audit row names its digest in an `algorithm` field. A row without one was written before BACKLOG #3425, and reads as `sha256`. The change check compares the anchor in the digest of its newest earlier row. It skips a row in a digest it does not support, and logs a WARNING. When that row is in another digest, a `changed` row names the digest of its `previous` in `previous_algorithm`. An unchanged anchor gets a new `observed` row in the engine's own digest instead, once. Under `enforce`, a matching pin lets an anchor whose permissions or path the engine could not read load anyway where its consumer loads the checked bytes, as the `[api]` and `[auth]` anchors do; on POSIX it does not clear at least a missing entry in a shared sticky folder, or a type or write-bit finding on a file the path continues past; [How the trust-anchor path check judges a POSIX path](CONNECTIONS.md#how-the-trust-anchor-path-check-judges-a-posix-path) states those cases and their fixes, for these anchors and every other.

> **An OpenSSL `@` directive is refused in `tls_ciphers` and `proxy_tls_ciphers`** ([BACKLOG #2106](BACKLOG.md)). That covers `@SECLEVEL`, `@STRENGTH` and any other `@` token. A directive names no suite, so the suite checks cannot see it. `@SECLEVEL=0` dropped the security level below the build's default (2 on OpenSSL 3.5), so a peer could present an RSA-1024 certificate. List suite names only. At least the per-connection MLLP, DICOM and remote-file FTPS `tls_ciphers` follow the same rule. Each of those contexts, and the API listener's, is also checked once built, and refused if it runs below the build's default security level.

> **MLLP-over-TLS** is built too (WP-13b — per-connection `tls`/`tls_*` on the `MLLP(...)` connector,
> see [CONNECTIONS.md](CONNECTIONS.md)), and the §0 **exposed-gate is enforced**: a non-loopback
> *plaintext* MLLP listener is refused (a `WiringError`, before the engine starts). **Do not plan on
> `serve --allow-insecure-bind` here** — it is clamped inert whenever the hop is enforcing PHI
> (`[security].enforcement = enforce` **and** a PHI data label, which is every one of `dev`/`staging`/
> `prod` on shipped defaults), so on a stock instance passing it changes nothing and the bind still
> refuses. The fix is `tls = true` (+ `tls_cert_file`/`tls_key_file`) on the connection. Gate #4's
> transport-TLS subset is complete, and **native TOTP MFA (WP-14) is also built**
> (`[security].require_mfa`, every account under the default scope, directory ones included since
> BACKLOG #1144 — `[auth].require_mfa` is a relocated key and is **rejected
> at config load**). See [ADR 0002](adr/0002-phase2-transport-security-and-strong-auth.md).

> **WebAuthn passkeys (WP-14b, [ADR 0068](adr/0068-browser-webauthn-passkeys-offloopback.md)).**
> Browser passkeys need the optional **`[webauthn]` extra**
> (`pip install messagefoundry[webauthn]`) — no new `[auth]` setting: installing the extra + a user
> enrolling on `/ui/account` is the opt-in (extra-less installs show a legible notice, never an
> error). The WebAuthn RP identity rides the external origin — set it as
> **`[security].web_console_public_address`** (the internal field is still `api.public_origin`, but
> `[api].public_origin` is a relocated key and is **rejected at config load**, row above). A plain
> loopback deployment derives the RP from the request URL, but only with `[api].trusted_proxies`
> empty. A set `trusted_proxies` with no declared terminator (an operator `tls_cert_file` behind a
> re-encrypting proxy) refuses to start under `enforce` without `web_console_public_address`
> (vault BACKLOG #3538). Under `warn` it starts, and passkey ceremonies fail closed there
> until `web_console_public_address` is set (BACKLOG #2116). On a loopback bind the `/ui` same-origin
> checks fail closed there too: no `Origin` matches the Host the proxy forwards, so the console's
> WebSocket feed is refused (pages fall back to polling), and a browser that sends no
> `Sec-Fetch-Site` cannot submit a form (BACKLOG #2217). **Behind a declared reverse proxy
> (`tls_terminated_upstream`) an unset origin is a startup REFUSAL, not a degraded ceremony**: with
> the console served, `serve` exits 2 until `web_console_public_address` is set, because the `Host`
> header is client-forwardable there and both the `/ui` CSRF check and the passkey origin binding
> need the exact external origin.
>
> **IT IS NO LONGER A CONSOLE SETTING ON A PHI INSTANCE, and that is a SECOND, INDEPENDENT
> refusal** (BACKLOG #1026). A **PHI** instance behind a declared terminator under `enforce` exits 2
> with the origin unset **even with the console off**. The reason has nothing to do with `/ui`: the
> ASVS 12.1.1 startup probe dials that origin to measure the terminator's TLS floor, so leaving it
> unset *silently disabled the check* rather than failing it — and a control that degrades to a
> no-op reports success forever afterwards. So on a PHI instance, read this as a property of the
> **deployment posture**, not of whether you serve the console.
> Either way, **changing its host later invalidates every enrolled passkey** (they pin their
> mint-time RP; the account page marks them "unusable (origin changed)").
>
> **The ASVS 12.1.1 probe also runs behind a proxy named in `trusted_proxies` alone** (vault
> BACKLOG #3538). The `trusted_proxies` row of the `[api]` table says what `serve` then refuses.

> **Off-loopback browser-console walkthrough (L5b, ADR 0068 §8).**
>
> **Step 0, and it is not optional: set `[security].serve_web_console = true` explicitly.** Every
> posture below — a non-loopback bind, a declared terminator, a set `[api].trusted_proxies`
> (BACKLOG #2218), **or** merely setting `web_console_public_address` — makes the instance
> *exposed*, and an exposed instance
> **auto-degrades a default-on console to JSON-only** (ADR 0143; [`__main__.py`](../messagefoundry/__main__.py)
> flips `serve_ui` off in place). That degrade is the **one precondition on this page whose absence
> produces no error**: the engine starts clean, prints a single stderr warning, and `/ui` 404s. It is
> the *explicitness* that saves you, not the value — `serve` treats the console as explicit only when
> you wrote the key yourself, so inheriting the `true` default is exactly what trips it. Verified by
> loading the terminator recipe below through `load_settings()`. Without the key,
> `security.serve_web_console_explicit` is `False` and the exposure predicate is true, so the console
> is dropped. With it, that property is `True` and the console is served, and then has to satisfy the
> ladder. Setting it also arms the refusals below — which is the point: an explicit `true` converts
> every silent degrade on this page into a loud `exit 2`.
>
> With that set, the two supported postures:
> **in-process TLS** (`tls_cert_file` [+`tls_key_file`]) — the browser connects directly to the
> engine — or a **declared upstream terminator** in front of a loopback-bound engine, as
> [SECURITY.md, Plaintext proxy hop](SECURITY.md#plaintext-proxy-hop) requires with no
> certificate (`tls_terminated_upstream = true` +
> `plaintext_upstream_hop_acknowledged = true` +
> `trusted_proxies = ["<proxy egress IP>"]` + **`[security].web_console_public_address`**,
> which the L5b ladder now requires — set it under `[security]`, not as the rejected
> `[api].public_origin`). `trusted_proxies` entries match the proxy's **direct TCP peer address exactly** (CIDR
> supported, but scope it to the proxy pool — every host inside an entry may forge its own source
> address, so `security_loosenings()` names any entry wider than one host; watch the `::1`-vs-`127.0.0.1` mismatch) — a *syntactically valid but wrong* entry silently
> disables the forwarded-header rewrite, collapsing audit/rate-limit source IPs to the proxy. An
> unparseable entry, `"*"`, and at least the other forms the `trusted_proxies` row of the `[api]`
> table lists are refused at config load rather than degrading silently. With either
> posture declared (`exposure_protected`), the `/ui` session cookie ships `Secure` and HSTS is
> emitted regardless of the per-request scheme.
>
> The two postures, written out — each is the **console** half only; a PHI instance still has to
> satisfy the encryption / egress / retention / security-notification gates catalogued below before
> `serve` will start at all:
>
> ```toml
> # A — declared upstream terminator (loopback bind behind a reverse proxy)
> [security]
> serve_web_console = true                                 # step 0 — without this /ui silently 404s
> web_console_public_address = "https://mefor.example.org"  # required under a declared terminator
> [api]
> tls_terminated_upstream = true
> plaintext_upstream_hop_acknowledged = true  # required: the proxy->engine hop is plaintext, and yours to secure
> trusted_proxies = ["127.0.0.1"]        # the proxy's DIRECT TCP peer address: on this machine, loopback
> # On THIS (loopback-bind) topology the two Posture-B attestations only WARN if you omit them;
> # SECURITY.md, "Plaintext proxy hop", says when they refuse. Declare them anyway --
> # the warning is the record that the proxy->engine hop was considered.
> proxy_intra_service_auth = "network"   # how the proxy->engine hop is authenticated (attestation only)
> proxy_tls_min_version = "1.3"          # the TLS floor the proxy negotiates with browsers
> ```
>
> ```toml
> # B — in-process TLS (the browser connects straight to the engine)
> [security]
> serve_web_console = true               # step 0 — same silent degrade applies to this posture
> local_access_only = false
> listen_address = "10.20.4.7"
> web_console_public_address = "https://mefor.example.org"  # optional here, but WebAuthn fails closed without it
> [api]
> tls_cert_file = "C:/mefor/tls/server.pem"
> tls_key_file  = "C:/mefor/tls/server.key"
> ```
> Posture **B** additionally needs `MEFOR_TLS_REVOCATION_ATTESTED=1` in the service environment, on
> the rule [SECURITY.md, API revocation gate](SECURITY.md#api-revocation-gate) states.
>
> A terminator bound off loopback needs that certificate and attestation too
> ([SECURITY.md, Plaintext proxy hop](SECURITY.md#plaintext-proxy-hop)), and also needs
> **`[api].proxy_intra_service_auth`** *and* **`[api].proxy_tls_min_version`** on a PHI instance
> under `enforcement = enforce` (the rows above), which block A declares. Each is an `exit 2`, each
> lands before the console gates, and `--allow-insecure-bind` covers none of them. The worked recipes are
> [REMOTE-CONSOLE.md](REMOTE-CONSOLE.md) §1 Options A/B and [DEPLOYMENT.md](DEPLOYMENT.md) § *Before
> you expose off-loopback*. Full runbook + reverse-proxy-mTLS reference
> configs: security/OFF-LOOPBACK-DEPLOYMENT.md — a maintainer-internal document; see
> [SECURITY-DOCS-POLICY.md](SECURITY-DOCS-POLICY.md) for what is withheld and what you can request.

### `[tls]` — outbound client trust anchors
Instance-wide **client trust-anchor policy** (#190, [ADR 0093](adr/0093-pinned-internal-ca-trust-anchor.md)) —
a small shared fallback for hops that verify a downstream *server* certificate. The hops it reaches
include at least the outbound MLLP, DICOM and FTPS connections, the HTTP-family connections (REST,
SOAP, FHIR, DICOMweb), the REST, SOAP and FHIR token endpoints, the SMTP connections (Email, Direct),
the `fhir_lookup` executor, the alerts SMTP sink, the security notifier and the engine AI broker
(below); the `TrustAnchorPolicy` docstring in `config/tls_policy.py` names the modules of at
least the receivers beyond the connections. The inbound FTPS poller dials out and verifies its server too, so it reads this block
as well (vault BACKLOG #2370): a `pinned` mode or a `crl_file` must suit its partner. By default the OS trust store roots verify the peer; a hospital estate whose internal
endpoints present a private/internal-CA certificate can pin that CA **once** here instead of installing it
box-globally or repeating a per-connection `tls_ca_file`. This selects **which** roots verify the peer — it
**never disables verification** — so it composes with (never weakens) the connectors' fail-closed no-CA /
`tls_verify=false` / cleartext-hop refusals. A connection's own `tls_ca_file` overrides `internal_ca_file` and `pinned` for its trust roots; it does not escape `crl_file`. A loopback hop is exempt. The default is a no-op: a config with no `[tls]` block builds a
byte-identical SSL context.

| Key | Type | Default | Notes |
|---|---|---|---|
| `internal_ca_file` | path | — | PEM path to the org's internal CA. **Not a secret** — a path, like `tls_cert_file` / `forward_tls_ca_file`. Unset (default) = no internal anchor; every hop uses the OS trust store. |
| `trust_anchor_mode` | enum | `system` | how `internal_ca_file` composes with the OS default roots on a non-loopback internal hop. `system` (default) = **OS trust store only**, `internal_ca_file` ignored (byte-identical). `augment` = OS roots **and** the internal CA (a mixed public + private estate). `pinned` = **only** the internal CA, not the public bundle (a fully-private estate; strictest). `pinned` **without** `internal_ca_file` is **refused at load** — with nothing to pin it would silently fall back to the full OS trust store, i.e. the operator excludes public roots and gets all of them. |
| `crl_file` | path | — | PEM file of CRLs for the hops this block reaches (BACKLOG #299, #2370). **Not a secret** — a path, like `internal_ca_file`. Unset (default) = this block adds no revocation checking. A missing or blank path is refused when settings load. A CRL the check rejects refuses whatever loads it when that is built (a REST connection behind an ECH sidecar included); **What a signature refusal stops** in [`[cert_monitor]`](#cert_monitor) says which findings only warn and what a refusal stops. On that ECH connection the sidecar opens the TLS to the partner, so no CRL from this block is checked against the partner's certificate. CRLs in a CA file count as well: see **A CRL inside a CA file counts too** in [`[cert_monitor]`](#cert_monitor). |
| `crl_check_chain` | bool | `false` | **Opt-in:** check `crl_file` against every certificate in the server's chain on the hops this block reaches, not only the leaf, so a revoked intermediate CA refuses the servers under it (vault BACKLOG #5511). Requires `crl_file`; set without it, the load refuses. Unset, the leaf check is unchanged. It holds on a hop that trusts operator CAs alone, such as one whose CA comes from a connection's own `tls_ca_file`, `[alerts].email_tls_ca_file`, or `internal_ca_file` under `pinned`. A hop on the OS trust store, under `system` or `augment`, is refused when it is built: the start rule would need a CRL in `crl_file` from every CA the OS trust store loads, dozens of public roots or more, and the CA list it reads leaves out certificates that are not CAs and the CAs of a hashed CA directory (capath) that no handshake has used yet, so the setting is refused rather than honoured unchecked. The refusal carries the full reason, `OS_ROOTS_CHAIN_CHECK_REASON` in [`config/tls_policy.py`](../messagefoundry/config/tls_policy.py), and names the settings below. To chain-check such a hop's partner, other than on the ECH and `http` connections below, give it operator CAs alone. A hop with a CA setting of its own, such as a connection's `tls_ca_file`, names a CA file there; on a SMART or OAuth connection that file also pins the token hop, so it holds both servers' roots. A hop with none, at least the AI broker, can use `internal_ca_file` under `pinned`. That also takes the OS roots away from the other non-loopback hops that resolve their CA from this block with no CA file of their own, connections without `tls_ca_file` included, so a public-CA partner of any of them then needs its root in that file. The other way out is to unset `crl_check_chain`. This setting does not govern the inbound listeners' `tls_crl_file`. On a hop that trusts operator CAs alone, the CA file must hold only CA certificates, each a self-signed root or an intermediate that chains through CAs in that file to such a root, or the build refuses, and the chain must end at a root in it. The file then needs a CRL from every CA in the chain, the root's and each intermediate's, and the build refuses one that leaves a CA loaded from the CA file without a CRL of its own, as `[api].tls_client_crl_file` describes; the running-hop reload refuses a replaced file on the same rule. The reload also refuses a replaced file that carries the CRL of an intermediate the CA file does not hold, since no CA the hop lists issued it, so such a file takes a restart; with that intermediate in the CA file beside its root, later reloads can apply it. A loopback hop stays exempt. A REST connection with an `ech_sidecar` checks no CRL of this block against its partner, leaf or chain: the sidecar makes the TLS connection to the partner, and the engine sends to the sidecar on a plain loopback opener. Nor does a connection whose `url` is `http`, which sends to the partner without TLS. One whose forward proxy is `https` does make a TLS connection, to the proxy. With `verify_tls` on, the build of each still applies the refusals above. On the OS trust store the refusal of an ECH connection, or of a REST, SOAP, FHIR, FhirLookup or DICOMweb connection whose `url` is `http`, names ways to clear it, and says none of them makes the engine check the partner's revocation. At least the log forwarder and the Postgres store, which have CRL settings of their own, keep the leaf check. LDAPS and the OIDC legs have their own opt-in instead, `[auth].ad_tls_crl_check_chain` and `[auth].oidc_tls_crl_check_chain`. A hop is refused when it builds its TLS context. On at least the AI broker, that is at an assist call rather than at start. The alerts SMTP sink builds its context at a send, except with `[alerts].email_username` set: it then builds one when it is constructed, so `serve` refuses at start. Source of record: `build_verifying_client_context` in [`config/tls_policy.py`](../messagefoundry/config/tls_policy.py). Env: `MEFOR_TLS_CRL_CHECK_CHAIN` |

**The engine AI broker reads this block too** (BACKLOG #5527). On an app this section reaches,
as `messagefoundry serve` hands it, `POST /ai/chat` verifies an `[ai].endpoint` whose host does not
read as loopback, in the reading the `[ai].endpoint_revocation_attested` entry of
[SECURITY-LOOSENING.md](SECURITY-LOOSENING.md) states, against `internal_ca_file` under `augment` or `pinned`, and, where `crl_file` is set,
checks it against that CRL in any mode, as the HTTP-family connections do. That anchored TLS context is built on the first
assist call and kept, so a replaced `crl_file` reaches it as it reaches any connection's, and an
`internal_ca_file` changed in place takes a restart. A `crl_file` that reaches the endpoint is a
way across its revocation refusal, beside `[ai].endpoint_revocation_attested`; an endpoint whose
issuer has no CRL in that file then fails its handshake. A loopback endpoint, in that reading,
takes neither file; `localhost.` is not one, so with `crl_file` set it needs its issuer's CRL.
An app this section never reached checks the endpoint against the OS trust store and no CRL,
whatever the instance's `[tls]` says. Which apps that covers, and where the CRL is and is not
checked on this hop, is stated in full in the `[ai].endpoint_revocation_attested` entry of
[SECURITY-LOOSENING.md](SECURITY-LOOSENING.md).

### `[inbound]` — inbound listener defaults
| Key | Type | Default | Notes |
|---|---|---|---|
| `bind_host` | str | `127.0.0.1` | the **default** network interface every inbound MLLP/TCP listener binds to. Authors never set a `host` on an inbound connection (a wiring error if they do) — it's a per-environment operator decision here. Binding `0.0.0.0` exposes unauthenticated MLLP to the network, so it's deliberate (DEV typically loopback, PROD a specific NIC behind a firewall). A non-loopback bind **requires `tls=true`** on each MLLP connection: the §0 exposed-gate (`check_mllp_tls_exposure`) raises a `WiringError` for a plaintext off-loopback listener at wiring time, before the engine starts. `serve --allow-insecure-bind` downgrades that to a warning **only on a non-enforcing instance** — it is clamped inert whenever the hop is enforcing, which is the shipped default on all three built-in env names, so on a stock instance the flag buys nothing. Declaring the instance synthetic was the other way past the clamp and it is gone ([ADR 0186](adr/0186-retire-the-synthetic-data-declaration-every-instance-carries-patient-data.md)); the `[security].enforcement` dial is the only one left. A single connection may override the interface with a per-connection `bind_address` (and restrict peers with a per-connection `source_ip_allowlist`) — MLLP/TCP only; see [CONNECTIONS.md](CONNECTIONS.md). Write an IPv6 address bare, as `::1`: a bracketed `bind_host` is refused at load (see *A bracketed host is refused* under [`[egress]`](#egress)). |
| `ack_after` | enum | `ingest` | the **default** ACK timing every inbound inherits (staged pipeline, [ADR 0001](adr/0001-staged-pipeline-architecture.md)). `ingest` = ACK-on-receipt, once the raw message is durably committed to the ingress stage and **before** routing/transform/delivery. `delivered` (defer the ACK until delivery succeeds) is **not built** — the setting is refused at load, so `serve` will not start and `messagefoundry check` fails, rather than silently ACKing early (a connection's own `ack_after='delivered'` raises a `WiringError` at wiring). A connection's own `ack_after=` overrides this. |
| `stream_inflight_budget_bytes` | int (bytes) | `0` | aggregate cap on the **total** bytes of over-threshold message bodies concurrently mid-detach across **all** inbounds (#149, [ADR 0105](adr/0105-streaming-very-large-hl7-attachments-detach-the-opaque-document-from-the-transformable-skeleton.md)). A detach that would push the running total over it is refused with backpressure (the message is NAK'd/`ERROR`'d, never accepted-and-dropped), so a burst of very large documents can't exhaust memory. `0` (default) = unlimited — a *single* body is still bounded by the per-connection `max_message_bytes`. Only over-threshold streaming detaches count against it. **Unlimited is opt-out, and it now says so at start** ([BACKLOG #1729](BACKLOG.md)): binding an inbound that sets `stream_threshold_bytes` while this is `0` logs a **WARNING** naming that connection, its threshold and its effective single-body cap. It does **not** refuse. A refusal here would fire on every streaming graph that is valid today with no new opt-in gating it, which is the scoping rule stated on `[security].require_memory_encryption_declaration` below; the warning is the rung below it, and it fires on start, on reload, and on a runtime connection start. A stock graph sets no `stream_threshold_bytes`, never reaches the detach path, and is silent. |
| `max_staged_depth` | int (rows) | `0` | the **staged-backlog depth bound** ([BACKLOG #290](BACKLOG.md)). **Opt-in**: `0` (default) = off. When positive, the engine **pauses intake** while the not-done rows at the **ingress + routed** stages of the store exceed it, and resumes once they drain to 90% of it, so the pause does not flap. It counts the **one** store, so engine shards sharing a store share one budget. The outbound stage is not counted, so one down destination does not stop every feed. **A shared budget has a cost**: one feed whose router or transform stalls, or the leftover rows of a dead engine shard, count against every feed and can hold all intake paused until an operator acts, so size it well above a normal backlog. The pause is **backpressure only**: `mllp`, `tcp`, `x12` and `http` inbounds stop reading (nothing more is parsed or committed; the socket buffers asyncio already filled, up to about 128 KiB a connection, sit unACKed in memory; an HTTP partner waits for its answer; and a paused `http` listener does not answer a health probe either). A `dimse` (DICOM SCP) inbound refuses each **new** association as busy, before any object is sent. The refusal is an A-ASSOCIATE-RJ of *rejected-transient, temporary congestion*, which is DICOM's "retry later". A peer the association checks would refuse anyway, such as an unlisted calling AE, gets that refusal instead. A C-ECHO-only association is refused as busy too, so a monitor that echoes the SCP sees it as down during a pause. An association accepted before the pause finishes normally, and each C-STORE on it is still committed before its Success. `file`, `remotefile`, `database` and `timer` inbounds skip their tick. A skipped tick is not made up at resume: the next one comes on the usual cadence, and a skipped cron slot is not fired late. Nothing already read is NAKed, dropped or left uncommitted, and the ACK still follows the durable commit. A sender that gives up during a pause and resends may be recorded more than once, which at-least-once delivery already allows; a plaintext connection it abandoned with a request already sent keeps its slot until the pause ends. A **WARNING** marks each pause and an **INFO** its end. A depth read that fails, or is slower than its 10-second timeout, is unmeasured and leaves the pause as it was until a read succeeds: a depth pause that holds keeps holding, and one that has not started cannot start. CORRECTED 2026-12-05 (vault BACKLOG #8411): this row did not say what a slow or failed depth read does. The same pause fires on low disk, keyed on `[retention].min_free_disk_mb`. The engine measures once before its listeners start and then about once a second, and a poll tick already under way finishes its batch (`poll_max_files` / `poll_max_rows`, and every message split out of a batch file in it), so intake can overrun the bound by about a second of traffic plus one poll tick's worth. A listener checks the pause before it starts a read, so a connection already waiting in a read when the pause begins still takes in its next chunk, up to 4 KiB, whenever that arrives. A DICOM association accepted before the pause is not bounded by it at all. A modality that holds one open keeps sending until it releases it. |
| `refused_body_allowance_bytes` | int (bytes) | `33554432` (32 MiB) | the **refused-body allowance**, per inbound (vault BACKLOG #2608). A body an inbound listener refuses before ingress is still recorded as an `ERROR` row and the sender still gets its AR or AE, exactly as before. That covers at least the decode, NUL, frame-byte, size, declared-type, parse, strict-validation and streaming-detach refusals. It also covers a loopback inbound's re-ingressed reply that fails its peek or size check, charged to the loopback (vault BACKLOG #4796): its length and digest describe the captured reply as the engine holds it, except that a canonical `mfb64:v1:` carriage on a binary loopback stands for the bytes it carries, and the whole reply stays in the origin's captured response until retention erases it. A **poll source** (`file`, `remotefile`, `database`, `timer`) is exempt: the engine consumes the only copy of what it reads, so its refusals are always stored whole. Its **length is always stored**, in the message's metadata, ciphered when a store key is set, beside `body_hmac`. On a store that holds a key in heap, `body_hmac` is a **keyed digest** of the body as received (for a loopback, as held, above): HMAC-SHA256 under a key derived from the store's audit key, with the `alg`, `kdf` and audit `key_id` it was taken under. Otherwise it is `null`. That covers both a store with no key and one under `cipher_provider = vault_transit`, whose audit key never enters the engine. It is **never a plain hash**. A store with no key keeps its metadata in clear, and a plain hash there would let anyone who can read the database confirm a guessed body, or the guessed tail of a head. On a keyed store the metadata is sealed as well, so the keying adds nothing against a reader who holds the store key; it keeps a copy of the decrypted metadata that leaves without the key from confirming a guess. The **whole** body is stored only while this rolling allowance covers it; past it, only the first `refused_body_head_bytes` are, and the row's error opens `[refused-body allowance spent: stored only the head of a N-byte body]`. On a receipt path (the HTTP listener and the DICOM SCP) the `[refusal kind: <kind>]` tag leads instead, and that allowance note follows it (BACKLOG #2105); on MLLP and TCP the error is unchanged. A body whose head would be the whole of it is always stored whole and charges nothing. The charge is the UTF-8 length of what the store writes, so a body stored as a latin-1 view of high bytes is charged two bytes for each of them. The digest lets a holder of the store key confirm whether a candidate copy, such as the sender's own, is the body a row refused (`verify_refused_body_digest` in `store/crypto.py`), which a row stored as its head cannot show. No API route, console view or command shows or checks it today, so using it means calling that function from Python with the store's key configured. The length is, at least in the error note, which is what an operator sees, and in the edit-and-resubmit refusal below. This bounds the **bytes** each refusal stores, never the count of refusals, so count-and-log holds: past the allowance a flood still stores up to one head, plus its row, per refusal. It never pauses intake. **Ships on, with no off value**: `0` stores only heads, and a very large allowance loosens it. The allowance is held per engine process and keyed by inbound name, and an inbound lives on one engine shard, so each inbound has its own and a flood on one does not spend another's. A restart refills it; a config reload does not. Edit-and-resubmit, in either mode, refuses a row stored as a head, since its body is cut: the API answers `409`, and the web console shows that refusal in the editor. Have the sender send its own copy again instead; for a held frame a no-reply listener recorded at stop, the refusal says instead that its sender never resends it (BACKLOG #1619); for a loopback child the refusal says the whole reply was captured on its origin message's response, where, unless retention has erased it, a user scoped to that message who holds both `messages:view_raw` and `messages:view_summary` can read it, without naming the origin's id. |
| `refused_body_window_seconds` | float (seconds) | `3600` | the window `refused_body_allowance_bytes` refills over, evenly: an idle inbound gets its whole allowance back after one window, and never more than one. Must be `>= 1`. |
| `refused_body_head_bytes` | int (bytes) | `8192` | how much of a refused body is stored once the allowance is spent. It also bounds a held frame a no-reply MLLP, raw-TCP or X12 listener records as `ERROR` when a stop ends its hold, which is stored whole only when it fits in this many bytes and never charges the allowance (BACKLOG #1619). For a body refused after it decoded, it is the start of the decoded text, cut at a character boundary so its UTF-8 is at most this many bytes. Otherwise, or when the text holds a NUL or opens with the `mfb64:v1:` marker, it is the first this-many received bytes, stored readable unless they hold a NUL or open with that marker, which makes them `mfb64:v1:` byte carriage. For a loopback re-ingress it is the start of the held reply, cut the same way at a character boundary and kept as carriage of its UTF-8 when that start holds a NUL or opens with the marker; for a canonical carriage on a binary loopback it is carriage of the first carried bytes, at most this many characters long. Must be from `256` to `1048576` (1 MiB). |

**A pause raises an alert** (BACKLOG #290). On either bound, the depth or the low-disk floor, the
engine raises `intake_paused` while a pause holds and `intake_resumed` when it ends. The `[alerts]`
section below says how often, and what the payload holds.

**`serve` notes when the depth bound is unset.** Under `[security].enforcement = "enforce"`, the
shipped default, a start with `max_staged_depth = 0` logs one INFO line to the service log. It names
this key and says the staged backlog is unbounded. It is not a warning and never refuses a start,
because the bound is opt-in by owner ruling. With the key set, or under `enforcement = "warn"`, it
says nothing.

### `[environments]` — per-environment graph values (DEV/PROD)
The **same** code-first graph runs in every environment; only the values it references via
[`env("key")`](../messagefoundry/config/wiring.py) differ. The **active** environment is the single
cross-cutting selector **`[ai].environment`** — a **free-form name** (ADR 0017), set in the TOML or via
`serve --env <name>`, and **required** (no default); this section only locates the value files.

| Key | Type | Default | Notes |
|---|---|---|---|
| `dir` | str | `environments` | directory holding `<env>.toml` flat key→value tables for non-secret values, **versioned** in the repo. A table anywhere inside an array value stops the load, naming the key and index, even for a key nothing references (vault BACKLOG #1820). Arrays of scalars, nested ones included, load. Resolved against `base_dir` (below), and it must stay under it: a value with a drive (`C:/envs`, `C:envs`), a leading slash or backslash, a UNC share, or a part of only dots and spaces such as `..` is refused, read by the Windows rules on every host (BACKLOG #5322). So is a part `ntpath.isreserved` calls reserved: at least a device name such as `NUL` or `COM1`, a part ending in a dot or a space, and a part holding a character Windows refuses in a name, such as `:` or `?`. At least `serve` and `supervise` refuse it at start, and so does any command that reads the value file. Keep the value folder under `base_dir`; `base_dir` also anchors the store path (below), so moving it moves the store. |
| `base_dir` | str | `""` (= the working dir) | **Anchor** `dir` resolves against. Empty keeps the original behavior (relative to the process working directory). Set it to the **config-repo root** so env-value resolution no longer depends on where `serve` was launched. A relative value is taken against the working dir; an absolute value is used as-is — **on Windows it must be drive-qualified** (`C:/repo`); a leading-slash `/repo` is drive-relative and still inherits the launch drive (logged as a warning). Overridable per run with `serve --project-root`. **It also anchors the store path:** `serve` ([ADR 0050](adr/0050-single-project-root-config-anchoring.md)) and at least the offline store commands `provision-admin`, `admin-unlock`, `audit-verify`, `rotate-key` and `backup` (BACKLOG #5926, #5927) take a relative path such as `data/mf.db`, from `[store].path` or `--db`, under this root, which is itself resolved against the process's working directory when relative. An absolute path and SQLite's `:memory:` stay put, and with no root the path is used as written. On Windows a leading-slash `/data/mf.db` is not absolute, so it is anchored under the root too, with a warning. For a SQLite store, some store paths are refused, `[store].path` when the settings load and a `serve` or `supervise --db` before it is anchored; the `[store]` table's `path` row lists them. An offline store command sees only the `base_dir` its own settings load gives it: a root `serve` got from `--project-root` does not reach it. Where the two could differ, give the command the absolute store path `serve` uses, as `--db`. |

- A graph value that differs by environment is authored as `env("acme_adt_host")`; the running
  instance resolves it from `<base_dir>/<dir>/<active-env>.toml` overlaid by **`MEFOR_VALUE_<KEY>`**
  env vars (secrets — never the file; env wins). Keys are `lower_snake_case`. Under a Windows
  service, never in its NSSM list, where `serve` refuses any `MEFOR_VALUE_*`
  ([why](SECURITY-LOOSENING.md#store_key_in_service_environment-service_environment_unobservable-and-secret_in_service_environment-secrets-in-the-windows-services-environment)):
  a secret goes in [the secrets directory](#the-secrets-directory-mefor_secrets_directory).
- **Anchoring the value files (`base_dir` / `--project-root`).** A standalone **config repo** (ADR
  0017) keeps `environments/` at its root — a *sibling* of the `--config` dir. With the default
  (empty) `base_dir`, the files resolve relative to the **process working directory**, so a `serve`
  launched from anywhere but the repo root reads **no** env values (a silent empty table, not an
  error — the missing values then fail loud only when a connector is built). This bites most under
  **NSSM**, whose working directory is rarely the repo. Pin the anchor so resolution is
  launch-independent — in the instance's `messagefoundry.toml`:
  ```toml
  [environments]
  base_dir = "C:/srv/acme-config"   # the config-repo root; environments/<env>.toml live under it
  ```
  or per run: `python -P -X disable-remote-debug -m messagefoundry serve --config config --env prod --project-root C:/srv/acme-config`
  (the flag overrides `[environments].base_dir`; precedence is CLI > env > file > default, like every
  service setting). The startup log prints the **resolved** `environments/<env>.toml` path so you can
  confirm where values are read from. Running from the repo root keeps working unchanged (the empty
  default is the working dir).
- A referenced key that is **undefined for the target environment** makes the engine refuse to load
  or promote that graph (fail loud) — never a silent blank host. See the env files under
  [`environments/`](../environments/) and `samples/config/IB_ACME_ADT.py` for a worked example.
- **A boolean setting reads its value strictly.** Write it as `env("acme_allow_expired", cast=bool)`
  in a code-first module, or `{ env = "acme_allow_expired", cast = "bool" }` in `connections.toml`.
  Both read `true`, `1`, `yes` and `on` as true, and `false`, `0`, `no` and `off` as false, in any
  case. A TOML `true` or `false` in `<env>.toml` works as written. Any other value, such as `maybe`,
  stops the load with an error that names the setting and the key. A `default=` given with a
  bool cast is read the same way, on both routes. Before vault BACKLOG #3138, a code-first `cast=bool` used
  Python's own `bool`, which reads any non-empty text as true. A `MEFOR_VALUE_*` of `false` would
  then have turned on a loosening such as `tls_allow_expired` or `trust_server_certificate`.
  Since vault BACKLOG #3234, an `env()` reference on a boolean setting is read this strict way
  once it resolves, whatever its cast, and so is its `default=`. A `cast=int` or `cast=float` there
  refuses a TOML `true` or `false` before that read, since vault BACKLOG #1650. That covers at least a setting
  the factory stores under its own name, such as `verify_tls` or `tls_allow_expired`. It covers
  the `enabled` flag of `with_smart_backend`, `with_oauth2_client_credentials` and `with_signing`.
  It covers `Ftp(tls=...)` too, which the factory turns into the protocol, so `false` means plain
  FTP there. An empty value is refused, not read as false. A `None` default takes the setting's
  own default, such as on for `verify_tls`. On the SMART and OAuth2 composers' `enabled` flag it
  reads as off, and signing refuses it. On `Ftp(tls=...)` a `None`, from the default or from your
  own cast, reads as FTPS, as every `env()` there did before: only a false spelling turns TLS off.
  A code-first literal on a boolean setting must be a real `True` or `False`; a string such as
  `"false"` or a number stops the load. A literal `None` is read as the setting's default on most
  boolean settings, such as on for `verify_tls`. It stops the load on a composer's `enabled`
  flag, where SMART and OAuth2 had read it as off and signing had already refused it, and on
  `Ftp(tls=...)`, where it used to mean plain FTP. The hop-policy flags, `tls_hop_attested`,
  `cleartext_accepted` and `tls_revocation_attested`, refuse it too wherever a declaration takes
  them as an argument, as they refused any value but `True` or `False` before. A `None` written
  straight into a lookup's or reference source's settings, past its factory, reads as off, so it
  attests and accepts nothing. A non-bool literal there is refused with advice to write `True` or
  `False`, since these flags take no `env()` reference. A raw `tls_hop_attested` written into a
  connection's transport settings before the declaration is refused there as not a transport
  setting, whatever its value. Written after the declaration, the load refuses only a value that
  is not a `bool`, and the connection's build refuses the key whatever its value.
  `cleartext_accepted`, `tls_revocation_attested` and their reasons are refused in a connection's
  transport settings too, at the declaration and, written after it, at the build. The
  flags `inbound()` and `outbound()` take themselves, such as
  `simulate`, `deployed`, `auto_start`, `strict` and `capture_ack`, must be a real `True` or
  `False` as well. Any other value there, such as a string or a number, stops the load when the
  connection is declared, before any check reads the flag. An `env()` reference stops it too,
  because nothing resolves one on those flags. A `None` stops it as well, except on `capture_ack`
  and `capture_connection_errors`, where it means inherit the service default. `connections.toml`
  already refused anything but `true` or `false` for the ones it takes. Not every reading is
  covered. The rule covers the settings a connection, lookup or reference factory takes and the
  composers' `enabled` flags, in a graph the loader validates, and the flags `inbound()` and
  `outbound()` take, whenever a connection is declared. At least a connection's, lookup's and
  reference set's build refuses such a literal too, so one in a graph built in code, or written
  after the load, is refused there. At start a connection's refusal fails its own lane; `check`
  or a reload refuses the graph. Some checks that run before a build still read such a literal as
  written. At least some checks read a setting before `env()` resolves, so they see the reference
  and not its value. A cast you write yourself runs first, so `cast=lambda s: bool(s)` still keeps
  the builtin's trap. Give a boolean `cast=bool`.
- **A `default=` is static.** Only one `env()` link is resolved, so a default that holds another
  `env()` reference, directly or inside a table or list, would never resolve. Such a default stops
  the load, in a code-first module and in `connections.toml`, and the error names the key and
  withholds the default (vault BACKLOG #2519). The scan reads a few levels into the default, not
  without limit. A table with an `env` key and no other key but `default` or `cast` counts as a
  reference inside a default, because `connections.toml` spells the two alike, so a default header
  table with one header named `env` is refused too. Write that header directly in a code-first
  `headers` table, or give the default table another header. In `connections.toml`, a `headers`
  table with only an `env` key is itself a reference, so a table of real headers there needs another
  key.
- **Per-face logic inside a transform:** `env()` is a *deferred reference* resolved only when a
  **connection** spec is built — using it in a handler is an always-truthy object (a bug). To branch a
  Router/Handler on the deployment, read the active environment **name** with
  [`current_environment()`](../messagefoundry/config/active_environment.py) (the free-form name, e.g.
  `"prod"`/`"test"`, or `None` in a dry-run):
  ```python
  from messagefoundry import current_environment
  # Corepoint: If ActiveFace="Test" Then MSH-11.1 = "T"
  if current_environment() in ("staging", "dev"):
      msg.set("MSH-11.1", "T")
  ```
  The active environment is a deployment constant, so the read is pure + re-run-safe.

### Code sets — reference lookup tables (`codesets/`)
A code-first Router/Handler often needs a **reference table** — an Epic diet code → a food-service
system value, a facility code → a downstream mnemonic. Rather than a hand-maintained Python dict, drop the table in a
**code set** and look it up with [`code_set("name")`](../messagefoundry/config/code_sets.py).

- **Where.** Files live in `codesets/` **relative to the `--config` dir** — a config bundle carries
  its own reference tables and they **reload with the graph** (POST `/config/reload`). This is distinct
  from `environments/` (cwd-level endpoint values for `env()`). A missing `codesets/` dir is fine
  (no code sets). The code-set **name** is the file's stem (`codesets/epic_diets.csv` → `"epic_diets"`).
- **CSV** (`<name>.csv`) — a header row; the **first column is the lookup key**. One other column →
  the value is that scalar (`str`); several other columns → the value is a `dict` `{header: cell}`. A
  duplicate key is a **load error** (fail loud).
- **TOML** (`<name>.toml`) — a flat table `key = value` → `{key: scalar}`; a nested `[key]` table →
  `{key: {…}}` (mirrors the `environments/<env>.toml` shape).
- **Usage.** Capture once at a module's top level (preferred) or look it up at call time inside a
  handler — both resolve:
  ```python
  from messagefoundry import code_set, handler, Send

  DIET = code_set("epic_diets")          # frozen, read-only mapping; captured at import

  @handler("to_dietary")
  def handle(msg):
      msg["ODS-3"] = DIET.get(msg["ODS-3"], "")     # .get(key, default) — blank on a miss
      fac = code_set("facility_mnemonics").get(msg["MSH-4"])  # call-time lookup also works
      ...
      return Send("OB_DIETARY", msg)
  ```
  A `CodeSet` is a read-only `Mapping`: `cs[key]` (raises `KeyError` naming the set on a miss),
  `cs.get(key, default)`, `key in cs`, `len(cs)`, iteration. It is **frozen** — one instance is shared
  across transforms, so a handler must never mutate the reference data.
- **Fail loud.** `code_set("missing")` (no such file) or a malformed/duplicate-key CSV/TOML raises a
  `WiringError`, surfaced by `validate` / `messagefoundry check` / reload exactly like a missing
  `env()` value — never a silent empty table.
- **Purity caveat.** The lookup is pure (key in → value out), so it's compatible with the staged
  pipeline's **pure-re-run** invariant ([ADR 0001](adr/0001-staged-pipeline-architecture.md) /
  CLAUDE.md §2). The one caveat: a hot-reload that **changes** a table between a run and a
  crash-re-run can make the re-run derive a different output. That's acceptable for reference data (a
  code set is deliberately operator-editable, and a reload is an explicit, audited act), but it is the
  one way a transform's re-run can legitimately differ — note it where you document the transform.
- **Editing — by hand or from the IDE.** A code set is a plain `codesets/<name>.csv` you can edit in any
  editor, **and** a GUI-manageable artifact ([ADR 0033](adr/0033-gui-manageable-code-sets.md)). The VS
  Code extension opens a **grid editor** (rows × columns of strings — the first column is the lookup
  key) to **create / edit / rename / delete** a translation table; it shells a new
  **`messagefoundry codeset`** CLI that owns validation and the atomic write. Both editors write the
  same file (CSV-first), so a hand edit and a GUI save are interchangeable — mirroring the connections
  editor ([ADR 0007](adr/0007-gui-manageable-connections-toml.md)).
  - `messagefoundry codeset list  --config DIR` — summarize every set under `codesets/` (`.csv` **and**
    `.toml`; TOML sets are summarized and shown **read-only** in the grid — TOML-in-grid editing is a
    fast-follow).
  - `messagefoundry codeset show   --config DIR --name N` — the grid (headers + rows).
  - `messagefoundry codeset upsert --config DIR --data '{…}'` — validate → write an owner-only
    candidate of `codesets/N.csv` → **load the candidate as the final check** → replace the live
    file with it; a bad save never touches the live file, so the CLI never leaves an unloadable table.
  - `messagefoundry codeset rename --config DIR --name N --to M` / `… remove --config DIR --name N`.

  The CLI is **offline** (no engine start, no egress check — a code set is standalone data); it validates
  against the **same loader** that runs at startup, and the operator-supplied **name is treated as
  untrusted data** (rejecting path separators, `..`, absolute/drive paths, and an embedded extension, so
  a name can't escape `codesets/`). Apply a change with the existing audited promote/reload below.
- **Promote to apply (rename/remove caveat).** Editing a `codesets/` file changes nothing live; the
  running graph adopts the change only through **`POST /config/reload`** (the IDE promote), exactly like
  a connection or handler change. **Renaming or removing a code set can break a handler reference** — a
  `code_set("old_name")` call then raises at run time (that message's `ERROR` disposition). A plain
  `validate` only confirms each file parses, so it **won't** catch a now-dangling reference; **run
  `messagefoundry check` after a rename/remove**, whose dry-run executes the transforms and surfaces the
  broken `code_set(...)` lookup before you promote. See [docs/CODESETS.md](CODESETS.md) for the full grid
  editor + CLI reference.

### Transform state — cross-message correlation ([ADR 0005](adr/0005-transform-accessible-state.md))

Where code sets are **read-only** reference data, **transform state** is **read/write** correlation
data a Handler accumulates across messages: an anonymous-patient mapping (persist a real MRN → a stable
anonymized id and reuse it on later messages), order↔result correlation, running aggregates. It is
authored against two surfaces from `messagefoundry`:

```python
from messagefoundry import handler, Send, SetState, state_get

@handler("anonymize")
def anonymize(msg):
    mrn = (msg["PID-3.1"] or "").rstrip(" ")       # a state key may not end in a space
    if not mrn:                                     # nor be empty: nothing to correlate on
        return Send("OB_DOWNSTREAM", msg)
    anon = state_get("patient_anon", mrn)          # synchronous read; None on a miss
    ops = []
    if anon is None:
        anon = derive_anon_id(mrn)                  # deterministic derivation preferred (see below)
        ops.append(SetState("patient_anon", mrn, anon))
    msg["PID-3.1"] = anon
    return [Send("OB_DOWNSTREAM", msg), *ops]       # Sends and SetStates, mixed in one list
```

- **Write contract — declared, never imperative.** A Handler returns
  `Send | SetState | list[Send | SetState] | None`; it does **not** mutate state directly. Each
  `SetState(namespace, key, value)` (the `value` must be JSON-serializable — validated at construction)
  is an **upsert by `(namespace, key)`** the engine applies **inside the routed→outbound handoff
  transaction**. `Send`-only Handlers are unchanged — fully **backward compatible**.
- **Keys are exact, and bounded.** `namespace` and `key` must be non-empty strings that do not end
  in a space (U+0020) and contain no NUL (U+0000) and no surrogate code point (U+D800 to U+DFFF),
  whether lone or half of a pair held as two code points. Each is
  at most 256 UTF-16 code units, and the two together at most 450. `SetState(...)` raises
  `StateKeyError` (a `WiringError`) at construction otherwise, on every store backend, and the error
  names the field, never its value. Why: SQL Server ignores trailing spaces when it compares keys,
  so `k` and `k ` would otherwise be one stored row there and two everywhere else; Postgres text
  cannot hold NUL; no backend stores a surrogate code point; and SQL Server's `state` columns are
  `NVARCHAR(256)` under a clustered primary key capped at 900 bytes. A field read from a fixed-width
  sender can carry padding: strip it before keying on it, for example
  `(msg["PID-3.1"] or "").rstrip(" ")`. Case and accents are compared exactly on SQLite, on
  Postgres, and on a SQL Server database whose `state` table this release or a later one created. A
  SQL Server `state` table created earlier keeps the database's default collation, which may fold
  case (BACKLOG #1588); the engine logs a WARNING at every open of a table whose key columns are not
  binary, naming the collation and the remedy, and repairs nothing (BACKLOG #4917). The
  warning itself does not stop the open.
- **Values are nested at most 256 containers deep.** A `dict`, `list` or `tuple` counts as one
  level, so `[1]` is depth 1 and a bare scalar is depth 0. A deeper value raises `WiringError` at
  construction, on every store backend and in every `[sandbox].mode`. The error names the cap and
  the remedy, flattening the value, for example by splitting it across several keys, and never a
  key or a value of the state. The engine checks the value again when the Handler returns, because
  a Handler can still change a `list` or `dict` after building the `SetState` that holds it, so
  deepening it then is refused the same way, as is adding something `json.dumps` refuses. At
  `[sandbox].mode = "off"` the error names the Handler; at any other mode it arrives as that
  Handler's `SandboxError`, naming the Handler and the same `WiringError` text. Return plain
  `dict`, `list` and `tuple` values: a container subclass is measured through its own `__iter__`
  or `items()`, which is user code. The check does not freeze the value: code that still holds the
  `list` or `dict` and changes it after the Handler returns can still change what is stored at
  `mode = "off"`, so do not keep or share it.
- **Exactly-once / re-run safety.** Because the write commits in the **same transaction** as the
  outbound rows, a crash before commit leaves **no** state (atomic with the handoff) and the attempt
  that commits applies the write **exactly once per message** — this preserves the staged pipeline's
  **pure-re-run** invariant ([ADR 0001](adr/0001-staged-pipeline-architecture.md) / CLAUDE.md §2). A
  non-deterministic value (a random anon id) is still safe because only the committed attempt persists,
  but **prefer a deterministic derivation** where cross-run identity matters.
- **Read — synchronous, read-through cache.** Handlers are pure synchronous functions and a DB read is
  async, so `state_get(namespace, key, default=None)` reads an in-memory **read-through cache** the
  engine maintains (loaded at startup, updated as writes commit) and publishes around each
  router/transform run — exactly how `code_set()` resolves against an active set. A missing key returns
  `default` (state is sparse, not a referenced table). The cache holds each value encrypted and
  decodes it on every read, so each call returns a fresh copy: changing the returned object does not
  change the stored state (BACKLOG #1174). **Non-linearization caveat:** a read returns
  what this process's cache holds (a sibling engine shard's write arrives late), but is **not**
  linearized with a concurrent sibling handler's write — fine for read-mostly correlation; a
  race-sensitive read-modify-write within one namespace needs author care.
- **Encryption at rest.** State values may carry PHI (MRN↔id), so they are AES-256-GCM-encrypted with
  the store cipher just like `messages.raw`, and covered by key rotation (`messagefoundry rotate-key`).
- **Retention (TTL).** `[retention].state_max_age_days` ages out entries by the time they were last
  *written* (a global age purge; per-namespace policy is a follow-up). Off by default = keep forever,
  and `serve` then refuses under `enforce` unless
  `[security].allow_keeping_transform_state_indefinitely = true` acknowledges it (BACKLOG #1967). Prefer
  the acknowledgement: a read never refreshes the write time, so a window can delete an entry a
  Handler still reads. See the tier table under [`[retention]`](#retention). The whole-table cache
  assumes **bounded** state — unbounded estates (every MRN ever seen) are a documented follow-up
  ([ADR 0005](adr/0005-transform-accessible-state.md)).
- **SQL Server.** State writes ride the staged `transform_handoff`, which is implemented on the SQL
  Server backend, so the `state` table is **live** (parity with SQLite/Postgres); the read-through
  cache refreshes post-commit. SQL Server has no per-namespace `state_version`, so its state cache
  does not converge between processes: a cluster's promoted standby re-reads it whole before its
  workers start, and still misses a write the prior leader commits while it winds down.
- **Engine shards need Postgres (BACKLOG #5984).** Each engine shard holds its own state cache, and
  only Postgres pulls a sibling's writes into it. So a config with more than one engine shard is
  **refused at start** over any other store: `supervise` refuses the fleet before it spawns one, and
  `serve --shard` refuses its graph. The error names the store and the engine shards. To fix it, set
  `[store].backend = 'postgres'`, or run the config as one engine (no shard tags, or a single engine shard).
  The refusal is keyed on the topology, not on whether a Handler uses state, since no load can tell.
- **What converges, and what does not.** Postgres engine shards under `supervise` converge transform
  state late. Each runs a pass over its siblings' writes, then waits `[cluster].heartbeat_seconds`
  (default 10, used here with clustering off). At least until a later pass succeeds, `state_get` can
  return a missing, old or removed value. Failed passes and overlapping local writes can repeat, so
  the lag has no upper limit. A failed pass logs a WARNING and raises a `cluster:transform-state`
  alert; one unreadable value can block every namespace. Several plain `serve` processes over one
  store (no `[cluster]`, no `--shard`) do **not** converge, on any backend, Postgres included:
  nothing refuses that start, and nothing warns. Run one `serve` per store. Engine shards over
  Postgres are [not yet certified for production](SYSTEM-REQUIREMENTS.md#sizing-by-message-volume).

`state_get` also resolves in **dry-run** / the IDE Test Bench / `messagefoundry check`: each simulated
message gets a fresh in-memory view that accumulates that run's own declared writes (so a later handler
sees an earlier one's `SetState`), and `dryrun` output lists the declared state ops — **PHI-gated**
behind `--show-phi` like a message body.

### Reference sets — external-data enrichment ([ADR 0006](adr/0006-external-data-lookups.md))

Where a **code set** is a static lookup table shipped in the bundle and **transform state** is
read/write correlation, a **reference set** is **external data materialized off the message path**: a
provider directory, a DB-backed translation table (the Corepoint Data Point / DB Association pattern).
The engine syncs the source into a **versioned, encrypted store snapshot** on a cadence; a Handler
reads it **purely** at run time. Because the read carries no external call, the staged pipeline's
pure-re-run invariant holds (the only non-determinism is a snapshot flip landing between a run and a
crash-re-run — the same accepted caveat as a code-set hot-reload).

- **Declare** a set in a wiring module (registers it into the graph, like `inbound`):
  ```python
  from messagefoundry import Reference, FileRef, env, handler, Send, reference

  Reference("provider_npi", source=FileRef(path=env("provider_npi_csv")), refresh_seconds=3600)

  @handler("enrich")
  def enrich(msg):
      npi = reference("provider_npi").get(msg["PV1-7.1"])   # pure dict lookup, no I/O
      if npi:
          msg.set("PV1-7.13", npi)
      return Send("OB_DOWNSTREAM", msg)
  ```
- **`reference(name)`** returns a frozen, read-only `ReferenceSet` (`rs[k]` / `rs.get(k, d)` / `k in rs`).
  A missing **key** returns the default (external data is sparse); a missing/unsynced **set** raises
  (fail loud) at run time → that message's `ERROR` disposition. Call it **inside a Handler/Router**, not
  at module top level (the snapshot exists only once the store is open + synced — unlike `code_set`).
- **Sources:** `FileRef(path=…, encoding=…)` — a local CSV/TOML in the **code-set format**, re-read on
  the refresh cadence (the path for an externally-produced export; `path` may be `env()`).
  `DatabaseRef(server=…, database=…, statement=…, key_column=…, value_column=…)` — the engine runs a
  read-only SQL query on the cadence (SQL Server via the `[sqlserver]` extra, **production / supported**; secrets
  via `env()`; the dial-out is gated by the fail-closed `[egress].allowed_db` allowlist). `key_column`
  is the lookup key; `value_column` (if set) is the value, else the value is a dict of the other columns.
  The statement must pass the `db_lookup` read-only statement test, so a stored procedure is refused,
  `max_rows` (default `100000`, `0` = off) refuses a larger result, `statement_timeout` (whole
  seconds, default `30`, `0` = no limit) bounds each call, the execute and each fetch, and a result
  that does not fit its columns, at least a missing or doubled column, a NULL key or a duplicate key, fails the sync rather than replacing the last-good snapshot; see
  [`CONNECTIONS.md`](CONNECTIONS.md) §*A `DatabaseRef` statement passes the same gate, and a row ceiling*.
- **Keys and set names are exact.** Every store backend refuses a snapshot holding two keys that
  differ only by trailing spaces (U+0020), which SQL Server compares as equal, a key holding NUL
  (U+0000), which Postgres text cannot store, or a key holding a surrogate code point (U+D800 to
  U+DFFF), which no backend stores, before the snapshot's transaction (BACKLOG #4917, #6613). The
  sync then fails and alerts every interval until the source changes, and the last-good snapshot
  stays active. The log line names the set and the keys by 0-based ordinal, their position among
  the keys the source yielded, never a key; an ordinal is not a file line number. The line also
  names the remedy, at the source: for two keys that differ only by trailing spaces, remove one of
  the two and strip the spaces from the one kept; for NUL or a lone surrogate, strip it or remove
  that key; for a surrogate pair, write it as its one character or remove that key. Keep only one of
  any two keys that leaves equal. A lone key with a trailing space is not refused. A dry run and
  `messagefoundry check` skip such a file-backed set, with a warning naming the same
  set, rule and ordinals, since the next sync refuses it; an engine that synced the set before keeps serving its last-good snapshot meanwhile. A
  `Reference(...)` name that ends in a space or holds NUL or a surrogate code point is refused at
  load, on every backend, and so is a rename to such a name. SQL Server compares `npi` and `npi `
  as one name, so a set renamed from one to the other across a reload would share the old set's
  stored rows there. SQL Server also bounds a key at 450 UTF-16 code units and a set name at 256,
  and reports a non-binary collation on the `reference` and `reference_version` key columns at
  open, at WARNING, repairing nothing.
- **Sync.** The engine's `ReferenceSyncRunner` materializes each set once at startup (before listeners
  serve, so `reference(...)` resolves on the first message) and every `refresh_seconds`. A source
  failure is **isolated**: it's logged + alerted and the **last-good snapshot is kept** (the write
  isn't attempted), so one bad source never blocks the others or the message path.
- **At rest:** snapshot values are AES-GCM-encrypted (they may carry PHI) and covered by key rotation,
  exactly like `state`/message bodies; the fail-closed `[egress].allowed_db` allowlist gates the
  `DatabaseRef` source's dial-out. The snapshot store ships on **all three backends** — SQLite,
  Postgres, and SQL Server ([BACKLOG #235](BACKLOG.md), 2026-07-16).
- **`[reference]` settings:** the sync cadence + startup behaviour — catalogued in
  [`[reference]`](#reference) immediately below.
- **Dry-run / `check`** resolve file-backed sets best-effort (literal paths) so a reference-using
  transform validates; DB-backed or `env()`-path sets are absent in a pure dry-run.

### `[reference]`
The sync knobs behind the reference sets above ([ADR 0006](adr/0006-external-data-lookups.md) Tier 1),
enforced by the engine's `ReferenceSyncRunner`
([pipeline/reference_sync.py](../messagefoundry/pipeline/reference_sync.py)). The runner is a **no-op when
no sets are declared**, so these defaults are safe on an existing deployment.

| Key | Type | Default | Notes |
|---|---|---|---|
| `refresh_interval_seconds` | float (s) | `3600` | base cadence the sync loop ticks at; each set re-materializes when its own `refresh_seconds` is due. Must be `> 0` (refused at load otherwise). |
| `sync_on_startup` | bool | `true` | materialize every declared set once at startup, **before** inbound listeners begin serving, so a transform's `reference(...)` resolves on the very first message. Strongly recommended on. |
| `max_staleness_seconds` | float (s) | `0` | **reserved / not enforced** — the intended freshness guard (alert/refuse when the active snapshot is older than this). Accepted so a forward-looking file still loads; `0` = off. Must be `>= 0`. |

### `[auth]` — authentication & RBAC
Implemented (see [SECURITY.md](SECURITY.md)). Sign-in is always required, and no setting turns it off
([SECURITY.md](SECURITY.md#enforcement-model) states the rule). The AD bind
password is a **secret**: supply it via env (`MEFOR_AUTH_AD_BIND_PASSWORD`) or a `[secrets]` reference, not the file.
A value in the file is still accepted, with a WARNING at load naming the key.
The full inventory of resource-demanding functionality the `*_rate_limit_*` throttles below defend —
including the surfaces that remain **unbounded** at this release — is
security/THREAT-MODEL.md §Resource-demanding functionality (ASVS 15.1.3), a maintainer-internal
document ([SECURITY-DOCS-POLICY.md](SECURITY-DOCS-POLICY.md)).

| Key | Type | Default | Notes |
|---|---|---|---|
| `enabled` | | | **→ REMOVED** (vault BACKLOG #2719). `serve` always requires sign-in, so there is nothing to set. Setting it is refused at load, from the file or as `MEFOR_AUTH_ENABLED`. ADR 0118 had relocated it to `[security].require_sign_in`, and that key is removed too. |
| `session_idle_timeout_minutes` | | | **→ moved to `[security].sign_out_after_idle_minutes`** (ADR 0118) — set it there; no longer accepted in `[auth]`. |
| `session_absolute_hours` | | | **→ moved to `[security].max_session_hours`** (ADR 0118) — set it there; no longer accepted in `[auth]`. |
| `max_sessions_per_user` | int | 5 | cap concurrent sessions per user (ASVS 7.1.2; `0` = unlimited; a negative value is refused at load, BACKLOG #5318); a login beyond the cap revokes the user's oldest live session; only live sessions count, and the same login revokes the user's sessions already past the idle or absolute limit. Sign-ins that still owe a second factor are counted apart: see the *Concurrent session count* row in `docs/SECURITY.md` |
| `step_up_max_age_seconds` | int | 300 | **step-up re-verification window** (ASVS 7.5.3): a highly sensitive operation requires the session to have re-verified its credential — at login or via `POST /me/reauth` — within this many seconds. A code accepted at `POST /auth/mfa-verify` (or the console's `POST /ui/mfa`) opens the window too, and so does a passkey assertion that completes a pending factor when its authenticator reports user verification, while one without it shuts an already-open window (vault BACKLOG #2964 item 14), except on a session the OIDC sign-in minted, whose window opens only at the IdP (BACKLOG #2142). A **local** login that owes no second factor usually counts as the first verification (the sudo-timestamp model). The exception is a sign-in from an address the account's known-address record has not seen in the last 90 days, by an account with a baseline. An account has a baseline once it has finished a sign-in, or once its record holds a row of any age. That session is born with no window, which is the first-seen address challenge (BACKLOG #288). A sign-in that stopped at its factor adds nothing to the record; the *First-seen sign-in address* rows of Table A in [SECURITY.md](SECURITY.md) list the events that do, and a step-up or an enrolment writes only in some cases. A step-up from that address passes the challenge; signing in again does not. The check fails open, and the window opens, when the sign-in carries no client address or the account's known-address record cannot be read. A combined sign-in (the password and, in the same request, a TOTP code on an account with TOTP enrolled or a passkey assertion as [SECURITY.md](SECURITY.md#webauthn-passkeys-wp-14b-adr-0068) describes, ADR 0197 Amendment A) counts from any address (ADR 0197). A directory login (Windows SSO by either route, or OIDC) does not: it is born with no window, so its first sensitive action asks for a step-up, or for its second factor where it owes one (BACKLOG #1144). An OIDC session that proves its factor still owes the IdP step-up |
| `require_action_step_up` | bool | `true` | **action-bound step-up** ([ADR 0077](adr/0077-action-bound-step-up.md); ASVS 7.5.1/8.2.4). On by default: a fixed set of routes, four JSON routes and their console twins only under the condition below, requires a fresh proof **bound to that specific action** (`POST /me/reauth` with a matching `purpose`, single-use) instead of riding the session-wide `step_up_max_age_seconds` window. On the JSON API the set is `POST /me/mfa/enroll`, `POST /me/mfa/confirm`, `DELETE /me/mfa`, `DELETE /me/sessions` and `DELETE /me/sessions/{session_id}`, plus the administrator's `PATCH /users/{user_id}`, `POST /users/{user_id}/reset-password`, `POST /users/{user_id}/reset-mfa`, `PUT /users/{user_id}/federated-identity`, `DELETE /users/{user_id}/federated-identity`, `POST /users/{user_id}/enrolment-code` and `DELETE /users/{user_id}/enrolment-code` (a directory account's enrolment code, ADR 0207) and `DELETE /sessions`, the bulk session revoke (BACKLOG #2614). Four group-wide saves join the set conditionally (vault BACKLOG #3401): `PUT /ad-group-map`, `PUT /ad-group-scope-map`, `PUT /roles/custom/{role_id}` and `DELETE /roles/custom/{role_id}` take a proof bound to `save_ends_own_sessions` **only when the save would end the caller's own sessions**, as a map save would for a caller whose account is a directory account, or a role save for a caller who holds that role. Any other save of those four keeps the session-window step-up. Since vault BACKLOG #2625 the set also holds the injection and bulk-export routes: `POST /messages/{message_id}/resend`, `POST /messages/{message_id}/edit-resend`, `POST /uploads/{file_id}/resend`, `GET` and `POST /messages/export`, `POST /connections/{name}/purge` and `POST /config/reload`. The console binds the same actions, and passkey enroll and delete too. It closes the most-exploitable default: a session hijacked inside the 300 s login-seeded window could otherwise bind an attacker's authenticator, deliver a fabricated message to a partner, or export bodies in bulk, with no fresh proof. It changes **only** that set; every other step-up route, the rest of the admin surface and replay among them, keeps the session-window step-up. So `false` takes the bound proof off message injection, bulk export, purge and config reload as well as off the factor and admin routes. `false` reverts to the legacy session-window behaviour (0.2.x semantics), the documented org opt-out. Every route in the set, on both surfaces, then admits on a live `step_up_max_age_seconds` window, a login-seeded one included (the row above says what opens one), so a session inside that window passes each of them with no fresh proof, at least ending its other sessions, and disabling MFA where `[security].require_mfa` does not refuse the disable (`DELETE /me/mfa` says when it does). The gate's other refusals still run before it reads the window. On the four reauth-only JSON routes (the two enrolment routes and the two terminates) they run at least in this order: the must-change confinement, the refusal below, then the new-client-IP refusal. CORRECTED 2026-11-26 (vault BACKLOG #8391): this row did not say what the opt-out admits; `docs/SECURITY.md` restated it in several places, which now point here. **One refusal survives the opt-out and no setting reaches it:** an MFA-pending session on an account that **already holds** a second factor cannot bind a new one or end sessions, on either surface — it must prove the existing factor first; and under `[security].require_mfa` an MFA-pending session with no factor cannot end sessions either, and is sent to enrol first (BACKLOG #1149). Without that bound, `false` would turn a config knob into an account-takeover path, because the enrollment ceremonies mark a session MFA-satisfied on success. Enrolling a **first** factor is untouched |
| `password_min_length` | int | 15 | local-password policy — ASVS 5.0-aligned, length-first. `0` sets no floor, and a negative value is refused at load (BACKLOG #5318). At most 1020: a value above it is refused at load. No sign-in, step-up or password-change request accepts a password over 1024 characters, and an engine-issued temporary password is at least this long. It gains a 4-character class suffix only when a character-class rule is on and the random part misses a class, so 1020 is the highest floor whose longest temporary password still fits. A value from 1021 to 1024 is refused whether or not a class rule is on (BACKLOG #5397) |
| `password_require_uppercase` / `password_require_lowercase` / `password_require_digit` / `password_require_symbol` | bool | `false` | character classes — **opt-in**, each independently (ASVS 5.0 forbids mandatory composition); turn one on only for a legacy standard that still mandates it |
| `password_check_breached` | bool | `true` | reject known common/breached passwords against a bundled offline corpus (no live HIBP call). Its entry counts and the policy filter that built it are recorded once, in `common_passwords.NOTICE` beside the list. What makes an entry count at all is under `password_breach_corpus_file` below, and applies to the bundled list too |
| `password_check_context` | bool | `true` | reject a local password that **contains** any deny-list term — a case-insensitive substring test, anywhere in the value, not a whole-word or prefix match. The **twelve** terms are listed in full in [SECURITY.md](SECURITY.md) "Password policy"; an earlier revision of this row called them "app/vendor/HL7 terms" and gave four examples, which mis-stated the rule (five of the twelve are generic credential words unrelated to this application or to HL7). The shipped list is fixed in code (`CONTEXT_WORDS` in [`auth/policy.py`](../messagefoundry/auth/policy.py)): **this flag turns the whole check on or off, site terms included, and no setting removes a shipped term**. A site adds its own terms with `password_extra_context_words` below, and they are screened the same way. Turning this off while that list is set refuses the load |
| `password_extra_context_words` | list | `[]` | a site's **own** context words, added to the shipped `CONTEXT_WORDS` in the same screen (ASVS 6.1.2 / 6.2.11). Use it for organization, product, project, department or role names that a shipped list cannot know. **Additive only**: it can never remove a shipped term. The screen lower-cases the password and each term, then refuses the password if the term appears anywhere in it. Nothing else is normalised, so `acme.org` matches only that exact text and misses `acmeorg`. Prefer distinctive bare words. Each entry is trimmed and lower-cased at load, and must be one word with no inner whitespace. List `acmehealth` and `acme` rather than `acme health`, which would never match `AcmeHealth2026`. Each entry must also be at least **3** characters, the length of the shortest shipped term. A shorter substring would refuse a large share of ordinary passphrases. The floor stops a one-letter term, but a common fragment such as `the` would still refuse many passphrases. An empty or whitespace-only entry **refuses the load** rather than being dropped. A refusal for a site term says it is one of the site's additions. A term the shipped list already holds keeps the shipped refusal alone. Setting this while `password_check_context = false` also refuses the load, because the terms would screen nothing. Via env: comma-separated, or a JSON array, in `MEFOR_AUTH_PASSWORD_EXTRA_CONTEXT_WORDS`. In the comma form a trailing comma is an empty entry, so `acme,globex,` refuses; the OIDC and egress lists drop one instead. Publish the site's list in the site's own documentation, as ASVS 6.1.2 asks. Unlike `password_breach_corpus_file`, which matches the *whole* password, a term here is refused anywhere inside a longer passphrase. **Read once at start**: a `/config/reload` does not re-read it, so a change needs a restart of each engine shard and each cluster node. `MEFOR_AUTH_PASSWORD_EXTRA_CONTEXT_WORDS` overrides the file. A list too broad for any generated credential makes account creation and both resets answer 503. [SECURITY.md](SECURITY.md#admin-password-reset-wp-l3-12-asvs-646) gives the recovery steps |
| `password_check_username` | bool | `true` | reject a password containing the user's **own username**. No ASVS 5.0 requirement names this screen: 6.2.11 grades the documented context-word list (`password_check_context`), and a username is not on it |
| `password_breach_corpus_file` | path | — | optional path to a **larger offline breach corpus** that augments the bundled one (ASVS 6.2.12): a plaintext list **or** an HIBP-style SHA-1 hash export (`HASH[:count]` lines, auto-detected). Fully offline — still no live HIBP call. Use a curated subset, not the full ~40 GB HIBP set (it is loaded into memory). A path, not a secret. **Size this list by how many of its entries clear your policy, never by its line count**: an entry shorter than `password_min_length` can only reject a password the length rule already rejects, so it adds nothing. At the shipped minimum of 15 a general-purpose leaked-password list is mostly unreachable — the bundled corpus was rebuilt for exactly this reason (BACKLOG #1134), and a hashed HIBP export cannot be filtered this way at all, because a SHA-1 digest does not carry the entry's length |
| `lockout_threshold` | int | 5 | failed logins before lock (per account). One exception: while the credential in force is engine-generated (an administrator's account creation and both resets set it), wrong passwords are counted and audited but arm no sign-in lock (ADR 0197 Amendment A). The second-step lock arms as usual |
| `lockout_minutes` | int | 15 | lockout duration |
| `lockout_max_minutes` | int | 1440 | the **ceiling** an escalating lock doubles up to (ADR 0197, BACKLOG #1131). A lock doubles per cycle, `lockout_minutes` x 2^(cycle - 1), only where the owner has a way past it: the second-step lock on a local account, the sign-in lock on a local account holding a discoverable passkey under the configured relying party (BACKLOG #3937), and the sign-in lock on a local account with a TOTP enrolled, unless the engine KNOWS this release refuses that enrolment (at least a marker it refuses, a key under 160 bits, BACKLOG #5340, or no secret; a TOTP it cannot judge still escalates, and a known-refused one escalates too in the races listed under [WebAuthn passkeys](SECURITY.md#webauthn-passkeys-wp-14b-adr-0068), BACKLOG #3422), whose owner can sign in with the password and the authenticator code together. Every other lock keeps `lockout_minutes`. Must be at least `lockout_minutes`; set it equal to turn the escalation off. See [SECURITY.md](SECURITY.md), control 1 of the 6.1.1 protection set |
| `initial_password_expiry_hours` | int | 72 | **(ASVS 6.4.1):** an admin-issued initial/reset credential (a `must_change_password` temp password) that is never claimed **expires** this many hours after it was set. Without it an unused reset password grants an authenticated session indefinitely — and what it permits includes *setting the password*, i.e. account takeover. Keyed on `password_changed_at`; a user who set their own password has `must_change_password = false` and is unaffected. Past the deadline a session opened before it ends the first time it is presented, so it can neither set a new password with the credential ([BACKLOG #2009](BACKLOG.md)) nor finish the second factor ([BACKLOG #2298](BACKLOG.md)). `POST /me/password` and `POST /auth/mfa-verify` ask the deadline again during the request, and no sign-in ceremony re-keys a session once it has passed; a rotation that has passed its last check still completes. Every local account holding such a temporary password is in scope; the engine creates no default account. `0` = no expiry (not recommended on a PHI instance). **Reminder (ASVS 6.4.5, [BACKLOG #1141](BACKLOG.md)):** while such a credential is still unclaimed, an **`initial_credential_expiring`** [`[alerts]`](#alerts) event names the holder (as `user:<username>`) and the deadline once per credential, in the last third of the window capped at 24 hours (24 hours at the default). A restart inside that window does not send it again ([BACKLOG #2303](BACKLOG.md)). At the same moment the holder, and the administrator who issued the credential, each get a security notice at their own notification address ([BACKLOG #2007](BACKLOG.md); see [`docs/SECURITY.md`](SECURITY.md)). The issuer is not told when the audit trail cannot say reliably who that was. None of the reminders has a setting of its own; at `0` nothing expires and none runs. The two notices travel as security notices, so they need `[auth].notify_security_events` and the `[alerts]` SMTP host and sender, not an `email_to`. The operator reminder needs an `[alerts]` **recipient** (`webhook_url`, or `email_to` beside the SMTP host and sender); without one it reaches only the log, so `serve` refuses under `enforce` and warns under `warn` ([BACKLOG #2008](BACKLOG.md); see `security_notifications_required` under [`[alerts]`](#alerts)). |
| `login_rate_limit_enabled` | bool | `true` | in-process sliding-window limiter on the **sign-in surface** — `/auth/login`, `/auth/negotiate`, `/auth/mfa-verify` plus the five console entry routes (`POST /ui/login`, `POST /ui/login/passkey`, `GET /ui/sso`, `POST /ui/oidc/start`, `GET /ui/oidc/callback`) — in front of the per-account lockout. The callback does not charge it for a live step-up flow's return, which draws the ceremony limiter below (see [SECURITY.md](SECURITY.md) "Route → limiter map", BACKLOG #3374). `GET /ui/oidc/start` charges it only when its "you are leaving this site" page is skipped (see `[security].external_link_interstitial`). On shipped defaults that page is shown, and the GET charges nothing. The **same flag** also constructs the per-actor **credential-ceremony** limiter covering `/me/password`, `/me/reauth`, `/me/mfa/confirm` (+ the console re-auth routes); turning it off removes **both**, and with them the two audit-row budgets on the same knobs: the repeated-credential one (BACKLOG #2454) and the IdP step-up return's (BACKLOG #3965) (see [SECURITY.md](SECURITY.md) "Route → limiter map" and controls 10 and 11 of the 6.1.1 protection set). |
| `login_rate_limit_per_ip` | int | 10 | max attempts per client IP per window (`0` disables; a negative value is refused at load, BACKLOG #5318); how a paid passkey sign-in `POST /ui/login` is counted is stated once, in [SECURITY.md](SECURITY.md#webauthn-passkeys-wp-14b-adr-0068), *The combined passkey sign-in*. **One number, more than one limiter:** it is also the per-**actor** budget of the credential-**ceremony** limiter (`/me/password`, `/me/reauth`, `/me/mfa/confirm` + the console re-auth routes), and of that limiter's separate per-user key for an IdP step-up's return to `GET /ui/oidc/callback` (BACKLOG #3374). It is also the per-address figure of the repeated-credential audit-row budget (BACKLOG #2454) and the per-source figure of the IdP step-up return's (BACKLOG #3965; control 11 of the 6.1.1 protection set in [SECURITY.md](SECURITY.md#the-documented-protection-set-asvs-611) says what a source is) — the `_per_ip` name is historical, and retuning it retunes each of them |
| `login_rate_limit_global` | int | 60 | max attempts across all clients per window (`0` disables; a negative value is refused at load, BACKLOG #5318); how a paid passkey sign-in `POST /ui/login` is counted is stated once, in [SECURITY.md](SECURITY.md#webauthn-passkeys-wp-14b-adr-0068), *The combined passkey sign-in*. The ceremony limiter has **no** global dimension (`glob=0`). It is also the all-callers ceiling of the two audit-row budgets on these knobs (controls 10 and 11 of the 6.1.1 protection set in [SECURITY.md](SECURITY.md), BACKLOG #2454, #3965). On the IdP step-up return's it is a backstop, whose rules, its page included, control 11 states. A lower value writes fewer of their rows. |
| `login_rate_limit_window_seconds` | float | 60 | sliding-window length (`0` disables the limits it paces; a negative value is refused at load, BACKLOG #5318) — shared by the sign-in window **and** the per-actor credential-**ceremony** limiter, and by the two audit-row budgets (repeated credential, IdP step-up return), exactly as `login_rate_limit_per_ip` is |
| `phi_read_rate_limit_enabled` | bool | `true` | per-actor anti-automation throttle (ASVS 2.4.1) — bounds scripted PHI harvesting on top of pagination + access auditing. Charged on **8 JSON routes** via `require_phi_read`, on the **4 bulk-PHI step-up GETs** at admission (`/messages/search`, `/messages/export`, `/uploads/{file_id}/messages`, `/search/layered` — `require_step_up` paces NON-GET only, so these charge it themselves), and on the **11 `/ui` PHI views** via `require_ui(…, phi=True)` |
| `phi_read_rate_limit_per_actor` | int | 120 | max PHI reads per user per window (generous — clears console/human use; `0` disables this dimension; a negative value is refused at load, BACKLOG #5318) |
| `phi_read_rate_limit_global` | int | 0 | max PHI reads across all users per window (`0` = off; a negative value is refused at load) |
| `phi_read_rate_limit_window_seconds` | float | 60 | sliding-window length (`0` disables the PHI-read limits; a negative value is refused at load) |
| `monitoring_read_rate_limit_enabled` | bool | `true` | per-actor pace on six `monitoring:read` GETs, one budget per account per API process (vault BACKLOG #1191, ASVS 15.2.2), charged at admission by `require_monitoring_read`; the routes, the key and the basis of the default are in [SECURITY.md](SECURITY.md), *Monitoring-read pacing* |
| `monitoring_read_rate_limit_per_actor` | int | 600 | max monitoring reads per user per window (`0` disables this dimension; a negative value is refused at load) |
| `monitoring_read_rate_limit_global` | int | 0 | max monitoring reads across all users per window (`0` = off; a negative value is refused at load) |
| `monitoring_read_rate_limit_window_seconds` | float | 60 | sliding-window length; must be above `0` |
| `admin_write_rate_limit_enabled` | bool | `true` | per-actor anti-automation pacing on the **state-changing admin surface** (ASVS 2.4.2) — **NON-GET only**, charged from one per-actor bucket by `require_step_up`, `require_step_up_action` and `require_paced`, plus the one read `GET /me/step-up`. Charged on the `/ui` surface too, by `require_ui` -- the console reaches the handlers in-process, so it re-applies the floor rather than inheriting it ([BACKLOG #287](BACKLOG.md)) |
| `admin_write_rate_limit_per_actor` | int | 12 | max state-changing admin writes per actor per window (`0` disables this dimension; a negative value is refused at load); there is deliberately **no global arm** — one operator's bulk work must never throttle another's |
| `admin_write_rate_limit_window_seconds` | float | 15.0 | sliding-window length, above 0. The default is a **provisional** human-timing floor ([BACKLOG #287](BACKLOG.md)). A script making more than 12 admin writes in 15 s is refused. Over budget → `429` + a `Retry-After` naming the caller's own wait, the same on the JSON API and the `/ui` console ([SECURITY.md](SECURITY.md), *The write floor's `Retry-After` is the actor's real wait*), refused before any further work |
| `admin_write_min_interval_seconds` | float | 0.15 | the least time between two admin writes by one actor ([BACKLOG #2301](BACKLOG.md), ASVS 2.4.2). A write that lands sooner after the same actor's last admitted write is refused like an over-budget one, with the same `429`. The count above admits its budget back to back; this gap makes a burst wait. The default is a **provisional** human-timing floor from the keystroke-level model, derived in the comment on the setting. `0` turns the gap off. While `admin_write_rate_limit_enabled` is on, it must be shorter than `admin_write_rate_limit_window_seconds`, or the settings are refused at load |
| `notify_security_events` | bool | `true` | email the affected user on lockout / first-success-after-failures / password-email-role-disable changes (ASVS 6.3.5/6.3.7). Reuses the `[alerts]` SMTP transport, sent to the user's own address; no SMTP configured → email skipped. The `GET /me/security-events` feed (over the audit log) is always available regardless of this toggle. On a **PHI production** instance this push must be *effective* — see `[alerts].security_notifications_required` (BACKLOG #188). |
| `require_mfa` | | | **→ moved to `[security].require_mfa`** (ADR 0118) — set it there; no longer accepted in `[auth]`. |
| `require_mfa_scope` | | | **→ set it as `[security].require_mfa_scope`** (ADR 0118) — like its `require_mfa` sibling it is rejected in `[auth]`. |
| `totp_skew_steps` | int | `0` | TOTP clock-skew tolerance in 30 s steps applied at verify time (BACKLOG #187, ASVS 6.5.5). **Default `0` = STRICT: only the current 30 s step verifies** (tightest replay window — a captured code is valid at most for the rest of its own step). Set `1` (or `2`) — the documented opt-out — to restore RFC-6238 network-delay / clock-drift tolerance (`1` also accepts the immediately-prior and the fast-clock-clamped next step, i.e. the historical ±1 behaviour; the forward step is clamped to the current step so it never advances the single-use high-water mark). Range 0–2. |
| `mfa_recovery_code_count` | int | 10 | single-use recovery codes minted at TOTP enrollment (the lost-authenticator escape hatch; `0` disables them, leaving an admin reset as the only recovery path). Range 0–50. |
| `mfa_verify_min_elapsed_seconds` | float | 1.0 | the least time between sign-in and the second factor ([BACKLOG #2301](BACKLOG.md), ASVS 2.4.2). It covers a TOTP code, a recovery code and a passkey on an MFA-pending session. It also covers the two enrolment legs, `POST /me/mfa/confirm` and a passkey registration, when they would satisfy a pending session ([BACKLOG #2389](BACKLOG.md)). One that arrives sooner after the session was minted gets the leg's ordinary failure, such as `401 invalid code` on `POST /auth/mfa-verify` and `400 invalid code` on `POST /me/mfa/confirm`. The response says nothing about timing, though a caller that knows its proof is good, or resubmits it, can tell the floor fired. It is audited with `reason=too_early`, charges no lockout and spends no code or passkey challenge. On an enrolment it runs from sign-in, not from the enrolment's begin. [SECURITY.md](SECURITY.md), *Two second steps have a time floor too*, lists at least the legs' answers and the timing tells, kept or left open, with the reasons ([BACKLOG #3194](BACKLOG.md)). Under the default `require_action_step_up`, the confirm route has already spent its single-use password step-up, as it does for a wrong code. A session whose factor is already satisfied, or that owes none, is not floored. The default is a **provisional** human-timing floor from the keystroke-level model, derived in the comment on the setting. `0` turns it off |
| `admin_new_ip_step_up` | bool | `true` | admin-interface contextual-risk signal (WP-L3-13, ASVS 8.4.2): when on, a step-up (sensitive admin) request from a client IP the session has not verified from emits an `auth.new_address_reverify_required` audit + notice and **forces a fresh step-up** (a re-verify from that address clears it). Step-up-forcing only — never changes an RBAC decision. Since vault BACKLOG #2620 at least the PHI reads and the paced writes refuse a new address the same way, and the base gate (`require`) and `require_monitoring_read` never ask; [SECURITY.md](SECURITY.md#administrative-interface-defense-in-depth-wp-l3-13-asvs-842) names the gates. The audit + notice are debounced and capped per session in each engine process, as [SECURITY.md](SECURITY.md#administrative-interface-defense-in-depth-wp-l3-13-asvs-842) states. **On by default** since BACKLOG #288, and a no-op on loopback (`127.0.0.1` and `::1` are treated as one host). Setting it `false` is a **loosening** once auth is on — `security_loosenings()` names it; see [SECURITY-LOOSENING.md](SECURITY-LOOSENING.md). See [SECURITY.md](SECURITY.md) "Administrative-interface defense-in-depth". |
| `ad_enabled` | bool | `false` | **directory bind capability**: the engine binds to AD as the `ad_bind_dn` service account to resolve principals and their groups. Windows SSO (`kerberos_enabled`), OIDC (`oidc_enabled`) and the session reconciler each need it. It does **not** turn on a directory-password sign-in: that pathway is retired (BACKLOG #1137), and `POST /auth/login` with `provider=ad` is refused and audited. A bind **as the user** survives only as the step-up re-bind at `POST /me/reauth` and `POST /ui/reauth` |
| `ad_server` | str | — | e.g. `ldaps://dc1.example.com:636` (required when `ad_enabled`). The host must be an ASCII host name with no trailing dot or wildcard, or an IP address; any other host is refused at each bind (BACKLOG #5623) |
| `ad_domain` | str | — | UPN suffix, e.g. `example.com` |
| `ad_user_search_base` | str | — | required when `ad_enabled` |
| `ad_group_search_base` | str | — | base for nested-group resolution |
| `ad_bind_dn` | str | — | service-account DN used for lookups. It must be able to read each user's `userAccountControl`: an account whose value it cannot read is refused at sign-in (BACKLOG #1639). The session reconciler reads it as **undetermined**, not absent. One undetermined answer strikes the way a disabled account does, but only when it is the only one the reconciler knows of across its rotation, the same pass read the attribute on another account, and no earlier wave has latched the hold. Otherwise the undetermined accounts are held: their sessions are not revoked and their strikes reset. Two or more known at once latch the hold, which then holds even a single one until none remains. The rest of the pass goes ahead, subject to the mass-revoke breaker ([ADR 0195](adr/0195-brake-the-ad-session-reconciler-on-an-undetermined-useraccountcontrol-wave.md)). |
| `ad_bind_password` | secret | — | supply via env (`MEFOR_AUTH_AD_BIND_PASSWORD`), or use `ad_bind_password_secret`. A value in the file is still accepted, with a WARNING at load; keep it out of the file |
| `ad_bind_password_secret` | str | — | connector `SecretProvider` reference (ADR 0019 §5) — when set and `[secrets].provider` is configured, the bind password is resolved from that backend (e.g. a Vault KV `path#field`) instead of `ad_bind_password`. A reference, not a secret. |
| `ad_use_nested_groups` | bool | `true` | resolve nested groups (`LDAP_MATCHING_RULE_IN_CHAIN`). The search is paged, with a deadline and a cap on groups; [CONNECTIONS.md](CONNECTIONS.md#table-b--per-service-resource-strategy-asvs-1313), the Active Directory row, gives its bounds |
| `ad_tls_verify` | bool | `true` | validate the LDAPS certificate. `false` is refused at start, with no escape, because every bind carries a password ([why](SECURITY-LOOSENING.md#no-escape-sends-a-credential-to-an-unverified-peer)). For a private CA, set `ad_tls_ca_cert_file` |
| `ad_tls_ca_cert_file` | str | — | trust an internal CA for LDAPS without disabling verification. Read once at start, and every LDAPS bind trusts those bytes. **A changed file takes effect at the next restart.** The PEM rules, and what a reload does, are under `[api].tls_client_ca_file` (BACKLOG #2185) |
| `ad_tls_ca_cert_pin` | str | — | optional pin (*Trust-anchor pin syntax* under [`[api]`](#api)) over the corresponding CA anchor PEM (`ad_tls_ca_cert_file`); a mismatch refuses at load + reload (ASVS 6.7.1); unset = no pin (dormant); set but empty or whitespace refuses at load. What a matching pin does not clear on POSIX: [How the trust-anchor path check judges a POSIX path](CONNECTIONS.md#how-the-trust-anchor-path-check-judges-a-posix-path) |
| `ad_tls_crl_file` | str | — | optional PEM file of CRLs checked against the domain controller's certificate on every LDAPS bind (BACKLOG #2193). `[tls].crl_file` does not reach this hop, so it has its own setting, as the OIDC legs do. A missing or blank path is refused when settings load, naming this setting, even with AD off. A file that is unloadable or past `nextUpdate` refuses at start. Each bind loads the file again, so a replaced CRL reaches the next bind, and one that cannot be loaded then fails that bind. **Put only CRLs in it**: a certificate in it that is not already in the hop's trust store refuses start (BACKLOG #1890). A CRL that does not cover the issuer of the domain controller's certificate fails each bind, as on the OIDC legs. On an enforcing instance an off-box `ad_server` with no CRL here is refused when `serve` or `provision-admin` builds the auth service, and `messagefoundry check-privileges` reports its AD probe as not run for the same reason. `messagefoundry check` has no leg for it. No attestation is offered for this hop |
| `ad_tls_crl_check_chain` | bool | `false` | **Opt-in:** check `ad_tls_crl_file` against every certificate in the domain controller's chain on each LDAPS bind, not only the leaf, so a revoked intermediate CA refuses the controller (vault BACKLOG #5511). It needs `ad_tls_crl_file` and `ad_tls_ca_cert_file`, and set without either the load refuses: with no CA file the hop trusts the OS store, where the rule below would need a CRL from every CA it loads. Unset, the leaf check is unchanged. The CA file must hold only CA certificates, each a self-signed root or an intermediate that chains through CAs in it to such a root, and the controller's chain must end at a root in it. `ad_tls_crl_file` then needs a CRL from every CA in the controller's chain, the root's and each intermediate's, including an intermediate the controller sends that the CA file does not hold. The build refuses a file that leaves a CA loaded from the CA file without a CRL of its own, naming each one, as `[api].tls_client_crl_file` describes. It cannot see an intermediate the controller sends, so a file missing that one's CRL builds, and every bind then fails with `unable to get certificate CRL`. Each bind loads the file again under the same rules, so a replaced file that breaks one of them fails that bind. Source of record: `harden_own_crl_check` in [`config/tls_policy.py`](../messagefoundry/config/tls_policy.py). Env: `MEFOR_AUTH_AD_TLS_CRL_CHECK_CHAIN` |
| `ad_allow_insecure_ldap` | | | **→ REMOVED** (vault BACKLOG #3533). A plain `ldap://` bind would send both AD passwords in cleartext, so it is refused at every posture, with no escape, as `ad_tls_verify = false` is. A config that still sets this key is refused at load, by name |
| `ad_connect_timeout` | float | `10.0` | seconds — bounds the LDAP/LDAPS **TCP connect** on every `ldap3` `Server` the authenticator builds (ASVS 13.1.3). Must be finite and `> 0`; `0`, negative, `inf` and `NaN` are refused at config load, and so is anything above `3600`. `ldap3`'s own default is `None` (wait forever), so without this an unresponsive DC pinned a thread-pool worker indefinitely |
| `ad_receive_timeout` | float | `10.0` | seconds — bounds **each socket receive** during an LDAP response (both binds and every search) on every `ldap3` `Connection`. Same validation, up to `3600`. The engine rounds it up to whole seconds before handing it to `ldap3`, so `9.25` acts as `10` |
| `ad_group_search_deadline` | float | `120.0` | seconds — the one deadline all the pages of the nested group search share (vault BACKLOG #3696). Each page's reads are still bounded by `ad_receive_timeout`, so a directory that stops answering fails at that, unless less than that is left of the deadline; this refuses a search whose pages keep arriving. The first page is never cut short by it. Same validation, up to `3600`, and a value above `120` is a [loosening](SECURITY-LOOSENING.md#authad_connect_timeout-ad_receive_timeout-or-ad_group_search_deadline-above-its-default-with-ad_enabled--a-stalled-directory-call-holds-a-thread-longer). It is not a hard wall-clock bound. A search refused at it fails that directory call, at least a sign-in, a step-up or a session recheck, and the session reconciler pages once for that account; [CONNECTIONS.md](CONNECTIONS.md#table-b--per-service-resource-strategy-asvs-1313), the Active Directory rows, says what it covers and what it does not |
| `ad_session_recheck_seconds` | int | `300` | **Directory session reconciliation** ([ADR 0079](adr/0079-kerberos-idp-session-coordination.md) mechanism 2). How often to re-resolve directory principals holding **live** sessions and revoke those AD has disabled or deleted — without it, an AD disable does not take effect until the `[security].max_session_hours` cap (12 h). **`300` (five minutes) is the default** (ADR 0148 GIVEN 1 — the hardened path is the shipped path), floored at **60 s** (a pass costs one LDAP bind per signed-in directory user). `0` disables the loop and is a **loosening** once AD is on — `security_loosenings()` names it. The default is **inert without AD** (`should_reconcile()` also needs an LDAP client), so a non-AD deployment is unaffected; an **explicit** non-zero value without `ad_enabled` is still refused rather than left silently dead. |
| `ad_session_recheck_strikes` | int | `2` | Consecutive passes a principal must fail to resolve before its sessions are revoked. *The search matched nothing* cannot tell *deleted* from *moved out of the search base*, so a single ambiguous result must never revoke; a set disabled bit and an unreadable `userAccountControl` strike the same way. A wave of unreadable answers is held instead of revoked, with no setting ([ADR 0195](adr/0195-brake-the-ad-session-reconciler-on-an-undetermined-useraccountcontrol-wave.md)). Range 1–10. The strike counts and the hold are **in memory, per process**; what a restart loses is stated once, in [SECURITY.md](SECURITY.md#directory-session-reconciliation--propagating-an-ad-disable-adr-0079-mechanism-2), *What a restart loses*. |
| `ad_session_recheck_max_users` | int | `200` | Per-pass bind budget. Beyond this, remaining users are picked up by later passes (least-recently-probed first), so a large estate degrades to a longer effective interval instead of a bind storm. A pass revokes no more accounts than it probed. So at or below `ad_session_revoke_max`, the breaker can never trip. With AD on and a non-zero interval, the engine then logs a **WARNING** at start that names both settings. It still loads, and revocation still works. To arm the breaker, raise this budget above the cap. |
| `ad_reconcile_outage_passes` | int | `3` | **Lasting directory outage alert** (BACKLOG #3709). A pass on which every probe it asked fails to reach the directory, whatever the cause, is fail-open: it revokes nothing, so a directory disable or deletion reaches no signed-in session while it lasts, and it is audited as `auth.ad_reconcile_skipped`. One such pass raises no outage page, though a refused service-account bind on it pages under its own source (BACKLOG #8161, [below](#when-the-reconcilers-alerts-resolve-themselves)). Once a run of them is this long, one `ad_reconcile_aborted` alert is raised with reason `directory_unavailable` under its own source, `directory-reconciler-outage`; the passes after it in the same run do not page again. A pass that reaches the directory, including one that judges nothing, ends the run. A pass with nobody signed in asks nothing and leaves the run as it stands. A group search refused for its own deadline or cap reads the same as an unreachable directory here. On by default, and it cannot be turned off: range `2` to `100`, so a single blip never raises the outage page. The count is **in memory, per process**: a restart starts it again, so a standing outage pages again after one, and a fresh process does not resolve an outage alert an earlier run left open, which an operator resolves. Each engine process counts and pages on its own. When it resolves itself is under [When the reconciler's alerts resolve themselves](#when-the-reconcilers-alerts-resolve-themselves). **The same count bounds one account** (vault BACKLOG #3100, #3709): once this many of one account's last `2 * value - 1` probes fail to reach the directory (3 of the last 5 at the default), one `ad_reconcile_aborted` alert is raised with reason `account_unreachable` under the source `directory-reconciler-unreached:<username>`, with an `auth.ad_reconcile_unreached` audit row. That account is neither struck nor revoked while it lasts. The count is a window, not a run, so an account whose probes alternate between a domain controller that answers and one that does not still pages: the directory layer has no server pool, but its one host name can stand for several behind at least DNS round-robin or a VIP (a referral is refused, and counts as an answer). A probe that fails can page once the window holds this many failures or more, the account is not already paged, and the outage cover does not hold (no account pages on a pass that raises the lasting outage alert, or on a later pass of the same run of outage passes in this process); an answer never raises this page. So a lone flake pages only when the window already holds at least this many, less one, earlier failures, an outage's or any other. Every pass that probes the account counts, an outage pass too, but no account pages on a pass that raises the lasting outage alert, or on a later pass of the same run of outage passes. The windows still fill under that cover, so once a pass reaches the directory again, an account whose window already holds this many failures pages on its first probe that fails, a single blip included. A probe fault adds nothing to the window; any answer for the account adds an answer, and the page re-arms only once the window holds no failure, with a WARNING where it had paged, so the account can page again after that. Where those entering whose row the pass wrote are more than five (`_UNREACHED_ROLLUP_ABOVE`, decided in `AuthService._record_unreached_accounts`), so that no pass pages more than five accounts by name, they page as one `ad_reconcile_aborted` alert under the source `directory-reconciler-unreached-rollup:<key>`, naming none, the key the one an INFO line logs on that pass and the same only for the same accounts, so a cooldown or suspend on one rollup reaches only a later rollup of those accounts (vault BACKLOG #3100 item 14). Accounts paged on earlier passes do not count toward the five, so one account entering after a rollup pages under its own name; each account whose row the pass wrote has that row, and one whose row was refused gets no row, page or latch on that pass. That alert's text counts only the accounts entering on its pass, as newly unreachable, so a later rollup of the same accounts that updates the open alert does not read as a total (BACKLOG #3709). The window is in memory, per process, like the outage's count. A group search refused for its own deadline or cap pages on its own and adds an answer to the window. |
| `ad_session_revoke_max` | int | `5` | **Mass-revoke circuit breaker**, absolute half. A search base that names the wrong OU, an OU reorganisation that moves the users out of it, or a service account that lost read rights on the entries while it can still read the base answers "not found" for *every* user — indistinguishable from "everyone was deleted". A base that was deleted or moved, or that the service account may not read at all, usually ends the search with a result code instead: a configuration refusal, which raises its own `ad_reconcile_aborted` instance with reason `directory_misconfigured` on any pass that sees one. The refused account is neither struck nor revoked, but it still counts among the accounts the pass probed, the breaker's denominator. When such a pass aborts and revokes nothing before the breaker runs is stated once in [SECURITY.md](SECURITY.md) (BACKLOG #3010). A lost read right on `userAccountControl` alone is held instead ([ADR 0195](adr/0195-brake-the-ad-session-reconciler-on-an-undetermined-useraccountcontrol-wave.md)). At `0` the absolute half is gone, so a pass trips once it revokes more than the fraction of the accounts it probed. At or above `ad_session_recheck_max_users`, the breaker can never trip; that row says what the engine does. |
| `ad_session_revoke_max_fraction` | float | `0.34` | Circuit breaker, proportional half. A pass exceeding **both** thresholds aborts, revokes nothing, logs at ERROR and writes an `auth.ad_reconcile_aborted` audit row. Requiring both means it fires only on a change simultaneously *large* and *broad* — the signature of a misconfiguration, not of offboarding (3-of-3 or 50-of-300 still applies). Range >0.0–1.0, but with AD on and a non-zero interval the engine refuses `1.0` at load. At `1.0` this half is never exceeded, for the reason the `ad_session_recheck_max_users` row gives, so the whole breaker would never trip. |
| `kerberos_enabled` | bool | `false` | Windows SSO (experimental, off by default; needs `ad_enabled` and `kerberos_realm`) |
| `kerberos_spn` | str | — | service principal, exactly `SERVICE/host`, e.g. `HTTP/host.example.com`. The engine splits it at the `/` into pyspnego's `service` and `hostname`. A malformed value is **refused at load**, including at least one with no `/`, more than one `/`, an empty half, whitespace or control characters, or a realm suffix (`HTTP/host@REALM`); the host's own domain supplies the realm. |
| `kerberos_realm` | str | — | **Required when `kerberos_enabled` is on**, and refused at load without it (BACKLOG #2610). The one Kerberos realm whose users may sign in, e.g. `EXAMPLE.COM`; a ticket from any other realm is refused. It has no default. A value that is not one realm name is refused at load: at least one with `@`, `/` or `\`, whitespace, control characters or a non-ASCII character. How a ticket's principal is matched against it, and what is refused, is in [SECURITY.md](SECURITY.md#local-vs-active-directory). |
| `oidc_enabled` | bool | `false` | Federated SSO — OIDC auth-code + PKCE relying party ([ADR 0142](adr/0142-federated-sso-oidc-authorization-code-pkce-relying-party-hybrid-ad-backed.md)). A third login for an identity that **already exists in on-prem AD** (needs `ad_enabled`; roles come from LDAP, not the token). Off = byte-identical **for an install with no bound account**, with at least these exceptions: `oidc_flow_ttl_seconds` still sets the session lineage window (its row says how), and the single-key checks on the `oidc_*` keys, such as the `oidc_flow_ttl_seconds` range, still run at load, as does the check that `oidc_callback_min_elapsed_seconds` is shorter than the TTL. An account an administrator has bound to a federated identity signs in through the IdP only: Windows SSO refuses it whatever this key says, so turning this off leaves a bound account with no sign-in until it is unbound ([SECURITY.md](SECURITY.md#federated-sign-in-oidc-browser-only--adr-0142), vault BACKLOG #2609). Needs `[security].web_console_public_address` (the redirect origin). |
| `oidc_issuer` | str | — | https; exact-matched against the id_token `iss`. At most 256 UTF-16 code units, which is 256 characters for an ASCII URL, **refused at load** beyond that: an administrator's bind stores it, and the narrowest issuer column (SQL Server `NVARCHAR(256)`) holds no more (BACKLOG #2331) |
| `oidc_client_id` | str | — | must appear in the id_token `aud`. A present `azp` must equal it, and a token with more than one distinct audience must carry that `azp`. There is no trusted-audience list, so another audience beside it is accepted when `azp` matches |
| `oidc_client_secret` | str | — | confidential-client secret — supply via env (`MEFOR_AUTH_OIDC_CLIENT_SECRET`) or `oidc_client_secret_ref`. A value in the file is still accepted, with a WARNING at load; keep it out of the file |
| `oidc_client_secret_ref` | str | — | alternative: a `[secrets].provider` reference (`_ref`, not `_secret`, to avoid `oidc_client_secret_secret`). Setting it beside `oidc_client_secret`, or to whitespace only, is refused at load |
| `oidc_token_endpoint_auth_method` | str | `client_secret_post` | how the engine authenticates to the token endpoint (BACKLOG #296). `client_secret_post` sends the client secret above. `private_key_jwt` (OIDC Core section 9, RFC 7523) sends a JWT signed with `oidc_client_private_key` instead, valid for 120 s, with `iss` = `sub` = the client id, `iat`, a fresh `jti`, and **no secret**. The two are exclusive: under `private_key_jwt` a configured secret or secret reference is refused at load, and under `client_secret_post` any `oidc_client_private_key*`, `oidc_client_assertion_key_id` or `oidc_client_certificate` value, or a non-default `oidc_client_assertion_algorithm` or `oidc_client_assertion_audience`, is refused. Register the key's public half with the IdP first; the engine reads no discovery document, so it cannot check the IdP's `token_endpoint_auth_methods_supported` for you |
| `oidc_client_private_key` | str | — | the `private_key_jwt` signing key: inline PEM via env (`MEFOR_AUTH_OIDC_CLIENT_PRIVATE_KEY`), or a path to a PEM file protected like a TLS key. Inline PEM in the config file is accepted with a WARNING at load; a path there is not warned about. Read at startup, so a missing, unreadable, encrypted-without-password, RSA-below-3072 or wrong-curve key refuses to start. `messagefoundry verify --section federation` loads it the same way |
| `oidc_client_private_key_ref` | str | — | alternative: a `[secrets].provider` reference holding the PEM itself; a reference that resolves to anything else, a file path included, refuses startup. Setting it beside `oidc_client_private_key` is refused at load |
| `oidc_client_private_key_password` | str | — | passphrase for an encrypted key; supply via env (`MEFOR_AUTH_OIDC_CLIENT_PRIVATE_KEY_PASSWORD`). A value in the file is accepted with a WARNING at load |
| `oidc_client_assertion_algorithm` | str | `RS256` | one of `RS256`, `PS256`, `ES256`, `RS384`, `ES384`; must match the key (ES256 needs P-256, ES384 needs P-384). `none` and HMAC algorithms are not in the set and are refused at load |
| `oidc_client_assertion_key_id` | str | — | optional JWS `kid`, for an IdP that holds several keys for the client. A blank value, or one with leading or trailing whitespace, is refused at load |
| `oidc_client_certificate` | str | — | optional X.509 certificate holding the signing key's public half: inline PEM or a path to a PEM file (public, not a secret). When set, every assertion carries its `x5t#S256` thumbprint, which is how an IdP that registers a certificate rather than a key finds it (Entra ID; it also recommends `PS256`). A certificate that does not parse, does not hold the key's public half, or is outside its validity window refuses to start. The signer checks that window only at start; [`[cert_monitor]`](#cert_monitor) says when the monitor watches it after that |
| `oidc_client_assertion_audience` | str | `token_endpoint` | the assertion's `aud`: `token_endpoint` sends `oidc_token_endpoint` (OIDC Core section 9; Entra ID and Okta require it), `issuer` sends `oidc_issuer` for an IdP that asks for its issuer identifier. Both are pinned and allow-listed, so the assertion is never addressed anywhere else |
| `oidc_authorization_endpoint` / `oidc_token_endpoint` / `oidc_jwks_uri` | str | — | https, **operator-pinned** (no `.well-known` discovery) |
| `oidc_allowed_endpoints` | list[str] | `[]` | defence-in-depth host allow-list; **refused empty when enabled**; every OIDC endpoint host must be listed |
| `oidc_tls_ca_cert_file` | str | — | the **engine's** back-channel TLS trust for the IdP (OpenSSL default trust ignores the Windows machine store). Read once at start and loaded as checked. **A changed file takes effect at the next restart.** The PEM rules, and what a reload does, are under `[api].tls_client_ca_file` (BACKLOG #1142, #2185) |
| `oidc_tls_ca_cert_pin` | str | — | optional pin (*Trust-anchor pin syntax* under [`[api]`](#api)) over the corresponding CA anchor PEM (`oidc_tls_ca_cert_file`); a mismatch refuses at load + reload (ASVS 6.7.1); unset = no pin (dormant); set but empty or whitespace refuses at load. What a matching pin does not clear on POSIX: [How the trust-anchor path check judges a POSIX path](CONNECTIONS.md#how-the-trust-anchor-path-check-judges-a-posix-path) |
| `oidc_tls_crl_file` | str | — | optional PEM file of CRLs checked against the IdP's certificate on both legs (token and JWKS) (BACKLOG #299). A missing or blank path is refused when settings load, naming this setting, even with OIDC off (BACKLOG #1997). A file that is unloadable or past `nextUpdate` refuses at start. **Put only CRLs in it**: a certificate in it that is not already in the hop's trust store refuses start (BACKLOG #1890). On an enforcing instance an off-box IdP with no CRL here is refused when `serve` builds the auth service (BACKLOG #1887) |
| `oidc_tls_crl_check_chain` | bool | `false` | **Opt-in:** check `oidc_tls_crl_file` against every certificate in the IdP's chain on both legs (token and JWKS), not only the leaf, so a revoked intermediate CA refuses the IdP (vault BACKLOG #5511). It needs `oidc_tls_crl_file` and `oidc_tls_ca_cert_file`, and set without either the load refuses: with no CA file the hop trusts the OS store, where the rule below would need a CRL from every CA it loads. Unset, the leaf check is unchanged. The CA file must hold only CA certificates, each a self-signed root or an intermediate that chains through CAs in it to such a root, and each leg's chain must end at a root in it, so where the two legs are served under different CAs it holds both roots. `oidc_tls_crl_file` then needs a CRL from every CA in each leg's chain, the root's and each intermediate's, including an intermediate the IdP sends that the CA file does not hold. Start refuses a file that leaves a CA loaded from the CA file without a CRL of its own, naming each one, as `[api].tls_client_crl_file` describes; the running-hop reload refuses a replaced file on the same rule. Neither can see an intermediate the IdP sends, so a file missing that one's CRL starts, and every login on that leg then fails with `unable to get certificate CRL`. The reload also refuses a replaced file that carries the CRL of an intermediate the CA file does not hold, since no CA the hop lists issued it, so such a file takes a restart; with that intermediate in the CA file beside its root, later reloads can apply it. `messagefoundry check`'s revocation row reads no CA file, so it builds without this check. Source of record: `harden_own_crl_check` in [`config/tls_policy.py`](../messagefoundry/config/tls_policy.py). Env: `MEFOR_AUTH_OIDC_TLS_CRL_CHECK_CHAIN` |
| `oidc_redirect_path` | str | `/ui/oidc/callback` | joined to `web_console_public_address` for the redirect URI |
| `oidc_scopes` | list[str] | `["openid","profile"]` | no `email`, no `offline_access` |
| `oidc_signing_algorithms` | list[str] | `["RS256"]` | coerced through the closed JWS algorithm enum |
| `oidc_username_claim` / `oidc_username_strip_domain` | str / bool | `preferred_username` / `true` | strip the UPN suffix at the first `@`. The result is a hint only: since ADR 0184 the bound (issuer, sub) pair selects the account |
| `oidc_allowed_username_domains` | list[str] | `[]` | **defence in depth on the username claim.** Since ADR 0184 the bound (issuer, sub) pair selects the account, and the username claim selects none. The suffix is still checked because `preferred_username` is neither unique nor stable (OIDC Core §5.7) and is operator- or even self-editable on many IdPs. Before ADR 0184 this list was the control: without it a guest presenting `Administrator@attacker.example` stripped to `Administrator` and signed in as the on-prem Domain Admin. When `oidc_username_strip_domain` is on, the claim's UPN suffix **must** match one of these. An ASCII suffix matches without regard to case. A suffix with any non-ASCII character matches only as written, capitals included, so copy it from the claim your identity provider sends (BACKLOG #3765). Unset, or an explicit empty list, falls back to `ad_domain`; with neither set while stripping is on, `oidc_enabled` is **refused at load** rather than stripping unchecked, and a blank `ad_domain` counts as not set. Both forms are stripped with blanks dropped. With `oidc_enabled` and stripping on, a value holding only blanks, as a TOML list or as the env string (an empty variable included), is **refused at load** rather than read as empty, so a blank variable over a real TOML list never moves the check to `ad_domain`; otherwise nothing reads the list and it loads as empty (BACKLOG #5131). List the alternate UPN suffixes of a multi-domain forest here |
| `oidc_clock_skew_seconds` | int | `60` | wall-clock skew tolerance (0–300) |
| `oidc_require_mfa_claim` | bool | `true` | **#99(g) control** — refuse a token with no configured `amr`/`acr`. The engine verifies what the IdP **asserts**, not what it enforced |
| `oidc_mfa_amr_values` / `oidc_required_acr_values` | list[str] | `["mfa"]` / `[]` | either family satisfies the gate; both empty with the gate on is refused. Each value is stripped at load and a blank one dropped, in a TOML list as in an env string, so a list of blanks counts as empty ([BACKLOG #2325](BACKLOG.md)) |
| `oidc_acr_values` / `oidc_prompt` | str | — | requested authorize params. `oidc_acr_values` is a request only: the gate checks the returned `acr` against `oidc_required_acr_values` alone, and only while `oidc_require_mfa_claim` is on. So while `oidc_enabled` is on, a non-blank `oidc_acr_values` is **refused at load** if `oidc_required_acr_values` names no non-blank value (BACKLOG #2032). It is also refused while `oidc_require_mfa_claim` is off, whatever the required list holds (BACKLOG #2325). A whitespace-only `oidc_acr_values` or `oidc_prompt` loads as no request and is not sent (BACKLOG #3221 for `oidc_prompt`). A token whose `amr` matches `oidc_mfa_amr_values` still passes whatever its `acr`; to rely on `acr` alone, also empty `oidc_mfa_amr_values` |
| `oidc_jwks_ttl_seconds` / `oidc_jwks_min_refetch_seconds` | int | `3600` / `300` | the JWKS cache TTL + the amplification (min-refetch) bound. `0` is the least either loads. The load refuses at least a negative value (BACKLOG #5318) and one too large for a float |
| `oidc_flow_ttl_seconds` / `oidc_flow_cache_max` | int | `300` / `512` | pending-flow TTL + the **reject-when-full** bound. `oidc_flow_cache_max` must be at least `1` (BACKLOG #5318): `0` would refuse every federated flow. `oidc_flow_ttl_seconds` also sets the session lineage window, `oidc_flow_ttl_seconds` + 120 s, and it does so whether or not OIDC is on: for that long after an elevation re-keys a session, a sign-in that presents the retired token can still end the session it became, and the session reaper purges a lineage link only once its age on the store's clock exceeds that window plus 600 seconds. A longer TTL lengthens that window; a retired token never authenticates. When a sign-in still misses the session is stated once in [SECURITY.md](SECURITY.md#session-inventory--targeted-revocation-wp-10). Why the window is that long is in [ADR 0210](adr/0210-session-supersession-follows-a-time-bounded-retired-hash-lineage.md) and in `AuthService.supersession_lineage_seconds` in `messagefoundry/auth/service.py` (vault BACKLOG #3028) |
| `oidc_callback_min_elapsed_seconds` | float | 1.0 | the least time between a federated start and its callback ([BACKLOG #2301](BACKLOG.md), ASVS 2.4.2). A step-up callback that returns sooner is refused. A sign-in callback is refused the same way, but only when the verified `auth_time` shows the person signed in at the IdP during this flow: an IdP holding a live single sign-on session answers with no human step, and there is nothing to floor. The refusal is the leg's ordinary one (`federated sign-in failed`, or the generic step-up refusal), audited with `reason=too_early`. The default is a **provisional** human-timing floor, derived with `mfa_verify_min_elapsed_seconds`. `0` turns it off; it must be shorter than `oidc_flow_ttl_seconds` |
| `oidc_callback_floor_exempt_amr` | list[str] | `[]` | the `amr` values that mark a re-authentication with no human step, such as integrated Windows sign-in or a client certificate ([BACKLOG #2388](BACKLOG.md)). A sign-in or step-up callback whose signature-verified `amr` names one skips `oidc_callback_min_elapsed_seconds`. Every other callback keeps the floor. Values are stripped and a blank one dropped, as for `oidc_mfa_amr_values`. A value `oidc_mfa_amr_values` also accepts is **refused at load** while `oidc_require_mfa_claim` is on. What the exemption records, and on which audit rows, is in [SECURITY.md](SECURITY.md), *What these floors do not do*. With the list set, a too-early step-up's code is redeemed before it is refused, and a failed exchange is refused with its own reason. Any value is a **named loosening**: it proves a device answered, not that a person acted |
| `oidc_session_max_hours` | int | — | caps the federated session below `id_token.exp` if a tighter bound is wanted (ADR 0079 mechanism 1). Unset means no cap; a set value must be at least `1` (BACKLOG #5318) |
| `oidc_max_age_seconds` | int | `43200` | the most time allowed between the user's sign-in **at the IdP** and the end of the engine session (ASVS 6.8.4 / 7.6.1, BACKLOG #1150). Sent as `max_age` on every authorization request; the `id_token` must return `auth_time`, a missing or stale one is refused, and the session ends at `auth_time + max_age` if that is sooner. `300`..`86400`; **no off switch** (`0` would be `prompt=login`, which ends single sign-on) |

> AD-group→role mappings live in the DB and are managed by an admin (`PUT /ad-group-map` or the
> console Users page), not in this file. Each group is named by its full distinguished name, such as
> `CN=MF-Admins,OU=Groups,DC=example,DC=com`; a short name is refused (BACKLOG #2610). Federated
> logins reuse the **same** AD-group→role mapping —
> the role source is on-prem AD, never a token claim ([ADR 0142](adr/0142-federated-sso-oidc-authorization-code-pkce-relying-party-hybrid-ad-backed.md)).

#### When the reconciler's alerts resolve themselves

The session reconciler's `ad_reconcile_aborted` (the breaker) and `ad_reconcile_held` (the hold)
alerts resolve on their own when a pass is evidence the condition has gone (BACKLOG #2136). So
does the referral's own `ad_reconcile_aborted` instance, under a separate source (below). The
lasting outage's instance, and the refused service bind's, each resolve on their own rule, stated
below the list. This
needs alert state ([ADR 0044](adr/0044-operator-alert-state.md)). For the breaker, the hold and the
referral, the pass must have an answer, from this engine process, for every signed-in directory
account it did not just revoke.

**An engine process resolves only an alert it watched open.** It resolves the breaker only after a
pass of its own tripped, the hold only after a pass of its own held, and the referral only after
a pass of its own saw one. It never resolves an alert that was already open when it started, even
after it trips, holds or sees a referral itself. A restart forgets which accounts were behind each
of these, and it cannot see the accounts that sign out while the engine is down. So an operator
resolves an alert the last run left open. After that, the engine resolves the next one of these
three on its own, until it restarts again.

- The hold resolves when no answer is undetermined and this pass read `userAccountControl` at
  least once. An account the pass just revoked still counts as an answer here, but a pass that
  revokes every signed-in account resolves nothing.
- An engine can also give up resolving the hold. That happens when an account whose last answer
  was undetermined leaves, unless the engine has released a hold and has not held since. The
  reconciler may revoke it, or its sessions may end some other way. The engine then resolves no
  hold until its next restart.
- The breaker resolves when the pass did not abort, no answer is undetermined, no account carries a
  strike, and every account signed in at the last trip that is still signed in has read clean.
  So the breaker's alert stays open while a hold stands.
- An engine gives up resolving the breaker when an account signed in at the last trip leaves before
  it reads clean. Reading clean means a pass that did not abort found the account present and
  enabled. A held read, or one that adds a strike, does not count. The reconciler revoking the
  account counts as leaving. The engine then resolves no trip until its
  next restart. The engine logs a warning when it gives up any resolve.
- An LDAP referral opens its own `ad_reconcile_aborted` instance, with reason `directory_referral`
  and source `directory-reconciler-referral` (BACKLOG #2538). It resolves once every account signed
  in at the last referral has since been read in full, present and enabled, on a pass with no
  referral. A pass with any referral, probe fault or configuration refusal (BACKLOG #3010)
  resolves none of these three alerts.
- So an account that never reads in full keeps the referral's alert open while it is signed in. A
  held account, a disabled one awaiting its strikes, and one that never answers all do this.
- An engine gives up resolving the referral when an account signed in at the last referral leaves
  before it reads in full. The reconciler revoking the account counts as leaving, including on the
  pass that saw the referral. The engine then resolves no referral until its next restart.
- For the breaker's and the hold's alerts, a referral, probe fault or configuration refusal also
  carries across passes (BACKLOG #3844). While an account whose probe was referred, faulted or
  refused is signed in, neither alert resolves until a later pass reads that account with an
  answer. A later pass whose probe sample leaves the account out does not read its older answer as
  current. Any answer counts here, an absent or held one too, and the rules above then judge it.
  A probe that cannot reach the directory is not an answer: it neither starts nor ends this wait.
  Until the hold's alert resolves, the hold's give-up rule above still applies. The referral's
  alert does not wait on this: it waits on its own accounts, by the rules above. An account that
  signs out still unanswered stops counting, and this rule gives up no resolve for it. Every
  give-up rule in this list still applies: a referred account that signs out before it reads in
  full still gives up the referral's resolve. A restart forgets these accounts, along with every
  answer the engine would have judged them on.
- A search base changes only on a restart, and a restarted engine resolves no alert its last run
  left open. So once you fix a referring base and restart, you resolve the referral's alert
  yourself. The engine resolves a referral on its own only when it clears without a restart, such
  as a directory-side change.

A probe fault opens its own `ad_reconcile_aborted` instance too, with reason `probe_fault` and
source `directory-reconciler-probe-fault` (BACKLOG #3100). The reconciler raises it on every pass in
which a probe fails to read an entry. Nothing resolves it automatically. Resolve it by hand once the
WARNING lines that name each faulting account stop.

A configuration refusal opens its own `ad_reconcile_aborted` instance as well, with reason
`directory_misconfigured` (BACKLOG #3010). The reconciler raises it on every pass in which the
directory refuses a search with noSuchObject, invalidDNSyntax or insufficientAccessRights, as a
deleted or moved search base does, or the service-account bind with one of those codes, as a
malformed `[auth].ad_bind_dn` does, under the source `directory-reconciler-misconfigured`. Before
#3010 such a base read as "not found" for every account. Nothing resolves it automatically.
Resolve it by hand once the base is fixed, the engine restarted where its settings changed, and
the ERROR line naming the code stops.

A refused service-account bind opens one more `ad_reconcile_aborted` instance, with reason
`directory_misconfigured` and source `directory-reconciler-service-bind` (BACKLOG #8161). The
reconciler raises it on every pass in which the directory refuses that bind with invalidCredentials,
as a wrong or expired service password or a locked `[auth].ad_bind_dn` account does, or with one
of the codes above. It is raised in addition to the other pages that refusal raises, never in place
of them: a bind refused with invalidCredentials still reads as the directory not being reached, so
it still counts toward the lasting outage's instance and each account's unreached instance below,
and a bind refused with one of the codes above still raises the `directory-reconciler-misconfigured`
instance. So one fault can page twice. Until a run of invalidCredentials passes reaches
`ad_reconcile_outage_passes`, this page is raised alone, from the first such pass. It carries no
audit row of its own; an outage pass still writes `auth.ad_reconcile_skipped`, but a pass that also
got an answer for another account can write no audit row at all.

The `directory-reconciler-service-bind` instance resolves on a pass that met no refused service bind
and reached the directory, by the outage's test below, if a pass of this engine process paged it,
because a service bind can recover without a restart, as when a lockout ends. A pass of referrals
or configuration refusals reached it. A pass whose every probe failed or faulted did not, and
neither did a pass that asked nothing, so none of those resolves it. Unlike the breaker's, the
hold's and the referral's, it does not need an answer for every signed-in account. A corrected
service password takes effect only after a restart: the engine reads `[auth].ad_bind_password` or
`[auth].ad_bind_password_secret` once, when it builds the directory client. Like the others, it is
not resolved where the alert was already open when the process started, or on a `[cluster]` node
or in an engine that runs more than one engine shard; resolve those by hand once the service
account is fixed. Two engine processes that share a store with neither of those settings can each
resolve it on their own evidence, as the last paragraph of this section says.

A paging refusal opens one `ad_reconcile_aborted` instance per account, under the source
`directory-reconciler-paging:<username>` (vault BACKLOG #3696). Nothing resolves it automatically.
Resolve it by hand once that account no longer hits the bound, for example once its sign-in
succeeds again.

An account the directory keeps failing to answer for opens one `ad_reconcile_aborted` instance
per account too, with reason `account_unreachable` and source
`directory-reconciler-unreached:<username>` (vault BACKLOG #3100, #3709), once `ad_reconcile_outage_passes`
of its last `2 * ad_reconcile_outage_passes - 1` probes have failed, whether in a row or alternating
with answers, or, on a rolled-up pass, one instance under `directory-reconciler-unreached-rollup:<key>`,
which the `ad_reconcile_outage_passes` row states. Nothing resolves
either automatically.
A per-account one is resolved by hand, on the rule below. The WARNING that rule names says the account was
answered for on each of its last probes, which takes `2 * ad_reconcile_outage_passes - 1` answers in
a row (vault BACKLOG #3709). Each engine process pages and latches an account on its own, and logs that WARNING only for an
account it latched itself, while it still holds that latch in memory
(`AuthService._reconcile_unreached_paged`). So where several engine processes share the store,
such as engine shards, read the log of every process that paged. At least these end a process's
latch with no WARNING ever logged: a restart of that process; the account leaving the
reconciler's record, which that process's next pass applies, for example once the account holds no
unrevoked, unexpired session (an idle one counts until its absolute expiry or the reaper deletes it; the paragraph below that starts "A
pass judges only accounts that hold a session" lists more); and the cap on that record (`LEDGER_MAX` in `auth/reconcile.py`, applied by
`prune_ledger`), which can drop the account's window and its latch, and which nothing reports.
Once every process that paged has logged the WARNING or ended its latch,
resolve the instance by hand: a later run of failures pages again. Before then, a new run of
failures pages nothing more in a process that still holds the latch, so resolving earlier can
leave it unpaged. Resolve a rollup's instance once that holds for each account named by the
`auth.ad_reconcile_unreached` rows of the pass whose INFO line logged its key.

A lasting directory outage opens its own `ad_reconcile_aborted` instance, with reason
`directory_unavailable` and source `directory-reconciler-outage` (BACKLOG #3709), once a run of
`ad_reconcile_outage_passes` passes has read the directory unreachable. It resolves on the first
pass that reaches the directory, if a pass of this engine process paged it. A pass of referrals or
configuration refusals reached it; a pass whose every probe failed or faulted did not, and neither
ends the run nor resolves it. A run pages once: an alert resolved by hand while the outage lasts
stays resolved until a later run pages. Like the others, it is
not resolved where the alert was already open when the process started, or where another
reconciler may share the store; resolve those by hand.

A pass judges only accounts that hold a session, and nothing reads an account again once it has
left. An account leaves at least when it signs out, reaches the session cap, is revoked by the
reconciler, is disabled locally, or is deleted, and when the hourly session reaper deletes an idle
session. An idle session stays a candidate after `[security].sign_out_after_idle_minutes` until
the reaper deletes it, which is at least 10 minutes and up to about 70 minutes past that limit. At
the default settings, idle expiry is the likeliest of these. The give-up rules above stop an alert
resolving on the accounts that remain. The cost is a missed resolve when an account leaves for an
ordinary reason, such as a sign-out or an idle session, while the evidence is still pending.

Once an engine has given up resolving one of these alerts, it logs a warning when a later condition
of the same kind opens, saying it will not resolve that one either. Each give-up is paired with one
alert and one kind of condition:

| The engine gave up resolving | It warns again when a new |
|---|---|
| the breaker's `ad_reconcile_aborted` instance, source `directory-reconciler` | breaker trip opens |
| the referral's `ad_reconcile_aborted` instance, source `directory-reconciler-referral` | LDAP referral opens |
| `ad_reconcile_held` | undetermined `userAccountControl` hold engages |

It logs when the condition opens, not on every pass while it stands. A condition counts as new once
every account behind the last one has left, or has been answered for on a pass that judged accounts
and did not see the condition. For a hold, the answer must not be undetermined. A directory outage,
or a probe that gets no answer, ends nothing. The give-up itself logs its own warning, and on the
pass where the give-up happens that warning is the only line: a condition of the same kind that
opens on that pass, after every account behind the last one has left, is not warned of again. The
give-up warning already says the engine will not resolve that alert. The probe fault's instance, the
configuration refusal's, the refused service bind's, the outage's and the per-account ones log no
such warning.

**None of the reconciler's alerts resolves itself on a `[cluster]` node or in an engine that runs
more than one engine shard.** Another engine's reconciler may still hold the condition there, so an
operator resolves the alert. A directory outage, a pass with nobody signed in, an account that
never answers, and `ad_session_recheck_seconds = 0` resolve nothing either.

At least one case can still resolve falsely. An engine that declares neither `[cluster]` nor more
than one engine shard trusts its own evidence, whatever else shares its store.

### `[ai]` — AI coding assistance policy
Implemented (see [AI.md](AI.md)). Controls the IDE AI assistant across the **OFF→PHI-safe** range;
the policy is centrally governed and **posture-clamped**. `mode`/`data_scope` plus the active
environment NAME + production tier (`environment` / `[security].production_instance`) govern the
policy — there is no data-class axis left to clamp against ([ADR 0186](adr/0186-retire-the-synthetic-data-declaration-every-instance-carries-patient-data.md)); `provider`,
`model`, `endpoint`, `api_key`, `allowed_endpoints` and the `endpoint_revocation_attested` pair are **live** under `mode = managed_endpoint` — the
engine broker ([ADR 0135](adr/0135-engine-brokered-ai-assistance-customer-managed-llm-egress-with-per-use-audit.md)).
Only `baa_attested` is still a forward-compat placeholder (accepted-but-ignored).
| Key | Type | Default | Notes |
|---|---|---|---|
| `mode` | enum | `byo` | `off` · `byo` · `managed_endpoint` · `managed_claude` · `managed_claude_baa`. **`managed_endpoint` is built** — the engine brokers one `code_only` prompt to a customer-managed / self-hosted LLM over `POST /ai/chat`, audited per use (ADR 0135); it never reaches `phi` scope. `managed_claude`/`managed_claude_baa` are **future** — not serviceable by the current IDE |
| `data_scope` | enum | `code_only` | `code_only` · `synthetic` · `deidentified` · `phi`, least→most sensitive; capped by `production` posture and by `mode` (only `managed_claude_baa` reaches `phi`) |
| `environment` | str | — | free-form active-environment **name** (ADR 0017); selects `environments/<name>.toml` + `current_environment()`. **Required** for `serve` (no default). A name whose `<name>.toml` is one `ntpath.isreserved` calls reserved, such as `nul`, `con` or `COM1`, is refused on every host: at settings load, whether it comes from this key, `MEFOR_AI_ENVIRONMENT` or `--env` (BACKLOG #8269); when the value file's path is formed (BACKLOG #5322); and by `messagefoundry service install --env`, before it launches the installer. **Remedy:** pick a name that is not a Windows device name, such as `null-test` for `nul`, rename its `environments/<name>.toml` to match, and pass the new name wherever the old one was set |
| `data_class` | | | **→ REMOVED** ([ADR 0186](adr/0186-retire-the-synthetic-data-declaration-every-instance-carries-patient-data.md)) — every instance carries patient data, so there is no data class to set. It moved to `[security].handles_real_patient_data` under ADR 0118 and that key is retired too; both spellings are refused at load. Relax the individual gate you mean instead. |
| `production` | | | **→ moved to `[security].production_instance`** (ADR 0118) — set it there; no longer accepted in `[ai]`. |
| `provider` | str | `claude` | names the provider the broker addresses, and is recorded in the per-use audit. It does **NOT** select a request shape — the broker builds one wire shape unconditionally (the Anthropic Messages body), and nothing dispatches on this value. **Validated at config load (BACKLOG #95):** only a provider the engine can actually service is accepted, so an unserviceable name is refused up front rather than failing at request time |
| `model` | str | `claude-opus-4-8` | the model the broker asks for; **read** under `mode = managed_endpoint` (also echoed on the reply) |
| `baa_attested` | bool | `false` | **accepted-but-ignored** — an operator attestation carried for the future `managed_claude_baa` path |
| `endpoint` | str | — | the customer-managed LLM URL. **Required** for `mode = managed_endpoint`; `http`/`https` only, and a cleartext `http` endpoint is **refused** (it would expose `api_key`) |
| `api_key` | secret | — | the LLM credential — **env only** (`MEFOR_AI_API_KEY`), never the file. **Required** for `mode = managed_endpoint` |
| `allowed_endpoints` | list | `[]` | fail-closed SSRF allow-list for `endpoint`'s host; each entry names a host, and optionally a port, read and matched as `[egress].allowed_http` entries are ([`[egress]`](#egress) says how, above its key table). **An empty list permits nothing** — deliberately independent of `[egress].allowed_http`, which an empty list leaves allow-any under the `[security].block_unlisted_outbound = false` opt-out ([`[egress]`](#egress) states the rule), so it can't gate this surface |
| `endpoint_revocation_attested` | bool | `false` | attests that revocation of the `endpoint`'s server certificate is covered outside the engine (BACKLOG #2193, owner ruling 2026-10-27). The broker verifies that certificate against the [`[tls]`](#tls--outbound-client-trust-anchors) anchor where that section reaches the app, and checks no OCSP. It checks no CRL unless `[tls].crl_file` is set and reaches the endpoint, on the three conditions [SECURITY-LOOSENING.md](SECURITY-LOOSENING.md) states (BACKLOG #5527). A loopback endpoint, in the reading SECURITY-LOOSENING.md states (an endpoint URL holding `[::1]` is loopback, `localhost.` is not), takes the OS roots only, neither `[tls]` file, and so no CRL. So under `[security].enforcement = enforce` an `endpoint` whose host does not read as loopback is **refused** at `POST /ai/chat` (503) unless that CRL is checked or this is set. `[tls].crl_file`, where it is checked, adds a check on the wire and this does not, but it is instance-wide, and the `[tls]` paragraph on the AI broker says what that costs this hop; an endpoint under a public CA you hold no CRL for is a case for this flag with `[tls].crl_file` unset. A **loosening**: `security_loosenings()` names it with the reason. What it can rest on: [SECURITY-LOOSENING.md](SECURITY-LOOSENING.md). Env: `MEFOR_AI_ENDPOINT_REVOCATION_ATTESTED` |
| `endpoint_revocation_attested_reason` | str | — | **required** with `endpoint_revocation_attested = true`: what covers revocation of the endpoint's certificate, for example its short lifetime. Put no secret in it: it is printed in the serve-time warning and `GET /security/posture`. The load rules are the `[store].vault_revocation_attested_reason` row's. Env: `MEFOR_AI_ENDPOINT_REVOCATION_ATTESTED_REASON` |

> Only `code_only` context is ever sent in the MVP (graph names + active editor code) — **never
> message bodies**. The full resolution/clamping algorithm, the `GET /ai/policy` endpoint, the
> `messagefoundry ai-policy` CLI, and the `ai:assist` RBAC permission are documented in
> [AI.md](AI.md). Env keys: `MEFOR_AI_MODE`, `MEFOR_AI_DATA_SCOPE`, `MEFOR_AI_ENVIRONMENT`, etc.

### `[logging]`
| Key | Type | Default | Notes |
|---|---|---|---|
| `level` | enum | `info` | log level. `debug` can surface full message bodies / raw field values into the general log. **`serve` refuses `debug` on a `production_instance` only** (Gate #1, keyed on the production tier alone — see `[security].production_instance`). It is **not** keyed on PHI: since [ADR 0148](adr/0148-phi-default-posture-and-an-explicit-security-enforcement-level.md) a `dev`/`staging` instance also carries PHI, and one of those **will start at `debug` with nothing refusing**. Don't raise any PHI box to `debug` — the gate will not stop you. |
| `format` | enum | `text` | stdout rendering: `text` (default) or structured `json` (one object per line). Stdlib only — no structlog |
| `log_dir` | str | _unset_ | the directory NSSM (or another supervisor) **rotates the engine's captured stdout/stderr into**. The engine writes no log **file** of its own unless `file` below is set (opt-in, off by default); set this to tell it where the supervisor parks the captured stdout, and `GET /status` then **meters that directory's total bytes + filesystem free space** alongside the DB metrics (#50). Unset = stdout-only, no metering. The metering reads metadata only, but **file contents in this directory are read**, at least by `GET /logs/tail`, by `messagefoundry support-bundle` and by the `[retention].app_log_compress_days` sweep; [PHI.md](PHI.md#logging-inventory-1611--1623) streams 1 and 14 name the first two. |
| `forward_enabled` | bool | _derived_ | ship a copy of every record off-box to a syslog/SIEM collector (sec-offbox-log) so evidence survives a host compromise. **Default-on-when-configured (ADR 0080):** unset ⇒ on iff `forward_host` is set. Set `false` to opt out even with a host; no `forward_host` ⇒ off (stdout-only, unchanged) |
| `forward_host` | str | — | syslog/SIEM collector host. Setting it turns forwarding on by default (above). The collector is an outbound destination, so it must pass [`[egress].allowed_syslog`](#egress). Write an IPv6 address bare, as `::1`: a bracketed `forward_host` is refused at load (see *A bracketed host is refused* under [`[egress]`](#egress)) |
| `forward_port` | int | `514` | collector port (1–65535) |
| `forward_protocol` | enum | `udp` | `udp` (fire-and-forget), `tcp`, or **`tls`** (RFC 5425 — native `ssl`-wrapped TCP, ADR 0080). **Framing:** `tcp` and `tls` send each record octet-counted, `MSG-LEN SP <PRI>msg`, where MSG-LEN is the number of bytes after the space: the `<PRI>`, the handler's ident (which the engine leaves empty) and the rendered record, UTF-8 encoded (RFC 6587 section 3.4.1, RFC 5425 section 4.3); `udp` sends one unframed record per datagram (RFC 5426), ending in the NUL byte the Python standard library has always appended. There is no framing setting: a collector that splits a raw TCP stream on LF alone cannot parse these frames, and it could not parse the NUL-terminated frames the forwarder sent before BACKLOG #5924 either, so point it at an octet-counting listener. A `tcp`/`tls` collector down at startup is retried from the on-disk spool (skipped with a warning when the spool is off), and a certificate that fails verification or a name that does not exist is a permanent ERROR; a runtime stall is bounded by a socket timeout (record dropped) and the TLS handshake is bounded too, so a wedged collector never blocks the engine. Synchronous send — prefer `udp`/a local agent for high volume |
| `forward_format` | enum | `json` | wire format sent off-box, independent of stdout `format`. Framing does not depend on the format: on `tcp`, `tls` and `udp` each record is one frame or datagram (see `forward_protocol`), and a `text` multi-line traceback stays inside its record. JSON keeps each record on one line, which helps whatever reads the stored records afterwards; it does not help a collector that splits a raw TCP stream on LF, which cannot parse octet-counted frames in either format |
| `forward_tls_ca_file` | str | — | PEM trust anchor for the collector's cert (**required** when `forward_protocol = "tls"` and verification is on). Only this CA is trusted — the public system bundle is **not** loaded, so an on-prem SIEM's private cert is anchored explicitly. Set with any other `forward_protocol`, or with `forward_tls_verify = false`, the load refuses, since it would verify nothing there (BACKLOG #5316). `forward_tls_crl_file` refuses on the same two conditions. A blank value names no file and is refused at load (BACKLOG #8269) |
| `forward_tls_verify` | bool | `true` | verify + hostname-check the collector's certificate. `false` is the documented **insecure** opt-out (`CERT_NONE`) — lab / pinned-network only. What it refuses beside it is stated under `forward_tls_ca_file` |
| `forward_tls_client_cert` | str | — | optional PEM cert+key chain for **mutual** TLS to the collector. Set with a `forward_protocol` other than `tls`, the load refuses (BACKLOG #5316). With `forward_tls_verify = false` it is still presented to the collector, so it loads. A blank value names no file and is refused at load (BACKLOG #8269) |
| `forward_tls_crl_file` | str | — | optional PEM file of CRLs checked against the collector's certificate (BACKLOG #299). The forwarder builds its own TLS context, so `[tls].crl_file` does not reach it. When the load refuses it is stated under `forward_tls_ca_file`. A file that is absent, does not load or is past its nextUpdate refuses the start, as every CRL setting does |
| `forward_hop_attested` | bool | `false` | **acknowledged opt-out** for a plaintext / unverified-TLS collector hop (#200, ADR 0092 — the `[logging]` sibling of a connection's `tls_hop_attested`). A hop that is not verified TLS is now decided by the shared posture gradient: **refused** on an enforcing instance, warned on a non-enforcing one, allowed for a loopback collector. The synthetic arm is gone with the declaration that fed it ([ADR 0186](adr/0186-retire-the-synthetic-data-declaration-every-instance-carries-patient-data.md)). Set this (with a reason) to affirm the hop is secure by other means — e.g. a dedicated out-of-band management VLAN |
| `forward_hop_attested_reason` | str | — | why the hop is secure, recorded for the audit trail. **Mandatory when `forward_hop_attested = true`** (ADR 0153 retro-fitted the flag-implies-reason rule: an attestation that suppresses a refusal must record WHY, or it is worthless when audited) — the flag alone now fails at load. Rejected without the flag, and must be non-empty |
| `forward_spool_dir` | str | `log-spool/<engine or shard id>` beside `[store].path` | the on-disk spool behind the forwarder (BACKLOG #1966, ADR 0200). Records the collector has not taken (down, backing off, or still queued at shutdown) are kept here in order and sent when it answers. Best effort, not at least once: after a collector reset the first send on the dead connection can be lost, a restart can resend up to one segment (12.5 MB at the default cap), and over UDP only a send that raises an error on this host is detected, never a datagram to a collector that is down; a datagram too large to send is dropped as undeliverable, not kept for a retry (ADR 0200, BACKLOG #5923). It holds only text the PHI, credential and control-character filters already processed; PL-1 like the app log ([PHI.md](PHI.md) section 2). Each engine shard gets its own subdirectory, because the spool locks its directory. Under `supervise` the supervisor process forwards its own log records too, through the same forwarding start gates as `serve` (it does not run every `serve` gate, and a refusal it prints to stderr is not forwarded), and spools them in a `supervisor` subdirectory beside its engine shards'; with `forward_spool_dir` unset that is `log-spool/supervisor` beside its store path, `--db` or else `[store].path` (BACKLOG #2356, #5817). With a spool, a TCP or TLS collector down at start, or a UDP collector whose name lookup fails for a temporary reason at start, is retried instead of dropped for the process life (BACKLOG #5923) |
| `forward_spool_max_bytes` | int | `100000000` | cap on the spool's size on disk. When full, the newest record is dropped and the drop reported, which keeps the oldest evidence. `0` turns the spool off, and with it the deferred start; once the forwarder is installed with the spool off, the start logs a WARNING that forwarding runs without loss protection, sent to the collector as well, best effort like every forwarded line, and not filtered by `[logging].level` (vault BACKLOG #1199). It does NOT turn off the forwarding start gate: under `[security].enforcement = "enforce"` a PHI instance refuses to start unless forwarding is verified TLS (`forward_protocol = "tls"`, verification on) to a `forward_host` that is not loopback and is not this host's own OS name or one of its own addresses, whatever the spool (BACKLOG #1966, owner ruling R4 (a); ADR 0200 Amendment A, vault BACKLOG #2375). The gate reads configuration and local host state: the OS host name and, for an IP literal, the routing table's source address. It sends no packet and resolves no name. If that local read fails, the gate passes and logs a WARNING. At least a host name that resolves to loopback, and an alias that resolves to this host, still pass it, a residual #1199 owns. `supervise` applies the gate as `serve` does. The collector is also an egress destination: see `allowed_syslog` under [`[egress]`](#egress) for when an unlisted one is refused |
| `require_time_sync` | bool | `false` | **opt-in** startup clock-sync gate (ASVS 16.2.2, ADR 0080): before listeners start, probe `ntp_peer` and warn on skew. Requires `ntp_peer`. Default = no-op |
| `ntp_peer` | str | — | NTP/SNTP host to compare the local clock against (**required** when `require_time_sync`) |
| `time_sync_max_skew_seconds` | float | `2.0` | \|local − peer\| above this is "skewed". Must be a finite number above 0: `nan` and `inf` are refused at load, since either would leave the warning and the fail-closed refusal unable to fire (BACKLOG #5317) |
| `time_sync_fail_closed` | bool | `false` | **refuse to start** (instead of warn) on skew or an unreachable peer. Further opt-in; requires `require_time_sync` |
| `file` | str | _unset_ | **opt-in application-log file the ENGINE owns end to end** (#122, ADR 0162) — it opens it, size-rotates it, and rolls it aside on a write failure. Distinct from `log_dir` above, which is where the **supervisor** parks the captured stdout: **one file, one rotation owner**, so a `file` inside `log_dir` is **refused at load** rather than left to fight NSSM. Unset (the default) = stdout-only, unchanged. A path the engine cannot open **refuses startup** — an engine that starts unable to log is the blindness this closes |
| `file_max_bytes` | int | `50000000` | size-rotate `file` at ~50 MB (`0` = never rotate on size). Engine-side rotation, unrelated to NSSM's. The legacy planned spelling `max_bytes` is **refused at load** naming this key, rather than silently ignored -- from the file by the unknown-key refusal, and from `MEFOR_LOGGING_MAX_BYTES` by a `[logging]` validator, which is the layer the general file refusal does not reach |
| `file_backup_count` | int | `5` | how many `file.1` … `file.N` backups to keep. The legacy planned spelling `backups` is likewise refused on both layers, though only the env one names this key: the file refusal's nearest-name hint does not reach it. The `*.broken-*` files a write failure rolls aside are **deliberately outside** this chain — they are incident evidence, and a rotation that could delete them would delete the record of the failure |
| `on_write_failure` | enum | `stop` | **fail-closed control (#122):** when a log sink cannot be written **and** the fresh sink rolled into its place cannot be written either, or its formatter cannot format even the guard's own notice (no roll is tried then), stop every connection this engine **process** owns, in all three tiers — inbounds stop accepting, messages already accepted stop being routed and transformed, and outbounds pause with their queued rows **retained** (never dead-lettered). Recover by **fixing the log and then** restarting the affected connections, inbound **and** outbound (or the service): a `/config/reload` re-arms the inbounds it re-binds but deliberately never resumes a paused outbound, so on its own it moves the backlog one stage and stops. Restarting an inbound the halt stopped also re-arms a router, transform or response lane of it that is STOPPED, for example one the infra-fault bound stopped while the log was down, except a pooled lane kept STOPPED because it holds claimed rows whose return to the queue never landed. Under the pooled claim mode only, a connection restart leaves STOPPED a lane that still holds claimed rows whose return to the queue never landed; under per_lane the restart respawns such a worker, and it can claim past rows left in flight. Any later notify_work broadcast re-arms such a lane, at least a reload, a replay, a resend, an inject or a dead-letter replay, and it can then claim past the unlanded rows; until one arrives it stays STOPPED. At least a service restart returns them to the queue first, because the engine does that as it starts, so restart the service to recover it. Every path that re-arms processing is **gated on the log working again**: at least a reload or a replay while the log is down may re-arm a STOPPED router, transform or response lane that no STOP of its own holds, but its claim gate still refuses every claim while the log is down. The engine re-checks by writing a real record to each dead sink at the moment you ask, and a restart issued against a still-unwritable log is **refused** (the connection stays halted, its listener stays down, and another `log_write_failed` names the refusal), so restarting repeatedly is not a way around the control. A first write failure alone never stops anything; the roll absorbs the transient. A record the formatter cannot format, where the sink takes the guard's notice in its place, stops nothing (ADR 0162 Amendment C). Scope is the process because the application log is process-global and no per-connection attribution exists (ADR 0162 §4); under engine sharding that is the shard's connections. `continue` is the documented opt-out — it still rolls and still alerts, it just keeps processing with no log. The stop is announced by a `log_write_failed` alert through the notifier, a `connection_stopped` per halted connection naming the cause, and `GET /status`'s `log_sinks` block |

> PHI redaction + control-char scrubbing are **always-on handler filters** (not a toggle) applied to
> **every** sink, including the off-box forwarder ([`logging_setup.py`](../messagefoundry/logging_setup.py),
> `_install_phi_filters`). **What they are is a conservative *redaction*, not de-identification**
> ([`redaction.py`](../messagefoundry/redaction.py)): a stdlib-regex pass over HL7 segment/field-delimited
> spans plus a free-text date/DOB and multi-token-name heuristic, erring toward over-redaction. Its
> named residuals include at least **a single-token or non-name-shaped identifier** — a lone MRN
> or surname with no second token and no delimiter — and the other shapes [PHI.md](PHI.md) section 7
> lists, some of which a real name or date hits with no adversary. The *"never put PHI in an exception
> message"* convention binds only the engine's own authors, Router and Handler authors included, in text they write themselves, and
> never a remote peer, a library or the runtime; it is a rule, not a check (PHI.md section 7, *Who the
> exception-message convention binds*). So "always-on, every sink" is the coverage guarantee; it is **not** a guarantee
> that PHI cannot reach a log. Size log-handling risk accordingly, and keep `level` off `debug`.
> For an encrypted hop set `forward_protocol = "tls"`
> (native RFC 5425, no agent needed); the one plaintext alternative that still starts on a stock
> instance is a **loopback** `udp`/`tcp` forward into a local TLS-forwarding agent. "Plaintext across
> a trusted network" is **not** an option you can simply choose — an off-box plaintext hop is refused
> on an enforcing PHI instance and needs the explicit `forward_hop_attested` + reason below.
> See [PHI.md §7](PHI.md#7-logging--phi-redaction) and
> [ADR 0080](adr/0080-offbox-forwarding-tls-defaults.md).
>
> **The plaintext default is now gated, not silent (#200, ADR 0092).** The forwarded stream gets
> only best-effort PHI redaction and still carries usernames, connection names, message ids, client addresses, and the
> tamper-evident audit chain. `serve` therefore decides the forwarding hop with the **same** authority
> the transports use, *before* the handler is installed: a hop that is not verified TLS is **refused**
> on an enforcing instance, **warned** on a non-enforcing one, and **allowed** for a loopback
> collector. That loopback allowance is this hop check only: since BACKLOG #1966 the separate
> forwarding start gate refuses a loopback collector on an enforcing PHI instance, so "plaintext to
> `127.0.0.1` + a local agent" no longer starts under `enforce`. There is no
> longer a synthetic arm to fall into. To keep a plaintext off-box hop, either move to `forward_protocol = "tls"` or set
> `forward_hop_attested` with a reason — an acknowledged escape, not a silent default.

#### When the forwarder is absent or losing records

A configured forwarder whose collector cannot be reached or verified at start does not stop the
engine. A hop the start gate refuses still does; see `forward_spool_max_bytes` above. The engine tells you
about a missing or failing forwarder two ways (BACKLOG #2612).

- **The `log_forward_failed` alert.** Its `connection` names the kind and the engine process:
  `forwarder:<kind>@<process>`, where `<process>` is `node:<node_id>` on a cluster node or
  `shard:<id>` on an engine shard. A lone engine that owns its store drops the suffix:
  `forwarder:<kind>`. So each process sharing a store has its own alert, and the alert says which
  process lost its forwarder. The suffix is built the way the `intake_paused` suffix is, with the
  same 200-character cap. An `[[alerts.rules]]` rule matches its `connection` glob against the
  whole key, so where a suffix applies write `forwarder:not_installed*`; a rule on the bare
  `forwarder:not_installed` matches a lone engine only. On a cluster node with no pinned
  `[cluster].node_id` the suffix holds this engine's own host name and process id. They go
  wherever the key goes: at least the log line, the alert list, the email subject and the webhook.

  Every alert event carries a reason in fixed words, as `detail`, and a `count`. The count is a
  number of lost records on `dropping` only. The other kinds always send `0`, and that `0` says
  nothing about losses. The alert-list row keeps the reason and not this count. A custom
  `email_body_template` has no placeholder for either. The engine checks at start and then every
  30 seconds. `kind` is a fixed word, at least one of these.
  - `not_installed`: no forwarder is attached, or its sending thread has ended, so the forwarder
    sends nothing. It fires on the first check that finds the forwarder absent, then again about
    every five minutes. The reason is `permanent` or `transient` for a failed start, or
    `stopped`. Whatever the reason word, nothing attaches a forwarder to a running engine: fix
    the cause, then restart the engine.
  - `dropping`: a loss count rose. The reason names which. `count` is `lost` from the status
    field below: the records the engine has counted as lost since the process started. It is a
    floor, because some losses are not counted.
  - `spool_unreadable`: a read of the on-disk spool failed. The spool keeps its records, and
    they are not sent until a read succeeds.
  - `not_sending`: every check for five minutes found `send_failing` true, and a send has
    failed since the last alert. A spool keeps the records on disk while it has room. It is
    not raised when the same check raises `dropping` for an unreachable collector. Without a
    spool that is the usual case, so page on both kinds.

  The kinds share one window of about five minutes. One check can raise more than one kind.
  After a check raises any, no check raises one again until the window ends. The one exception
  is the first check that finds the forwarder absent.
  With an `[alerts]` notifier the alert has a row in the alert list. Nothing closes that row;
  resolve it by hand. A cluster node keeps
  its name across a restart only when `[cluster].node_id` is pinned. An unpinned node gets a new
  id on every start, so a fault that outlasts a restart opens a new alert beside the old one.
- **`log_forwarder` on `GET /status`.** It is `null` when no forwarder is configured. Otherwise
  `state` is `healthy`, `unconfirmed`, `degraded` or `not_installed`. Beside it are `installed`,
  `start_failure`, `delivery_confirmed`, `send_failing`, `spool_read_faulted` and the counts:
  `lost`, `queued`, `queue_dropped`, `unsent`, `undeliverable`, `spool_dropped`, `spool_skipped`
  and `spool_read_errors`. The web console's status page has a row for the forwarder. Its health
  indicator turns to warn when the state is `not_installed` or `degraded`.

`degraded` means `send_failing` is true, the last spool read failed, or `lost` is above zero.
`send_failing` is true after a send that hit a network error, and false after one that went out.
It is also true from a start that could not connect until the first send that works. A record
dropped as undeliverable leaves `send_failing` as it was. Over TCP or TLS, a collector that
closes or resets the connection on one frame, one over its size limit for example, is not
handled: the record can be lost as sent, or, where its own send fails on every retry, held at
the spool head with every later record behind it (ADR 0200 Amendment B, BACKLOG #5923).
`lost` never goes down while the forwarder runs, so a loss keeps the state `degraded` for that
long. If the forwarder then stops, the state reads `not_installed`.

**Over UDP the engine cannot see a record lost past this host.** UDP is the default protocol. A
UDP send to a collector that is down reports no failure, so a collector that is down looks the
same as one that is up. The engine does count a UDP send that raises a network error on its own
host, such as `ENETUNREACH` (BACKLOG #5923): it sets `send_failing`, and the record is counted in
`unsent`, or kept in the spool while it has room. A datagram this host drops after the
send reported success is not counted; on Linux that can include a full local transmit queue or a
neighbour address that never resolves (reasoned, not measured; ADR 0200 Amendment B). A datagram too large to send (`EMSGSIZE`), and a send error that
is not a network error, are dropped as undeliverable: counted in `undeliverable`, not kept for a
retry, and they never set `send_failing`. A copy already in the spool for another reason, such as backoff or the drain deadline, is dropped the same way when replay reaches it. Every other send error, `EACCES` included, counts as a network error; why, and what a broadcast `forward_host` costs, is in ADR 0200 Amendment B. Queue and spool losses are counted as on every
protocol. `delivery_confirmed` is `false`, a
forwarder with no fault seen reads `unconfirmed` and never `healthy`. In the `unconfirmed` and
`degraded` states the console row says that delivery is not confirmed. The health indicator does not warn for that alone. Use `tcp` or
`tls` where a silent loss must page.

Neither the alert nor `log_forwarder` on `GET /status` carries a record, the collector's address
or an error text. The status field holds counts, true-or-false flags and fixed words. The alert
holds its key, its reason words and its `count`. The key carries the process suffix where one
applies, and the alert item above says what the suffix holds. The count in the alert list is a
different number: how many times the engine has raised that alert.

`queued` is how many records sit on the in-memory hand-off queue right now, both lanes, capped at
the smaller lane bound. It does not count records waiting in the on-disk spool, and no field
does. Every other count runs from the start of
the process. While the state is `not_installed`, every count reads zero, whatever was counted
before. Each engine process has
its own forwarder and watches its own: every engine shard, and a cluster standby too.

**Audit tee lines have their own lane of that queue** (vault BACKLOG #2612). Each lane holds up
to 10,000 records, so a flood of general log lines against a collector that is not taking them
fills the general lane and leaves the audit lane room. The forwarder sends audit lines first, up
to four in a row while a general line waits, so an audit line can reach the collector ahead of a
general line logged before it. The line's own time stamp has whole seconds only, so it cannot restore the
order of two lines logged in the same second; an audit line's JSON body carries a `ts` with
fractions of a second, and a general line has nothing like it. `queue_dropped` counts drops from
both lanes, and `lost` counts each once. **The drop warning in the engine log and the `dropping`
alert word themselves the same whichever lane dropped.** The warning carries at least the
combined batch, one capacity figure (the smaller lane bound) and the combined total, as the single
queue's did; the alert carries at least the `queue_full` reason and `lost`. Neither names a lane
or gives a count for one lane alone. The counts themselves can still differ by lane. What these counts and `queued` tell a reader about audit rows is in
[SECURITY.md](SECURITY.md), beside the other audit-row residuals of the log channel. No field gives the audit lane's depth alone. A collector
whose sends fail shows as `send_failing` and the `degraded` state, and a lane that fills shows as
the `queue_full` alert reason and a rise in `queue_dropped`. A collector that is
only slow, or stops taking records without an error, shows in neither until a lane fills; until
then only a rising `queued` shows it, whichever lane is waiting. Both lanes share one sending thread, one connection and one on-disk
spool, so a full spool refuses audit lines as it refuses general ones.
`GET /status` reports the process that answered.

### `[retention]`
Enforced by the engine's retention/purge task ([pipeline/retention.py](../messagefoundry/pipeline/retention.py)).
A purge **NULLs the PHI *body*** past its window while **keeping the message row** (counts,
disposition, and the audit trail stay intact — the Mirth Data-Pruner pattern); it never deletes a
`messages` row and never touches a body still in flight. The *row* survives; its PHI *columns* do not
— `messages.metadata` is nulled in the same statement as the body (ASVS 14.2.7). The raw `[retention]` windows still default to
`0`/`""` = keep/off (at least three keys ship on, and none of them purges anything: the `min_free_disk_mb` free-space floor, the `audit_log_warn_rows` growth warning and the hourly `wal_checkpoint_seconds` WAL truncate), **but `serve` applies a posture gate on top of them, so retention is *not*
opt-in on a PHI instance**: each *unset* window that carries an auto-bound —
`[security].delete_message_bodies_after_days`, `[retention].dead_letter_days`,
`[retention].reference_snapshot_days` and `[retention].processed_archive_days` —
is **defaulted to 30 days** at startup, under **both**
`[security].enforcement` dials, and the defaulted settings are named on stderr. A window set
**explicitly to `0`** is not defaulted: that **refuses to start (exit 2)** under `enforce`, and warns
under `warn`. This paragraph used to state the opposite split — refusal under `enforce`, auto-bound
only on a non-enforcing instance — which the shipped gate
(`evaluate_retention_gate` in
[`retention_classification.py`](../messagefoundry/config/retention_classification.py)) refutes; an
*unset* window has not refused since the auto-bound moved to both dials. All three built-in environment names (`dev`, `staging`, `prod`)
derive PHI. The opt-out is `[security].allow_keeping_phi_indefinitely = true`, which suppresses the
auto-bound as well as the refusal.
[SECURITY-LOOSENING.md](SECURITY-LOOSENING.md#delete_message_bodies_after_days--0--allow_keeping_phi_indefinitely--true--unbounded-phi-retention)
says what each record shows on either dial. **Thirty days is the engine's floor against an
accidentally unbounded window, not your retention policy — set each window to the number your site
actually requires.** See [PHI.md §8](PHI.md#8-retention--purge).

The other classified tiers are never defaulted (owner ruling 2026-07-30), but they are not optional
either (owner ruling of 2026-09-24, BACKLOG #1967). Each needs a window or its own audited
acknowledgement. Under `enforce`, a tier with neither **refuses to start (exit 2)**, and the refusal
names the tier and its switch. Under `warn` it warns and starts. A start under an acknowledgement writes
a WARNING-level `AUDIT:` line naming the tier. `allow_keeping_phi_indefinitely` does not count for
these tiers, and one tier's switch does not cover another.

`messagefoundry check` runs this gate as a required check, `retention`, through the function
`serve` calls. So a refusal fails the check in the words `serve` would print. It reads the settings
file `check` resolves and the environment `check` runs in. `check --env` names the environment as
`serve --env` does. Settings that name no environment, with no `check --env`, are still judged,
and the line prints a placeholder where `serve` would print the name. A pass is about this gate
alone; `serve` has other start gates.

`supervise` does not pre-check this gate. On settings it refuses, each engine shard would refuse to
start, and the supervisor would restart it until its crash-loop breaker trips. Run `check` first.

| Tier | Applies when | Its acknowledgement |
|---|---|---|
| `[retention].state_max_age_days` | always | `[security].allow_keeping_transform_state_indefinitely` |
| `[retention].search_preset_days` | always | `[security].allow_keeping_search_presets_indefinitely` |
| `[retention].app_log_days` | `[logging].log_dir` is set | `[security].allow_keeping_app_logs_indefinitely` |
| `[backup].retention_keep` | `[backup].destination` is set and `retention_keep = 0` | `[security].allow_keeping_backup_archives_indefinitely` |

**For transform state, choose the acknowledgement, not a window.** `purge_state` deletes by the time an
entry was last *written*, and a read never refreshes that time. So any window can delete a correlation
entry a Handler still reads. That stays true until state has an eviction key that a read moves.

| Key | Type | Default | Notes |
|---|---|---|---|
| `messages_days` | | | **→ moved to `[security].delete_message_bodies_after_days`** (ADR 0118) — set it there; no longer accepted in `[retention]`. |
| `dead_letter_days` | int | `0` | past N days, null the bodies of **dead-lettered** rows at **every stage**. A dead `ingress` or `routed` row carries the whole raw body, so the purge reaches it as well as a dead outbound row (BACKLOG #1188). This is their own window, because a dead row stays replayable until purged. A dead re-ingress token (a captured reply owed to a loopback, ADR 0013) is the exception: it is blanked with its reply on the body window, so it is not replayable after that (BACKLOG #1560). Unset or `0`, this global window meets the startup posture gate described above this table; `0` = keep only where that gate allows it. An outbound's own `dead_letter_days` overrides it for that outbound's dead rows only (see *Per-connection overrides* below). An override of `0` meets its own gate, described there. A dead row at any other stage always takes this global window. *Corrected 2026-09-28 (BACKLOG #1186):* this row used to scope the purge to outbound rows, which BACKLOG #1188 made false. |
| `processed_archive_days` | int | `0` | past N days, **delete** the archived copies a File inbound left in its `.processed` directory (`processed_subdir`, written when `after_read = "move"`, the default). Each is a clear-text copy of an inbound payload, so this is the fourth window the startup posture gate described above this table auto-bounds, at the body window (owner ruling A2 of 2026-10-08, BACKLOG #1188). Keyed on **archive** time: the File source sets each copy's mtime as it archives it, so a partner's preserved old mtime cannot age a fresh copy out early; on POSIX the sweep keys on the later of mtime and ctime. The archive move sets ctime, but so does any later change to the copy's metadata (a `chmod`, `chown` or ACL change), and that restarts the copy's window. On Windows a copy whose stamp failed keeps the drop's own mtime and can age out early; the failure is logged as a warning. Regular files one level deep only, never through a link or junction; file content is never read and no file name is logged. Only a File inbound whose listener is bound, and whose `after_read` is `"move"`, is swept, so a stopped or undeployed inbound's archive waits until it runs again. An archive directory that is, or contains, the watch or `.error` directory of any inbound in the configuration (on every engine shard under `serve --shard`) or the target directory of any File outbound, bound or not, or one of the engine's own directories (at least the directories holding the store, key and TLS files the settings name, the config directory, and any `*_dir` setting or the backup `destination`, an archive inside one of those last two counting too), is skipped with a warning on every pass. The sweep deletes nothing in at least these further cases: for every connection, when one connection's directory settings cannot be resolved (a missing `env()` value); and for one connection, when a directory it must not reach exists, or may, but its identity cannot be read under that connection's identity (an unreachable share, a refused `stat`). Each is logged as a warning on every pass. Every regular file in the directory counts as an archive, so give `processed_subdir` a directory of its own. `.error` is never swept. `0` = keep only where the gate allows it |
| `allow_unbounded_phi` | | | **→ moved to `[security].allow_keeping_phi_indefinitely`** (ADR 0118) — set it there; no longer accepted in `[retention]`. |
| `state_max_age_days` | int | `0` | past N days, **delete** transform-state entries (ADR 0005) last written before the cutoff — keeps the in-memory state cache + table bounded. A simple global age purge (by `set_at`); per-namespace policy is a follow-up. `0` = keep |
| `connection_event_retention_hours` | int | `0` | past N **hours**, **delete** `connection_event` rows (the `[diagnostics]` #46 transport/lifecycle log — high-volume under a connect-per-message sender or a probe storm, so its own short window in **hours**, not days). `0` = inherit the `messages_days` body window (the ADR 0021 §7.5 default). |
| `app_log_days` | int | `0` | past N days, **delete** application **log files** (`.log`/`.txt`, one level) from the configured `[logging].log_dir` (#120). The supervisor (NSSM `AppRotateBytes`) rotates the daily logs by **size** but never by **age**, so the log dir grows unbounded; this bounds it (by file mtime, so the currently-written file is never eligible). `0` = keep. **No-op unless `[logging].log_dir` is set.** Metadata only — file content is never read. While `app_log_compress_days` is on, the same window also ages out the `*.log.gz`/`*.txt.gz` archives that setting produces, and any archive it claimed for removal and left behind (`*.gz.<pid>-<ns>.mfclaim`, on the archive's own mtime) — so compressing a log doesn't make it immortal; with compression off the eligible set is exactly what it was |
| `app_log_compress_days` | int | `0` | past N days, **gzip** application **log files** (`.log`/`.txt`, one level — the same selection as `app_log_days`, by mtime, so the currently-written file is never eligible) in `[logging].log_dir` to `<name>.gz` (#119). The log stays readable (`gzip -d`) at a fraction of the disk, so a long-running box keeps far more history for the same footprint. Each file is **free-space prechecked** (`shutil.disk_usage` must show room for the source **plus** its archive plus a `max(10%, 1 MiB)` margin — short, and the file is **skipped and logged**, never attempted) and each written archive is **integrity-validated** — staged to an **exclusively created, randomly named** temp file beside it (`tempfile.mkstemp`: `O_CREAT\|O_EXCL`, so it never truncates an existing file, never follows a symlink, and never collides with a sibling engine shard compressing the same directory), `fsync`ed, re-read **off disk**, decompressed and compared **byte-for-byte** against the original, renamed into place, and then **validated again at `<name>.gz` itself** — and it is that last check, on the bytes actually sitting where the log used to be, that authorizes removing the original. Any failure leaves the original **in place**, does not count it as compressed, and logs it; an existing `<name>.gz` is never clobbered. The archive inherits the source's mtime, so `app_log_days` still ages it out. Files over 64 MiB are skipped (the codec is in-memory), and so is a file whose archive would not be **smaller** than it (an empty or already-compressed log — compressing must never *cost* disk). Names/counts/sizes are logged, **never file content**. `0` = never compress. **No-op unless `[logging].log_dir` is set.** Set it **shorter** than `app_log_days` — a longer window compresses nothing, since the delete sweep runs first |
| `search_preset_days` | int | `0` | past N days, **delete** saved-search presets (ADR 0136) neither used nor edited since the cutoff. The stored `criteria` is the operator's own content/`field_value` needle — **PHI-shaped by construction**, encrypted at rest — so it needs a window like any other PHI tier (ASVS 14.2.7). The whole **row** is deleted, not blanked: a preset's entire payload *is* its criteria. **Keys on last-USED** (BACKLOG #306) — the cutoff is compared against the *later* of `updated_at` (written by a save) and `last_used_at` (written by a recall), so a preset you run daily but never re-save is **kept**. A preset last touched before the `last_used_at` column existed has it NULL and ages out on `updated_at` alone. `0` = keep forever (the default) |
| `audit_days` | int | `0` | **reserved / not enforced — keep-forever by design.** The rationale rests on the **audit-retention requirement** (45 CFR 164.316(b)(2)(i) six-year documentation retention; every framework floor is far below it — CIS Control 8.10 is 90 days, PCI DSS 4.0 §10.5.1 is 12 months, NIST SP 800-53 AU-11 defers to organizational policy), **not** on chain-breakage. *Corrected 2026-07-30:* this row used to argue "deleting rows would break the chain". That is true only of deleting the **oldest** rows, and it is exactly **inverted** for the threat that motivates audit retention — `MessageStore.verify_audit_chain`'s own docstring (`store/store.py:7535-7537`, and its `audit_anchor` sibling at `:7513-7518`) records that deleting the **newest** rows is *not* caught by the walk alone, because the surviving prefix still chains cleanly. An attacker hiding what they just did truncates the newest rows. *Updated 2026-08-04 ([BACKLOG #328](BACKLOG.md)):* **the anchor is now reachable from the CLI**, which is the condition this row set for changing this paragraph. `messagefoundry audit-anchor` prints `COUNT:HEAD`, and `messagefoundry audit-verify --expected-anchor COUNT:HEAD` (or `--expected-anchor-file PATH`) passes it back into `verify_audit_chain(expected_anchor=...)` (`_audit_verify`, `__main__.py:3727`). **A bare `audit-verify` is still clean after a tail-truncation** — that has not changed and is not a bug; the walk cannot see it, which is the entire reason the anchor exists. **Read the anchor's semantics before relying on it: it is an EXACT point-in-time seal, not a monotonic-prefix check.** It compares the row count *and* the head hash, so an anchor taken before any subsequent audit row reports `truncated or rewritten` on a chain that merely **grew**. It therefore seals a chain **at rest between two offline checks** — quiesce the engine, anchor, hold the value off-box, re-verify while the chain is still quiesced (across a maintenance window, a DB move, a backup/restore, a custodian hand-off) — and nothing else: anchoring and immediately re-verifying compares a value to itself, and re-checking a held anchor against a **running** engine alarms every boot. Do not write a compliance job that stores one anchor and re-checks it against a running engine; for a running engine the off-box tee is still the control. Do **not** restore the chain-breakage argument as the *reason* this key is reserved. *Confirmed by measurement 2026-09-03 ([BACKLOG #1421](BACKLOG.md)):* six rows were driven through the real `record_audit` against a throwaway store, deletion shapes applied out-of-band, and the walk re-run each time. At least these hold — an interior delete and an oldest-first delete each fail it, a newest-first delete verifies clean, and rows archived out and re-inserted **with their original `id` and `row_hash`** verify while the same content appended at the tail as new ids does not. **That last result is the archive contract.** Archive-first pruning stays the open path and is a tracked follow-up; an export that keeps row content but drops `id` or `row_hash` cannot be restored into a chain that verifies, so an archive format has to carry both. **No bound is sized here.** **This row is the source of record for the chain-truncation reasoning, and the other records now point here instead of restating it** — `config/settings.py`'s `audit_days` comment, `config/retention_classification.py`'s header, and `docs/PHI.md` §2/§7/§8 were reconciled against this row on 2026-09-03; `docs/PHI.md` §8 carries the retention-window inventory |
| `max_db_mb` | int | `0` | advisory only: warn (WARNING log + an `AlertSink` `storage_threshold` event) when the database exceeds this — measured as the **SQLite file + `-wal`/`-shm`**, `SUM(size)` over `sys.database_files` on **SQL Server**, and `pg_database_size()` on **Postgres**. Never auto-deletes. `0` = off |
| `min_free_disk_mb` | int | `1024` | the **low-disk storage floor** (BACKLOG #290), in **MiB free** on the volume that holds the **SQLite** store file. **On by default**: 1024 MiB is 1 GiB, the same line the DR-backup preflight already treats as low space. Below it, `serve` **refuses to start (exit 2)** and names this key; the check runs under both `[security].enforcement` dials. While the engine runs, each retention pass logs a **WARNING** while free space stays below it, and the engine **pauses intake** below it, resuming at the floor plus a tenth (the same pause as `[inbound].max_staged_depth`, whose row says how each inbound honours it). It never deletes, drops or NAKs anything. If the store's directory does not exist yet, the nearest existing parent is measured. Two cases are walked past: a directory reported missing, by a not-found error that does not mark the path unreachable, and a path that a file stands in the way of, which POSIX reports as `NotADirectoryError` and Windows as not found. Where looking a directory up fails for another reason, such as a permission error or a share that cannot be reached, its parent can be another volume, so free space is then unmeasured. So is a path whose root itself reads as missing, such as an unmapped drive letter. If free space cannot be measured at all, `serve` warns and starts. While the engine runs, an unmeasured disk leaves the pause as it was: a disk pause that holds keeps holding, and one that has not started cannot start. A probe slower than its 10-second timeout counts as unmeasured, so on a volume that answers more slowly than that, a disk pause can neither start nor end until the volume answers faster. CORRECTED 2026-12-05 (vault BACKLOG #8411): that slow-volume case was stated only in the [user guide](USER-GUIDE.md), which now points here. A probe stuck on a hung volume is replaced after 30 seconds, up to 4 stuck probes; at that cap the engine logs one WARNING and starts no more until one returns, so the pause can neither start nor end until a stuck probe returns and a new one succeeds, or the engine restarts. Restart only once the volume answers and free space is at or above this floor: on a volume that is still hung a start can block at this check before the engine serves anything, and below the floor `serve` refuses to start. While a retention pass or a database-status read is blocked in a disk read on the hung volume, the old process may not exit on its own, since its shutdown can wait for that read, so the restart can need the service manager to kill it. While a read is stuck inside the operating system, for example on a hard-mounted network share, even that kill may not complete until the read returns or fails. CORRECTED 2026-12-05 (vault BACKLOG #8411): the restart sentence did not name the case it covers, nor that a kill may not complete. **SQLite only**: on SQL Server and Postgres the disk belongs to the database server, so `serve` logs one INFO line and skips the floor. This measures the **volume**, not the store's own size, so it does not overlap `max_db_mb`. `0` = off |
| `audit_log_warn_rows` | int (rows) | `4000000` | the **audit-log growth warning** (BACKLOG #1421). **On by default, on all three backends.** Each retention pass reads the newest `audit_log` row's sequence number, one index seek on an intact chain, and logs a **WARNING** while it is above this. On an intact chain that number is the row count. It is a size signal, not a tamper control: a writer who renumbers rows can make it read high or low on any backend, and `messagefoundry audit-verify` is what reports that. The line names that number, the threshold and setting names, never a row's contents. It never deletes, drops or seals anything, and the warning writes no audit row of its own. It exists because nothing prunes `audit_log`: `audit_days` above is not enforced, the grant trail writes one row per authenticated request (`[security].audit_all_authorization_decisions`), and `max_db_mb` ships off. **To acknowledge a size**, plan storage for it and raise this threshold; the warning repeats each pass until you do. **The `4000000` default is a seat decision under owner delegation 2026-10-08, not an owner ruling**: no precedent in the tree fixes one. It is about 1.1 GB of SQLite, at the roughly 270 bytes one grant row measured on 2026-10-11 with its indexes. At one authenticated poll every 2 seconds, about 43,200 rows a day, a store reaches it in about three months. Rows rather than bytes, because the sequence number is one portable, cheap read on every backend. A read that fails logs a WARNING with its reason, and the pass goes on. The check runs even on a pass the `max_pass_seconds` cap cuts short. In a cluster only the leader checks; each engine shard runs its own retention pass, so each engine shard warns. `0` = off |
| `purge_interval_seconds` | float | `3600` | how often the purge/maintenance loop runs a pass |
| `max_pass_seconds` | float | `0` | maximum wall-clock seconds **one maintenance pass** may spend (#121, [ADR 0137](adr/0137-time-boxed-retention-maintenance-pass-between-phase-cap.md)). A **between-phase soft cap**: `run_once` checks elapsed monotonic time before each phase and, once this is reached, **skips the remaining phases** (marking the pass `capped`) so a long pass can't run unbounded into the next maintenance window — the skipped tail re-runs next interval, and a skipped WAL-checkpoint/VACUUM does **not** advance its last-run marker. Checked only *between* phases, never inside one, so a running VACUUM is non-interruptible. `0` = off (the default — no cap); ~`14400` (4 h, the Corepoint off-peak ceiling) is the recommended value when enabled |
| `wal_checkpoint_seconds` | float | `3600` | `PRAGMA wal_checkpoint(TRUNCATE)` cadence (PASSIVE, which does not truncate, while a DR snapshot copy runs; BACKLOG #1937) — **SQLite only; a documented no-op on SQL Server and Postgres**, where log management is a DBA operation. **On by default** (vault BACKLOG #2619): SQLite's auto-checkpoint reuses the `-wal` file but never shrinks it, so frames that still hold a purged body stay on disk. The pass tries to truncate after its purges. A read that still holds the WAL makes it wait up to the store's 5-second busy timeout, holding writers, and then give up untruncated. The pass logs a WARNING when its truncate does not finish, naming the `-wal` file and never message content. `0` = off (rely on auto-checkpoint). Evaluated once per pass, so a value below `purge_interval_seconds` is effectively rounded up to it |
| `vacuum_at` | str | `""` | daily local `"HH:MM"` to run `VACUUM` (reclaims space freed by purges) — **SQLite only; a documented no-op on SQL Server and Postgres**, where space reclamation is a DBA operation. `""` = off. A daily off-peak time, **not** a cron expression (no new dependency); VACUUM holds a write lock on the whole DB while it runs |

> **Per-connection overrides ([ADR 0027](adr/0027-per-connection-retention.md)).** `messages_days` and
> `dead_letter_days` are **global defaults** an individual connection may override: an **inbound** sets its
> own `messages_days`, an **outbound** its own `dead_letter_days` (both `None` = inherit this global window,
> `0` = keep forever what that override's purge holds, which the note below states, `>0` = days).
> An inbound may also opt into **embedded-document
> pruning** (`prune_documents_after` + `prune_documents_min_bytes`, [ADR 0042](adr/0042-embedded-document-pruning.md))
> to strip bulky base64 attachments while keeping the readable message. These live on the connection (code-first
> or in `connections.toml`) — see [CONNECTIONS.md](CONNECTIONS.md).
>
> **Under `enforce`, an override of `0` needs the same acknowledgement as a global `0`** (BACKLOG
> #2368). It keeps forever what that override's purge holds, whatever the global window says, and
> not every row about its messages; the refusal and the `AUDIT:` line state which (BACKLOG #5967).
> The overrides live in the graph, so `serve` checks them when it loads the graph, at least at startup
> and on every config reload:
>
> - Without `[security].allow_keeping_phi_indefinitely = true`, under `enforce`, the engine refuses the
>   graph and names each connection. At startup the engine does not start. On a reload the running
>   graph stays.
> - Without it, under `warn`, the gate passes the graph and logs a WARNING-level `AUDIT:` line naming
>   each connection, with the remedy (owner ruling 2026-11-01). The graph loads with no
>   acknowledgement, and what the override holds is kept forever.
> - With it, the gate passes the graph and logs a WARNING-level `AUDIT:` line naming each connection.
>
> The gate writes its `AUDIT:` line each time it passes such a graph. A dry-run reload counts, and
> each engine shard writes its own. The startup gate for the global body windows differs: it writes
> its `AUDIT:` line only under `enforce`.
>
> **That switch is not scoped to one connection.** It also turns off the 30-day default for each
> unset window that carries one (those named in the posture paragraph above), and it acknowledges
> every connection's `0`, including one added by a later reload. Before you set it for one feed, set
> each of those windows to an explicit number of days.
>
> The acknowledgement is read once, at startup. `messagefoundry connection upsert` and `remove` refuse
> an edit an enforcing engine would refuse. `messagefoundry check` reads the same decision as a
> required check, `retention-overrides`, so a graph an enforcing engine would refuse fails the check
> in the same words. `supervise` reads it once before it starts an engine shard, and refuses to start
> the fleet on a graph each engine shard would refuse. Neither writes the `AUDIT:` line; that belongs
> to the engine that loads the graph.

> **Backend coverage.** The retention/purge pass is **backend-agnostic** and every PHI purge runs on
> **all three** backends (SQLite, SQL Server, Postgres). `wal_checkpoint_seconds` and `vacuum_at` are
> SQLite-only: on the server backends those methods are documented no-ops, and log management / space
> reclamation (plus the DB-tier `[backup]` snapshot) are DBA operations there. `min_free_disk_mb` is
> SQLite-only too. The runner skips its free-space probe unless the store is SQLite, and the stock WAL
> truncate gives the runner a pass to run only on a file-backed SQLite store. A `retention_purge`
> `audit_log` entry records cutoffs + counts, **no** message content. CORRECTED 2026-11-26: this
> said each pass that does real work writes one `retention_purge` `audit_log` entry.
> Per-backend table: [PHI.md §8](PHI.md#8-retention--purge).

### `[update_check]`
Engine-side version-update check ([ADR 0026](adr/0026-off-box-egress-update-check.md)). The MVP is a
**no-network "pinned-vs-current" diff**: it compares the running `messagefoundry.__version__` against the
version in the installed distribution metadata (`importlib.metadata`) / the bundled `requirements.lock` —
**zero outbound traffic**. The result is one additive `/status` field and (optionally) one `update_available`
AlertSink event that the console/IDE render as a dismissible banner — **the console/IDE never call PyPI**.
Because the local diff is cheap and PHI-safe it is **on by default** (zero phone-home risk).
| Key | Type | Default | Notes |
|---|---|---|---|
| `enabled` | bool | `true` | emit the `/status` field + the `update_available` alert. `false` = suppress both |
| `check_interval_seconds` | float | `86400` | diff cadence (the diff is trivial; daily is ample). Must be `> 0` |
| `mode` | str | `"local"` | the no-network diff (the only MVP value). `"live"` (the constrained-egress path, ADR 0026 §2) is **defined but rejected at load**, so a config can never silently turn the check into a phone-home out of a PHI system |
| `index_url`, `index_allowed_hosts` | str / list | unset | forward-compat for the future `"live"` mode only — **accepted-but-unused** in the MVP |

### `[delivery]`
| Key | Type | Default | Notes |
|---|---|---|---|
| `retry_max_attempts` | int | `100` | attempts before a delivery dead-letters. **Finite by default** (BACKLOG #1051): 100 attempts under the backoff below is a 28,215 s / 7 h 50 m 15 s window, long enough to ride out a partner outage without letting a lane wedge indefinitely. Safe as a default because attempts are counted **per row** (an outage burns the cap on roughly the lane heads, not the backlog) and an exhausted row **dead-letters into the replayable DLQ**. Raise or lower it freely, but note the two edges: retry-forever has a TOML/env spelling — in **this file, `messagefoundry.toml`**, `retry_max_attempts = "forever"` under `[delivery]` (case-insensitive; also `MEFOR_DELIVERY_RETRY_MAX_ATTEMPTS=forever`) is coerced to `None` at load (BACKLOG #1217) — while `""`/`none`/`null` remain load errors; **a per-outbound override is a different file and a different key** — `connections.toml`, `[outbound.retry]`, `max_attempts = "forever"`, since `connections.toml` has no `[delivery]` table and no flat `retry_max_attempts` key (under FIFO that head then blocks its lane until it succeeds or is purged); and **`0` or a negative value is now REFUSED at load** (`ge=1`, BACKLOG #1051). It used to be accepted and dead-letter on the FIRST failure — the check is `attempts >= max_attempts` against a post-increment count, so `0` gave up immediately while *reading* like "no limit". That is why the floor is on this key rather than a documentation note. **The floor is on this operator-facing setting ONLY:** the code-first `retry=RetryPolicy(max_attempts=0)` stays legal and is the deliberate idiom for a permanent, no-retry failure. A permanent `AR` reject fails fast regardless. |
| `retry_backoff_seconds`, `retry_backoff_multiplier`, `retry_max_backoff_seconds` | num | 5 / 2 / 300 | exponential backoff between attempts (per-outbound `retry=` overrides): the delay is `min(retry_max_backoff_seconds, retry_backoff_seconds * retry_backoff_multiplier ** (attempt - 1))`, and once it reaches the cap it stays there at any attempt count, including under retry-forever. **Bounded, and refused at load otherwise** (vault BACKLOG #2761): the base and the cap must be greater than 0 and the multiplier at least 1, all three finite. A zero or negative base would retry a down partner in a tight loop. The per-outbound `retry=` / `[outbound.retry]` fields carry the same bounds. |
| `ordering` | enum | `fifo` | default queue ordering per outbound: `fifo` (strict in-order, head-of-line on failure) or `unordered` (batch + rotate-past-failures). `unordered` isolates a stuck message and never adds concurrency — a lane sends one message at a time either way. It works in both claim modes. Switching a lane that is already running from `fifo` to `unordered` takes effect at the next engine start, not on reload. Per-outbound `ordering=` overrides. |
| `internal_error` | enum | `continue` | what a worker does on an **internal/code error**: on an outbound's delivery worker, at least an `Exception` other than a `DeliveryError` raised by `send` (our bug, not the partner's); on an inbound's router and transform workers, at least a router or handler raise. `continue` (dead-letter the row + advance) or `stop` (halt the worker and raise a `connection_stopped` alert). Under `stop` the row is dead-lettered only when its attempts, counting the one that just failed, have reached the retry cap; a WARNING says when, and names at most 10 of the affected messages. A batched outbound decides for the whole batch from its first row still open, or its first row present if every row is already resolved, so when an open row decides and has reached the cap the dead-letter takes every row of the batch still open, even rows below the cap. A row already delivered, dead-lettered or cancelled keeps its state. For a delivery worker the cap is `retry_max_attempts` above, unless the outbound has its own retry policy (code-first `retry=RetryPolicy(...)`, or an `[outbound.retry]` table in `connections.toml`, whose cap key is `max_attempts`); then that policy's `max_attempts` is the cap. The router and transform workers always take `retry_max_attempts`. How to recover is in [USER-GUIDE.md, *A lane stopped processing*](USER-GUIDE.md#common-problems). Per-outbound `internal_error=` overrides this for that outbound's delivery worker only. Partner NAKs / transport failures are unaffected. |
| `buildup_max_depth` | int | _unset_ | raise a `queue_buildup` alert when an outbound lane's pending depth reaches this. Unset = depth dimension off (a healthy ceiling is throughput-specific, so there's no safe default). Per-outbound `buildup=BuildupThreshold(...)` overrides. |
| `buildup_max_oldest_seconds` | num | 300 | raise `queue_buildup` when the lane's **oldest** pending message has waited this long (a stuck head retrying its way toward the cap is the classic cause). On by default — a head stuck >5 min is a problem in any environment. A set value must be greater than `0` (BACKLOG #5778): `0` or below is refused at load, as are NaN and a boolean, here and in `buildup_max_depth` (at least `1`), `stall_max_oldest_seconds` and the per-outbound overrides. A code-first per-outbound `buildup=BuildupThreshold(max_oldest_seconds=None)` turns the age dimension off for that outbound. TOML has no null; there, `inf` turns the age dimension off: it loads as unset (`None`), here, in `stall_max_oldest_seconds` and in the per-outbound `[outbound.buildup]` / `[outbound.stall]` tables. The same age also pages a row held **in flight** that long since its claim, on every stage, read every 30 s (BACKLOG #1611). A store fault between a claim and its handoff can leave such a row in flight, and the pending age cannot see it. The worker holding the row retries its re-pend while it holds the lane, so no later row overtakes it. While the store stays down the row stays in flight. At least a stop or pause of the outbound, another node taking the lead, and the pooled `infra_fault_policy = stop` bound end such a hold, and a worker killed by an error that is not an `Exception` ends it too; each leaves the row in flight until a store recovery path re-pends it, at least a restart. This age pages them, except a row on an outbound that stays stopped or paused: the in-flight watch skips such a lane, so its row is not paged until the lane runs again. |
| `stall_max_oldest_seconds` | num | _unset_ | raise a `message_stall` alert (Corepoint "Max Message Stall", [ADR 0014](adr/0014-alerting-rules-engine.md)) when an outbound lane's **oldest undelivered message** has waited this long. **Unset (the default) = the stall alert is OFF** — deny-by-default/opt-in, because it overlaps `buildup_max_oldest_seconds`'s age dimension and would double-page if both fired. Set a threshold to turn it on; a per-outbound `stall=StallThreshold(...)` overrides it. The stall event routes through `[[alerts.rules]]` like any other ([ADR 0014](adr/0014-alerting-rules-engine.md)). When on, it also fires for a row held in flight that long since its claim (BACKLOG #1611). |
| `saturation_sustain_samples` | int | _unset_ | raise a `saturation` alert (BACKLOG #93, [ADR 0014 amendment](adr/0014-alerting-rules-engine.md)) when an outbound lane's pending backlog is **rising sustained** over this many consecutive samples — the queue **derivative** (ingest > drain), distinct from the absolute depth/age ceilings above. A bursty-but-**draining** lane (spike then fall) never fires; only a lane whose depth climbs monotonically across the window, and has risen at least `saturation_min_growth` above its lowest depth, does. **Unset (the default) = OFF** — deny-by-default/opt-in (it overlaps `buildup_max_oldest_seconds`'s age dimension). Floor of 2 (fewer can't tell a burst from sustained growth). Global-only for now; a per-outbound override is a documented follow-up (a `[[alerts.rules]]` `connection` glob with `transports = []` can suppress it for a known-bursty feed in the interim). |
| `saturation_min_growth` | int | 5 | how many messages a lane's backlog must rise above the lowest depth sampled since the engine started watching it before `saturation` fires, so one arrival on an idle lane does not page (BACKLOG #5768; `SaturationDetector` in `messagefoundry/pipeline/saturation.py` says why). A fall that stays at or above that lowest depth does not restart the count; once a lane is that far above it, its later small rises page as they did before the floor. 1 to 1000000. Only read when `saturation_sustain_samples` is set. |
| `priority` | enum | `normal` | **global DR / priority tier default** for every connection (#61, [ADR 0048](adr/0048-third-tier-disaster-recovery-standby.md)). A connection declaring no `priority=` of its own inherits this; resolution order is per-connection override > this global default > the built-in `normal`. The total order is `critical > normal > low`, and the [`[dr]`](#dr--third-tier-disaster-recovery-standby) run-profile starts only connections whose resolved rank is at or above `[dr].priority_threshold`. It governs **when a connection runs**, never what it does. `normal` keeps every connection at the same tier, so a deployment that never enables DR is byte-unchanged. An unknown value fails config load. |
| `outbox_workers` | int | — | **REFUSED** — not a `DeliverySettings` field, and an unrecognized key now fails the start rather than loading silently. Worker topology is set by `[pipeline].claim_mode` today |
| `dead_letter` | enum | — | **REFUSED** — not a `DeliverySettings` field, and an unrecognized key now fails the start rather than loading silently. A finite `retry_max_attempts` is what dead-letters a row today |

### `[pipeline]`
| Key | Type | Default | Notes |
|---|---|---|---|
| `max_correlation_depth` | int (≥1) | 8 | **Re-ingress loop cap** (ADR 0013 Increment 2). When a captured reply is re-ingressed (`reingress_to=`/`Loopback()`), the re-ingressed message carries a `correlation_depth`; a message at this depth still routes, but the next hop (depth+1) **dead-letters** its re-ingress work-row and marks the origin `ERROR`. Coarse by design — it bounds *total work*, not topology, so a chain that legitimately bounces A→B→A a few times needs headroom. 8 is safe for typical request→response→route feeds; raise it for deep correlation chains, lower it to fence a misbehaving loop. (A value of 0 would dead-letter every re-ingress, so the floor is 1.) |
| `per_lane_wake` | bool | `false` | **Per-lane wake events** (B12, [ADR 0061](adr/0061-per-lane-wake-events.md)). **Reliability-core, default-OFF.** When `false`, a committed message wakes every worker of its stage via an engine-wide event (the historical behavior). When `true`, it wakes **only its own (stage, lane) worker**, eliminating the thundering-herd empty-claim storm that dominates at high **connection** counts (~1,500 inbounds). Correctness is unchanged (the FIFO claim + the 0.25 s lost-wakeup poll backstop are untouched; a missed wake self-heals within the poll). **Read once at engine start — a `/config/reload` does NOT toggle it (restart to change).** Env override (for the connection-scale harness A/B): `MEFOR_PIPELINE_PER_LANE_WAKE=true`. The default `pooled` mode routes wakes through its dispatchers, so this knob is inert there for every lane a dispatcher drains — which is all of them except an outbound declaring `ordering = "unordered"`, whose own delivery worker still reads it ([ADR 0066](adr/0066-pooled-stage-claimers.md) D4). |
| `claim_mode` | enum | `pooled` | **Pipeline claim mode** ([ADR 0066](adr/0066-pooled-stage-claimers.md)). **Reliability-core.** `pooled` (the **default since #744**) runs one `StageDispatcher` per stage — a handful of shared claimer tasks batch-claim head-prefixes across lanes, collapsing the per-connection claim storm and holding zero-loss at high fan-out where `per_lane` drops messages. `per_lane` is the **byte-identical opt-out** (`[pipeline].claim_mode = "per_lane"`): the pre-ADR-0066 topology of one router+transform worker per inbound and one delivery worker per outbound, enforced by a test sentinel. **Read once at engine start — a `/config/reload` does NOT toggle it (restart to change).** Env override (harness A/B): `MEFOR_PIPELINE_CLAIM_MODE`. **Two caveats** (see [CONNECTIONS.md](CONNECTIONS.md) "Pipeline claim mode"): exactly-once degrades under load (no inbound de-dup — receivers must be idempotent; not pooled-specific) and active-passive failover-under-load is covered (the gated `test_load_failover_{postgres,sqlserver}` two-node kill-the-leader runs hold no-acknowledged-loss / per-lane FIFO / bounded dup-rate under pooled; only recovery *time* is host-dependent, and the T17 infra-fault spin is bounded by ADR 0070). Invariants (at-least-once / per-lane FIFO / poison-guard) are unchanged in both modes. |
| `pooled_claimers_per_stage` | int (≥1) | 1 | Pooled-only: K claimer tasks per stage (`>1` hash-partitions lanes across claimers so no two claim the same lane). |
| `pooled_sweep_interval` | float (>0) | 0.25 | Pooled-only: the clock-driven discovery-sweep interval (the bounded at-least-once backstop; 0.25 s = `poll_interval` parity). |
| `pooled_claim_lane_chunk` | int (1–500) | 256 | Pooled-only: max lanes batch-claimed per claim round-trip (clamped down to the backend store's chunk — SQLite 200, SS/PG 500). |
| `pooled_max_processing_lanes` | int (≥1) | 256 | Pooled-only: max concurrently-processing lanes per stage (the decrypted-body / crash-exposure bound). |
| `require_rcsi_for_pooled` | | | **Removed, and refused at load** in the file or as `MEFOR_PIPELINE_REQUIRE_RCSI_FOR_POOLED`, at either value (BACKLOG #2090, [ADR 0066 §12](adr/0066-pooled-stage-claimers.md)). A SQL Server store no longer opens with `READ_COMMITTED_SNAPSHOT` off, in any claim mode (BACKLOG #1628). Only `schema_management = "auto"` tries to turn it on first. A pooled start also checks RCSI and always fails closed if it is off, so there is no check left for this key to relax. To run pooled on SQL Server, turn `READ_COMMITTED_SNAPSHOT` on for the database. |
| `infra_fault_policy` | enum | `stop` | **Pooled T17 (infra/machinery-fault) handling** ([ADR 0070](adr/0070-t17-infra-fault-bound.md)). A store/handoff error — or any raise from **outside** the per-item body — is caught by the dispatcher's T17 handler, which always re-pends the faulting head at an exponential-capped backoff (collapsing the ~4×/s sweep spin). This key bounds a **persistent** such fault: `stop` (default) STOPs the head-of-line-blocked lane after `infra_fault_stop_after` consecutive zero-progress faults, reusing the `internal_error = stop` muscle (STOPPED phase + `connection_stopped` alert; reload / new work re-arms) and **never** dead-lettering the good message. `retry_forever` never STOPs — it retries the head at capped backoff forever and emits a throttled `lane_stuck` alert once the horizon is crossed (for a deliberately-unattended flaky-infra site). A T17 re-pend that itself fails holds the lane and retries, on a backoff from 1 s capped at 30 s that `infra_fault_backoff_cap` does not set (BACKLOG #1611). Under `stop` that hold ends at `infra_fault_stop_after` failed re-pends and the lane STOPs with `connection_stopped`, the row left in flight; under `retry_forever` it holds on and raises one `lane_stuck` there. A batching outbound's hold on its coalesced rows differs: under `stop` it ends at that count without a STOP of its own, and under `retry_forever` it raises no `lane_stuck`. At least a stop or pause of the outbound and another node taking the lead, also end a hold under either policy, with the row left in flight. Reliability-core: **read once at engine construction — a `/config/reload` does NOT re-read it (restart to change).** |
| `infra_fault_stop_after` | int (≥1) | 10 | consecutive zero-progress T17 faults before a `stop`-policy lane transitions to STOPPED — and the stuck horizon at which `retry_forever`'s throttled `lane_stuck` alert first fires. Under the exponential backoff (capped by `infra_fault_backoff_cap`) 10 spans ~4 min of wall clock, so it is really a duration gate. It is also the count of consecutive failed re-pends at which a lane held retrying them STOPs under `stop`, or raises its one `lane_stuck` under `retry_forever` (BACKLOG #1611); that hold's own backoff is capped at 30 s, so 10 failures span at least about 2.5 min of backoff, plus each failing write's own time, which a hung store can stretch to its command timeout. The same count also STOPs a lane whose own dispatch kills its stage's claimer that many times in a row, with a `connection_stopped` alert, under **either** policy: each such death stalls every other lane on that claimer through the respawn backoff (BACKLOG #2074). A reload, a recovery broadcast, or an operator stop and start re-arms it with a fresh count. It is also where a **per-lane worker** (at least every worker under `claim_mode = per_lane`, and the delivery worker of a pooled outbound lane that runs its own worker) raises one `lane_stuck`, under **either** policy (BACKLOG #6785). It pages once this many unexpected faults and failed re-pends come with no pass that made progress between them, and the streak has also lasted as long as the pooled backoff above takes to reach the same count (about 4 min at the defaults); a per-lane worker retries every second, so the count alone would page a short store blip. Such a worker never STOPs on the fault and hands its claimed rows back with no attempt spent, so `max_attempts` does not bound them and this page is the signal. A row that keeps faulting while other rows on the same pass resolve (an UNORDERED lane) does not page, in per-lane or pooled mode. The page re-arms after a pass that made progress, or when the worker's fault log run closes. |
| `infra_fault_backoff_cap` | float (>0) | 60.0 | cap (seconds) on the T17 head re-pend backoff — base is the dispatcher's 1 s lane-error backoff, doubling per consecutive zero-progress fault. ~60 s picks a recovered dependency back up within about a minute while still collapsing the spin. |
| `fuse_thread_hops` | bool | `false` | **Thread-hop fusion** ([ADR 0071](adr/0071-cut-executor-round-trips-b5.md) B5). **Reliability-core, default-OFF, SQL-Server-scoped:** when `true` **and** the store backend is SQL Server **and** `claim_mode = "pooled"`, each fused stage (INGRESS/ROUTED) runs its off-loop CPU stage (`route_only`/`transform_one`) together with its store handoff on a **single** dedicated-executor worker hop, collapsing a multi-statement aioodbc handoff into one executor→loop completion (the profiled per-completion async-marshaling wall). Provably no-op elsewhere: Postgres (asyncpg is loop-native) and SQLite (loop-affine handoff lock) keep the async path by construction and log "ignored", and a sync-handoff-pool open failure downgrades to the async path with a loud warning + a degraded gauge — never a lane outage. **Read once at engine construction (restart to change).** Env/harness A/B: `MEFOR_PIPELINE_FUSE_THREAD_HOPS`. |
| `pooled_fusing_workers` | int (≥1) | 8 | worker count for **each** per-stage fusing executor (ADR 0071 B5). Every fused stage gets its own `ThreadPoolExecutor` of this width plus a matching-width dedicated synchronous pyodbc handoff pool (one connection per worker, so a fused hop never blocks acquiring). Small by default — a fused hop holds a worker across DB latency, so this *is* the fused-stage concurrency; it also clamps the fused stages' effective `pooled_max_processing_lanes` to ~2× this value, so the claimer doesn't reserve 256 slots for a handful of workers. Inert unless `fuse_thread_hops` is on. |
| `batch_handoff_statements` | bool | `true` | **Per-hop SQL statement batching** ([ADR 0075](adr/0075-per-hop-sql-statement-batching.md)). **Default-ON** (promoted 2026-07-08; retained as an emergency off-switch) and SQL-Server-scoped: each per-hop staged handoff (`route_handoff` / `transform_handoff`) folds the non-result-returning DML of its body into the fewest `pyodbc.execute()` T-SQL batches — the same ordered `(sql, params)` sequence, one round-trip per batch, still committing **exactly once per hop**. It cuts network round-trips, **not** transactions: no commit boundary moves, the claim stays its own poison-guard transaction, and the ACK-on-receipt fence is untouched. Each result-consuming statement whose value gates later control flow (the guard `DELETE`, the finalize `GROUP BY`, the finalize `sp_getapplock` rc-check) stays its own execute. Postgres and SQLite have no batched path and run byte-identically. **Read once at engine construction (restart to change).** Env: `MEFOR_PIPELINE_BATCH_HANDOFF_STATEMENTS`. |
| `snapshot_on_send` | bool | `true` | **Copy-on-`Send`** ([ADR 0104](adr/0104-copy-on-send-outbound-message-model-recognition-first-handler-message-type-and-hl7-field-picker.md)) — snapshot each `Send`'s payload at construction so a **divergent fan-out** (mutate between `Send`s) delivers per-destination state instead of a last-write collapse. **Default-ON** since the BACKLOG #230 default-flip: the conservative estate AST scan flagged 1 of 152 handlers and human triage found that one mutates an independent clone, so genuine divergence is **0** and the flip changes delivered bytes for no handler; and `Message.copy()` is now genuine copy-on-write, so the common single-`Send` / no-post-mutation path is zero-copy and a deepcopy fires only on an actual divergence. Set `false` to restore the pre-ADR-0104 last-write behaviour. Backend-agnostic. **Read once at engine construction (restart to change).** Env: `MEFOR_PIPELINE_SNAPSHOT_ON_SEND`. |
| `credential_fault_policy` | enum | `stop` | **Partner-account-lockout protection** (#109, [ADR 0095](adr/0095-connection-lifecycle-scheduler-and-credential-fault-stop.md)). What an outbound File/FTP/SFTP sender does on a **permanent credential/auth fault** (bad password, key rejected). `stop` (default) halts the lane **immediately** (not after a streak) and **retains the queued rows un-errored** (they stay pending/claimable, never dead-lettered), so a backlog can't re-authenticate in a loop and trip the partner's account lockout — reusing the STOP muscle (`connection_stopped` alert; reload/restart re-arms the lane once the credential is fixed). `dead_letter` keeps the historical fail-fast (dead-letter just the offending row and advance); for its lane alert on a configuration fault, see ADR 0095 Amendment B.2. The policy also governs a permanent **configuration** fault (BACKLOG #2083): an FTP server that refuses `AUTH TLS`, `PBSZ`/`PROT P` or the greeting, or demands TLS of a plain session. Every queued row would meet that refusal too, so `stop` stops the lane and keeps the queue, and the alert names the configuration. A REST, SOAP, FHIR or DICOMweb outbound raises the same fault when its HTTP Digest handler refuses a challenge (BACKLOG #2323, code `auth-challenge-refused`). That needs Digest set up on the connection, for the endpoint or for the web proxy. The refused challenges are at least these: a Digest challenge naming a hash other than SHA-256, a malformed one, one with no realm or nonce, one whose `qop` does not offer `auth`, and one in a scheme other than Digest or Basic, such as NTLM. An OAuth2 or SMART token hop behind a web proxy set up for Digest can instead be refused when the connection is built, which fails its load whatever this policy says; Amendment B.1 says when. This policy is no lockout protection for a web proxy's account: a proxy's 407 to a `CONNECT` does not raise the fault and retries, so where the proxy is set up for Basic each retry sends the rejected credential to it again (Amendment B.1). A send-time insecure-hop refusal raises the same fault with code `insecure-hop-refused` on those HTTP-family outbounds (BACKLOG #2989) and on MLLP and X12 outbounds (BACKLOG #5719, #5718), and on remote-file, email and database outbounds (BACKLOG #8214 item 22). On an outbound that does not classify it yet, a send-time hop refusal is still an internal error, under that outbound's `internal_error` policy. Other unanswered challenges do not raise the configuration fault; [ADR 0095](adr/0095-connection-lifecycle-scheduler-and-credential-fault-stop.md) Amendment B and B.1 list them. An OAuth2 or SMART token endpoint's coded 2xx reply, as `smart.request_token` scopes it, raises the configuration fault too, with code `token-reply-coded`, on a delivery that mints its bearer first (BACKLOG #5910, ADR 0095 Amendment B.2). A REST or FHIR outbound whose bearer-token request cannot be built or encoded raises the same fault with code `token-request-refused` (BACKLOG #5795, #5797). A **content**-permanent reject (AR/CR, no-such-dir) is unaffected — it still dead-letters. |
| `schedule_tick_seconds` | float (>0) | 30.0 | **Active-window scheduler tick** (#147, [ADR 0095](adr/0095-connection-lifecycle-scheduler-and-credential-fault-stop.md)). The reconcile granularity for a connection's per-connection `schedule` (a window boundary is honoured within one tick). Only affects connections that declare a `schedule`; connections with none are byte-identical always-on. |

### `[sandbox]`
**Opt-in subprocess isolation for Routers/Handlers** ([ADR 0087](adr/0087-sandbox-subprocess-isolation.md),
BACKLOG #197, ASVS 15.2.5).

**It does not stop config Python executing in the engine process — read that before anything else.**
The loader executes every `*.py` in your config directory in-process, as the service account, at every
`serve` and every reload, and no value of `mode` changes that. What `mode` governs is where a Router's
or Handler's **body** runs once the graph is built. Module top level is outside its reach either way.

Routers/Handlers are admin-authored pure Python. The engine's own address space holds the DEK, the audit
chain, and every live socket. `mode="off"` (**the default**) runs them in-process, **byte-identically and
with zero overhead**. `mode="subprocess"` runs each inbound's Router/Handler in a **persistent
per-inbound worker child** (never a per-message fork), enforcing a forbidden-import guard
(socket/store/crypto) and the resource caps below. An isolation denial (forbidden op, cap overrun,
worker crash, an invalid answer or one forged without the request's id) fails that message's call as
an internal error **post-ACK** (no NAK, never dropped), which the `[delivery] internal_error` policy
then handles. A request the engine cannot
encode, or one over the frame cap, keeps the worker, since no byte
of it was written; a worker answer the codec rejects still kills the worker. A stray frame found
waiting **before** a request kills the worker and retries the message once on a fresh one (owner
ruling 2026-11-09); [ADR 0187](adr/0187-bound-the-subprocess-sandbox-worker-count-a-shared-pool-or-router-phase-only-isolation.md)
*Amendment B* lists at least the cases in which that message's call still fails, which the
`[delivery] internal_error` policy then handles. A forged answer
that carries the request's id can instead be taken as the message's result; see the grandchild
paragraph below.
Each worker kill writes one `WARNING` naming the inbound, the phase and a cause token, and no message
content, except a graph refusal, which writes none, and a shutdown, logged at `INFO`. The runner alerts
on a graph refusal from the worker's session still serving, against a graph equal to the one the
engine serves. A refusal overtaken by a reload or its rollback gets neither the alert nor the
runner's line, even when the reload re-applies the same registry: the message runs again, and the
rerun's refusal, if the cause stands, raises the alert (BACKLOG #6830; step 4 under the graph
refusal below says when the message does not run again). The line says the worker was `killed`, or that it `exited` for a cause recorded
only once the worker is seen gone (a crash, an exit during boot or right after it), which may still be
a signal from outside the engine. The reap that ends a worker can write more lines, kill or not. On
POSIX a `WARNING` naming the inbound and the pid says a worker that was already reaped could not have
its process group signalled safely, so a process it started may survive. It is written at least when
the signal failed and when the pid had been reused, and in the second case the group already had no
member left. At least these cases differ: after a kill that writes a line, it follows that line;
after a reap that is not a kill, such as closing a session whose worker had already died, no kill
line comes before it; and when the signal itself failed, for example for want of permission, a line
naming the process group and the system's error text, but not the inbound, comes before it. A
worker not yet reaped whose group is found empty gets nothing more and no line. One whose group
gets no signal for another reason takes the same group signal the already-reaped case uses next.
That signal is sent only while no live process has the worker's pid, so it reaches the group when
the read failed because the worker is gone. It is not proof against reuse: a pid taken by a new
group leader between that check and the signal would have that group signalled, which needs the
worker's group to be empty already. It reaches nothing when the system refuses the read for
another reason, such as permission. When it also sends nothing and the group may still have
members, as for a signal that failed or a pid reused by a process that leads no group, a
`WARNING` naming the inbound and the pid says a kill of the worker itself is tried and a process it
started may survive; when that signal finds the group empty, no such line is written. Each failed signal, to
the group or by that second path, writes an unattributed line naming the process group and the
system's error text, which says a process in it may survive and does not say what the reap does
next. That single-process kill signals a running worker and only reaps one that has exited and not
been reaped. For one already reaped it does nothing, unless the pid was given to another process
the engine started, which it would then signal, or reap if that process had exited.
**Read once at engine start — a `/config/reload` does NOT re-read it (restart to change).**

**`mode` is engine-wide — there is no per-connection sandbox setting.** One policy is rendered for the
whole graph, so whichever mode you pick governs **every** Router and Handler in the process. That
matters most in the other direction: setting `mode="off"` because one Handler needs live enrichment
takes every other Router and Handler out of the sandbox too. To isolate some feeds and not others you
need separate engine processes.

**`mode="isolated"` is `subprocess` plus a lookup broker** ([ADR
0147](adr/0147-hardened-runtime-isolation-for-router-handler-code-ipc-brokered-sandbox-extends-adr-0087.md),
vault BACKLOG #3131). It runs the same per-inbound worker, under the same caps and the same codec.
It differs from `subprocess` in at least these ways:

- **A Handler's `db_lookup`/`fhir_lookup` works.** The worker sends the call to the engine over the
  worker pipe, and the engine answers it with the same lookup runner it uses at `mode="off"`, against
  the same `DatabaseLookup`/`FhirLookup` connections. So a lookup there meets every check it meets
  in-process, at least the `[egress]` host check made when the connection is built, the read-only
  statement test, `max_rows` and the result timeout. Its result, or its error, reaches the Handler as
  it would at `mode="off"`, so a Handler that catches `DbLookupError` or `FhirLookupError` still can.
  A `Decimal` column value arrives as a `Decimal`. A value outside the worker pipe's types, such as a
  `UUID`, fails that lookup with an error that says so.
- **A lookup whose `[egress]` list is empty is refused,** `[egress].allowed_db` for `db_lookup` and
  `[egress].allowed_http` for `fhir_lookup`. **That holds under the audited opt-out
  `[security].block_unlisted_outbound = false` too,** where an empty list would otherwise mean
  unrestricted, so the opt-out cannot open a lookup from the worker to an unlisted host. The first
  refusal per inbound and list logs a `WARNING`; each refused call fails like any lookup error.
  A call made where no lookup runner exists fails with the `mode="off"` error first, so a graph
  that declares no `DatabaseLookup` is never told to edit `[egress]`.
- **It is still a Handler-only call.** A Router or an `accepts=` predicate that calls either lookup
  fails as it does at `mode="off"`, and the engine refuses a brokered call bound to either of them.
  The dry run has no lookup runner, so it fails there as in every mode.
- **`wall_seconds` counts the lookups.** The cap bounds the whole call, including the time the engine
  spends serving its lookups, so raise it for a feed whose lookups are slow. When the cap runs out
  during a lookup, the call fails at once and its worker is recycled. A lookup that has already
  reached its runner runs on to its own timeout in the engine, and its result is discarded. One that
  has not reached it is normally not started. One that was a moment from its runner call when the
  cap ran out can still start; it is then recorded and holds the connection like any other. While a
  lookup runs on this way, a later lookup on the same connection from that inbound waits for it,
  until a quarter of its own call's cap (at most 2 seconds) is left. It is refused if it is still
  waiting then, which leaves that quarter for the Handler to handle the refusal. This rule holds
  per inbound, within one sandbox session: the engine starts an inbound's session afresh at a
  reload or a stop, and a lookup still running from before then is not waited for. Two inbounds can
  each run a lookup on one connection. It does not bound the database either: a `db_lookup` its
  runner gave up on can still be running there.
- **It needs a config directory.** A graph built in code with none cannot start a worker. Under
  `subprocess` such a graph quietly runs in-process; under `isolated` the runner refuses to be built
  instead, because in-process its lookups would not go through the broker.

**What `isolated` does not do yet:** confine the worker at the operating-system level. ADR 0147's
Landlock and seccomp confinement on Linux and its AppContainer token on Windows are not built, so an
`isolated` worker can still open files and sockets as the service account, exactly as a `subprocess`
worker can. *What this boundary does NOT cover*, below, holds for both modes.

**What turning it on costs you.** At least these things change relative to `mode="off"`:

| | At `mode="subprocess"` |
|---|---|
| **Live enrichment** | `db_lookup` / `fhir_lookup` are **refused, fail-closed**. They re-enter the event loop and a process boundary breaks that. **A Handler needing either must run `mode="off"`** — that escape is supported and is not going away, and per the note above it applies to the whole engine, not to that Handler alone. |
| **`wall_seconds`** | Only **enforced** here. At `mode="off"` there is no timeout at all, so this is a cap you gain by turning the sandbox on: a busy-loop Router/Handler can no longer wedge intake, and a legitimately slow one that used to finish now fails its call, which the `[delivery] internal_error` policy handles (`ERROR`/dead-letter under the default `continue`; under `stop` the inbound's routing or transform halts). `startup_seconds` and the POSIX `mem_mb` arm with it. |
| **Throughput** | About **0.19 ms per dispatch** with no reference view; a 20k-entry crosswalk costs about **4.5 ms** marshalling and **6.2 ms** end-to-end, roughly 1.4x a pickle round-trip — inside the pipeline's existing per-interface bound. **One message is not one dispatch:** a message routed to one handler with an `accepts=` predicate costs **three** (router, predicate, transform), and fan-out to K handlers costs **1 + 2K**, each re-marshalling the reference view. |
| **Imports** | The worker starts with the interpreter's remote debugging disabled. It starts by running a script, so it does not search the engine's working directory for imports. **One exception is a source checkout.** When the engine runs from its checkout, the worker has that checkout on its path too. That folder is often the working directory, so a module there would import in the worker. [DANGEROUS-FUNCTIONALITY.md](DANGEROUS-FUNCTIONALITY.md) section 3, in its `_child_bootstrap.py` paragraphs, says where on the path the checkout goes. The worker also starts with `-P`, which keeps the engine package's own folder off its import path. It repeats the engine's own `-I`, or its `-E` and `-s`, so it reads `PYTHONPATH` exactly when the engine does: never under the shipped service launch. Where the engine reads it, only the absolute entries reach the worker. A helper your config imports must be a `_`-prefixed file in the config directory, which the loader finds for its siblings, or an installed package. The same holds for each engine shard under `supervise`. `supervise` checks this rule before it starts a shard. It loads the config once in a child with an engine shard's import path, and refuses to start the fleet if that load fails. **That child's load fails closed on any exception, a `SystemExit` included, even `SystemExit(0)`** (BACKLOG #6808): `supervise` then starts no engine shard, logs one ERROR naming the config and the exception's type, with its message only for an `Exception` whose message can be read, and exits 2. The child runs only after `supervise` has loaded the config once in its own process. A config module's own top-level `sys.exit()` is refused there, as a load error. A `SystemExit` that author code raises during graph validation, such as from an `accepts=` value built from a `functools.partial` subclass whose `func` raises it, can leave that first load instead; `supervise` then ends before the preflight runs and before any engine shard starts, and it can end with exit 0 and no ERROR logged, so a clean exit from `supervise` is not proof the config loaded. Either way the remedy is to change the config code so its load completes without raising, then start `supervise` again. At least `messagefoundry check` does not yet refuse such a config, so a clean `check` does not mean the config loads. |
| **Processes** | Per inbound **that receives traffic**: one child process (a full interpreter that runs its own copy of the config the engine loaded, from the bytes the engine sends it), two parent daemon threads (frame reader + stderr relay), three parent pipe fds, and on Windows a job-object handle. Nothing is spawned for an idle inbound — the child starts lazily on first dispatch. |
| **Environment variables** | The worker starts with a short allowlist, not the engine's environment: what the platform and the interpreter need to start (such as `PATH`, the temp and profile directories, `TZ` and the locale), the interpreter's own variables by name (such as `PYTHONPATH`, `PYTHONUTF8` and `PYTHONHASHSEED`, which an isolated worker then ignores, as the engine does), and the names you list in `pass_environment`. No `MEFOR_*` variable crosses. `messagefoundry/childenv.py` holds the full list. The worker runs your config modules again under that environment, from the bytes the engine read and checked. **Config code that reads any other variable from `os.environ` finds it unset in the worker and set at `mode="off"`**, at the top of a module as much as inside a Router or Handler. If the read has no default, the worker fails to start. If it has a default, the worker can build a different graph. **The engine compares the two graphs when a worker starts, and refuses a worker whose graph differs**: the inbound, router, handler and outbound names, each inbound's router, which handlers have an `accepts=` predicate, and a digest of the bytes of every `*.py` in the config directory, `_` helpers included, as each load read them. Under the default `[delivery] internal_error = "continue"`, each message on that inbound then dead-letters with an error that names what differs and on which side; under `"stop"` the refusal halts the stage that asked for the worker, routing or transform, with a `connection_stopped` alert, and the other stage can halt the same way at its next dispatch on that inbound. Each stop raises the `connection_stopped` alert; the [`[alerts]`](#alerts) table states its cooldown, re-alert and fallback rules. Name the variable in `pass_environment` and restart. **A function that keeps its name and branches on a variable the worker lacks is not caught**: the names match, and so do the bytes. So list every variable your config reads. `current_environment()` names the active environment in both modes, and a value that differs by environment belongs in a connection spec (`env()`), a code set or a reference set. |

**Edit a config file only as part of a reload.** A worker does not load your config directory. It
runs the config module bytes the engine loaded, which the engine sends it whenever it starts: on
the first message an inbound receives, and after a worker is recycled by a wall-time or memory
overrun or a crash (vault BACKLOG #2596). So an edit to a `*.py` on disk changes no module code the
engine or its workers run until a reload, with at least one exception: an engine shard that
`supervise` restarts loads the directory from disk again. That is not all a worker can read: config code can
itself open a file, such as one beside it, and a worker that starts after that file changed can
read the new copy, reload or not. After an edit to a `*.py`, until a reload, `GET /config/provenance`
reports `drift` as true, because the files on disk no longer match the ones the engine loaded.
Before vault BACKLOG #2596, a worker loaded the directory again
whenever it started, so an edit made the next worker read different bytes; before the engine
compared those bytes, such a worker ran an edited Router or Handler body nobody had reloaded (vault
BACKLOG #2724). The engine still compares each starting worker's graph with its own, a digest of
the module bytes included, as a backstop. What you see when a worker is refused because it ran
other module bytes than the engine loaded:

1. The message in hand fails with an error that contains `sandbox worker for inbound '<name>'
   refused` and then `config module content` with the two digests. It fails at the stage that
   asked for the worker, routing or transform, after the message was acknowledged. A message's
   stored error keeps about 200 characters, so it may lose the digests. The engine log has the
   whole refusal once, in a `WARNING` line that begins `inbound '<name>': sandbox worker`.
2. The engine raises a `sandbox_worker_refused` alert for the inbound, under either
   `internal_error` setting. Its `connection` is the inbound's name, and its text names the cause
   and says to reload the config. It carries fixed words only, never the message or the refusal. A
   worker whose load does not finish, such as one whose config raises on a variable the worker is
   not given, is a bootstrap failure rather than this refusal: its messages fail the same way,
   with no alert.
3. Under the default `[delivery].internal_error = "continue"` the message is dead-lettered with
   status `ERROR`, the error is its last error, and the log has a `WARNING` naming the inbound and
   the error type. Under `"stop"` the inbound's routing or transform halts, the head message
   is re-pended, or dead-lettered once its attempts reach the retry cap, and the
   `connection_stopped` alert fires as well.
4. Every later message on that inbound is refused the same way, without starting another worker,
   until a reload. Those refusals raise no further alert and log no further `WARNING` line of
   their own. Any reload that applies, even one that leaves the graph the same, starts a fresh
   worker for the next message, which is compared again. A reload refused before it swaps the
   graph keeps the worker's session and its refusal, so later messages are still refused from it,
   with no new comparison and no new alert. A refusal still in progress when a reload or its
   rollback replaces the worker is neither alerted nor failed: the message is retried at once on a
   fresh worker, or re-pended, and the refusal of the worker it next runs on, if the cause stands,
   raises the alert. A re-pended message does not always run again: at least a row whose inbound
   the reload removed never runs, and on a pooled lane repeated re-pends count as infrastructure
   faults toward `infra_fault_stop_after`, which can stop the lane. The re-pend of an overtaken
   refusal is logged at `INFO` with no traceback (BACKLOG #6830), though it still counts there;
   other re-pends for a closed worker are logged at `ERROR`. Each other inbound's worker is compared when it starts,
   and each one refused raises its own alert. A reload that does not clear the cause raises the
   alert again. Nothing resolves it on its own, so resolve it in the alert list once
   the reload is done.

Reload the config: the engine keeps that refusal until a reload applies. Other files in the config directory, such as
`connections.toml` and the code-set tables, are not part of the digest: the worker uses the
engine's code sets, and `connections.toml` changes the names, which are compared anyway.

**Two more things the setting does not reach.** `messagefoundry check` and `messagefoundry dryrun`
always run Routers/Handlers **in-process** and never consult `mode`. On the default that costs nothing,
because `serve` runs them in-process too; once you set `mode="subprocess"` the preview stops matching
the engine in at least two ways. `wall_seconds` is unenforced in the preview, so test a slow Handler
under `serve`. And config code there sees the full environment, not the worker's allowlist that the
*Environment variables* row above describes. A Handler calling `db_lookup`/`fhir_lookup` is not one
of these. The dry run has no lookup runner, so the call raises there in every mode. Unless the
Handler catches that error, the fixture records `ERROR`. The gate then fails unless its `.expect`
file declares `ERROR`. Under `subprocess` that matches `serve`, which refuses the lookup; at
`mode="off"` and `mode="isolated"` it does not, because `serve` runs the lookup there. And
`[pipeline].fuse_thread_hops` is **hard-disabled** whenever `mode` is not `off`: fusion runs
Router/Handler code in-process on an executor hop, so honouring both would silently unsandbox the code
you asked to isolate. The runner fails closed to the async sandboxed path and logs it. To get fusion you
must leave `mode="off"`.

**The pipe itself is a control, and it is not configurable.** Both directions speak a **non-executing
frame codec**: a closed tag set decoded with `json.loads` + `bytes.decode` and a literal tag match over a
fixed handful of types. Nothing is serialized by naming a type, so nothing a worker writes can construct
an arbitrary object — or run arbitrary code — in the engine. Each dispatch carries a fresh random
request id that a response must echo along with its phase and handler name, *and* a frame that turns up
outside a dispatch drops the worker — so a worker cannot pre-stage the answer to a later call. Fixed
bounds: **64 MiB** per frame and per frame header, **65536** out-of-band segments, and value nesting
depth **256**; each is a fail-closed rejection, not a truncation. The graph's code-set tables are sent
by the engine once per worker start, so a sandboxed `code_set(...)` always resolves to the value the
engine itself is serving — an unreloaded edit to `codesets/` changes nothing until you reload, exactly
as with `mode=off`.

**XML signature verification does not run in a sandbox worker.** With `mode` set to `subprocess` or
`isolated`, a Router, Handler or `accepts=` predicate that calls `verify()` from
`messagefoundry.parsing.xml` gets at least a `SandboxError` once it reaches the `cryptography`
import, which the worker's forbidden-import guard blocks; another error can come first, such as the
`ValueError` for a call with no trust anchor. The import fails closed: left uncaught, the error
fails that message's call as an isolation denial. `SandboxError` is a `RuntimeError`, so a Handler
that catches `RuntimeError` catches it too. `mode="off"`, the default, is unaffected, and is the
only setting that avoids it today. It is engine-wide: it gives up the process boundary for every Router and
Handler, not only the one that verifies. The fix is tracked in vault BACKLOG #6812.

**What this boundary does NOT cover.** It confines the *address space*, not the machine: a sandboxed
Router/Handler can still import `os`/`subprocess`/`ctypes`, open files, and spawn processes as the
service account — the forbidden-import guard is defence-in-depth (a module imported before it is
installed keeps a live reference), never a compensating control. The worker is not handed the
engine's `MEFOR_*` variables (the table above). **That is not a boundary by itself:** the child runs
as the same account as the engine, so it can still read what that account can read; see the
2026-10-01 correction in [ADR 0087](adr/0087-sandbox-subprocess-isolation.md). All of one inbound's Routers/Handlers
share a single worker, so this does **not** confine one Handler from another — the boundary is between
admin code and the engine, exactly as `mode=off` shares an address space. A grandchild the Handler
spawns inherits the request and response pipes and can stage a frame while the worker is alive; killing the worker
now reaps its whole process tree (a Windows kill-on-close job object / a POSIX process group), so a
grandchild that stays in that tree no longer outlives the kill (BACKLOG #342); one that leaves it can. That reap is best-effort process hygiene, and
neither it nor the request-answer binding stops a live grandchild from forging an answer:
it can at least do that, and deny the feed. The grandchild residual in
[ADR 0087](adr/0087-sandbox-subprocess-isolation.md) says what it can do, and AC-10's 2026-11-09
amendment there says when.
*Amended 2026-11-24 (vault BACKLOG #3135 step 8):* a grandchild that runs a new program no longer
inherits the request pipe through fd 0; the worker moves it off fd 0 before it reads the boot
frame. On Windows, a worker started through a virtual environment's `python.exe` launcher holds a
second inheritable handle to the pipe, which a grandchild can still inherit. It still
inherits the response pipe, and other routes to the request pipe remain, which the same residual
in [ADR 0087](adr/0087-sandbox-subprocess-isolation.md) lists.
The child's **stderr is captured by the engine, not inherited** (ADR 0176): a Handler that prints is
relayed into the engine's log attributed to the inbound, the child pid and the worker generation, with
**the content itself only at `DEBUG`**. At `INFO` and above you get a rate-limited `WARNING` naming the
inbound and counting the lines, and no content — that is deliberate, and it is how the never-log-bodies
rule is kept when a Handler prints a message body. To read what a Handler actually wrote, set
`[logging].level = "DEBUG"`, and treat that log as PHI-bearing while you do. Two things that will
surprise you otherwise: raising the level shows every `print` and raw write **plus** the child's own
`WARNING`+ records, but never the child's own `DEBUG`/`INFO` records — the worker's root logger is
pinned at `WARNING` when it starts and no knob plumbs a level into it (an unfiled follow-up, named by
subject rather than by a number that does not exist yet). And because that one relay thread is also
what keeps the child's stderr pipe from filling, a slow log handler — an off-box `[logging].forward_*`
collector that has stalled, say — becomes back-pressure on a `DEBUG`-level child rather than lost
output. ADR 0072 Router/Handler
tracing does not compose with `mode=subprocess` (the sandbox branch precedes the tracer branch), and a
`mode=subprocess` graph cannot use the ADR-0071 fused thread-hop path (it is hard-disabled).

**Check this before you flip the switch.** Turning the sandbox on is behaviour-neutral for a graph
whose Routers are pure — which is what the engine requires of them anyway. It is **not** neutral for a
Router that *mutates* the message it was handed: in-process that mutation is visible to an `accepts=`
predicate (they share one object), and across the pipe it is not, so such a graph can route
differently under `mode=subprocess`. Grep your Routers for writes to the message before enabling this
on a live feed; a Router that only reads is unaffected. Grep your config for `os.environ` and
`os.getenv` too: the table above says what a direct read of the environment does in the worker.

| Key | Type | Default | Notes |
|---|---|---|---|
| `mode` | enum | `off` | `off` (in-process, byte-identical, no subprocess), `subprocess` (persistent per-inbound worker child), or `isolated` (the same worker, with `db_lookup`/`fhir_lookup` brokered through the engine; see *`mode="isolated"`* above). Any other value refuses to load. |
| `wall_seconds` | float (>0) | 5.0 | **Authoritative** wall-clock cap per Router/Handler call on **every** platform — the parent kills a worker that overruns it, so a pathological busy-loop can't wedge intake. The worker sets no `RLIMIT_CPU`, so CPU that admin code spends outside a call, such as a thread left running or a grandchild that leaves the worker's process group, has no bound at all ([ADR 0087](adr/0087-sandbox-subprocess-isolation.md), amendment of 2026-10-07). |
| `mem_mb` | int (≥1) or null | 512 | POSIX-only memory cap (MiB) inside the child; Windows gets no memory cap. `null` disables it. **On Linux 4.7 or later it is headroom above the loaded graph**, where the worker reads the kernel's `major.minor` from its release and `/proc/self/status` gives a `VmData`: the worker measures its own `VmData` once it has loaded the graph, and sets `RLIMIT_DATA` to that plus `mem_mb`. So a graph bigger than `mem_mb` still starts, and address space a thread only reserves does not count. The worker also starts with `MALLOC_ARENA_MAX=2` unless you pass your own value through `pass_environment`, so threads cannot use up the headroom for the worker's whole life. In at least these cases it is an absolute `RLIMIT_AS` cap on the whole worker instead, and the worker logs a line saying so: a POSIX kernel whose `uname` does not name Linux, Linux before 4.7, a kernel release with no readable `major.minor`, and no `VmData`. If `setrlimit` fails, the worker logs it and sets no memory cap of its own; a limit it inherited still applies. A call that runs out of memory fails with an error naming the memory cap, which the `[delivery] internal_error` policy handles (`ERROR`/dead-letter under the default `continue`; under `stop` the inbound's routing or transform halts), and its worker exits so the next message gets a fresh one ([ADR 0087](adr/0087-sandbox-subprocess-isolation.md), amendment of 2026-10-11). |
| `pass_environment` | list of names | `[]` | Extra environment variable **names** the worker is given, beyond its allowlist. Use it for a variable your config code reads. Names only; the value comes from the engine's own environment at worker start. **Refused at load**: at least an entry that is not a variable name, such as `NAME=value`; any of the engine's own names, which are any `MEFOR_*` name and `VAULT_TOKEN` and `PGPASSWORD`; and `PYTHONINSPECT`, which leaves a child waiting at a prompt. `messagefoundry/childenv.py` (`pass_environment_refusal`) holds the rule. Give a variable your config reads a name outside `MEFOR_`. Whatever you list is readable by every Router and Handler, so do not list a secret of your own either. Env: `MEFOR_SANDBOX_PASS_ENVIRONMENT`, comma-separated. |
| `startup_seconds` | float (>0) | 30.0 | Bound on the one-time child bootstrap (config load + guard install) before start fails closed. |

### `[diagnostics]`
The Corepoint-style **event log** (#46) — a metadata-only record of connection lifecycle / pre-ingress
failures and the ACK/NAK the engine returns. **Both master switches are on by default and safe to be:**
they store only non-PHI metadata (connection name, peer IP, a scrubbed reason, the ACK disposition), and
the AA-ACK *body* is stored only when the store is encrypted (else NULL); a NAK body is never persisted.
A per-connection `capture_connection_errors` / `capture_ack` flag overrides the matching master switch for
one connection (see [CONNECTIONS.md](CONNECTIONS.md)). `message_events`, the third row below, is **not** a
master switch but a **verbosity dial** over the per-message disposition log — it defaults to `all` and
keeps a compliance floor even at `off`. The fourth row is a relocated key, rejected here since ADR 0118.

| Key | Type | Default | Notes |
|---|---|---|---|
| `connection_events` | bool | `true` | master switch for the **connection/transport event log**: inbound lifecycle (established/closed) + pre-ingress failures (allowlist/capacity/oversize/peer-reset/framing) + outbound lane transitions (connection_lost/restored). Metadata-only, written off the hot path by a drain task. Per-connection `capture_connection_errors` overrides it. |
| `response_sent` | bool | `true` | master switch for **"Response Sent"** — the ACK/NAK returned to an inbound sender. Always captures the disposition metadata (`ack_code`/`phase`/`outcome`); the AA body is stored only on an encrypted store, and every NAK body is NULL. Per-connection `capture_ack` overrides it. |
| `message_events` | enum | `all` | verbosity of the per-message **`message_events`** disposition log (#63) — how many rows the store writes to that table. `all` (default) records every event; `errors` drops the routine successes (`received`/`delivered`/`replayed`); `off` keeps only the floor. **A compliance floor is retained at every level, even `off`:** at least `viewed` (the HIPAA PHI-access trail) plus the terminal `dead`/`error`/`failed`. [`PHI.md`](PHI.md) section 7, row 6, lists the whole floor. Not a master switch — it never touches the `messages`/queue disposition rows (count-and-log is separate) or the tamper-evident `audit_log` chain. |
| `audit_all_authz` | | | **→ moved to `[security].audit_all_authorization_decisions`** (ADR 0118) — set it there; no longer accepted in `[diagnostics]`. |

> Retention for the event log has its own short window — `[retention].connection_event_retention_hours`
> (in **hours**; `0` = inherit `messages_days`).

### `[egress]`
Fail-closed **outbound destination allowlist** (WP-11c; ASVS 13.2.4/13.2.5/14.2.3) — bounds where the
engine may **send** PHI, so a fat-fingered or hostile destination can't exfiltrate it. Once a
transport's list is set, an outbound of that transport not on it is **refused at config load/reload**
(a `WiringError` → 422 / refused reload), checked against the resolved (`env()`-substituted) destination.

> **Do not record "egress allowlist: opt-in, unrestricted by default."** The `EgressSettings` model
> denies by default (vault BACKLOG #2605). So every entry point that builds a connector, not only
> `serve`, refuses a destination whose transport's list is empty, unless the operator writes
> `[security].block_unlisted_outbound = false`. On top of that, `serve` runs a startup gate
> ([`__main__.py`](../messagefoundry/__main__.py), the `egress_open` expression;
> ASVS 13.2.4/13.2.5). **All three built-in environment names derive PHI**
> ([ADR 0148](adr/0148-phi-default-posture-and-an-explicit-security-enforcement-level.md)), so this is
> what `serve --env dev|staging|prod` actually does under `[security].enforcement = enforce` (the default):
>
> | `[egress]` / `[security]` as configured | What `serve` does |
> |---|---|
> | **no counted list** set (see "Which lists the startup gate counts" below), `block_unlisted_outbound` left unset | **exits 2** with *"no outbound destination is declared … refusing to start"*. The deny default would refuse every outbound, so `serve` refuses to start rather than run lanes that fail every send. |
> | none of the six lists that count under the opt-out set, `block_unlisted_outbound = false` | **exits 2** with *"outbound egress is UNRESTRICTED … refusing to start"*; the explicit opt-out does not buy a fully-open PHI instance. |
> | **at least one counted list** set, `block_unlisted_outbound` left unset | starts deny-by-default (an `info:` line on stderr): every transport whose own list is **empty** refuses **every** destination of that type. This is the case that bites: a partially-configured instance does not allow-any the transports you didn't list. |
> | `block_unlisted_outbound = true` | starts deny-by-default, with or without a list; enumerate every permitted destination. |
> | at least one of those six set, `block_unlisted_outbound = false` | starts **allow-any** for the transports you left empty, with a `warning:` plus a WARNING-level `AUDIT:` line, and reported by `security_loosenings()`. |
>
> **Which lists the startup gate counts depends on the switch.** With `block_unlisted_outbound` left
> unset, the gate counts eight lists: `allowed_mllp`, `allowed_tcp`, `allowed_http`, `allowed_db`,
> `allowed_remote`, `allowed_file_dirs`, `allowed_smtp` and `allowed_direct`. So a mail-only or
> Direct-only instance passes the gate, and the deny default holds every other transport closed.
> With the switch written `false`, only the first six count, because the other transports would
> then stay allow-any. A mail-only instance with that opt-out **exits 2** with *"outbound egress is
> UNRESTRICTED … refusing to start"*, and the message names the override. At least `allowed_recipient_domains`,
> `allowed_proxy`, `allowed_ech_sidecar` and `allowed_syslog` never count. Every list still *gates* its own transport once the instance starts.
>
> Under `enforcement = warn` the two refusals become warnings and start. **No instance is exempt**
> — the synthetic declaration that used to exempt one entirely was retired in [ADR 0186](adr/0186-retire-the-synthetic-data-declaration-every-instance-carries-patient-data.md).
> **Practical rule: enumerate the destinations you intend, per transport.**

**How a host list's entry is read** (BACKLOG #5915). At least `allowed_mllp`, `allowed_tcp`,
`allowed_http`, `allowed_db`, `allowed_remote`, `allowed_smtp`, `allowed_direct`, `allowed_syslog`,
`allowed_proxy` and `[ai].allowed_endpoints` read their entries with one parser in
[`hostlist.py`](../messagefoundry/hostlist.py). An entry is `host` (any port), `host:port`, `[v6]`
(an IPv6 literal, any port) or `[v6]:port`, such as `[2001:db8::10]:6661`. An IP literal compares as
an address, so `[0:0:0:0:0:0:0:1]` names `::1`; a name compares without regard to case. Nothing
looser matches: an IPv4-mapped IPv6 address does not name its IPv4 address, and `127.1` is a name,
not `127.0.0.1`. The lists named here refuse an entry when the settings load, naming the list and
the entry's position (BACKLOG #5915), at least when it is unbracketed and holds more than one colon
(write `::1` as `[::1]`, except in `allowed_db`, as the *How a pinned port is matched* paragraph says), when
its brackets hold anything but an IPv6 literal, when a colon has no port after it, when its port is
not a number from 1 to 65535 written in ASCII digits, when it carries a `%` zone id, when it is a
URL or holds a `/` or `@`, or when its host holds anything but letters, combining marks, numbers
(the Unicode categories L, M and N), `.`, `-` and `_`, such as a `*` pattern. A blank entry in a
TOML list is refused the same way. The comma-separated environment form of the `[egress]` lists
drops blank items instead, as it always has, and counts an entry's position after dropping them.
**So a variable that is an empty string, or holds only commas or spaces, empties its list,
replacing any list the file sets,** and an empty list is read as an unset one. Under
`[security].block_unlisted_outbound = false` an empty destination list, such as `allowed_mllp` or
`allowed_http`, admits any host of its type, so such a variable opens that transport to every
host; under the deny default it refuses every one. At least `allowed_proxy` and
`allowed_ech_sidecar` keep their own empty-list rules, which their rows state. A host being checked
that carries a `%` zone id matches no entry, so while its list is set a zoned IPv6 destination is
refused whatever the entries say. A URL brackets its IPv6 host, and that is read correctly.

**A bracketed host is refused** (BACKLOG #5915 step 8). The four settings that refuse it are a
connection's `host` setting, an inbound connection's `bind_address`, `[inbound].bind_host` and
`[logging].forward_host`. Each names an IPv6 literal bare, as `::1`. One holding a `[` or `]`,
such as `[::1]`, is refused whatever the `[egress]` lists say, and `forward_host` with log
forwarding off too, rather than having its brackets stripped. **No other host setting is
checked.** At least `[logging].ntp_peer`, `[security].listen_address` and
`[alerts].email_smtp_host` still accept brackets, and this refusal says nothing about how they resolve. A full-width bracket, which the
network layer's name encoding turns into `[` or `]`, counts as one in the four settings. A
bracketed connection `host` or `forward_host` matches no allowlist entry, and resolvers disagree
on these settings: with glibc `[::1]` resolves to nothing, while Windows reads it as `::1` and
dials or binds it. `bind_address`, `[inbound].bind_host` and `forward_host` are refused when the
config or the settings load. A connection's `host` is refused when it is built, after any `env()`
value is substituted, at the egress check on an outbound connection and the source check on an
inbound one, so at least by `messagefoundry check`, by a reload's build check and when a lane
starts, and the refusal names the connection. A connection declared `deployed=False` is not
built by the check, so none of those catches it until it is deployed. No refusal quotes the value. **The remedy is to
write the address without brackets**, such as `::1`, and keep the brackets for the
`[egress]` entry that admits it, such as `[::1]:2575`.

**How a pinned port is matched.** Ports compare as numbers on both sides, so a port that reaches the
check as text, such as an uncast `env()` value supplied by a `MEFOR_VALUE_*` variable or by a quoted
string in `<env>.toml`, matches the entry for the port it names: `06661` matches `host:6661`
(BACKLOG #5915). An `http://` or `https://` URL that names no port is matched at the port the
connector dials for it, 80 or 443, so `host:443` admits `https://host/`. At least a `proxy_url` is
not read that way: with no port it matches only an entry that names no port. At least `Sftp()`,
`Ftp()` and `DICOM()` write their default port, 22, 21 or 104, into the settings, and an `Email()`
or `Direct()` connection with no `port` is checked as port 587, so those compare like a pinned
port. `allowed_db` reads its
entries this way, but refuses an IPv6 entry at load, never lists a `server` holding a colon, and
compares the port the connection string sends, not the `port` setting alone
([CONNECTIONS.md](CONNECTIONS.md#the-port-an-allowed_db-entry-binds)).

| Key | Type | Default | Notes |
|---|---|---|---|
| `allowed_mllp` | list | `[]` | allowed MLLP destinations. Via env: comma-separated `MEFOR_EGRESS_ALLOWED_MLLP` |
| `allowed_tcp` | list | `[]` | allowed raw-TCP destinations. **Covers three connectors, not one:** `Tcp(...)`, `X12(...)` and the **DICOM C-STORE SCU** (`DICOM()` outbound) all resolve to this list — they are all raw sockets ([`transports/egress.py`](../messagefoundry/transports/egress.py), `_allowlist_for`). Populate it for every one of them, or under the deny default your X12/PACS destinations are refused at load. An inbound `Tcp(...)`/`X12(...)`/`DICOM()` is a local listener and is not connect-gated. Via env: comma-separated `MEFOR_EGRESS_ALLOWED_TCP` |
| `allowed_file_dirs` | list | `[]` | allowed File output directories; a destination's directory must resolve at/under one of these |
| `allowed_http` | list | `[]` | allowed HTTP destination hosts (ADR 0003). **Covers the whole HTTP family, not just REST/SOAP:** `Rest()`, `Soap()`, `FHIR()`, `DICOMweb()` (STOW-RS), the read-only `fhir_lookup` / `FhirLookup(...)` (ADR 0043), **and** the SMART / OAuth2 **token endpoints** — a token endpoint is a second egress host and is checked against this same list, so list it too. Via env: comma-separated `MEFOR_EGRESS_ALLOWED_HTTP` |
| `allowed_db` | list | `[]` | allowed DATABASE destination servers (ADR 0003). While this list is set, a `server` that holds a colon, an IPv6 literal included, is refused as unlisted whatever the entries say, so name such a server by host name; an entry naming an IPv6 address, such as `[::1]`, is refused at config load, since it could never admit one. How the check reads a connection's server and port, and how a pinned port is compared, is in [CONNECTIONS.md](CONNECTIONS.md#the-port-an-allowed_db-entry-binds). Via env: comma-separated `MEFOR_EGRESS_ALLOWED_DB` |
| `allowed_remote` | list | `[]` | allowed RemoteFile (SFTP/FTP/FTPS) hosts — gates the connector in **both** directions (source poll + destination upload). Via env: comma-separated `MEFOR_EGRESS_ALLOWED_REMOTE` |
| `allowed_smtp` | list | `[]` | allowed **email (SMTP)** destination hosts for the `Email(...)` outbound ([ADR 0029](adr/0029-email-smtp-destination.md)). Distinct from `[alerts].smtp_allowed_hosts`, which gates the **alert notifier's** own SMTP dial. **Whether it counts toward the open-egress startup gate depends on `[security].block_unlisted_outbound`**; see "Which lists the startup gate counts" above the key table. Via env: comma-separated `MEFOR_EGRESS_ALLOWED_SMTP` |
| `allowed_direct` | list | `[]` | allowed **Direct** (S/MIME-over-SMTP HISP relay) destination hosts ([ADR 0085](adr/0085-direct-hisp-smime-connector.md)). Kept deliberately **separate from `allowed_smtp`** so an operator can permit a Direct HISP relay without opening generic email egress — a distinct trust relationship carrying encrypted PHI. **Counts toward the open-egress startup gate on the same terms as `allowed_smtp`**. Via env: comma-separated `MEFOR_EGRESS_ALLOWED_DIRECT` |
| `allowed_recipient_domains` | list | `[]` | allowed **recipient domains** for the `Email(...)` outbound (vault BACKLOG #2616). `allowed_smtp` gates only the relay hop, and a relay forwards to whatever address the connection names, so this list bounds where the mail ends up: **every** address in an `Email()` destination's `recipients` must sit in a listed domain, or the destination is **refused at config load/reload**. Each entry is a bare domain (`hospital.example`), matched exactly and without regard to case; a subdomain needs its own entry. The `Email()` **sender's** domain must be listed too, under the same match, because bounces and replies go to the sender and can carry the message body (vault BACKLOG #2912). An entry that could never match, such as an address, URL, port, wildcard, IP address, or a dot at either end, is refused at load: each entry must pass the same host-name rule as a recipient's domain, described below (vault BACKLOG #2843). Each address the engine parses out of `recipients` must also be a plain `local@domain` that reads back unchanged, within the SMTP length limits, with a local part of letters, digits, dots and the RFC 5322 mailbox symbols other than `%`, `!`, `|`, `/`, `=` and `?`, not starting with `-`. A display name or comment in the setting is dropped, and the `To:` header carries only the checked addresses. Its domain must be ASCII: write an internationalized domain in its `xn--` form, in the recipient and in the list. The domain must also be a host name. Each label holds 1 to 63 letters, digits and hyphens, and does not start or end with a hyphen. No label may be empty, so a dot at either end is refused. The last label must start with a letter, so a bare IP address is refused. The rule allows 253 characters. This list holds an entry to 252, the most the length limit above leaves for an address's domain (BACKLOG #3075). The same address rule binds at least the `Email()` sender, the `Direct()` sender and recipients, the `[alerts]` sender, recipients and rule overrides, and per-user notification addresses. **Deny-by-default even under the `block_unlisted_outbound = false` opt-out, unlike the destination lists above:** an empty list refuses every `Email()` destination on every instance, whatever `[security].block_unlisted_outbound` says. It does not gate `Direct()`, which encrypts to one partner certificate, and it does **not** count toward the open-egress startup gate. Via env: comma-separated `MEFOR_EGRESS_ALLOWED_RECIPIENT_DOMAINS` |
| `allowed_syslog` | list | `[]` | allowed **syslog collectors** for the off-box log forwarder (`[logging].forward_host` with `forward_port`; BACKLOG #2356). The forwarder is not a connection, so no config load checks it: `serve` and `supervise` check it **at start**, before the forwarder opens a socket, and **exit 2** on a refusal, under `enforcement = warn` as well. Empty or unset means what it means for `allowed_tcp`: with deny-by-default on (the default, or `block_unlisted_outbound = true`) a configured collector is **refused**, and under `block_unlisted_outbound = false` it is unrestricted. A list that is set refuses a collector that is not on it, whichever way that switch is written. With no collector configured the list is not read. `forward_host` and `forward_port` are matched against it as *How a host list's entry is read* and *How a pinned port is matched* say; no name is resolved. **Never counts toward the open-egress startup gate**: it names no message destination. Via env: comma-separated `MEFOR_EGRESS_ALLOWED_SYSLOG` |
| `proxy_url` | str | _unset_ | site-wide **default forward/egress web proxy** for the HTTP family — REST/SOAP/FHIR/`fhir_lookup`/DICOMweb plus the OAuth2/SMART token endpoints ([ADR 0126](adr/0126-outbound-forward-egress-web-proxy-for-the-stdlib-http-family.md)). A connection that sets no per-connection `proxy` inherits this; a per-connection value overrides it. Unset (default) = no site-wide proxy from this file; only per-connection proxies apply. An off-box hop then still follows `HTTP_PROXY` / `HTTPS_PROXY` and the operating system's own proxy settings, which `urllib` reads on its own, and `serve` names that proxy in a startup warning ([below](#serve-names-an-environment-proxy-at-start)). `"default"` selects the OS default web proxy (`getproxies()`); an `http(s)://` address names an explicit one. Write it as `http(s)://host[:port]`, with at most a bare trailing `/`. A path, a query or a fragment is refused at config load. A user or a password in it is refused at config load too, naming this setting (vault BACKLOG #3007). The host must be an ASCII DNS name, a dotted-quad IPv4 address or a bracketed IPv6 address. The port must be a number from 1 to 65535 with no leading zero. The gate and the connector read the value with one parser, and the connector dials the address rebuilt from it. So `allowed_proxy` judges the host the engine dials, and the port when the URL names one (vault BACKLOG #2965). **A loopback host is never sent through a proxy**, whichever of these named it (see the cleartext note below this table). Put proxy credentials on each connection, with secrets via `env()`. Via env: `MEFOR_EGRESS_PROXY_URL` |
| `proxy_no_proxy` | list | `[]` | the site-wide `NO_PROXY`-style **bypass list** inherited by a connection that sets no per-connection `proxy_no_proxy`. Each entry is a host, `.suffix`, `*.suffix` or `*`. Via env: comma-separated `MEFOR_EGRESS_PROXY_NO_PROXY` |
| `allowed_proxy` | list | `[]` | allowed **forward-proxy** hosts. Gates the proxy an http-family connection dials **through** — per-connection `proxy_url` or the `[egress].proxy_url` default above — on both the outbound and the `fhir_lookup` read arm. **Deny-by-default even under the `block_unlisted_outbound = false` opt-out, unlike the destination lists above:** a configured proxy with an empty `allowed_proxy` is **refused at config load**. Empty refuses nothing until you set a proxy, so the cost is one line for operators who use one; permissive-when-empty would leave the proxy ungated under that opt-out, and the proxy receives a `Proxy-Authorization` credential under `proxy_auth_type = basic`. Same shape as `[ai].allowed_endpoints` ([ADR 0135](adr/0135-engine-brokered-ai-assistance-customer-managed-llm-egress-with-per-use-audit.md)). `proxy_url = "default"` is exempt (it names no address at config time and cannot carry engine-minted proxy credentials). **Not a destination list:** it is deliberately separate from `allowed_http`, because [ADR 0126](adr/0126-outbound-forward-egress-web-proxy-for-the-stdlib-http-family.md) puts the proxy out of that gate's scope — one corporate proxy fronts many destinations and would otherwise have to be co-listed with every one — and it does **not** count toward the open-egress startup gate. Via env: comma-separated `MEFOR_EGRESS_ALLOWED_PROXY` |
| `allowed_ech_sidecar` | list | `[]` | allowed **ECH sidecar** addresses (BACKLOG #5528, [ADR 0139](adr/0139-ech-egress-sidecar-sni-hiding-for-asvs-12-1-5-demand-gated.md)); each entry is `host:port`, such as `127.0.0.1:8123` or `[::1]:8123`. **The port is required:** an entry with no port is **refused at config load**, not read as any port, as `allowed_http` and the other lists *How a host list's entry is read* names read it. So is an entry whose host is not loopback, which could never match. Gates the loopback sidecar a `REST` outbound that sets `ech_egress` sends every request to, body and credential headers included, and on a SMART or OAuth2 connection the token-endpoint request too. The sidecar must already be a loopback address; this list bounds which port on this host may receive that traffic. The sidecar URL is matched as the connector dials it: its host and its port, or 80 for `http` and 443 for `https` where the URL names none. The sidecar URL is refused for at least a user or a password, a query or fragment (`?` or `#`), port 0 and a port that cannot be read; the resolver `ech_sidecar_url_from_settings` in `transports/rest.py` holds the full set. **Deny-by-default even under the `block_unlisted_outbound = false` opt-out, as `allowed_proxy` is:** an `ech_egress` connection is **refused at config load** while this list is empty. An instance with no `ech_egress` connection is never refused for an empty list, though an entry that is not a loopback `host:port` is refused at load either way. **Not a destination list:** the upstream `url` is still checked against `allowed_http`, and this list does **not** count toward the open-egress startup gate. Via env: comma-separated `MEFOR_EGRESS_ALLOWED_ECH_SIDECAR` |
| `deny_by_default` | | | **→ moved to `[security].block_unlisted_outbound`** (ADR 0118) — set it there; no longer accepted in `[egress]`. |

> **No counted destination list is a startup REFUSAL, not a warning** (see the table above).
> With no **counted** allowlist set (see "Which lists the startup gate counts" above), and
> `block_unlisted_outbound` not written `true`, `serve` **exits 2** on **every** instance — all three built-in env names, not
> just `prod`/`staging` — under `[security].enforcement = enforce`, the default; it downgrades to a
> stderr warning only under `enforcement = warn`, which is now the only dial that moves it. Lock it down with
> the per-transport lists above and/or **`[security].block_unlisted_outbound = true`** — note that key
> lives in `[security]`; `[egress].deny_by_default` is a relocated key and is **rejected at config
> load** (row below).

> The webhook/SMTP **alert** sinks carry no message bodies, though some free-text detail still goes
> off the box ([PHI.md](PHI.md) row 10), and they keep their own host allowlists
> in `[alerts]` (`webhook_allowed_hosts` / `smtp_allowed_hosts`).

> **Cleartext (`http://`) egress is refused, whatever the data label (ASVS 12.2.1,
> [ADR 0153](adr/0153-collapse-the-posture-gradient-no-data-label-may-allow-a-cleartext-hop.md)).**
> Separately from this allowlist, a plaintext `http://` outbound to a **non-loopback** host is decided by
> [`config/tls_policy.py`](../messagefoundry/config/tls_policy.py)'s `insecure_hop_disposition`, enforced
> at construction by `refuse_cleartext_egress`
> ([`transports/rest.py`](../messagefoundry/transports/rest.py)). The authority's precedence, in the
> order it is evaluated: a loopback / on-box hop is **allowed**; a `tls_hop_attested` hop is
> **allowed** (the operator asserts it is secure by other means — see the note below); a per-connection
> `cleartext_accepted` hop (+ a mandatory `cleartext_reason`) is **crossed with a loud, audited WARN**
> (the operator accepts that it is not secure); a non-enforcing instance
> (`[security].enforcement = warn`) **warns**; everything else is **refused** (fail-closed).
>
> **An on-box hop is dialled direct, never through a web proxy** (vault BACKLOG #2579). The loopback
> allowance rests on the hop staying on the box, and a proxy in the path would carry it off the box.
> So a request to a loopback host (at least `127.0.0.0/8`, `::1` and the name `localhost`; decided without DNS)
> goes straight to that host. That holds for a proxy from `HTTP_PROXY` / `HTTPS_PROXY`, the
> operating system's own proxy settings, `[egress].proxy_url` and a per-connection `proxy` alike, and
> no `NO_PROXY` entry is needed. A proxy setting that a loopback destination makes inert is logged at
> INFO when the connection is built, and the static-credential report lists no proxy credential for
> a connection whose every target is loopback. An off-box hop still uses the proxy. Which spellings
> of a host count as loopback is stated on
> [`is_loopback_hop_host`](../messagefoundry/config/tls_policy.py). The proxy rule reads it through
> `bounded_read.is_never_proxied_host`, which reads an empty host as off-box.
>
> **This is a rule of the engine's own `urllib` openers**: at least the HTTP family and its token
> endpoints, the alert webhook, the OIDC legs and the AI broker. A client built on another HTTP
> library is outside it. Of those, the Vault clients refuse a loopback `http://` Vault behind a proxy
> rather than bypass it (see `[secrets]`). The `tee` tool uses none of the engine's openers. It
> carries its own copy of the host rule, so it too dials a loopback engine address direct (ADR 0126,
> Amendment D).
>
> **`tls_hop_attested` is a per-connection declaration, set with `tls_hop_attested_reason`** (owner
> ruling 2026-09-24). It is a keyword on `inbound()` / `outbound()` / `FhirLookup()` /
> `DatabaseLookup()` / `DatabaseRef()`, or a top-level key on a `connections.toml` table. It is **not**
> a transport setting. Written into `[settings]` or a factory's settings dict, it is refused at load.
> Use it only when the
> hop really is secured by something the engine cannot see, such as a TLS-terminating proxy. A hop
> that is simply not secure is `cleartext_accepted` + `cleartext_reason`, which WARNs at every
> construction. Both are reported by `messagefoundry check` and `GET /security/posture`; see
> [CONNECTIONS.md](CONNECTIONS.md#attesting-a-hop-secure-tls_hop_attested). The `[logging]`
> forwarder's `forward_hop_attested` (above) is its instance-level sibling. The revocation gate's
> per-connection `tls_revocation_attested` is a different claim. It is also settable, with a mandatory
> `tls_revocation_attested_reason`, as an `inbound()`/`outbound()`/`FhirLookup()` keyword or a
> top-level `connections.toml` key. On a `FhirLookup`, one declaration lifts two refusals: the
> https read and the lookup's SMART token endpoint
> ([ADR 0173](adr/0173-tls-peer-revocation-checking-and-ocsp-stapling-across-terminating-and-originating-surfaces.md)).
> It governs revocation on a *verifying* hop only and never reaches a cleartext or verify-off hop.
>
> **`data_class` is no longer read here** — a `synthetic` label used to allow every cleartext hop
> silently, which made a typo in one file indistinguishable from a deliberate declaration, with every
> transport hop in the product as its blast radius. `MEFOR_ALLOW_INSECURE_TLS` no longer influences this
> decision either, though it still reaches the opt-in check an Email outbound connection with
> `use_tls = false` runs before it; the
> [escape hatch](DEPLOYMENT.md#the-mefor_allow_insecure_tls-escape-hatch) says what the escape means.

#### A forward proxy must not re-frame what it carries

**This is a deployment requirement on the forward proxy you name with `proxy_url`** (BACKLOG
#1125). What it means depends on the destination's scheme.

- **An `https://` destination.** The proxy opens a `CONNECT` tunnel and sees only TLS bytes, so
  request and reply framing stay between the engine and the partner. The proxy has nothing to frame.
  A TLS-inspecting proxy is different: it ends the engine's TLS and starts its own, so it reads and
  re-sends every request and reply, like the `http://` case below. The engine accepts that only if
  the hop trusts the inspection CA.
- **An `http://` destination.** The proxy reads and re-sends each request and each reply. The engine
  never proxies a loopback host, and the cleartext note above says when it allows any other
  `http://` hop. Where such a hop goes through a proxy, the proxy must at least:
  1. forward the engine's request with its `Content-Length` unchanged, and never re-send its body
     chunked;
  2. refuse a partner reply that carries both `Content-Length` and `Transfer-Encoding`, two
     different `Content-Length` values, a folded header line, or a bare CR or bare LF in its head,
     rather than clean it up and pass it on;
  3. drop its connection to the partner after any reply it could not read to its framed end.
     The engine's own `Connection: close` binds only the engine's hop to the proxy. It says nothing
     about how the proxy reuses its connections to the partner, so a misframed reply could otherwise
     be read as the answer to the next engine request through that proxy;
  4. pass each partner reply on without adding a content coding, and each engine request on
     without removing or changing `Accept-Encoding`. The engine decodes no content coding, so at
     least some coded 2xx delivery replies are refused or have their body dropped (BACKLOG #5910);
     the REST section of [CONNECTIONS.md](CONNECTIONS.md#rest--rest) says which, under *A 2xx reply body in a content
     coding*. The engine does not replace an `Accept-Encoding` header you set on a connection, so
     leave it unset; the same section says why, under *An `Accept-Encoding` header you set*.

The engine checks its own hop. Its reply reader refuses an ambiguous reply
(`transports/bounded_read.py`), but it cannot see what the proxy received from the partner. The
same rules for a proxy in front of the engine's API are in
[DEPLOYMENT.md](DEPLOYMENT.md#a-proxy-in-front-of-the-api-must-refuse-the-request-shapes-the-engine-refuses).

#### `serve` names an environment proxy at start

**A web proxy from the environment or the system settings reaches at least these hops with no
engine setting** (BACKLOG #1125). The sources include at least `http_proxy`, `https_proxy` and
`all_proxy`, in either case, and the Windows or macOS system proxy settings.

- **The urllib hops.** Each HTTP-family connection, and its OAuth2 or SMART token request, uses the
  proxy for the target's scheme wherever no explicit `proxy_url` applies to the host. That is no
  proxy set at all, `proxy_url = "default"`, or a host that `proxy_no_proxy` bypasses. Other urllib
  hops with no proxy setting of their own use the same proxies. They include at least the alert
  webhook, the OIDC sign-in and JWKS reads, and the AI broker. No urllib hop reads `all_proxy`.
- **The Vault and OpenBao clients** (see `[secrets]`). They use the proxy for the Vault address's
  scheme, or the `all` proxy when that scheme has none. They refuse an `http://` Vault behind any
  proxy.

So `serve` and `supervise` each log one WARNING at start when any `http`, `https` or `all` proxy
is set. Under `supervise`, every engine shard logs its own. The WARNING lists each of those proxies,
by scheme, host and port, never a user or password from its URL. A value it cannot read, including
one with leading or trailing whitespace, is named "an unreadable value". It then names the hops
that may read an environment proxy, and says they include at least those. It names the Vault and
OpenBao clients only when the `[vault]` extra is installed. It does not say which hop uses which
proxy, or what reaches the proxy. This section says that, and the WARNING points here.

It logs nothing with no proxy set, or with a `NO_PROXY` of exactly `*`, unless building the
WARNING fails. A failure logs a different WARNING instead, whether or not a proxy is set. urllib's
own system proxy readers swallow many of their errors and report no proxy, so a broken read can
also log nothing. It says a proxy may be set and names only the error's
class, then gives the same hop sentence, pointer and remedy. One odd entry is meant not to cause
that failure. The WARNING names a value it cannot label as "an unreadable value", treats an empty
string or `None` as no entry, and skips an entry whose key is not text.

The WARNING does not check whether a hop reads a proxy, so it still logs for a proxy no hop reads,
such as a lone `all` proxy without the `[vault]` extra. Nor does it read any other `NO_PROXY` entry,
so it still logs when a bypass list covers every host the engine reaches. Other commands that reach
these hops, such as `check-privileges` and `verify`, do not log this warning.

**Some hosts go direct.** Both families send a host on `NO_PROXY` direct. With no `*_proxy`
environment variable holding a value, they also send a host on the Windows or macOS system bypass
list direct. A value in any `*_proxy` variable, even `NO_PROXY`, makes both families ignore the
system proxy settings, bypass list included. The urllib hops also dial a loopback host direct. The
Vault clients have no loopback rule, so an `https://` Vault on a loopback address is proxied
unless a bypass list names it. A proxied Vault is then off the box, and under `enforce` the
client build refuses it without `vault_revocation_attested`; `[secrets]`
says why.

**A credential in a proxy URL is refused at least where it would reach a proxy in cleartext.** The
urllib hops refuse it on each request, the verified TLS leg to an `https://` proxy included (vault
BACKLOG #4909). Every leg the rule refuses, and what it does not check, are stated once, on
[`ProxyCredentialsRefusedError`](../messagefoundry/transports/bounded_read.py). A connection's own
`proxy_url` fails its build with a credential in it ([CONNECTIONS.md](CONNECTIONS.md)), and an
`[egress].proxy_url` with one is refused at config load. The Vault clients
refuse a credentialed proxy not written `https://`, when they are built and again on each send.
They are not urllib hops, so vault BACKLOG #4909 does not reach them: a Vault client would still
send a proxy credential to an `https://` proxy over TLS. That is measured for one in
`HTTPS_PROXY`, and read from the code for at least one in `ALL_PROXY` or the system proxy settings.

**The leg to the proxy is not always TLS, even for a proxy written `https://`.** The other
documents link here rather than restate it.

- The urllib hops reach at least the `https` proxy over plain TCP. For an `https` target they send
  `CONNECT` before any TLS.
- With an `https` proxy set, an `http` target whose `http` proxy is written `https://` is re-sent
  through the `https` proxy the same way, unless urllib's bypass list names the `http` proxy's own
  host.
- An `http` target opens TLS to a proxy written `https://` when no `https` proxy is set, and in
  that bypass case.
- The Vault clients do open TLS to an `https://` proxy. `[secrets]` says how they verify it.

`tests/test_proxy_url_credentials_refused.py` measures the urllib legs on the wire.

To stop the proxy, clear `http_proxy`, `https_proxy` and `all_proxy`, in either case, and the
system proxy, for the account the engine runs as. An address in `[egress].proxy_url` or a
connection's `proxy_url` changes only the HTTP-family connections and their token requests. The
other hops keep the environment proxy, and the WARNING still logs, because it reads only the
environment. The operator API client and the tray ignore the environment proxy.

##### The Vault and OpenBao clients also name a proxy where they use it

The start WARNING reads the environment once, and only under `serve` and `supervise` (vault
BACKLOG #4028). So the client's adapter names the proxy `requests` picked for a send, in one
WARNING. It does so when it picks the connection, once its own refusals at that point pass. A
refusal later in the same send can still follow, before or at connect time. So the WARNING says
the proxy was picked, not that the request reached Vault. It names the proxy as the start
WARNING does. The parser that dials the proxy may read a different scheme, host or port from it.
Then the WARNING names it "an unreadable value". The engine gives these clients no proxy
setting, so any proxy they pick came from the environment or the system settings. *Some hosts
go direct*, above, says which Vault hosts go direct, and when a loopback one is proxied.

It logs once per hop and distinct proxy value in a process. A value the hop has not named before is
named on the first send that picks it, which is how a proxy set after start is disclosed. A hop that
goes back to a proxy it already named does not name it again, so the last line for a hop need not
name the proxy in use now. It is a WARNING, so a log level above WARNING hides it, as it hides the
start WARNING. A send that goes direct logs nothing. It goes direct at least when no proxy is
set for its scheme, or a bypass list names the Vault host.

It is logged by every command whose Vault client sends, at least `serve`, `supervise`,
`check-privileges`, `verify`, and the commands that open a store keyed from Vault. The urllib hops
listed above still rely on the start WARNING.

### `[shadow]`
Parallel-run / **shadow-instance** egress suppression (#15). A *shadow* MessageFoundry processes real
(teed) traffic to validate it against a legacy engine, but must **not** deliver to live partners (the
legacy engine is still the real sender). An outbound in **simulate** mode runs the full pipeline +
count-and-log and finalizes the message **`PROCESSED`**, but **suppresses the real egress** (no
bytes/SQL leave the box) and retains the would-send payload for parity comparison.

| Key | Type | Default | Notes |
|---|---|---|---|
| `simulate_all_egress` | bool | `false` | **deployment-wide master switch**: when `true`, **every** outbound runs egress-suppressed regardless of its own `simulate=` — so a shadow stand-up can't accidentally leave one outbound live. Default `false` = each outbound's own `simulate=` flag applies. |

> Per-outbound control is the precise mechanism — set `simulate = true` on an individual outbound
> (`outbound(..., simulate=True)` or `simulate = true` in `connections.toml`); this section is the blunt
> instance-wide override. A simulated lane is surfaced as `simulated` on `GET /connections` and shown as
> `[SIMULATED]` in the console. Simulate suppresses **egress only** — the `[egress]` allowlist, connector
> construction, and handler state writes are unaffected. With egress suppressed there is no real partner
> reply, so a **capturing / `reingress_to`** outbound captures (and re-ingresses) **nothing** in simulate —
> the message just finalizes `PROCESSED`.

> **Simulate is not "not deployed."** A simulated outbound is **fully wired** — its connector is built, its
> `env()` values are resolved, it receives rows, and it finalizes `PROCESSED`; it just suppresses the bytes
> on the wire. A **not-deployed** connection (`deployed=false`, [ADR 0111](adr/0111-not-deployed-connections.md))
> is the opposite: it is never built, its `env()` is never resolved, and a `Send` to it is recorded-and-dropped,
> not delivered-to-nothing. Use *simulate* for parallel-run; use *not deployed* for a feed that exists in config
> but is deliberately dark. See [CONNECTIONS.md → Connection lifecycle](CONNECTIONS.md#connection-lifecycle--deployed--auto_start).

### `[alerts]`
Where the delivery pipeline's operational alerts (e.g. `connection_stopped`, `queue_buildup`,
`connection_error`, `message_stall`, `integrity_drift`) are
delivered. **Both transports are off by default** — with neither configured, events are logged at
`WARNING` (the `LoggingAlertSink`). A transport turns on when its essentials are present. Payloads
carry **no message-body field**, but they are **not** PHI-free: some events still send free-text
detail off the box. [PHI.md](PHI.md) row 10 names at least some of them, and is not a complete
list. Delivery is
best-effort and runs on a background task, so it never blocks or hangs a delivery lane.

**`intake_paused` is the ingest-side alert** (BACKLOG #290). `queue_buildup` is about one lane.
`intake_paused` says the engine paused intake on one of its two bounds. **Not every source honours
the pause**; the `max_staged_depth` row under `[inbound]` above says which do. A backlog can keep
growing during a pause.

The engine raises it when a pause starts, and again every 300 seconds while the pause holds, as it
does `queue_buildup`. That spacing is fixed. The notifier's throttle (`realert_seconds`, or a rule's
`cooldown_seconds`) decides which of those raises pages, and escalation tiers and suspend windows
count them. So a cooldown under 300 seconds does not page faster. A second pause soon after the first
raises at once, but the throttle may hold its page; a later reminder in that pause sends it. With no
`[alerts]` transport the engine raises no event; its own WARNING line records each pause. Its
`connection` names the bound and the engine process: `intake:staged_depth@<process>` or
`intake:disk_floor@<process>`, where `<process>` is `node:<node_id>` on a cluster node or
`shard:<id>` on an engine shard. A lone engine that owns its store drops the suffix:
`intake:staged_depth` or `intake:disk_floor`. So each bound on each process is its own alert. Every
process sharing a store pauses its own listeners, and each one raises and clears only its own
alert, so one node's clear never resolves another node's pause. The pause is not leader-gated, so
a cluster standby measures too and raises its own alert while the shared backlog is over the bound,
even with nothing of its own to pause. A subject longer than 200
characters keeps a prefix of the process label plus a checksum of the whole label.
A rule cannot attach a `control_action` to `intake_paused`, because it is not a connection-scoped
event (see `control_action` in the rule table below).

The payload holds `reason` (`staged_depth` or `disk_floor`), `value`, `limit` and `store_kind`
(`sqlite`, `sqlserver` or `postgres`), plus a one-line `detail`. For `staged_depth`, `value` and
`limit` are message counts. The depth read stops at one past `limit`, so the real backlog may be far
larger than `value`; `detail` names only the limit. For `disk_floor`, both are MiB free, and `detail`
gives the free MiB now. `value` is the measurement taken when the event was raised. The
payload carries no message content and no PHI.

Its inverse, `intake_resumed`, pages nobody and cannot be a rule's `event_type`. It resolves the open
`intake_paused` for the same bound on the same process. After a start, the engine also raises it
once for each bound that is turned off, with `value` and `limit` at 0. It raises it once more for
each bound it did not pause at its first measurement, even one between its resume line and its
limit. This clears a pause that an earlier run of the same process left open when it stopped.

That relies on the process keeping its name across a restart. An engine shard does. A cluster node
does only when `[cluster].node_id` is pinned; otherwise its id is new on every start. An unpinned
node therefore clears its own open pause alerts when it stops, since its next start reports under a
new name. The stop waits up to 5 seconds for that write before it closes the store.

A subject whose process never comes back under its name can expire instead (BACKLOG #3269). At
least these leave one: an unpinned node that crashed while paused or whose clear did not land, a
lone engine that became several engine shards, an engine shard dropped from the count, and a
renamed or retired `[cluster].node_id`.
Every engine process with an alert sink checks the open `intake_paused` alerts of the OTHER
processes once a minute, and resolves one whose occurrence count has not moved for 20 minutes, four
reminder intervals, of its own clock. A check whose read fails stretches that: none of the time
from the last good read to the next one counts, and at that next good read what was already
counted is held to at most 13 minutes 40 seconds, so at least 6 minutes 20 seconds more must be
counted before the alert can expire. That 6 minutes 20 seconds is `GAP_GRACE_SECONDS`: one reminder
interval, one check interval and twice the 10-second read timeout, which gives a live process's
next reminder time to land. A second failed read inside it holds the count to the same bound
again. With checks a minute apart, a failed read in every 8 checks, or more often, keeps the
alert open for good. A paused process that is alive raises a reminder every 5
minutes, so its alert stays open while those writes reach the store. **The expiry reads only
whether a reminder landed, by design: a process that is still paused but whose reminders stop
reaching the store has its alert resolved while its intake stays paused.** At least a process cut
off from the store, one whose reminder writes keep failing, and one whose intake check keeps
raising do that. Its first reminder that lands again opens a new alert. A process whose alert
the sweep resolved keeps the in-memory suspend, occurrence count and notification cooldown it
held for that subject, so its later notifications for the subject can be muted until the suspend
ends, held back by the cooldown, or escalate (vault BACKLOG #8190). Since no process expires its
own alert, an alert expires only while some other engine process with an alert sink runs on the
same store. A process stopped for longer than 20
minutes, plus any stretch failed checks add, while another runs finds its pause resolved, and a pause that still holds when it starts
opens a new alert. An operator's acknowledgement on the old alert goes with it, as it does on any
other auto-resolve. An alert that nothing expires, such as a lone engine's whose own clear did not
land, stays open: resolve it in the alert list.

**`config_changed` says a start's config differs from the store's baseline: the bytes it loaded, or
the directory just after the load** (vault BACKLOG #2597, #3765). At each start the engine compares
its config fingerprints (ADR 0041 D1) with the
newest usable `config_loaded` or `config_reload` audit row. That row may come
from any node or engine shard, because they all share one config directory. A start that sees a
change raises `config_changed` once. Its `config_loaded` row records the outcome as `comparison`
(at least `compared`, `no_start_digest`, `no_baseline`, `degraded_baseline`,
`scheme_mismatch`, `read_failed`, `partial_start_digest`, `partial_baseline` and
`changed_during_load`), plus
`previous_fingerprint` and `changed`. Starts that race, such as engine shards
started together, can each raise it; the alert list folds them into one instance.

- A change applied with `POST /config/reload` and then restarted does not alert. A change that only
  a restart picked up does, by design: nothing else tells that deploy apart from an unrecorded edit.
- A connection flag toggle does not alert either. The store holds the flag, so a toggle changes
  no file the fingerprint covers, and its `connection_flag_set` row is no baseline. A change on disk
  that nobody loaded still alerts at the next start, whatever toggles landed in between.
- A fresh store, a baseline row with no fingerprint, or one taken under another fingerprint scheme
  raises nothing. The engine logs that at INFO.
- Any fingerprint change raises the alert. The markers below add detail to the page, in its
  `comparison` field and at the head of its reason, and never stop one (vault BACKLOG #3765).
- A fingerprint that could not read a file it covers leaves it out and lists it under
  `unreadable_files` (vault BACKLOG #2944). The entry `.` is the config directory itself. It is
  still compared. A start where either fingerprint left a file out is `partial_start_digest`,
  logged at WARNING with the files; a start that read everything and meets a partial baseline is
  `partial_baseline`. Two fingerprints that left out
  different files always differ, so a file that an antivirus lock holds at one start and not at the
  next raises the alert on the same bytes, at the locked start, and, for a file in `environments/`,
  which no load reads, again at the next whole one. A
  file that stays unreadable compares like for like from the second start on, so an edit to any
  file both fingerprints cover still alerts. `GET /config/provenance` and a DR activation's
  `disk_config` verdict apply the same rule and name what was left out, as the count
  `left_out_files` and the list `disk_config_left_out`, so a lock alone can read as drift or
  `differs` on unchanged bytes (vault BACKLOG #3765). With a graph running, `drift` is `null` when
  either fingerprint could not be taken, since then the engine compared nothing, and `loaded` is `false`
  when it is the loaded one. With no graph running, `drift` is `false`. A backup compares nothing:
  it records what its `config_fingerprint` left out as `config_unreadable_files`.
- A start's fingerprint is of the bytes its load read. `serve` parses a value file in
  `environments/` out of those bytes too, so the fingerprint names the value-file bytes the start
  applied, though not a `MEFOR_VALUE_*` variable or the secrets directory. Where the load could not
  read the value file, the start applies the values read when the engine was built, and the
  fingerprint leaves the file out. A value file anywhere but the config directory's
  `environments/` folder is parsed as values from no start snapshot, one inside the config directory
  under another `[environments].dir` included, so no fingerprint names it as the values the start
  applied; at least one in `codesets/` can still be loaded and folded, as a code-set table. Just
  after the load, the start
  fingerprints the directory once more, and compares both with the baseline, so `config_changed`
  fires when either differs. When the two cover the same files and differ, an edit landed after the
  load read that file, and the comparison is `changed_during_load`. The alert then names the
  directory's fingerprint, or the loaded one when only that differs from the baseline. The
  `config_loaded` row names the bytes that ran as `fingerprint`. It names what the alert named as
  `judged_fingerprint`, and what that left out as `judged_unreadable_files`. So
  the next start, on the edited bytes, raises the alert again, and
  `GET /config/provenance` reports drift until a reload. A start keeps its `git_head`, in the row
  and on that route, only when the directory's fingerprint matches the loaded one over the same
  files, since the head is read after the load and may otherwise be the commit the directory moved
  to. A directory that
  is gone or cannot be listed just after the load still gives a fingerprint, of an empty bundle or
  with `.` left out, so it raises the alert even on unchanged bytes. Only a read that fails outright
  costs that second comparison alone. Together the two reads miss at least an edit that lands and
  is reverted after the load read that file.
- The check is alert-only. A baseline read that fails or takes over five seconds is logged at
  WARNING, and the start goes on.
- A start that never checked its config, because its read failed or it took no fingerprint,
  marks its own row `baseline_unchecked`. A start
  with no fingerprint of the bytes it loaded does so even when the directory's own fingerprint was
  compared and raised the alert, with `comparison` `no_start_digest`. A
  later start passes over that row, and over any row whose detail is not a JSON object (at
  WARNING), and compares against the newest usable row before them. So the change the unchecked
  start could not see is reported by the next start that can read. A config reload's row is
  usually not marked: applying the directory by reload vouches for it. When it is marked, and
  when a later start passes over it, is stated once in [SECURITY.md](SECURITY.md) (vault BACKLOG
  #2257).
- A reload can swap the graph after a start loads it and before its `config_loaded` row is written;
  on a cluster node, the convergence loop does this. The row still names the graph the start
  loaded, with its comparison and its `loosenings`, which are read off that graph (vault BACKLOG
  #3076). It is marked `superseded` and `baseline_unchecked`. A later start passes over it to the
  reload's own row.
- A start that could not take that snapshot still starts, and still compares the digest its load
  took, so a changed config still raises `config_changed` (vault BACKLOG #3076). Its row is
  degraded with the `start_snapshot` step and marked `baseline_unchecked`. Its `dir`, counts and
  `loosenings` are `null`, and it has no `shard` key and no `fingerprint` key at all. A start that
  could not tell whether a reload swapped its graph names its own graph, degraded with the
  `start_swap_check` step. A later start passes over both rows. So after a snapshot fault, the
  next start raises `config_changed` again for the same change, unless a reload row lands in
  between and becomes the baseline.
- A convergence reload writes its own `config_reload` row, in the shape an operator reload writes
  (vault BACKLOG #3076). Its actor is `system:cluster-convergence` and its `initiator` is
  `cluster_convergence`. So the store's newest baseline names the graph the node converged on,
  whether the reload lands before or after the start's row. What its `loosenings` key holds is in
  [SECURITY.md](SECURITY.md#audit-1). A convergence row that could not take
  a fingerprint is marked `baseline_unchecked`, so a later start passes over it. One that took a
  partial fingerprint is a baseline like any other. The row names the fingerprint that reload
  took, and is marked `superseded` when a later reload moved the engine on first.
- On a cluster, a reload row carries `config_version`, the shared version the reload applied
  (vault BACKLOG #3109). An operator reload's row carries the version it bumped the cluster to. A
  convergence row carries the version the node converged on. An operator reload whose bump failed
  carries none. A follower's `fingerprint` is of the bytes that node loaded. Beside it, a
  convergence row carries `initiator_digest`: the `fingerprint`, `scheme` and any
  `unreadable_files` parsed from unsigned text read from the shared `cluster_config` row,
  stamped with the row's `config_version` (vault BACKLOG #3109). Compare the
  two as a start compares digests: only under one `scheme` and with the same `unreadable_files`.
  The digest is the one stored with `config_version`, but the node reads its own directory when it
  reloads, so its `fingerprint` can be of files deployed after that version was bumped.
  The key is absent when that digest is not known, at least when the initiator took none, when
  the node's cached version had already moved on to a later bump, and for a version bumped by an
  engine that does not write `cluster_config.config_digest` and the version it stamps beside it.
- A convergence reload that fails writes a `config_reload_failed` row under the same actor, or
  `config_reload_denied` when its directory is outside the reload roots (vault BACKLOG #3109). The loop retries that version every interval and logs each failure. An
  engine process writes each distinct row once per version: rows that differ in action, `reason`
  or `error` are each written once, and a fault that writes the same row as an earlier one writes
  nothing. A row the audit log refuses is tried again on the next failure. The record is per
  process, so a node that restarts, or another node, writes its own. The row carries `initiator` and `config_version`, and its `requested` is `null`. Its
  reason is the one an operator's refused reload records, or `reload_error` with the fault's type
  name.
- A convergence row the audit log refuses is logged at ERROR and raises no alert. An operator
  reload's lost row raises none either, but the operator's answer names an `audit` step. A
  convergence reload has no answer to name it in.
- The pass-over looks through the newest 50 config rows at most. If none is usable, the start
  begins a new baseline and says at WARNING that a change made before those rows is not reported.

Its `connection` is `config:` plus the first 12 hex characters of the new fingerprint, so each
distinct config is its own alert. Nothing resolves it; an operator does. A rule cannot attach a
`control_action` to it. The payload holds both fingerprints, this process's node and engine shard,
and the baseline row's action, actor, time and node, plus a one-line `detail`. It carries no config
path, no git commit and no message content.

| Key | Type | Default | Notes |
|---|---|---|---|
| `webhook_url` | str | _unset_ | enable the **webhook** transport: HTTP `POST` the event as JSON here (fronts Slack/Teams/PagerDuty/custom inbound webhooks). **Must be `https`**: settings load runs the notifier build's checks that need no posture, and refuses with no escape at least any other scheme, a credential in the URL, a URL that does not parse, a space, control character or non-ASCII character inside it before the last `#`, after which nothing is sent, or percent-encoded in its host, which urllib decodes before it dials (`http.client` cannot send such a character; write an internationalised host in punycode), a URL that names no host, a host off a non-empty `webhook_allowed_hosts`, and a URL over the outbound length bound ([the escape hatch](DEPLOYMENT.md#the-mefor_allow_insecure_tls-escape-hatch) does not lift it for `http`). Leading and trailing ASCII whitespace is stripped before the checks, and the notifier dials the stripped value; non-ASCII whitespace at either end is refused, since urlsplit and urllib's dial would read the URL differently. So `serve` refuses to start, `messagefoundry check` reports that the settings did not load, and a command that loads settings, such as `provision-admin`, stops. These refusals do not repeat the URL, whose path can carry the webhook's token; the allowlist judges, and its refusal names, the host percent-decoded and lower-cased, as urllib decodes it before it dials, against entries decoded the same way. The revocation guard below still runs at the build. |
| `webhook_timeout` | num | 10 | socket timeout, in seconds, for each wait on the webhook host during a POST (not a deadline for the whole POST). Above 0 and at most 300; infinity and NaN are refused at load (BACKLOG #5770) |
| `webhook_allowed_hosts` | list | `[]` | egress allowlist for the webhook host (`[]` = any); SSRF defense (ASVS 15.3.2/1.3.6) |
| `webhook_tls_revocation_attested` | bool | `false` | attests that revocation of the **webhook host's** certificate is covered outside the engine (BACKLOG #2193, owner ruling 2026-10-27, on the pattern of ADR 0173 section 12). The POST can carry the webhook's path token over https the engine verifies, and its handshake checks no CRL and no OCSP. So under `[security].enforcement = enforce` an https `webhook_url` whose host is off the box is **refused** when `serve` builds the alert notifier unless this is `true`; under `warn` it builds with a WARNING. A host off a non-empty `webhook_allowed_hosts` is refused at the build, at every posture and before this guard. **It is the only way across:** the webhook dials through one shared opener, so `[tls].crl_file` cannot reach it, and the process-wide `MEFOR_TLS_REVOCATION_ATTESTED` does not cross an enforcing hop. Setting it adds no check on the wire, and it never lifts the cleartext `http` refusal. A loosening, named as `alerts.webhook_tls_revocation_attested`; an attested crossing on an enforcing posture, or with none known, logs a WARNING with the reason. Env: `MEFOR_ALERTS_WEBHOOK_TLS_REVOCATION_ATTESTED` |
| `webhook_tls_revocation_attested_reason` | str | — | **required** with `webhook_tls_revocation_attested = true`: what covers revocation of the webhook host's certificate, for example its short lifetime. The flag without it, a blank one, one holding a control character or a lone surrogate, or a reason without the flag is refused at load. It is printed in the loosening report and the serve-time warning, so put no secret in it. Env: `MEFOR_ALERTS_WEBHOOK_TLS_REVOCATION_ATTESTED_REASON` |
| `email_smtp_host` | str | _unset_ | SMTP server; with `email_from` + `email_to` set, enables the **email** transport |
| `email_smtp_port` | int | 587 | SMTP port, 0 to 65535. `0` is smtplib's default, port 25 |
| `email_from` | str | _unset_ | sender address (required for email), and the envelope sender (`MAIL FROM`). It must be one plain `local@domain`; a display name, a group or an encoded word is refused at startup. The full address rule, the domain's shape included, is in the `[egress]` `allowed_recipient_domains` row |
| `email_to` | list | _unset_ | recipient(s) (required for email). Via env: comma-separated `MEFOR_ALERTS_EMAIL_TO`. Each address, and each rule's `recipients` override, is held to the `email_from` rule after any display name is dropped; `RCPT TO` carries exactly that address |
| `email_use_tls` | bool | `true` | issue STARTTLS before sending. Selects TLS vs **cleartext** — it does not by itself decide whether the relay is authenticated; that is `email_tls_verify` |
| `email_tls_verify` | bool | `true` | verify the relay's certificate on that STARTTLS hop — chain + hostname + strict RFC 5280, TLS 1.2 floor ([#323](BACKLOG.md)). `false` keeps the session encrypted but accepts **any** certificate (MITM-able). Both `false` values are **loosenings**: `security_loosenings()` names them, `messagefoundry check`'s `alert-smtp-tls` advisory reports them, and on an enforcing PHI instance `serve` **refuses to start** unless `[security].allow_unverified_alert_smtp_tls` is also set. Beside `email_username`, either `false` is refused at load, at every posture, and that switch does not cover it (vault BACKLOG #3533) |
| `email_tls_ca_file` | str | *(unset)* | PEM bundle of trust anchors for that hop. Unset = `[tls].internal_ca_file` if configured, else the OS trust store. A path, not a secret |
| `email_tls_revocation_attested` | bool | `false` | attests that revocation of the **SMTP relay's** certificate is covered outside the engine (BACKLOG #2193, owner ruling 2026-10-27). It matters only when `email_username` is set: the login password then crosses a STARTTLS hop the engine verifies, and its handshake checks no OCSP. So under `[security].enforcement = enforce` an off-box relay with a login is **refused** when `serve` builds the alert notifier and the security notifier, and by the alerts test send, unless `[tls].crl_file` reaches the hop or this is `true`; under `warn` it builds with a WARNING. A relay off a non-empty `smtp_allowed_hosts` is refused at the build, at every posture, with or without a login and before this guard. `[tls].crl_file` reaches this hop, on the three conditions the `alerts.email_tls_revocation_attested` posture entry names, whether its CA comes from `email_tls_ca_file`, `[tls].internal_ca_file` or the OS trust store; it adds a check on the wire and this does not, but it is instance-wide: every non-loopback hop the `[tls]` policy reaches then needs its issuer's CRL in that file, or its handshake fails, so a relay under a public CA you hold no CRL for is a case for this flag instead. A relay with **no login** takes no revocation guard: no credential crosses, and ADR 0173 records that decline. It never lifts the cleartext or verify-off refusals. A loosening, named as `alerts.email_tls_revocation_attested`; an attested crossing on an enforcing posture, or with none known, logs a WARNING with the reason, except where a `[tls].crl_file` that reaches the hop admitted it: that hop crossed on its CRL, so it logs no such line, and the loosening report still names the setting. Env: `MEFOR_ALERTS_EMAIL_TLS_REVOCATION_ATTESTED` |
| `email_tls_revocation_attested_reason` | str | — | **required** with `email_tls_revocation_attested = true`, under the rules the `webhook_tls_revocation_attested_reason` row gives. Env: `MEFOR_ALERTS_EMAIL_TLS_REVOCATION_ATTESTED_REASON` |
| `email_username` | str | _unset_ | SMTP login user (omit for unauthenticated relays). Set, an empty string included, it starts SMTP AUTH, so the load refuses it beside `email_use_tls = false` or `email_tls_verify = false` (vault BACKLOG #3533) |
| `email_password` | str | _unset_ | **secret** — supply via `MEFOR_ALERTS_EMAIL_PASSWORD`, never the file (or use `email_password_secret`) |
| `email_password_secret` | str | _unset_ | connector `SecretProvider` reference (ADR 0019 §5) — when set and `[secrets].provider` is configured, the SMTP password is resolved from that backend (e.g. a Vault KV `path#field`) instead of `email_password`. A reference, not a secret. |
| `email_timeout` | num | 30 | socket timeout, in seconds, for each wait on the SMTP relay during a send, bounded as `webhook_timeout` is |
| `smtp_allowed_hosts` | list | `[]` | egress allowlist for the SMTP host (`[]` = any); parity with `webhook_allowed_hosts` (WP-11c). **`serve` refuses to start (exit 2) when `email_smtp_host` is off a non-empty list and a channel the start check covers dials it** (BACKLOG #5088, #6600). It covers at least the security notifier (`[auth].notify_security_events` on, with `email_smtp_host` and `email_from`) and the alert email transport (`email_smtp_host`, `email_from` and at least one `email_to`). It refuses at every enforcement level, and `security_notifications_required = false` does not admit it. The refusal names the settings, never the host, and names the primary remedy: check `email_smtp_host`, then add the relay to this list. This row holds the full steps. `messagefoundry check` does not catch this. **Remedy:** first check that `email_smtp_host` (or `MEFOR_ALERTS_EMAIL_SMTP_HOST`, which overrides the TOML) names the relay you meant. If it does, list the relay here (or in `MEFOR_ALERTS_SMTP_ALLOWED_HOSTS`); if it does not, point `email_smtp_host` at a host this lists. To send no mail to that relay instead, turn off each channel that dials it, at least these two. *The security notifier:* turn `[auth].notify_security_events` off, and set `security_notifications_required = false` with it to rely on the pull-only feed; under `[security].enforcement = enforce`, turning it off alone leaves no channel, and the security-notification channel check refuses the start. *The alert email transport:* first change every `[[alerts.rules]]` entry and escalation tier that names `email`, because a rule or tier still naming it when `email_to` is gone makes the alert notifier refuse to build at start, over an unconfigured transport, with a traceback rather than a named refusal. Where another transport stays configured (today the only other one is `webhook_url`), replace `email` with `webhook` in each rule and tier to send those events there instead. To silence a rule without rerouting, set `mute = true` and remove its `transports` key, then check its tiers. Escalation accumulates every tier the occurrence count has crossed, in `after_count` order (`NotifierAlertSink._apply_escalation` in [`pipeline/alert_sinks.py`](../messagefoundry/pipeline/alert_sinks.py)). So a tier has no `mute`, and a tier that sets `transports` overrides the rule's mute from its `after_count` on. A tier's `transports = []` carries to every higher tier that sets none. A tier with no `transports` key keeps what the tiers below it left, which is the rule's own routing only when no lower tier set `transports`. A rule's `transports = []` mutes it too, so never leave one meaning to reroute. **Muting a rule, or setting its `transports = []`, silences every event the rule matches, not only the credential reminders.** A rule whose `event_type` is `any` matches every event type on the connections its `connection` glob matches, so with the default `*` it silences at least `integrity_drift`, `audit_write_failed` and `administrator_granted` as well (first match wins, `AlertRuleSet.decide`). `serve` names a rule that silences a credential reminder as a loosening at every start, and names no other event type. Deleting a rule also loses at least its `control_action`, `severity` and `cooldown_seconds`. Where no transport remains, no alert notifier is built: no rule sends, no `control_action` auto-remediation runs, and no escalation tier or alert instance is recorded; alerts reach only the log, which warns at each start that the rules cannot notify. There, remove the `transports` key from each rule and tier that names `email`, or delete them; an emptied list would mute them if a transport is configured later. Then clear `email_to`, in the file and in `MEFOR_ALERTS_EMAIL_TO`. **The later start checks still apply after that,** at least the security-notification channel check and the reminder-recipient check. The reminder-recipient check refuses only when `security_notifications_required` is `true` and the instance is enforcing, and warns under `enforcement = warn`. Under the waiver (`security_notifications_required = false`) it never refuses: at most it writes an `AUDIT` log warning and prints a warning line |
| `email_subject_template` | str | _unset_ | optional **operator-editable** alert-email subject (#138, [ADR 0127](adr/0127-operator-editable-alert-email-templates-with-a-non-phi-variable-allowlist.md)). Unset (the default, with its two siblings) = the fixed subject + key/value body, byte-identical to before. When set it is a `{name}` template over a **closed non-PHI variable allow-list**, validated at config load and **fail-closed** — an unknown or message-derived reference raises rather than rendering |
| `email_body_template` | str | _unset_ | the same, for the **plain-text** body. The plain-text part is **always** sent, even when an HTML alternative is configured |
| `email_html_template` | str | _unset_ | the same, adding an **HTML alternative** part whose substituted *values* are HTML-escaped. Never HTML-only — it supplements `email_body_template`, it does not replace it |
| `security_notifications_required` | bool | `true` | **secure-by-default gate (BACKLOG #188, ASVS 6.3.5/6.3.7).** On a **PHI** instance, if no effective out-of-band security-notification channel is configured — `[auth].notify_security_events` on **and** `email_smtp_host` + `email_from` set — `serve` **refuses to start (exit 2)**. **The refuse/warn split is `[security].enforcement`, not the production tier:** the gate reads `enforcing` ([`__main__.py`](../messagefoundry/__main__.py)), which is `enforce` by default on **all three** built-in env names, and all three derive PHI ([ADR 0148](adr/0148-phi-default-posture-and-an-explicit-security-enforcement-level.md)) — so `serve --env dev` and `--env staging` on shipped defaults with no `[alerts]` SMTP are refused exactly like `prod`, not warned. (Measured: `dev`/`staging`/`prod` all resolve `data_class=phi, enforcing=True, channel_ready=False`.) It downgrades to a warning only under `enforcement = warn`. **This gate is why `[alerts]` is not optional on a stock instance** — configure the SMTP transport, or set `false` to accept the pull-only `GET /me/security-events` feed instead (audited). **A relay off a non-empty `smtp_allowed_hosts` is no channel, and neither `warn` nor `false` admits it** (BACKLOG #5088, #6600), and turning `[auth].notify_security_events` off does not admit it while the alert email transport is configured. The `smtp_allowed_hosts` row of this [`[alerts]`](#alerts) table states the refusal and its remedy. **The same gate also requires a reminder recipient (BACKLOG #2008, ASVS 6.4.5).** Host and sender are enough for the per-user notices, which are addressed to each account. The credential reminders (`initial_credential_expiring`, `cert_expiry`, `secret_rotation`) go to the `[alerts]` notifier instead, and that is built only from `webhook_url`, or from `email_smtp_host` + `email_from` + at least one `email_to`. So when any reminder can fire (`[auth].initial_password_expiry_hours`, `[cert_monitor].warn_days` or `[secret_rotation].warn_days` above `0`; the last since BACKLOG #2227) and neither recipient is set, `serve` refuses under `enforce` and warns under `warn`. Setting this flag `false` waives that check too, with an audit line saying the reminders reach only the log. |
| `realert_seconds` | num | 300 | suppress re-notifying the same (event, connection) more often than this (anti-spam for a flapping lane). A matching rule's `cooldown_seconds` overrides it. `0` = no throttle. At most seven days; infinity and NaN are refused at load (BACKLOG #5770). |
| `rules` | list | `[]` | ordered `[[alerts.rules]]` table array — per-event severity, transport routing, thresholds, suppression, cooldown (see below). Empty = today's behaviour (every event → every transport at `warning`, except `dr_restarted_passive`, which goes at `critical`). |
| `security_signals` | bool | `true` | the security-signal rule layer over the audit stream (vault BACKLOG #2613). `false` switches off every detector below but the posture one, and is a loosening, so the next start raises `posture_loosened`, whose list of names can be cut before this one ([SECURITY.md](SECURITY.md#audit-1)). With no transport configured, the signals reach the log at `WARNING`, as every alert does |
| `security_window_seconds` | num | 300 | the sliding window the five counting detectors use. Must be finite and above 0 |
| `security_signin_failures` | int | 20 | raise `signin_failure_burst` when one client address has this many refused sign-ins (`auth.login_failed`) inside the window. A directory sign-in refused by a live lock is not counted: its row is withheld from readers without `users:manage`. Keyed `signin:<address>`, never the typed username. `0` = off |
| `security_denials` | int | 20 | raise `access_denied_burst` when one account has this many `auth.permission_denied`, `auth.channel_denied` and `auth.mfa_denied` rows inside the window. Keyed `account:<username>`. `0` = off |
| `security_body_views` | int | 100 | raise `body_view_burst` when one account reads this many stored bodies inside the window: `message_body_view` and `attachment_download` rows, an `outbound.read` that returned a payload, and a `response.read` that returned reply bodies. `0` = off |
| `security_export_messages` | int | 5000 | raise `bulk_export` when one account's `messages_export` calls select this many messages in total inside the window. `0` = off |
| `security_peer_refusals` | int | 100 | raise `peer_refused_burst` when one inbound listener (at least MLLP, raw TCP, X12, HTTP and the DICOM server) refuses this many connections at its `source_ip_allowlist` or a connection cap inside the window, counted whether or not connection-event capture is on. One sender retrying counts once per attempt. Keyed `inbound:<name>`, never the peer's address, which the throttled refusal log line names for an allowlist or per-host refusal. Once raised, that listener's refusals are not counted for the window, or for 300 s when the window is longer. A cap refusal counts too, so a listener held full by ordinary load raises it as well. At most `100000`. `0` = off |

`security_signals = false`, and with the layer on a count of `0` or above its default, or a
`security_window_seconds` below its default while any count is above `0`, is a loosening:
`GET /security/posture` names it, as `alerts.<setting>`.

The layer has two more detectors with no threshold. `log_level_debug` fires when `PATCH /logging/level`
sets DEBUG, and when a production instance refuses that request. `posture_loosened` fires when a start
records a non-empty loosenings list in its `config_loaded` audit row. A site that loosens on purpose
pages on every start; suppress it with an `[[alerts.rules]]` row for `posture_loosened`, which keeps
the instance on the alert list. A later start that records an empty list, in a row marked neither
`superseded` nor `baseline_unchecked`, resolves it once a live posture read is clean too, through the
`posture_restored` inverse, which pages nobody and no rule can name. Its key carries `@node:<id>` or
`@shard:<id>` where several engine processes share the store, so one process's clean start never
resolves another's; an unpinned cluster node's id changes on every start, so that node raises the
inverse for its own alert as it shuts down. When that alert can still stay open, and how to
resolve it by hand, is in [SECURITY.md](SECURITY.md#audit-1).
`log_level_debug` does not resolve itself, and neither do the counting detectors: an operator
resolves them.
Past five subjects alerting from one counting detector inside one window, later ones share a
`<prefix>:*` subject. That subject also carries the counts of subjects pushed out of a full table,
so a `signin:*` alert need not mean any one address reached the threshold
([SECURITY.md](SECURITY.md#audit-1) says when it raises). An account lock raises no alert: the lock rows are withheld from readers
without `users:manage`, and the alert list is readable under `monitoring:diagnose`.
`docs/SECURITY.md` §Audit says how the layer reads the audit stream.

#### `[[alerts.rules]]` — per-event routing (ADR 0014)
Each rule is a row in an **ordered** `[[alerts.rules]]` array; the **first matching rule wins** (so
put the most specific rules first). An event matching **no** rule keeps the default: notify **every**
configured transport at `warning` with the global `realert_seconds` — so adding a rule never silently
silences an event you didn't name. The exception is `dr_restarted_passive` (BACKLOG #5965), which goes
at `critical`, both when no rule matches it and when the matching rule names no `severity` of its own. Matching is pure config (no code/`eval`).

| Key | Type | Default | Notes |
|---|---|---|---|
| `event_type` | str | `any` | match this event. The validator (`AlertRule._check_event_type`) accepts `any` plus the names in `_ALERT_EVENT_TYPES` (`messagefoundry/config/settings.py`), and **rejects anything else at config load**, so a typo is loud rather than a rule that never matches. That set is the source of record; at the time of writing it holds at least: `ad_reconcile_aborted`, `ad_reconcile_held`, `ad_session_revoked`, `administrator_granted`, `approval_approver_provenance`, `approval_stale_requester`, `approval_too_early`, `audit_offbox_copy_missing`, `audit_write_failed`, `backup_failed`, `cert_expiry`, `cert_monitor_stalled`, `config_changed`, `connection_error`, `connection_stopped`, `crl_reload_refused`, `dr_activated`, `dr_restarted_passive`, `gcm_invocations`, `initial_credential_expiring`, `intake_paused`, `integrity_drift`, `lane_stuck`, `leadership_acquired`, `log_forward_failed`, `log_write_failed`, `message_stall`, `no_enabled_administrator`, `queue_buildup`, `remote_debug_refused`, `sandbox_worker_refused`, `saturation`, `secret_rotation`, `storage_threshold`, `store_privilege_warning`, `store_restored`, `update_available`, `vault_privilege_warning`, and the seven security signals `signin_failure_burst`, `access_denied_burst`, `body_view_burst`, `bulk_export`, `peer_refused_burst`, `log_level_debug` and `posture_loosened`. Note the **event names are shorter than the prose names** used elsewhere in this file — the secret-rotation reminder is routed as `secret_rotation`, not `secret_rotation_due` |
| `connection` | str (glob) | `*` | glob over the connection name (e.g. `OB_*`, `IB_ACME_*`) |
| `min_depth` | int | _unset_ | `queue_buildup` only — match only when pending depth is at/over this |
| `min_oldest_seconds` | num | _unset_ | `queue_buildup` only — …or the oldest pending message has waited at least this long. 0 or more, and finite |
| `severity` | str | `warning` | `info` \| `warning` \| `critical` — tagged onto the event (webhook JSON + email subject) for downstream triage |
| `transports` | list | _all_ | which transports fire: subset of `["webhook", "email"]`; **unset = all configured**; **`[]` = SUPPRESS** (drop silently) |
| `cooldown_seconds` | num | _global_ | override `realert_seconds` for matching events (e.g. re-page a critical sooner). Above 0, at most seven days, and finite |
| `control_action` | str | _unset_ | `restart_inbound` \| `restart_outbound` — restart a connection when the rule fires ([ADR 0128](adr/0128-alert-rule-connection-control-action-auto-stop-restart-on-fire.md)). **Allowed only with a connection-scoped `event_type`** (BACKLOG #1898). The source of record is `_ALERT_CONTROL_EVENT_TYPES` in `messagefoundry/config/settings.py`; at the time of writing it holds `connection_stopped`, `connection_error`, `queue_buildup`, `message_stall`, `saturation` and `lane_stuck`. Config load refuses the action with `any` and with every other type. Those other types put a stand-in in `connection`, such as a bare username, `store` or a cert label. A restart aimed at a stand-in could hit an unrelated connection with the same name. The notifier also skips the action, logged, for an event whose `connection` key is not a connection name, such as `reference:<name>`, even when `control_target` is set (BACKLOG #2527). With no `control_target`, the action aims at the event's own name. Inbound and outbound names are separate namespaces, and the event does not say which one its name came from. So the restart runs only when that name is declared on the action's side (an inbound for `restart_inbound`, an outbound for `restart_outbound`) and not on the other. Otherwise the engine logs a WARNING and restarts nothing; set `control_target` to act on a name both sides declare (BACKLOG #2528) |
| `control_target` | str | _the event's connection_ | the connection `control_action` restarts, when it is not the one that fired. Config load refuses a value that is not a connection name, and refuses it on a rule with no `control_action` |

```toml
[alerts]
webhook_url = "https://hooks.example.com/services/XXX"   # webhook transport on
email_smtp_host = "smtp.example.com"                      # email transport on
email_from = "alerts@example.com"
email_to   = ["oncall@example.com"]

# Page (webhook) immediately and re-page every minute when any inbound connection stops.
[[alerts.rules]]
event_type = "connection_stopped"
connection = "IB_*"
severity = "critical"
transports = ["webhook"]
cooldown_seconds = 60

# A deep backlog on any outbound is critical; a shallow one only emails.
[[alerts.rules]]
event_type = "queue_buildup"
min_depth = 1000
severity = "critical"

[[alerts.rules]]
event_type = "queue_buildup"
severity = "info"
transports = ["email"]

# Stay quiet about a known-bursty test feed.
[[alerts.rules]]
connection = "OB_LOADTEST"
transports = []   # suppress every event for this connection
```

> **A rule that can send a credential reminder to no transport is named at every start** (BACKLOG
> #2008, ASVS 6.4.5). That is a rule whose `event_type` is `any`, `initial_credential_expiring`,
> `cert_expiry` or `secret_rotation`, with `mute = true`, `transports = []`, or an `escalate` tier
> with `transports = []`. The serve-time loosening warning and `GET /security/posture` list it as
> `alerts.rules`. The check reads each rule alone, so the last example above is named too: its
> `connection` glob decides whether a reminder ever matches it, and the check does not try to tell.
> An earlier rule that routes the reminders does not clear the entry either. The only way off the
> list is a rule that cannot match a reminder event: one rule per non-reminder `event_type` you want
> suppressed, in place of the one `any` rule. That is more rules, and the warning is the cost of the
> shorter form.

> A rule routing to a transport that isn't configured (e.g. `transports = ["email"]` with a webhook
> but no SMTP settings) is rejected at startup, so a typo can't silently black-hole an alert.
> **That check has one gap worth knowing, because the recipes below sit in it:** it lives inside the
> notifier factory ([`pipeline/alert_sinks.py`](../messagefoundry/pipeline/alert_sinks.py),
> `notifier_from_settings`), which returns early when **no** transport is configured at all. So with
> **zero** `[alerts]` transports your `[[alerts.rules]]` are never validated and never applied —
> events fall through to the `LoggingAlertSink` and are logged at `WARNING`, which is not a
> black-hole but is also not the page you asked for, and nothing tells you. Measured: a file with a
> `transports = ["webhook"]` rule and no `[alerts]` block loads and starts with `notifier = None`;
> add an email-only `[alerts]` and the same rule becomes `exit 2`. **A routing rule is only ever live
> alongside a configured transport — write the `[alerts]` block first.** Severity travels in
> the payload; **timed multi-stage escalation** ("email now, page in 15 min") is future work (ADR 0014
> §3) — rules give the static routing primitive it would build on.

### `[cert_monitor]`
Periodic TLS-certificate **expiry monitor**. Now that native off-loopback TLS is the supported posture
([`DEPLOYMENT.md`](DEPLOYMENT.md)), a silently expiring certificate is a hard PHI-feed outage at renewal
time. The engine scans the certs it actually serves with — the `[api].tls_cert_file` and every
connection's `tls_cert_file` (MLLP server/client identity) — and raises a **`cert_expiry`** alert (an
[`[alerts]`](#alerts) event — route it with a `[[alerts.rules]]` rule) when one is expired or within
`warn_days` of expiry. Only the **public certificate** is read (its `notAfter`), never a private key.
On by default with a 30-day window; set `warn_days = 0` to disable.

**Service-caller (inbound mTLS) certs — ASVS 6.4.5.** A cert an inbound *caller* presents is one the
engine only **verifies**, never serves, so the scan above cannot see it. Two arms cover it: the
cert-identity resolver checks the `notAfter` of each verified, allow-listed client cert **at the mTLS
handshake** and raises the same `cert_expiry` alert when it is inside `warn_days` (throttled per cert at
the `check_interval_seconds` cadence, since that path runs per request); and
[`[api].tls_client_cert_files`](#api) lets you list caller certs you hold copies of, so they are scanned
like any other file. The file list is what covers a caller whose cert expires **while it has stopped
connecting** — a handshake can only reveal a cert that is still being presented.

**Certificate settings.** The scan also reads at least these certificate files that no connection
carries, labelled with their dotted names and alerted as `cert_expiry` like a served cert: the SQL
Server store pin `store.ssl_root_cert` (on the secure posture only), and
`auth.oidc_client_certificate`, the certificate the OIDC `private_key_jwt` client assertion names
(BACKLOG #296), when OIDC is on with `private_key_jwt` and the setting names an existing file.
Inline PEM in that setting is not a file and is not watched. The signer reads that certificate once,
at start, so after replacing the file restart the engine: until then the monitor reads the new file
while every assertion still names the old certificate.

**CRL files.** The same scan reads each configured CRL file and alerts when its `nextUpdate` is past
or within `warn_days`. Past `nextUpdate`, every TLS handshake the CRL verifies fails, not only those of
revoked certificates, except on a hop that sets `tls_allow_expired`: that flag skips the
CRL's own validity window too, so a lapsed CRL passes there and still refuses a leaf it lists
([`SECURITY-LOOSENING.md`](SECURITY-LOOSENING.md) says what the flag costs). The scan covers an inbound connection's `tls_crl_file`, labelled with the
connection's name, and at least these settings, labelled with their dotted names (BACKLOG #299):
`tls.crl_file`, `logging.forward_tls_crl_file`, `auth.oidc_tls_crl_file`, `auth.ad_tls_crl_file`,
`store.ssl_crl_file` and `api.tls_client_crl_file`. To the notifier this is a `cert_expiry` event whose connection is the label
followed by ` (CRL)`, such as `tls.crl_file (CRL)`; match that in a `[[alerts.rules]]` rule. The log
line reads `crl_expiry`. A file holding several CRLs is judged by the one that expires first.

The engine reads a CRL when it builds a hop's TLS context and keeps that copy. About once a minute it
checks each CRL file a running hop holds. When the file has been replaced, it adds the new CRL to that
hop's context, with no restart (BACKLOG #299). OpenSSL then uses the newest CRL it holds for each
issuer. The engine applies a replaced file only when all three of these hold:

1. The file passes the rules a start applies. Every CRL parses, has a `nextUpdate`, is not a delta CRL
   and has not expired. No issuing distribution point limits it to attribute certificates or
   some revocation reasons, or makes it indirect: with no extended CRL support turned on,
   OpenSSL never judges a certificate by such a CRL. No critical extension OpenSSL does not
   handle is on the CRL itself. None is on an entry whose extensions the engine can read.
   OpenSSL refuses every peer it judges by a CRL with one (vault BACKLOG #5896). The engine skips
   an entry whose extensions do not read, so a critical extension there is left to the handshake.
   A CRL refused for its issuing distribution point or for a critical extension refuses the
   whole file, even beside a usable CRL
   from the same issuer. Where such a usable CRL is in the file, remove the refused one.
   Otherwise replace it. A CRL of CA certificates only, or of user certificates only, is not
   refused, though a hop whose chain needs the other kind fails at the handshake. Its BEGIN line starts a line: OpenSSL skips an indented CRL block, so the
   engine refuses one. A `-----BEGIN X509 CRL-----` marker inside a comment line refuses the file
   too, on purpose: the engine cannot tell that text from a CRL the file is meant to hold. Take
   the marker text out of the comment. The file carries no certificate the hop does not already
   trust. For `[api].tls_client_crl_file`, each CA the hop loaded from `[api].tls_client_ca_file`
   has a CRL of its own in it, as that setting's row says (vault BACKLOG #5627); a file that fails
   this is refused as `fix_file`. For an inbound connection's `tls_crl_file`, see the
   [MLLP `tls_crl_file` row](CONNECTIONS.md#mllp--mllp) in CONNECTIONS.md.
2. Each CRL's signature verifies against a CA certificate in the hop's own trust store. OpenSSL checks
   that signature only during a handshake, so without this rule a badly signed CRL would be applied
   and then fail every handshake it judges. The reload cannot see an intermediate CA that the peer
   sends in its handshake, and may not see a CA in a CA directory or the system store. A restart
   applies such a file. Where
   the hop has its own CA file, adding the issuing intermediate to it lets later reloads verify the
   CRL without a restart. The engine checks again every pass, because a CA directory adds a CA only
   when a handshake first needs it.
3. For each CRL the hop holds, the file carries the same CRL or a newer one from the same issuer.
   The newer CRL was issued later, is already in effect and runs at least as long. It also has the
   same scope, signing key and critical extensions.

Otherwise the hop keeps the copy it holds, and the engine logs an ERROR once that names the reason and
what to do. It also raises the `crl_reload_refused` alert described further down. A file failing
rule 1 would also stop the engine starting, so fix the file. A file whose CRL fails its signature
check under rule 2 is held back too. On the signature, a start refuses it only where the engine
proves the signature bad, so fix that file. Short of that proof the signature does not stop a
start: unless another rule refuses the file, a start loads it with a warning, and each handshake
then decides. The remedy says what the reload found for the CRL it reports (vault BACKLOG #3506):
`bad_signature` for a proof, and `unproven_signature` or `uncheckable_signature` short of it. *A start checks each CRL's
signature too*, further down, says what counts as proof, and names cases that load.

**A CRL file whose CRL has an issuer name `cryptography` cannot parse is refused (engine PR 3638
finding (a)).** Rule 1 refuses the file, because the engine cannot judge that CRL. This is about a
CRL setting's file. A CRL carried inside a CA file is not refused by this rule, and its alert
does not carry the remedy below: where a running hop holds an older copy of that CA file's CRLs,
the expiry scan reports such a CRL as one the engine cannot judge, to replace before restarting,
except as the next paragraph says. Which values fail depends on the `cryptography` version;
`requirements.lock` names the version a locked install runs. Measured on 50.0.2, at least these
fail: a PrintableString holding a character that type does not allow, such as `&`; a T61String,
IA5String, VisibleString or UTF8String whose bytes are not valid UTF-8; and a BIT STRING value
under an attribute other than x500UniqueIdentifier. `cryptography` 51's changelog says that it also rejects a NumericString holding anything but
digits and spaces, and an IA5String holding a non-ASCII character. That was not measured here,
nor whether its refusal of them carries the remedy below. A deploying site would see the hop
refuse to build its TLS context with the file, after a label naming the file: `CRL block <i> of
<n> cannot be judged: <error>. The CRL's issuer name does not parse: reissue the CRL with an issuer
name whose every value is a valid string of a type that allows it, such as a UTF8String holding
valid UTF-8, and reissue the CA certificate the same way where its subject holds the same value`,
where `<error>` is the error `cryptography` raised. It names only the first block that fails, and only
the first fault the engine meets in it, so another rule 1 fault in the same CRL can be named
instead. At the PostgreSQL store's open, its refusal replaces this text with a fixed one that does not show it. On
a reload, the running hops keep the copy they hold, the ERROR line carries the refusal, and the
`crl_reload_refused` alert's `remedy_class` is `fix_file`, except as the next paragraph says. **The remedy is the one the refusal
names.** Re-tagging a value without re-encoding it is not enough: a T61String's Latin-1 bytes
tagged as a UTF8String still fail.

**Not every issuer fault takes that text.** At least these do not, and each needs the same fix.
An issuer fault at load whose `cryptography` text does not name `AttributeTypeValue::value` is
refused without it. So is a CRL whose authority key identifier repeats the issuer's bad value, as
one naming the CA by issuer and serial does: the engine reads that name before the issuer, so the
refusal carries `cryptography`'s error alone. Where that repeated value is a BIT STRING, the
engine does not label the refusal at all, measured on 50.0.2: a start fails with a bare
`TypeError`, a reload classes it `retry`, whose remedy says a restart applies the file, and the
expiry scan's check of a CA file holding such a CRL logs an ERROR that it could not judge the
copies hops hold, and leaves those copies out of its alert.

Where the CA certificate's subject holds the same value, reissue that certificate too. With only
the CRL reissued, at least these can follow: a start can warn, and a reload hold the file back as
`no_issuer`, because the engine matched the CRL to no CA certificate the hop lists; a hop can
refuse `[api].tls_client_crl_file` because a loaded client CA does not parse; or, where it checks
the whole chain, it can refuse its CA file before it judges the CRL, with a refusal that does not
carry this remedy. Where the CA certificate's subject value is a BIT STRING, a reload of a CRL
file on a hop that lists that CA can also fail as `retry`, whose remedy says a restart applies the
file; reissuing that CA certificate is still the fix.

**The private copy is about the temporary directory, not the CRL.** The reload loads a private copy
of the file, made in the engine's temporary directory. When it cannot make that copy, it refuses with
`retry` and tries again every pass, so do not fix the file. A start makes the same copy on a hop
that already holds a CRL, such as one whose CA file carries a CRL. If it cannot make or read the
copy, it refuses, and names the setting and the file. So before you restart on a `retry` whose ERROR
line says the reload could not stage the file, check that the engine's account can write to its
temporary directory, and that there is room there.

A file failing only rule 3 needs a restart to apply. Examples are a rollback to an older CRL,
a file that drops an issuer, and a CRL signed under a new key. When the hops holding one file need
different things, the ERROR names the strongest: fix the file, then restart, then wait. When it names
a restart for a file that is not in effect yet, it also says not to restart before that time.

**A start checks each CRL's signature too (vault BACKLOG #2905).** When a hop builds its TLS context,
at start or later for a hop that builds one per connection or per bind, the engine checks each CRL
in the file against the CA certificates that hop already lists. It refuses a file for a bad
signature in one case only, where it has proof. Three things all hold then. A listed CA has the
CRL's issuer name, compared as OpenSSL compares it for the case of ASCII letters and exactly
otherwise (the first bullet below says what that leaves out). The CRL names that CA's key by its
key identifier. The engine ran the signature check with that key, and the check failed. Where
several listed CAs share that
name, the check must run and fail for each of them that the engine finds to fit the CRL's
authority key identifier and that carries the subject key identifier the CRL names. A fitting CA
with no subject key identifier counts for nothing then, whether its key verifies the CRL, does
not, or cannot be checked (vault BACKLOG #4159). A handshake whose chain runs through the named CA
and that OpenSSL judges by such a CRL fails with `CRL signature failure`, an error that does not
name the file. The refusal names the setting, the file and the CRL. Give the setting the CRL that
CA signed. No setting turns this check off, as for an expired CRL.

**Why a CA with no subject key identifier counts for nothing there, and where that refuses a CRL a
handshake could pass.** This paragraph is the one statement of that premise and its residuals;
the code and the changelog point here. The verifying contexts the engine builds set OpenSSL's
strict verification, as read from their call sites and measured for at least the outbound one.
Under it OpenSSL 3 refuses a verified chain of two or more certificates through a CA with no
subject key identifier, so such a CA cannot make the CRL valid for that chain. At least two cases
are left where the start refuses a CRL that a handshake could pass:

- OpenSSL skips those strict checks where the chain it verifies is one certificate long. That is
  the length of the chain it builds, which ends at a listed CA, not the number of certificates the
  peer sends. So a peer whose own certificate is such a CA, self-signed and listed for the hop,
  passes. It was measured, on CPython 3.14.7 with OpenSSL 3.5.7, to pass a strict handshake judged
  by a CRL that CA signed and that names the key of another listed CA of the same name, a CRL the
  start refuses.
- An OpenSSL build or a verifying context without the strict check could take such a CA for the
  CRL's issuer. The engine sets no OpenSSL version floor.

The check reads only the file a CRL setting names. A CRL can also reach a hop through its CA file
alone, on at least the hops that the paragraph on a CRL inside a CA file, further down, names. The
PostgreSQL store is another: it loads `[store].ssl_root_cert` whole, CRL blocks included, and once
`[store].ssl_crl_file` turns revocation checking on, those CRLs are checked too. Such a CRL is in
use, and neither a start nor a reload checks its signature. The expiry scan may judge one, but only
for its alert, and it refuses nothing; the paragraph on a CRL inside a CA file says what it
checks. OpenSSL still checks the signature at each handshake it judges.

Each CRL in the file is judged on its own, as for an expired CRL. So a badly signed copy refuses
the file even beside a newer, good CRL from the same issuer. OpenSSL would use the newer one, and
such a file was measured to pass its handshakes. Remove the bad copy.

On a hop that checks the whole client chain, the build also refuses a CRL whose signature
verifies, when each listed CA the engine judges it by, as above, whose key verifies it carries a
key usage extension without `cRLSign` (vault BACKLOG #5896, RFC 5280 section 6.3.3). It also
refuses a CRL whose signature the engine cannot check, when each listed CA it judges the CRL by and
could not check it with lacks `cRLSign`: OpenSSL checks that key usage before the signature.
OpenSSL refuses to take a CRL from such a CA, so every handshake judged by that CRL would fail
with `key usage does not include CRL signing`. A CA with no key usage extension is not refused.
A hop that checks only the peer's own certificate does not refuse that CRL. There, a root that
signs only intermediates is never judged by its own CRL, so the file can still pass. An outbound hop that `[tls].crl_check_chain` reaches refuses that CRL too: on a hop over TLS it checks the whole server chain, and an `http` or ECH sidecar connection, which checks no CRL against its partner, meets the same rule at build. Where the
build succeeds, it logs a WARNING that names the first such CRL in the file. Another CA's CRL
fixes nothing, since OpenSSL judges a peer by a CRL from its own issuer. Reissue that CA with
`cRLSign` and give the setting a CRL it signs. Otherwise, on a whole-chain hop, remove the CA from
the hop's CA setting where no peer's chain runs through it, and on a leaf hop remove the CRL where
no peer the hop meets was issued by that CA. The running-hop reload makes this check on a hop that
checks the whole chain, as a start does, and holds the file back as one to fix. A running hop reads
its CA setting only at a restart, so restart once the CA is fixed. The expiry scan does not make it.

A CRL whose signature the engine can neither confirm nor prove bad is not refused for its
signature. Where the build succeeds, the engine logs one WARNING for the file, which names the
first three such CRLs and counts the rest. On a hop that checks the whole chain, the own-CRL
rule and the cRLSign rule above refuse some of these cases, and the build then logs no WARNING (the paragraph after this
list says which). At least these three cases read that way:

- The engine matches the CRL to no CA the hop lists. It compares the issuer name exactly but for
  the case of ASCII letters, which it folds as OpenSSL does (vault BACKLOG #3543), and then the
  CRL's authority key identifier, where it carries one. This is the usual case when the peer
  sends the intermediate CA that issued the CRL. A CA in a CA directory reads the same way until a
  handshake first uses it. So does a listed CA whose name differs from the CRL's issuer name only
  in white space, at least: around a value, which was measured, and in a run of spaces inside one,
  by OpenSSL's source. OpenSSL treats those two names as one, so it still judges peers by that
  CRL, and a badly signed CRL of that kind starts with the WARNING and then fails its handshake
  with `CRL signature failure`. A name that differs in a letter outside ASCII, case included, is
  another name to OpenSSL too. The name a CRL's authority key identifier may carry for the CA's
  issuer is compared the same way as the issuer name.
- A listed CA has the CRL's issuer name and does not verify it, but the CRL names no key. A CA that
  renewed its key can read this way while handshakes still pass. That was measured for one chain
  shape, where the peer sends the renewed CA certified by the old key.
- The engine cannot check the signature with a fitting listed CA's key, at least where it does
  not support that algorithm or that pairing of key and signature, or where reading the key or
  checking with it raises an error. Where the CRL names the key of a listed CA that fits it, only
  such a CA counts here (the paragraph that starts "Why a CA with no subject key identifier" says
  why). Where it names no such CA's key, as when it names a key no listed CA carries, every
  fitting CA counts, one with no subject key identifier included. Two measured examples are an
  ECDSA signature on a CRL that names an RSA key, and an RSA signature over SHA-1 that the CA did
  make. The CA's key accepts that second one, and the `cryptography` library's own check refuses
  its digest, so the engine reads it as one it cannot check.

  **That SHA-1 case is a trade-off (vault BACKLOG #4159).** A start loads such a CRL with the
  WARNING, and the running-hop reload holds it back, so it is applied at the next restart. The
  cost falls on a host whose TLS library accepts SHA-1, as OpenSSL 3.5.7 was measured to, judging
  a peer by such a CRL. There a revocation in a new copy waits for a restart, and if nobody
  restarts, the copy the hop holds lapses at its next update and the hop then refuses the peers
  it judges by it, as for any held-back file. What it avoids is applying live, with nobody acting, a CRL on which a
  host that refuses SHA-1, by its build or its system policy, would fail every handshake through
  that CA. It does not prevent that failure: on such a host the restart loads the CRL with the
  WARNING, and the handshakes through that CA then fail. Where the copy the hop holds is itself an
  earlier SHA-1 CRL from that CA, such a host fails those handshakes already, and holding the new
  copy back gains nothing there. The engine checks with the
  `cryptography` library's OpenSSL and the handshake runs on Python's, so it cannot tell which
  kind of host it is on. A forged SHA-1 signature that names a listed CA's key is still proved
  bad, and refuses the file. A SHA-1 CRL from a CA without `cRLSign` on a whole-chain hop is not this
  case: the cRLSign rule above refuses it at a start and at a reload, as a file to fix.

**`[api].tls_client_crl_file` refuses more at start (vault BACKLOG #5627).** That hop checks the
whole client chain, so each CA loaded from `[api].tls_client_ca_file` needs a CRL of its own in
the file; that setting's row says what counts. An inbound listener's `tls_crl_file` checks the
whole chain too, as the [MLLP `tls_crl_file` row](CONNECTIONS.md#mllp--mllp) in CONNECTIONS.md says. So on each of
those hops at least the second bullet's case refuses the start, and so does the third bullet's where the CRL names no key of that CA, a genuine
SHA-1 CRL with no key identifier among them. The SHA-1 trade-off above does not arise there for
such a CRL, since it never loads. A CRL of the first bullet's kind can refuse too, at least where
its issuer differs from a loaded CA's name only in white space and that CA did not sign it. Every
other hop, at least each outbound hop with `[tls].crl_check_chain` unset, loads all three cases with the WARNING. With it set, the outbound hops apply the same start rule to the CAs from their own CA setting.

If the check itself fails part way, the CRLs after the failure are not judged, so a badly signed
one there is not refused when the context is built (vault BACKLOG #3506). The verdicts reached
before the failure still count. These refusals apply in this order, and the first that applies
wins: a CRL proved badly signed; on a hop that checks the whole chain, at least
`[api].tls_client_crl_file` and an inbound listener's `tls_crl_file`, a CRL from a CA whose key
usage lacks `cRLSign`, as above; and on such a hop, the rule that each loaded CA has a CRL of its
own. A refusal reached after the failure also says the check failed. Where none applies and the build
succeeds, the engine logs an ERROR that says the check failed and how many CRLs it judged, and the
WARNING above reports the CRLs it judged and could not confirm.

**Each of these lines is logged only once the hop's TLS context has loaded the file and checks
revocation with it, and the line says so. A build refused on the file logs none of them.** The
hop's own builder can still refuse after that, at least on its cipher settings, and that refusal
is logged as its own. OpenSSL checks each CRL's signature at every handshake it judges. An engine
process logs each line once while the file keeps the same bytes, the ERROR once for each type of
exception that ended the check, so a hop that builds a context per connection or per bind does
not repeat it. A new version of the file logs again, and an earlier version is logged again when
it returns after another version that was logged. A hop whose CA list
gives a different result for the same file logs its own line, and each engine shard logs its own. A system
root the hop has loaded counts as a listed CA, including one whose serial number is not positive,
as at least some roots carry. A CRL whose authority key identifier carries such a serial is judged
too. So the same proof against a system root's key refuses the start too, at least where the
engine can read both that root and the CRL. A CA certificate the engine cannot read at all is
skipped, as though the hop did not list it.

The reload is stricter than a start. Under rule 2 it holds back every CRL it cannot confirm against
a listed CA, and its remedy says what the check found (vault BACKLOG #3506). Where it has the proof
described above, the remedy is the `bad_signature` row's below: fix the file, which a start that
finds the same proof refuses too, at any time. Where it matches the CRL to a listed CA and cannot confirm the signature short of
that proof, the remedy asks you to check the file, then restart. It is the `unproven_signature`
row's where the check ran and failed but the CRL names no key of that CA, and the
`uncheckable_signature` row's where the engine could not check the signature with the key of a CA
it judges (the paragraph that starts "Why a CA with no subject key identifier" says which). After a CA renews its key the file can be right, and a restart then loads it with the WARNING
above, unless another CRL in the file or another rule refuses it. Where the engine matches the CRL
to no listed CA, the remedy is the `no_issuer` row's: restart. For one hop, the reload reads the
file's CRLs in order and reports the first it matches to a listed CA and cannot confirm. It does
not judge the CRLs after that one, so a CRL proven badly signed later in the file is not reported,
and a start refuses the file on it. So check every CRL in the file before a restart. A CRL it matches to no
listed CA is reported only when it finds no CRL of the first kind. If the check fails on a CRL it
reaches, even after one it matched to no listed CA, that hop's refusal is `retry`. Where
the hops holding one file get different signature findings, the reload names the one whose row
comes first below.

**What a signature refusal stops.** It has the reach of the expired-CRL refusal, because one check
raises both. This is read from the code, not measured end to end. At `serve`, a refused outbound
connection is isolated: that lane is marked failed and alerted, and the rest of the graph starts.
`check`, a live reload, a promote and a connection upsert build every connection before they change
anything, so one refusal there blocks the whole change. `[tls].crl_file` is shared. One CRL in it
refuses each hop that loads the file and reaches that proof. At least two kinds of hop are not
refused. A loopback hop loads no CRL. A hop whose own CA list lacks the CA whose key the CRL names
only warns.

**It is not only a start-time check for the Postgres store.** That store builds a TLS context for
each new connection, so `[store].ssl_crl_file` is checked again at every new store connection. A
file replaced on a running engine with one that refuses fails each new store connection from then
on, as an expired one does.

**A CRL that is not in effect yet is the exception: wait.** The engine applies it once it takes effect.
Do not restart before then. A start refuses a file whose only CRL for some issuer is not in effect yet,
because a hop would refuse every peer with it. Nothing else in the file reaches the hop either. If
that CRL is from an issuer the hop does not hold yet, take it out to apply the rest now. One exception to the wait: some CRL the hop holds may
lapse before the new CRL takes effect. Waiting then leaves a gap in which its peers are refused. So
the engine says to fix the file with a CRL that is in effect now. A start and a reload both allow
five minutes of clock skew, so a CRL from a CA whose clock runs a little ahead still counts as in
effect. At a start, such a CRL refuses every peer it judges until its `thisUpdate` passes, and the
engine logs a WARNING that says so. A reload applies it too. On a hop that checks CRL time,
OpenSSL allows no skew, so a revocation only that CRL lists is not enforced until its `thisUpdate`
passes, and where the hop holds no CRL in effect from that issuer, the hop refuses every peer that
CRL judges until then, as at a start. The reload's applied line is then a WARNING that says so and
names the time (vault BACKLOG #5507). It says the same of any CRL in the applied file that is not
in effect yet, such as a successor kept beside the CRL the hop holds. A hop that sets
`tls_allow_expired` skips the CRL time check, so there the newer CRL is used at once and the
reload logs no such WARNING for it.

A reload changes what the next full TLS handshake checks. An established connection is not checked
again, nor is a session resumed from an earlier handshake. So a newly revoked partner that stays
connected stays connected until it reconnects or you restart. Every reload stays in the hop's trust
store. After `crl_max_reloads` reloads of one file, a hop refuses the next and asks for a restart.

**A refused reload raises its own alert, `crl_reload_refused` (vault BACKLOG #2904).** The
`cert_expiry` alert above speaks only once the copy a hop holds nears its `nextUpdate`. So the
engine also alerts when it refuses a replaced file. Until the file is applied, a revocation added to
it is not enforced on the hops that hold the old copy. Match the alert in a `[[alerts.rules]]` rule
with `event_type = "crl_reload_refused"`. It does not depend on `warn_days`. With no `[alerts]`
transport it is a WARNING in the log, beside the reload's ERROR. The `supervise` process reloads
its own forwarder's CRL too, and never raises this alert, whatever `[alerts]` says: a refusal there
is only a WARNING line in the supervise process's own log, whose subject ends `@supervisor`. That
line says its "engine" means the supervise process; the reload's ERROR line beside it, which gives
the reason, still says "Restart the engine", and there that also means the supervise process
(BACKLOG #3314).

| Event field | What it holds |
|---|---|
| `connection` | `crl_reload:` and the CRL file's absolute path, case-folded on Windows. `@node:<node_id>` or `@shard:<id>` follows when several engine processes share the store, because each process holds its own TLS contexts. A long path is shortened to a checksum and its tail; `path` holds it whole. |
| `path` | the file's absolute path, case kept. A relative path in a setting appears here in its absolute form |
| `remedy_class` | a short token for what to do next; see the next table |
| `stale_contexts` | how many running TLS contexts still held the old copy at the last reload pass that reported the refusal. A reminder carries that latest count, so it can differ from the count the alert was first raised with |
| `detail` | fixed words: the class, the count and the engine's own remedy sentence. It is also the alert's reason in the alert list |
| `start_refuses` | `true`, and present only then. The remedy names a restart, and a start would refuse the file too at least until one of its CRLs takes effect. Do not restart before then. That time is no promise that a start loads the file: another rule can refuse it after then, such as a private copy a start cannot make. `bad_signature` never carries this flag: it names no restart, and a start that finds the same proof refuses that file at any time |

This event carries no CRL contents. The reason for the refusal quotes CRL issuer names and dates, so
it is left out of this event. It is in the engine log, in the `crl_reload` ERROR line. Read that
line before you act. That holds for this event only: the CRL expiry alert's `detail` does carry the
reason, once the held copy nears its `nextUpdate`. The expiry date, `held_copy` and `shared_with`
belong to the CRL expiry alert too. This event carries none of them.

The rows run in the order the reload ranks the classes. Where one pass records more than one class
for a file, as when the hops holding it need different things, the event carries the one first in
this table. A pass does not record every class that would apply. At least `not_provable`, and a
`retry` because the reload could not stage the file, end the pass for that file before the
signature check runs, so such a pass never weighs a signature class. And for one hop the signature
check reports one CRL, which the paragraph on the reload above names.

| `remedy_class` | What to do |
|---|---|
| `fix_file` | Fix the file. A start would refuse it too. |
| `bad_signature` | The engine proved a CRL in the file badly signed under rule 2: the CRL names the key of a CA the hop lists, and that key does not verify it. Fix the file. A start that finds the same proof refuses it too, at any time. |
| `not_provable` | Give the setting a bare CRL. The file carries a certificate the reload cannot prove the hop trusts. |
| `lapses_first` | Fix the file now with a CRL that is in effect. The hop's copy lapses before the file's CRL takes effect, and every peer is refused in between. A restart does not help, and a start can refuse the file too. |
| `unproven_signature` | The key of the CA the hop lists for a CRL's issuer does not verify it, but the CRL names no key of that CA, so the engine cannot prove it badly signed. Check the file: after a CA renews its key it can be right. Check the file's other CRLs too: the reload judged none after this one, and a start refuses the file where it proves any of them badly signed. Then restart the engine to apply it. |
| `uncheckable_signature` | The engine could not check a CRL's signature with the key of the listed CA the CRL names by key identifier or, where it names none, of a listed CA that fits it, as with a signature of another kind than that key, or an RSA signature over SHA-1 that the CA did make. Check the file, and its other CRLs too: the reload judged none after this one, and a start refuses the file where it proves any of them badly signed. Then restart the engine to apply it. |
| `restart` | Restart the engine to apply the file. |
| `no_issuer` | Restart the engine to apply the file. Adding the issuing intermediate CA to the hop's own CA file does not apply this file; it lets later reloads verify the CRL without a restart. |
| `retry` | The engine tries again every pass. A restart applies the file now. |
| `wait` | Wait. The engine applies the file once its CRL takes effect. Do not restart before then. |

The engine sends at least the classes in this table. A remedy it has no token for would be sent as
`other`, with no remedy sentence.

**A reminder while the refusal stands (vault BACKLOG #3543).** The engine raises the alert at once
when it first refuses a version of the file, and at once again when the file's bytes change or the
reason does, which is the rule the ERROR line follows. While a refusal stands it then raises the
alert again as a reminder, as `intake_paused` reminds, with the same fields. A reminder goes at the
first reload pass five minutes or more after the last try, so they come five to six minutes apart. This replaced
the rule of one alert per file version, under which a page that was throttled, muted or resolved
by hand was never sent again. Each reminder is another occurrence of the alert, as an
`intake_paused` reminder is, so a rule's count-based `escalate` tiers climb while the refusal
stands. Neither acknowledging the alert nor resolving it by hand stops the reminders; suspending
it mutes their pages. While the engine cannot read the file, a
reminder is still sent for a refusal the engine treats as final, such as `fix_file`. One it judges
again every pass gets a reminder only from a reload pass that judged it again, and none while the
engine cannot read the file. That covers at least `wait`, `lapses_first`, `retry`, `no_issuer` and
one that carries `start_refuses`: such a refusal can name a time that has passed, or lift on its
own. It covers `bad_signature` too while some issuer in the file has no CRL in effect yet. The
engine judges that refusal again every pass then, so it can report a later refusal for the same
file, such as `lapses_first`. A read that hangs
rather than fails, such as on a share that stops answering, holds the whole reload loop, so no
reminder is sent while it hangs. The notifier's cooldown still applies while the alert is open: a second
refused version, or a reminder, inside `[alerts].realert_seconds` of the last page updates the open
alert and does not page again. So a page can name an older class than the alert list shows, until
the next reminder pages. A cooldown longer than five minutes throttles some reminders. When the
engine resolves the alert itself, that ends the cooldown, so it does not hold back a refusal that
follows a fix. A resolve made by hand in the alert list does not end it.

**Restart only when the class says to.** That is `restart`, `no_issuer` or `retry`, or
`unproven_signature` or `uncheckable_signature` once you have checked the file, and only when the
event carries no `start_refuses`. With any other class a start can refuse the file too, and then
the engine does not come up. Two more points:

- A `retry` whose ERROR line says the reload could not stage the file. A start can need the same
  private copy and refuse too, so fix the temporary directory first (*The private copy is about
  the temporary directory*, above).
- `not_provable` is not in that list, although its remedy names a restart. A restart applies the
  file only where the hop already trusts the certificate the file carries. Otherwise a start
  refuses it, so give the setting a bare CRL.

**The alert resolves itself.** Its inverse, `crl_reload_applied`, pages nobody and cannot be a
rule's `event_type`. The engine raises it once the refusal no longer stands on that process:

- the file was applied to every hop that held an older copy;
- the file was put back to the bytes those hops hold;
- no hop holds the file any more.

A file the engine cannot read resolves nothing, and neither does a reload pass that fails. The
engine also resolves its open alerts when it stops, because a restart builds every hop from the
file. An engine that dies without stopping leaves its alert open (vault BACKLOG #3543). Its next
start under the same identity resolves it at the first reload pass that judges the file, if a
hop still holds the file and the engine refuses nothing in it. Resolve any other in the alert list: one for a file no hop
holds now, and one raised under an identity that changes on every start, as an unpinned cluster
node's does. A
rule cannot attach a `control_action` to `crl_reload_refused`, because it is not a connection-scoped
event.

Until a hop is current, the expiry scan judges the copy it holds as well as the new file. So the
expiry alert does not clear on the file alone, and its date can be the held copy's rather than the
new file's. When it is, the notifier event carries `held_copy` set to `true` (vault BACKLOG #2319). Its `detail`
names the setting whose hop holds the copy, and says what to do: wait for the reload, fix the file, or
restart. The log line says the same. A replaced file that is not near expiry raises no expiry alert. Each
scan still logs a warning that a running hop holds an older copy, and why. If the file cannot be read,
the scan judges the held copy instead of skipping it.

**A held copy is matched by its file, not by its hop.** When two settings or connections name one
CRL file, each gets its own row, and a copy that one hop holds is reported under both. Each expiry
alert then lists the other rows in `shared_with`. Its `detail` names the setting that holds the copy, so
read that, not the row's label, to find the hop to restart. The scan's warning is not repeated for
each row (vault BACKLOG #3099). A pass logs it once, under the first row, and the line ends with
"The same file also serves" and the other rows. A later row still gets its own line in at least two
cases. One is a file that changed part way through the pass in a way that changes the line, such as
one that became unreadable. The other is a pass that could not group the rows by file.

**A CRL inside a CA file counts too, on an outbound hop that checks revocation** (vault BACKLOG
#2319). The outbound hops that resolve a trust anchor load `[tls].internal_ca_file`, or a
connection's own `tls_ca_file`, whole, CRL blocks included. So does the syslog forwarder with
`[logging].forward_tls_ca_file`. Once a CRL setting turns revocation checking on for that hop, those
CRLs are checked too, and past `nextUpdate` one refuses every peer under its issuer, except on a hop
that sets `tls_allow_expired`, as **CRL files** above says. The expiry scan watches
each one in a row labelled `held-crl:` and the CA file's path. The reload does not apply a changed CA
file, so a refreshed CRL inside one needs a restart, and the expiry alert's `detail` says so. The scan
judges the CA file's CRL (BACKLOG #3176). It checks each CRL's
signature against the CA the file lists for its issuer. It judges the CA file's CRLs as it did
before vault BACKLOG #5896 and does not apply that item's refusals, so a start can refuse a CA file
the scan passed. In at least these cases `detail` says to fix the CRL in the CA file before restarting.
The CRL is expired, not yet in effect, a delta CRL, unreadable, or proven badly signed. For a CRL
not yet in effect, `detail` offers a wait too. The hop's copy of that issuer's CRL may lapse before
the new one takes effect. Then waiting refuses that issuer's peers in between, so replace the CRL
instead. For a proven bad signature it says what a start says of a CRL setting: a handshake
OpenSSL judges by that CRL fails. The engine may still be unable to confirm the signature, short
of that proof. Then `detail` asks you to check the CRL, and claims no failure. The start's WARNING
cases above say why (BACKLOG #3512). Where only CA files load it, `detail` then says to restart.
Where a CRL setting names it too, as `[store].ssl_crl_file` can, the check comes before the
restart. A start judges that setting. A hop may still hold a stale copy through a CRL setting.
Only then does the restart wait for the reload's verdict. So after the CA-file step, `detail` says
to restart once the reload has applied the file. Or it gives a refused reload's remedy and reason.
The CA-file hop's restart follows, unless that remedy orders a restart of the engine with no
condition before it. A remedy that restarts only once a check passes, and says to fix the file
otherwise, is followed by it: the reload applies a fixed file to the CRL-setting hops alone. The scan
may log a WARNING that it could not check the signature of a later CRL in the CA file. It does so
only after a CRL that `detail` would ask you to check. Then `detail` does not ask for a check: it
says to replace the CRL before restarting. Put a CRL in the hop's CRL setting instead to have it
applied without a restart. The listeners, OIDC and AD load only the certificates from their CA
files, so a CRL there is ignored, as the CA file rows above say. The PostgreSQL store's
`[store].ssl_root_cert` is not watched this way: it records no held copy.

At least two cases still need a restart: a CRL inside a CA file, and a replacement refused under rule
3. A hop may hold a CRL from a path no setting above names, such as an inbound `tls_crl_file` given
through `env()`. The scan then adds a row for it, labelled `held-crl:` and the path. The
`[store].ssl_crl_file` hop builds a fresh context for every new pool connection and records no held
copy. If another setting names the same file, that file's row still reports those hops' copies. CRLs
share `warn_days` with certificates. So a CRL reissued more often than `warn_days` sits inside the
window and alerts on every scan.

One CRL in a CA file gets none of the `detail` remedies above: one that names a general name
`cryptography` does not support, such as an x400Address, in its authority key identifier or issuer
extensions. A start refuses that CRL in a CRL setting, and loads it from a CA file unjudged (vault
BACKLOG #3506). While a hop holds a copy of that CA file's CRLs that differs from the file, each pass
logs an ERROR that the scan could not judge the copies live hops hold. The row is then dated by the
file alone, so an alert for it has an empty `detail`, and a held copy that lapses sooner than the
file raises no alert of its own.

| Key | Type | Default | Notes |
|---|---|---|---|
| `warn_days` | int | 30 | alert when a served cert expires within this many days; **`0` disables** the monitor. `0`, or any value below `30`, is named as the security loosening `cert_monitor.warn_days` at every start and in `GET /security/posture` (BACKLOG #2227) |
| `check_interval_seconds` | num | 43200 | rescan cadence (default 12h); the per-cert re-alert throttle for a watched file is `[alerts].realert_seconds`, and a service caller's expiring client certificate is re-alerted at a handshake no more often than once per this interval. Must be a finite number `> 0`. A value above the default is named as the security loosening `cert_monitor.check_interval_seconds` while `warn_days` is above `0` ([SECURITY-LOOSENING.md](SECURITY-LOOSENING.md)) |
| `crl_max_reloads` | int | 10000 | how many replaced copies of one CRL file a running hop takes before it refuses the next and asks for a restart (BACKLOG #299). Must be above 0. The CRL reload reads it even when `warn_days` is `0`. The default outlasts a year of hourly CRLs (8,760). **What each held copy costs**, measured on CPython 3.14 / OpenSSL 3.5.7: about four times the CRL file's size plus about 1.5 KB of memory. Each handshake takes about 2 microseconds longer per copy held for its issuer. So 10,000 copies of a 1 KB CRL hold about 40 MB and add about 20 ms to each handshake. Lower it for a large CRL that is reissued often. |

```toml
[cert_monitor]
warn_days = 45            # start warning 45 days out

# The rule below only does anything alongside a configured transport — a `[[alerts.rules]]` in a file
# with no [alerts] block is silently inert (the notifier is never built). Declare the webhook here:
[alerts]
webhook_url = "https://hooks.example.com/services/XXX"

# Page (don't just email) when a served cert is close to expiry.
[[alerts.rules]]
event_type = "cert_expiry"
severity = "critical"
transports = ["webhook"]
```

### `[secrets]` — connector `SecretProvider` selection
Selects **how a named connector credential is sourced** ([ADR 0019](adr/0019-pluggable-keyprovider-hsm-kms-vault.md)
§5) — from an external secrets backend **instead of** a `MEFOR_*` env var. The connector-secret twin of
[`[store].key_provider`](#store) (which sources the store DEK).

| Key | Type | Default | Meaning |
|---|---|---|---|
| `provider` | str | `none` | `none` \| `env` \| `vault`. **`none` (default) consults no provider — every credential stays env-sourced (byte-identical).** `env` resolves a reference as an env-var name; `vault` reads **Vault KV v2** behind the lazy `[vault]` / `hvac` extra (the **same** dependency the store's Vault `key_provider` uses — no new dep). Names a *provider*, not a secret. |
| `vault_revocation_attested` | bool | `false` | the `[secrets]` twin of [`[store].vault_revocation_attested`](#store), for the **secrets Vault** the `vault` provider reads. A separate flag, because the two sections may name two Vaults. Without it, the client build refuses a secrets Vault that is off the box, under the rule that row gives. Named as `secrets.vault_revocation_attested`. Env: `MEFOR_SECRETS_VAULT_REVOCATION_ATTESTED` |
| `vault_revocation_attested_reason` | str | — | **required** with the flag, under the rules the `[store]` row gives. Env: `MEFOR_SECRETS_VAULT_REVOCATION_ATTESTED_REASON` |

A provider is consulted **only** for a credential whose per-credential `*_secret` reference is set — today
`[auth].ad_bind_password_secret` and `[alerts].email_password_secret` (the wired points); the SQL Server
store password is seam-only (managed identity is preferred there). A reference is `"<kv-path>"` or
`"<kv-path>#<field>"` for `vault` (field defaults to `value`; KV mount from `MEFOR_SECRETS_VAULT_KV_MOUNT`,
default `secret`); Vault address/token come from `MEFOR_SECRETS_VAULT_ADDR` / `MEFOR_SECRETS_VAULT_TOKEN`,
and both are required: an unset or empty one is refused, naming the variable, and hvac's own
`VAULT_ADDR`, `VAULT_TOKEN` and `~/.vault-token` are never read (BACKLOG #2851). The token may come
from the secrets directory below instead; on Windows, supply it only there. Point
`MEFOR_SECRETS_VAULT_CA_FILE` at the PEM of the CA that issued your Vault server's certificate to verify that hop against your own PKI instead of the
public bundle `requests` ships with (BACKLOG #1180; the store KeyProvider's twin is
`MEFOR_STORE_VAULT_CA_FILE`) — a path, not a secret, and unset leaves the hop exactly as it was.
**A web proxy reaches both Vault clients with no engine setting.** They honour `HTTPS_PROXY`,
`HTTP_PROXY`, `ALL_PROXY` and `NO_PROXY`, and the Windows or macOS system proxy. `serve` names
such a proxy at start; [`[egress]`](#serve-names-an-environment-proxy-at-start) says which proxy
each Vault address can use. Through an `https://` proxy,
the TLS leg to the proxy uses the same approved suites as the Vault leg. It is verified against the
same anchor too: the CA file when one is set, so the proxy's certificate must chain to it, and the
public bundle otherwise. There is no separate proxy anchor, on purpose (BACKLOG #2318). The proxy
leg does not protect the token; the Vault leg's own TLS, end to end inside the tunnel, does. So for
a proxy whose certificate comes from another CA, use an `http://` proxy in front of the `https://`
Vault address. **Do not add the proxy's CA to the Vault CA file:** the Vault leg would then accept
a certificate that CA issued for the Vault host name. An `http://` Vault address through an
`https://` proxy is **refused**, because that leg could not be verified. Use an `https://` Vault
address (BACKLOG #300). `NO_PROXY` is not a way around it either: a remote `http://` Vault reached
directly is refused too, as the next paragraph says.
**Each Vault client refuses a Vault address that is not `https://`** (BACKLOG #2317). That holds
for at least the KV secret provider here, the store key provider and the Transit cipher. It covers
a direct `http://` address and one behind an `http://` proxy. The address it judges is always the
hop's own `MEFOR_*_VAULT_ADDR`, since no client is built without one, together with the proxy the
request would use. The one `http://` address allowed is a loopback Vault that the client reaches with no
proxy, because that hop stays on the box. Loopback is decided without DNS: the name `localhost` or
a loopback IP literal, and no other name, whatever it resolves to. An address that does not read as
one well-formed URL is refused too. The refusal comes when the client is built, as the provider's
own fail-closed error, and again before each send in case a proxy appeared since. Its text names no
part of the address, and `[security].enforcement` does not relax it. An `https://` Vault behind an
`http://` proxy is still allowed by this rule: the token rides inside the TLS tunnel to Vault.
**Every proxied Vault hop needs the revocation attestation, though** (vault BACKLOG #2983). An
`https://` Vault is on the box only when it is a loopback host reached with no proxy. Any other
`https://` Vault, a loopback one behind a proxy included, is refused when the client is built
unless that Vault's `vault_revocation_attested` pair is set: the row above for this provider,
and [`[store]`](#store) for the key provider and the Transit cipher. That is the rule under
`[security].enforcement = enforce`; the [`[store]`](#store) row says what a `warn` instance
does. So a proxy that reaches a
Vault client from the environment can turn a hop that worked into one that is refused.
**A proxy URL that carries credentials must be `https://`** (BACKLOG #2547). requests sends a
`user:password@` from the proxy URL to the proxy itself. Through any proxy that is not `https://`,
those credentials cross the network in cleartext. So the Vault clients refuse such a proxy,
whatever the Vault address and wherever the proxy is, loopback included. Any `@` in the proxy URL
counts as credentials. The check reads the proxy variables in either case, `ALL_PROXY` and the
Windows system proxy. It refuses at the same two points and in the same form as the rule above.
Its text names no part of the proxy URL, and `[security].enforcement` does not relax it. Use a
proxy that takes no credentials in its URL. An `https://` proxy clears this check alone: the urllib
hops can still refuse a credential in a proxy URL.
**A proxy URL requests cannot read or send is refused too** (vault BACKLOG #3454), whatever its
scheme. That includes, at least, a URL with a user name and a password where either one is not
Latin-1 text, which is how requests sends them. requests' own error for such a URL can carry the URL or its credentials, so the
refusal is fixed text instead, at the same two points and in the same form.
**Fail-closed:** a reference with `provider = none`,
an unknown provider, a missing `[vault]` extra, or an unresolvable/empty secret raises at load/connect —
never a blank credential; the value is never logged.

#### The secrets directory, `MEFOR_SECRETS_DIRECTORY`

A secret-class setting can come from a file instead of an environment variable
([ADR 0214](adr/0214-a-secrets-directory-and-one-accessor-for-the-engine-s-secret-class-settings.md),
vault BACKLOG #2595). Set `MEFOR_SECRETS_DIRECTORY` to an absolute path. It is a path, not a
secret. Each file in that directory holds one setting and is named exactly as its variable is:
`MEFOR_STORE_PASSWORD`, `MEFOR_AUTH_AD_BIND_PASSWORD`, `MEFOR_AUTH_OIDC_CLIENT_SECRET`,
`MEFOR_AUTH_OIDC_CLIENT_PRIVATE_KEY`, `MEFOR_AUTH_OIDC_CLIENT_PRIVATE_KEY_PASSWORD`,
`MEFOR_ALERTS_EMAIL_PASSWORD`, `MEFOR_API_TLS_KEY_PASSWORD`, `MEFOR_STORE_VAULT_TOKEN`,
`MEFOR_SECRETS_VAULT_TOKEN`, `MEFOR_AI_API_KEY`, or `MEFOR_VALUE_<KEY>` for an `env()` value.

- **A file wins over its variable.** With no file for a setting, the variable is read as before.
  Unset, no directory is read at all.
- **The engine refuses, at every `[security].enforcement` setting,** a directory or a file in it
  that a known broad group (at least Everyone, Authenticated Users and the local Users group; on
  POSIX, a group or other read or write bit) can read or change, a directory in which such a
  group may delete a file (Windows `FILE_DELETE_CHILD`), and a link, on every platform. On POSIX
  it also refuses a directory or file owned by an account other than the engine's own or root,
  and one held in a directory that such an account owns or that a group or other may write
  without the sticky bit, since any account that may write it may replace what it holds. On
  Windows it also reads the folder that holds the directory, as [PHI.md](PHI.md)
  section 2, *The folders above a key file*, states for a key file, except where ADR 0214's
  amendments say no such folder is read, such as at some drive roots. It also
  refuses a relative path, a file that is not a regular file, a file named for no setting above
  (an `env()` file name is letters, digits and underscores after the prefix), two `env()` files
  whose names differ only in case, an empty file, one that is not UTF-8, and one over 64 KiB. A
  file whose name starts with `.` is ignored. Every load of the settings, by any command, checks
  the directory, every file name in it, and every file named for a setting above, even one nothing
  else reads. A `MEFOR_VALUE_*` file's access and contents are checked only when the `env()` values
  are read: at a `serve` start and on each reload, by `messagefoundry check`, and by
  `messagefoundry connection upsert` and `remove`, at least. A command that loads the settings and
  not the `env()` values does not check them. A refusal names the setting's file and never its value; a file
  named for no setting is cited by its position, never spelled, since its name may be a value.
- **On Windows the access check is a list of known broad groups.** It does not refuse one named
  account that can write the directory, the way the config-directory checks do. Do not
  rely on this check alone. Restrict the secrets directory and every folder above it yourself,
  as below.
- **The store key is not read from here.** A file named `MEFOR_STORE_ENCRYPTION_KEY` or
  `MEFOR_STORE_ENCRYPTION_KEYS_RETIRED` is refused. Keep the key in a DPAPI-protected key file,
  [`[store].encryption_key_file`](#store).
- A trailing line break is dropped; any other character, a space included, is part of the value.
- The files are plain, protected by their access list alone. A variable a library reads for
  itself, such as `PGPASSWORD`, is not read from here. The engine reads no `VAULT_TOKEN` at all
  (BACKLOG #2851).

**Where the directory is.** The engine reads the path `MEFOR_SECRETS_DIRECTORY` names and has no
default; where to put it is the platform's choice (ADR 0214, slice C). Name it by its real path:
a junction or link in any folder above it is refused, whoever can change it, such as the link
`C:\Users\All Users` on Windows or `/var` on macOS, and so are a Windows folder another volume is
mounted on, a Windows `subst` drive or other drive letter defined to stand for a folder, a
device path such as `\\?\GLOBALROOT` that is not a drive letter, share or volume path, a path
part with a stream suffix such as `::$INDEX_ALLOCATION`, and a `..` in the path (BACKLOG #4708). A folder above it that is a reparse
point of a kind the check cannot read, as a cloud-synced folder such as OneDrive's can be, is
refused too: move the directory out of it.

- **A Windows service.** `install-service.ps1` creates it with this access list and names it to
  the service as `MEFOR_SECRETS_DIRECTORY`; [SERVICE.md](SERVICE.md) says which path it picks. The
  access list, whether the installer writes it or you do: inheritance
  off, SYSTEM and Administrators full control and the service account read, and nothing else,
  except as the Vault Agent route below says. Make each grant inheritable by files (`(OI)` in
  `icacls` terms): a file an administrator creates in the directory then gets the service account's
  read, where a grant that is not inheritable leaves the new file unreadable to the engine.
- **POSIX.** Make it mode `0700` and each file `0600`, owned by the engine's account, as real
  files and directories rather than links. Keep it in a folder owned by root or the engine's
  account that no group or other account may write, unless that folder has the sticky bit.
- **A container.** Mount a host directory read-only, as `docker/compose.yaml` shows for
  `/run/mefor/secrets`, and own it as the TLS directory there is owned: uid 10001, the directory
  `0700` and each file `0600`. The engine refuses a directory or file whose mode has a group or
  other read or write bit, or that an account other than the engine's own or root owns, and a
  bind mount keeps the host's modes and owners, so a mode the runtime sets on a path it creates
  for you passes only when it has no such bit. A Kubernetes Secret volume serves each file as a link, so it is refused here.
- **systemd credentials.** A unit can point the variable at its credentials directory with
  `Environment=MEFOR_SECRETS_DIRECTORY=%d` and one `LoadCredential=` per setting, the credential
  named as the variable. That is not measured here; Linux is not a supported v1 deployment target
  ([SYSTEM-REQUIREMENTS.md](SYSTEM-REQUIREMENTS.md)). Check the directory's and files' modes and
  owners against the rule above before you rely on it.

**A Vault token in this directory** (BACKLOG #2851). The Vault clients never read
`~/.vault-token`, and no setting names a token file: the token is the file named
`MEFOR_STORE_VAULT_TOKEN` or `MEFOR_SECRETS_VAULT_TOKEN` here.

- **On Windows, an administrator writes that file by hand.** That is the only route offered for a
  Vault token on Windows, apart from the dedicated-account agent route below. It needs no agent,
  no extra account and no LocalSystem. Never put the token in the service's environment
  ([why](SECURITY-LOOSENING.md#store_key_in_service_environment-service_environment_unobservable-and-secret_in_service_environment-secrets-in-the-windows-services-environment)).
  The file does not renew itself: replace it before the token expires.
- **On Windows, a SYSTEM scheduled task is not offered.** A scheduled task or script running as
  SYSTEM that writes or copies the token into this directory is a LocalSystem writer by another
  name, on any install.
- **When a replaced file is used**, whoever wrote it. For the `vault` key provider the engine reads
  the file at least at every store open and every DR backup pass, and for
  `[secrets].provider = "vault"` at every secret read. The `vault_transit` cipher reads it once,
  when the store opens, and builds every one of its Vault clients from that token: one used by
  the thread that builds the cipher, one for any other thread when it first needs one, and a new
  one on a thread's next Transit request after a store that holds the cipher closes
  (BACKLOG #5963). None of those builds reads the file again, so a token replaced
  after the store opens is not used until the next start, and once the token it holds expires,
  every Transit call fails. So under `vault_transit`, restart the engine after each replacement.

**A Vault Agent sink can write that file, where this route is offered.** A site running Vault
Agent auto-auth points the agent's file sink at the file, and leaves the sink unwrapped and
unencrypted, so the file holds the bare token. The file is held to
[the directory's rules](#the-secrets-directory-mefor_secrets_directory).

- **POSIX.** The file is mode `0600` owned by the engine's account, so the agent writes it as
  that account, with the sink's `mode` set to `0600`: a group bit, as in the agent's default sink
  mode, is refused.
- **Windows, the engine on its virtual account `NT SERVICE\<ServiceName>` (a default install):
  not offered.** Do not add write rights in this directory for any other account, the agent's
  included, and do not run the agent as an account that can already write here, at least
  LocalSystem and any member of Administrators. The administrator-written file above is the
  route.
- **Windows, a dedicated account the site already chose.** A site that already runs the engine
  under a dedicated account, chosen for other reasons, may run the agent as that same account,
  which then needs the right to create and delete files in this directory, since the agent may
  write a temporary file and rename it over the sink. This route is not a reason to leave the
  virtual account ([SERVICE.md](SERVICE.md#restrict-the-service-token) says what leaving it
  costs).
- **Windows, any other account, for the engine or the agent: not offered.** That covers
  LocalSystem (`-AllowLocalSystem`), another virtual account, and a built-in account other
  services share, such as NetworkService, where a right in this directory would reach every
  service that runs as it.
- **A shared account is a shared trust.** Where the agent and the engine share an account, code
  running as the engine can replace any setting the directory supplies and can read the agent's
  own auto-auth material. Keep that material out of this directory: a file whose name starts
  with `.` is skipped there, not refused.

Where the sink route is used:

- **The agent's own writes can be refused for a moment.** If the agent writes a temporary file
  beside the sink before renaming it into place, any read that lists the directory at that moment
  is refused, since the directory refuses a file named for no setting. That refusal covers every
  setting the directory supplies, not only the token, and can stop a start, a reload or a backup
  pass. Each such read fails closed; run it again.
- **Before the agent's first write there is no file,** so the environment variable is read, as
  for any setting with no file. Leave `MEFOR_*_VAULT_TOKEN` unset in the service's environment,
  so an engine started before the agent has logged in refuses rather than use a stale token.

### `[secret_rotation]`
Periodic **secret-rotation reminder** ([ADR 0019](adr/0019-pluggable-keyprovider-hsm-kms-vault.md) §5.1) —
the secret-side twin of [`[cert_monitor]`](#cert_monitor). A TLS cert carries its own expiry, but a
long-lived secret (the **store data-encryption key** today; connector credentials in a future
`SecretProvider`) has none, so a stale key can sit unrotated with no in-engine signal. The engine
periodically compares each tracked secret's operator-recorded **last-rotated date** against its **max
age** and raises the rotation-due alert (an [`[alerts]`](#alerts) event) when it is overdue or within
`warn_days` of due. **Route it as `event_type = "secret_rotation"`** — that is the wire name the rule
validator accepts; the longer `secret_rotation_due` is the internal `AlertSink` method name and is
**rejected at config load** if you write it in a rule. It reads only the rotation
**dates** you configure here — **never any secret value** (PHI-free). It never *rotates* a key (run
`rotate-key` for that). For every secret class except the store DEK it is a reminder only, unless you
opt that class into `enforce_secret_expiry_classes` (below).

**The store DEK's calendar expiry is ENFORCED** (ASVS 13.3.4, BACKLOG #1004). Under
`[security].enforcement = enforce` with a keyed store, a DEK past `store_key_max_age_days +
enforce_grace_days` escalates its alert at restart (`enforced = true`) **and refuses to start the
engine**. A DEK whose age cannot be determined, with no `store_key_last_rotated` set, refuses on the
same rule: an undetermined age is not a young one. At least two causes leave it undetermined: the
rotation-meta reconcile failed, or the store keeps no rotation stamps (it lacks the
`SecretRotationMetaStore` slice, which all three shipped backends implement). On such a store the engine
runs the store-key expiry refusals over empty stamps, so under enforce it refuses to start unless
`store_key_last_rotated` holds a date no more than `store_key_max_age_days` plus `enforce_grace_days`
days before today, or `enforce_store_key_expiry = false` (the loosening below, named in the boot
posture). The engine checks only that date and cannot verify it is the key's real rotation date.
`rotate-key` records no date on such a store, so after a rotation record its day in
`store_key_last_rotated`. The start warns with the same remedy; the *Backend note* under *Rotation
schedule* in [ASVS-L2-PHASE0-CHANGES.md](ASVS-L2-PHASE0-CHANGES.md) is the record (BACKLOG #6690). This
matches the same key's **usage** ceiling, which has always refused unconditionally at 2^32 encrypts. Set
`enforce_store_key_expiry = false` to keep the alert and drop the refusal; that is a **security
loosening** and it is named on every boot and in `GET /security/posture`.

**The other secret classes refuse only if you opt them in** (ASVS 13.3.4, BACKLOG #1932). List a class
in `enforce_secret_expiry_classes` and the same rule applies to it. Under `[security].enforcement =
enforce`, a listed class the engine holds that is past `secret_max_age_days + enforce_grace_days`
refuses to start the engine, with an `enforced = true` alert. So does a listed class the engine holds on
a keyed store with no recorded age, which means the rotation-meta reconcile failed. The error names each
class, its age, the limit and the two ways out. Rotate the secret, and the next start detects the new
value and resets its clock. Or remove the class from the list, and it goes back to alert-only. The list
ships empty, so a class you do not list only alerts, as before. "Alert-only" holds while `warn_days` is
above `0`; with `warn_days = 0` the periodic reminder is off and an unlisted class does not alert at all. Under `enforcement = warn` the list does
nothing but log a warning. A keyless store, and a `vault_transit` store, fingerprint no secrets, so
the engine tracks no non-DEK class there at all. On those stores the list refuses nothing, **and no
non-DEK class raises a rotation alert either**, listed or not; the engine logs a warning saying so
(BACKLOG #2320).

Valid entries are `MEFOR_STORE_PASSWORD`, `MEFOR_AUTH_AD_BIND_PASSWORD`, `MEFOR_ALERTS_EMAIL_PASSWORD`,
`MEFOR_AUTH_OIDC_CLIENT_SECRET`, `MEFOR_AUTH_OIDC_CLIENT_PRIVATE_KEY`,
`MEFOR_AUTH_OIDC_CLIENT_PRIVATE_KEY_PASSWORD`, `MEFOR_API_TLS_KEY_PASSWORD`, `MEFOR_STORE_VAULT_TOKEN`,
`MEFOR_SECRETS_VAULT_TOKEN`, `MEFOR_AI_API_KEY`, and `connector`. `connector` covers every per-Connection
`env()` credential, since their names are yours and unknown at load. Any other name is refused at config
load, and so is `MEFOR_STORE_ENCRYPTION_KEY`, which has its own knob.

The store DEK is tracked **live-by-default** (ASVS 13.3.4): a keyed start records a non-secret
tracked-since stamp (the DEK key-id + first-seen date) in store meta and watches the DEK off it, so
`store_key_last_rotated` is an **override**, not a prerequisite. Not every keyed start stamps. A start
writes no stamp for a key an unfinished `rotate-key` run is recorded against, nor, on a store with a
keyed audit chain, for a changed key that chain has not been rolled to; it opens the rotation record
for that key instead, or keeps one already open for another key, and the key's age runs from the
prior stamp, or from the record where there is none, until a run completes (BACKLOG #3737, #4942;
[PHI.md](PHI.md) says when each applies). Under `enforcement = enforce` that date can refuse a start.
Where no run can roll the chain, setting `store_key_last_rotated` is one way out; [PHI.md](PHI.md)
names at least one other. The connector/AD/SMTP/Vault/OIDC
credentials the engine holds are tracked too — each fingerprinted with a keyed MAC sealed as a
store-cipher cell, its clock reset when the secret no longer matches it (rotation auto-detected). A store
key rotation re-seals the cells and resets no clock, and a cell the engine cannot read keeps its dates
(BACKLOG #3472, [ADR 0213](adr/0213-seal-the-secret-rotation-fingerprint-as-a-store-cipher-cell.md)).
A `vault_transit` or keyless store fingerprints none of them. A 14-day look-ahead applies once a secret is
tracked; set `warn_days = 0` to disable the reminder.

| Key | Type | Default | Notes |
|---|---|---|---|
| `warn_days` | int | 14 | alert when a tracked secret is due within this many days; **`0` disables** the reminder. `0`, or any value below `14`, is named as the security loosening `secret_rotation.warn_days` at every start and in `GET /security/posture` (BACKLOG #2227) |
| `check_interval_seconds` | num | 86400 | rescan cadence (default 24h); the per-secret re-alert throttle is `[alerts].realert_seconds`. Must be a finite number `> 0`. A value above the default is named as the security loosening `secret_rotation.check_interval_seconds` while `warn_days` is above `0` ([SECURITY-LOOSENING.md](SECURITY-LOOSENING.md)) |
| `store_key_last_rotated` | str | — | ISO `YYYY-MM-DD` the store DEK was last rotated; **unset ⇒ the DEK is still tracked live-by-default** off a persisted first-seen stamp (this date is an override) |
| `store_key_max_age_days` | int | 365 | rotate the store DEK within this many days of its effective last-rotated (the operator date if set, else the persisted stamp) |
| `secret_max_age_days` | int | 365 | max age for the **non-DEK** tracked secret classes (connector/AD/SMTP/Vault/OIDC), alerted this many days after their last observed fingerprint change |
| `enforce_grace_days` | int | 30 | under `[security].enforcement=enforce`, a DEK older than `store_key_max_age_days + this` escalates its rotation alert **and refuses to start** (see `enforce_store_key_expiry`) |
| `enforce_store_key_expiry` | bool | `true` | under `[security].enforcement=enforce`, a store DEK past `store_key_max_age_days + enforce_grace_days` — or one whose age cannot be determined — **aborts engine start**. `false` keeps the alert, drops the refusal, and is reported as a **security loosening** |
| `enforce_secret_expiry_classes` | list | `[]` | non-DEK classes whose calendar expiry **aborts engine start** under `[security].enforcement=enforce`, past `secret_max_age_days + enforce_grace_days` or with no recorded age. Entries are the `MEFOR_*` class names above or `connector`; an unknown name is refused at load. Empty keeps every non-DEK class alert-only |

```toml
[secret_rotation]
store_key_last_rotated = "2026-01-15"   # when you last ran rotate-key
store_key_max_age_days = 365            # remind me a year later
warn_days = 30                          # start 30 days ahead
# Optional: also refuse to start on an expired AD bind password or connector credential.
# enforce_secret_expiry_classes = ["MEFOR_AUTH_AD_BIND_PASSWORD", "connector"]

# As above: without a configured transport the rule is inert, so declare the email one here.
[alerts]
email_smtp_host = "smtp.example.com"
email_from = "alerts@example.com"
email_to   = ["oncall@example.com"]

# Notify when the store DEK is overdue for rotation.
[[alerts.rules]]
event_type = "secret_rotation"          # the WIRE name — "secret_rotation_due" is rejected at load
severity = "warning"
transports = ["email"]
```

### `[cluster]` — active-passive HA coordination (Track B)
**Server-DB-backed.** Introduces the multi-node coordination seam — a `nodes` table, a per-node
heartbeat, (Track B Step 4) **leader election**, and (Step 6) **cross-node reference + config-reload
convergence** — *without changing single-node behavior*. It runs as **active-passive** HA: one leader
runs the whole graph, a standby takes over on failure. (The horizontal **active-active** scale-out path
— per-lane ownership running the graph on every node — was **dropped (2026-06-18) and its code removed**;
it is not a planned milestone.) With
`enabled = false` (the default) the engine uses a no-op coordinator and runs **byte-identically** to
before. Enabling it requires a **server-DB** store **and** `[store].pool_size >= 2` — a clustered node
drives concurrent background work (the membership/lease-renewal maintenance loop + the per-stage workers)
against the pool, so a pool of 1 would serialize everything (prefer `>= 3`). A cross-section validator
refuses either violation at config load. Two backends qualify:

- **`postgres`** — the full coordinator: leader election, the row leases, and the leader reclaim sweep,
  run as active-passive HA (the leader runs the graph; a standby takes over on failure).
- **`sqlserver`** — **active-passive too**: the same self-fencing leadership lease (one leader drains
  the graph; a standby takes over on failure). A single active node (the leader) processes at a time, so
  the `reclaim_expired_leases` background sweep below applies on Postgres; on-promotion recovery covers
  both backends.

SQLite remains single-node (cluster coordination is refused on it).

With `[cluster].enabled` on Postgres, **leader election is built** as a **self-fencing lease**
(Workstream A2): exactly one node across the cluster holds the `leader_lease` row and is the
**leader** — it renews the lease every `heartbeat_seconds` (to `DB_now + leader_lease_ttl_seconds`,
on the database's own clock so node clock skew is irrelevant to who may hold it), and a standby
acquires only once that lease has **expired**. A leader that cannot renew within
`leader_fence_timeout_seconds` (which must be `< leader_lease_ttl_seconds`) **self-fences** — it stops
acting as leader *before* the lease can expire and a standby acquire it, so a network-partitioned old
leader never double-processes (the split-brain guard). The leader-gated **WRITE** work runs on
that one node (reactive-by-polling, so failover is automatic on the next tick):
- **`[retention]` shared-store phases** (the store purges, WAL checkpoint and VACUUM) — leader-gated.
  A standby runs retention's host-local phases, the `app_log_days` sweep and `app_log_compress_days`
  compression on its own `[logging].log_dir`, and writes the `retention_purge` audit row on the
  leader's rule, at least for a pass that deleted or compressed a file (BACKLOG #6526).
- **the lease-reclaim sweep** — the leader periodically calls `reclaim_expired_leases` (cadence
  `reclaim_interval_seconds`) to recover **crashed** nodes' in-flight rows (only rows whose lease has
  *expired*, never a live sibling's). In clustered mode the engine therefore **skips** the
  single-node unconditional `reset_stale_inflight` startup recovery, which would steal a live
  sibling's in-flight rows.

**Poll-source intake is leader-gated (Track B Step 4b).** A **poll** source — `file` (a watched
directory), `database` (a polled table), `remote-file` (an SFTP/FTP directory) — reads a **shared
external resource**: if more than one node polled it, the same file/row would be ingested twice. So
only the **leader** polls a poll source. Under active-passive HA the whole graph — **listen** sources
(`mllp`, `tcp`) and all the **staged-queue workers** (router / transform / delivery) alike — runs on the
**leader only**; a standby binds no listeners and runs no workers (so poll-source gating is
belt-and-suspenders, and the queue's `FOR UPDATE SKIP LOCKED` + row leases serve intra-node concurrency
and failover recovery rather than concurrent multi-node draining). The brief overlap during a leadership
transition (the old leader's last in-flight poll vs. the new leader's first) is bounded by the same
at-least-once guarantees that cover a crash mid-poll — the file rename, the database source's
mark-after-hand-off, and the downstream queue's idempotent handoff make a re-read a tolerated
duplicate, never data loss. For a `database` source at least two shapes break that: a
`poll_statement` that writes, which the read-only test on it does not always catch, and a
high-water-mark `mark_statement`, in at least the cases the
[Database source](CONNECTIONS.md#database-source--databasepoll) section names. When the source has a
`mark_statement`, each node stops its poll at a row whose handler failed (BACKLOG #4921); with none,
the poll goes on to the next row. That stop covers the handler-failure path alone, not
high-water-mark loss outright: a node's mark can still move the cursor past a row no node handed
off, at least a row it skipped as one it could not turn into a body. The
worst-case transition window is bounded by the lease timing: a partitioned leader keeps polling until
it self-fences (within `leader_fence_timeout_seconds`), and a standby cannot take over until the lease
expires (`leader_lease_ttl_seconds`) — and `fence < TTL` guarantees the old leader has stopped first.
For a
`database` source the row claim is the operator's `mark_statement`, run per row after the handler
returns, so a row read twice in the transition window is a duplicate. `poll_statement` must not
write; [`CONNECTIONS.md`](CONNECTIONS.md#database-source--databasepoll) says why and what is refused
(BACKLOG #2178). The engine owns the atomic rename only for file sources.

If the leader stops cleanly it expires its lease so a follower acquires leadership at once; if it
crashes or is partitioned, the lease ages out and a follower acquires after at most
`leader_lease_ttl_seconds`. **Single-node operation is unchanged** (the no-op coordinator is always
leader, so every poll source always scans, runs the unconditional startup reset, and spawns no leader
sweep).

**Per-lane FIFO survives failover.** Because the graph runs on the **leader only**, per-lane FIFO is
naturally serialized by that single processor — there is no concurrent multi-node draining of a lane to
reorder. Across a failover the order still has to be preserved for a lane whose head was in flight on the
crashed/fenced prior leader: the ordinary FIFO claim (`claim_next_fifo`) reclaims that **stranded head**
— this lane's expired-lease inflight row, back to pending **in the same transaction, before the head
SELECT** — so the recovered head blocks the lane rather than being skipped, and a later row can never
deliver ahead of it (the recovery does not wait on the leader's periodic sweep). This **replaced** the
dropped active-active per-lane lease mechanism (the removed `lane_leases` table / per-lane ownership). The
wall-clock row lease carries the NTP assumption: keep `[store].lease_ttl_seconds` comfortably above clock
skew + the claim cadence. **Single-node is byte-identical** (the no-op coordinator is always leader);
SQLite and SQL Server behave the same single-active-processor way.

**Cross-node convergence is built (Track B Step 6).** Two shared-state concerns now converge across
nodes automatically:
- **Reference sets** — materialize-from-source is **leader-gated** (only the leader re-reads the
  external file/DB source and writes the shared, versioned snapshot), and **every** node then
  **read-throughs** that snapshot into its own in-process read cache via the store's
  `converge_reference_cache` (matching on the per-set version). So the external source is read **once**
  per cluster and no follower is left on a stale cache — replacing the prior "every node re-syncs" model.
  Single-node is byte-identical: the no-op coordinator is always leader (materializes every pass) and
  the convergence call is a no-op on SQLite (the sole writer's cache is always current).
- **Config reload** — an operator `POST /config/reload` on **one** node bumps a single-row
  `cluster_config` **version token**; every **other** node's config-convergence loop observes the higher
  version and reloads **its own** (identically-deployed) config dir to converge. The initiating node
  advances its applied version when it bumps, so it does **not** re-reload (no feedback loop). A
  `dry_run` never bumps; single-node never spawns the loop. This assumes **homogeneous config** across
  nodes (the token coordinates *when* to reload; each node reloads its own dir) — the same assumption as
  the dead-letter-missing-destinations/handlers startup sweeps.

> The coordination seam is **built**: leader election (self-fencing lease), leader-gated singletons +
> poll-source intake, failover-safe per-lane FIFO (the stranded-head reclaim above), cross-node reference
> + config convergence, transform-STATE cross-node read-through (Step 6b), and the read-only `/cluster`
> ops API (Step 7) — a one-time startup `INFO` summarizes the operational assumptions. This is the
> supported **active-passive** HA model (one leader drains the graph; a standby takes over on failure),
> on **Postgres or SQL Server**. The horizontal **active-active** scale-out path (many nodes processing
> concurrently) was **dropped (2026-06-18) and its code removed** — it is not a planned milestone. On
> both backends, failover recovers the prior leader's in-flight rows on promotion, safe because the old
> leader self-fences before its lease expires.

| Key | Type | Default | Notes |
|---|---|---|---|
| `enabled` | bool | `false` | turn on the coordination seam; requires a server-DB store (`[store].backend` = `postgres` or `sqlserver`) and `[store].pool_size >= 2` |
| `node_id` | str | _unset_ | override the auto id (`host:pid:hex`); pin for a stable identity / tests. Unset → reuses the store's lease owner-id, so node-id == owner-id. Pinned, a restarted node also settles the dual-control releases it left `executing` (SECURITY.md, "A restart settles its own leftover releases") |
| `heartbeat_seconds` | num | 10 | how often a node refreshes its `last_seen` heartbeat **and** renews its leadership lease (no separate leader-check knob). Must be a finite number > 0, so `inf` and `nan` are refused (BACKLOG #5771) |
| `node_timeout_seconds` | num | 30 | a node is considered dead when its `last_seen` is older than this (the `/cluster/nodes` freshness filter). The leadership **lease** — not this timeout — is what transfers leadership. A node applies the same test to its own last heartbeat to land: once that was issued more than this long ago, it stops leading and claims no lease until a heartbeat lands, since its siblings already read it as dead (BACKLOG #5710). So keep it above `heartbeat_seconds` by more than a heartbeat can take to land on a slow database, up to three times `lease_renew_timeout_seconds` before it is cancelled, or one slow heartbeat demotes a leader; the shipped 10 and 30 leave 20 s, against 13.5 s at the derived 4.5. Must be a finite number > 0, so `inf` and `nan` are refused (BACKLOG #5771), and must exceed `heartbeat_seconds` |
| `reclaim_interval_seconds` | num | 30 | how often the **leader** runs the lease-reclaim sweep that recovers crashed nodes' in-flight rows (followers no-op). Must be a finite number > 0, so `inf` and `nan` are refused (BACKLOG #5771) |
| `leader_lease_ttl_seconds` | num | 30 | the leadership lease TTL (active-passive self-fencing). The leader renews to `DB_now + this`; a standby acquires only once the lease has expired (on the DB clock, so node skew is irrelevant). Must be a finite number > 0, so `inf` and `nan` are refused (BACKLOG #5771) |
| `leader_fence_timeout_seconds` | num | 20 | a leader that can't renew within this (its own monotonic clock, no DB I/O) self-fences — the split-brain guard. Must be a finite number > 0, so `inf` and `nan` are refused (BACKLOG #5771), `> heartbeat_seconds`, and `< leader_lease_ttl_seconds` |
| `lease_renew_timeout_seconds` | num | *derived* | statement timeout on the leadership-lease acquire/renew round trip (ADR 0157 Inc 0). Without it the renew inherits `[store].command_timeout` (30 — the lease TTL itself, and unbounded when an operator takes the documented `command_timeout = 0`), so a renew issued just before this node self-fenced could still land and re-extend the lease it is standing down from. **Leave it unset** and it is derived from the **detection margin** `leader_lease_ttl_seconds - leader_fence_timeout_seconds - the fence tick`: half the margin, capped at 5.0 s and floored at 1.0 s. At the shipped 10/20/30 the margin is 9.0 and this resolves to **4.5**; tighten the fence/TTL pair and it tightens with them, so lowering all three timings proportionally needs no change here (on SQL Server the derived value can step down further, as below). Set it explicitly and it is **checked, not clamped**: it must be a finite number > 0 and strictly below the margin, or the engine refuses the config. A fence/TTL pair leaving **no margin at all** is refused whatever this is set to. **Both backends.** On SQL Server it bounds the acquire/renew call, and the other statements named below: its wait for a pooled connection (or `[store].acquire_timeout`, if shorter), and its statement, as the ODBC statement timeout. That timeout counts **whole seconds**, so the value is rounded down (4.5 runs as 4) and a value under 1 is refused on that backend. **The acquire/renew's wait and statement share one deadline of this value** (BACKLOG #5064): the wait gets at most this value less 1 s, but never under 1 s, and the statement timeout is then cut to the whole seconds the wait left, so 4.5 after a 0.6 s wait runs its statement at 3, and a whole-number value runs it at least 1 s short. A wait that leaves less than 1 s issues no statement, and that renew fails like a slow one. From 2 s up the statement timeout therefore expires within this value of the renew being issued, as on Postgres. Under 2 s the statement runs at 1 s whatever the wait took, since refusing it would refuse every renew at a 1 s value, so a renew can overrun this value by up to 1 s less its fraction. The cursor's creation before the statement and the COMMIT after it are outside the deadline. The other statements below keep two windows, each the full value, so each can take up to about **twice** this value, while the margin check above compares this value alone. So on that backend the engine also checks the wait (this value floored at 1 s, or `[store].acquire_timeout` if shorter) plus the whole-second statement timeout against the margin (BACKLOG #5979), counted as two windows even where the renew shares one deadline. A value you set whose sum reaches the margin is refused: an explicit 5.0 at 10/20/30 counts as 5 + 5 s of a 9.0 s margin, though its renew now runs within 5 s. A derived value whose sum reaches it is stepped down to the largest whole number of seconds that fits, so on SQL Server lowering all three timings proportionally can still change the clamp (5/10/15 leaves a 4.0 s margin and derives 2.0, which counts as 4 s, so it runs at 1.0). A fence/TTL pair that no clamp of at least 1 s fits is refused; at the stock `[store].acquire_timeout` that is at least every pair whose margin is 2 s or less. `serve` logs a warning at start-up when twice this value reaches the margin, which the shipped 10/20/30 does (twice 4.5 is the whole 9.0 s margin), because the COMMIT after the statement is outside the deadline. There neither this value nor `[store].command_timeout` is known to bound the commit after that statement: it is a call on the connection rather than a statement, and pyodbc's documentation describes its timeout as a statement timeout. That is a reading of pyodbc's documentation, not a measurement. The rollback after a failed claim is bounded on the event loop at this value floored at 1 s, and one that fails or runs past it discards the connection (BACKLOG #5066); the rollback itself may keep running on its executor thread until the driver returns. The heartbeat, the maintenance loop's config-version refresh and a stepdown's release write are bounded by this value in two windows, the wait and the statement, each up to about twice this value before its statement returns and about three times when its rollback runs, plus a COMMIT that, as for the claim, nothing is known to bound, so these are bounds on the borrow, statement and rollback, not on the whole call (BACKLOG #5064). A stepdown whose release write fails or misses this answers `503 release-unconfirmed`, as on Postgres. `stop()`'s release and `left` writes are bounded instead by its own shutdown bound, once on the event loop for each whole write and again at the driver. This bounds each statement, not the loop. On both backends the renew runs on a fixed cadence of `heartbeat_seconds` measured from the start of each tick, the heartbeat runs on its own timer at the same interval, and the config-version refresh runs once the renew returns, so neither adds its duration to the gap between two renews, and a slow renew or refresh does not delay the heartbeat (BACKLOG #5710). They still hold a pooled connection while the renew borrows one, so on a pool with no connection to spare they can still fail a renew. A tick whose previous heartbeat, or refresh, is still running defers it and logs a warning, and it runs again as soon as the running one ends. Each of the two is cancelled once it has run three times this value, so one that never returns, such as a hung COMMIT, cannot stop the heartbeat for good; a node whose heartbeat stops landing anyway stops leading (`node_timeout_seconds`). Nothing checks the renew's own cost against the fence at config load; at run time a renew that holds the lease but returns more than `leader_fence_timeout_seconds` after it was issued is not acted on: the node demotes, or stays a standby, and reads the membership. When another promotable node has a fresh heartbeat, it declines to claim for the lease TTL plus two heartbeats, so that node can take the lease, though not a sibling whose `acquire_delay_seconds` is longer than the two heartbeats: that would leave the cluster leaderless for the delay and then hand the lease to the least-preferred node; when none has, it claims again on its next tick, since a pause would only leave the cluster leaderless. A membership read that fails counts as such a node with no delay, so a lone node on a database too slow to answer it still pauses. It sends no lease write: the lease expires on its own, as after a self-fence, which keeps the margin the demotion teardown is budgeted against (BACKLOG #5711). At least the start-up registration and the engine's start-up config-version seed are not bounded by this value at all; their statements run under `[store].command_timeout`. The claim's wait for a pooled connection is no longer `[store].acquire_timeout` alone, so a renew on a pool too busy to lend one within this value fails like any other slow renew, and a leader whose pool is busy but healthy can self-fence sooner than it did under `[store].acquire_timeout`. On both backends a shorter `[store].command_timeout` still ends the statement first. **On Postgres it bounds every maintenance-loop statement, and a stepdown's release write** (BACKLOG #2523): the heartbeat, the renew, the config-version refresh and that write each wait for a pooled connection and run their statement under one shared deadline of this length, then get this long again to hand the connection back, so a statement cancelled on a hung server frees its connection within it rather than never. The wait for a connection counts against this value, so a renew on a pool too busy to lend one in time fails like any other slow renew. A stepdown whose write misses it answers `503 release-unconfirmed`, which a retry re-sends. On Postgres the coordinator's statements outside that loop, such as the start-up registration, an operator's config-version bump and the membership and lease reads behind the API, are bounded by `leader_fence_timeout_seconds` instead. Not every start-up statement is: the engine's start-up config-version seed runs through the refresh's own call, so it is bounded by this value, unlike on SQL Server, where the seed calls the unclamped read |
| `acquire_delay_seconds` | num | 0 | **leader-preference handicap** (ADR 0096, per-node). Seconds this node waits PAST the lease-expiry time before it may take over an **expired** lease, so a preferred (`0`) node wins the routine take-over race. NEVER delays a renewal by the current leader, and only ever makes a node claim later — so it can't open a two-leader window. Governs take-over of an expired lease only (the first election on an empty table is a plain race). Must be between `0` and `3600` (an hour); the engine refuses anything outside that, including `inf` and `nan`, because a planned stepdown pauses the drained node for the longest sibling delay (BACKLOG #2539). Surfaced per-node in `/cluster/nodes` |
| `promotable` | bool | true | **non-promotable standby** flag (ADR 0096, per-node). `false` = this node may never become leader (never inserts/takes-over/renews the lease); a node that somehow already leads steps down cleanly. Use for a warm, passive DR engine. **At least one promotable node must exist** or no node ever acquires the lease. `[dr].enabled` cannot be combined with `[cluster].enabled` (a warm DR node is a non-promotable member, not a `[dr]` box). Surfaced per-node in `/cluster/nodes` |

**Which setting sets a clamped SQL Server borrow's bound.** On SQL Server the coordinator's clamped
statements wait for a pooled connection for at most their clamp floored at 1 s, or for the
lease claim, which shares one deadline with its statement, the clamp less 1 s but at least 1 s, or
`[store].acquire_timeout` if that is shorter. When the clamp's limit is the shorter, or ties with
`[store].acquire_timeout`, a borrow that times out raises `StoreAcquireTimeout`, whose message ends
`retune with its [cluster] clamp's setting, if any (docs/CONFIGURATION.md [cluster])`,
because no one setting sets every clamp (BACKLOG #5064). At a tie, raising the clamp alone does not
lengthen the borrow: raise `[store].acquire_timeout` too. The message's `after Ns` is the limit
that cut the borrow, so compare it with each term below to tell which applied; the claim and the
paused owner read run in the same maintenance step, so the step name in the log does not tell them
apart. At least `stop()`'s writes and the paused owner read each run inside an event-loop
timeout (below); where that timeout ends the call first, the timeout raises `TimeoutError` and no
such message is logged. A lease claim whose wait leaves under 1 s of its deadline issues no
statement and raises `StoreAcquireTimeout` ending with the same advice, its message naming the
clamp and `statement not issued`. At least these set the clamps:

- **The renew clamp**, for the claim and renew, the heartbeat, the config-version refresh and a
  stepdown's release write. It is `lease_renew_timeout_seconds` when set. Left unset, it is derived
  from `leader_fence_timeout_seconds` and `leader_lease_ttl_seconds`, as the
  `lease_renew_timeout_seconds` row above says. Raising the fence timeout narrows the margin that
  derivation reads, so it shortens a derived clamp, unless the derivation's cap or floor holds it.
- **The paused tick's owner read**, which runs while a stepdown pause holds. Its clamp is the
  smaller of two terms: the renew clamp, and half the paused-read budget. That budget is three
  quarters of `leader_fence_timeout_seconds`, so the term is three eighths of it
  ([CLUSTERING.md](CLUSTERING.md), *A slow store during the pause does not block a retried
  stepdown*). Raising the fence
  timeout lengthens the budget term but can shorten a derived renew term, so it can shorten this
  clamp rather than lengthen it. An explicit `lease_renew_timeout_seconds` takes the fence timeout
  out of the renew term, but it is still checked against the margin, and the row above says why
  twice its value matters there.
- **The 1 s floor.** The store runs any clamp under 1 s as 1 s, for the borrow and the statement
  alike. Only a shorter `[store].acquire_timeout` cuts a borrow sooner, and then the message names
  that setting instead. The paused read's own event-loop budget can also end the whole read first.
- **`stop()`'s two writes**, the lease release and the `left` write. Their clamp is a fixed 2 s
  shutdown bound that no setting changes, and each write runs inside an event-loop timeout of the
  same length. That timeout starts before the borrow's, so it fires first: the write raises
  `TimeoutError`, logged as a failed release or `left` write. A shorter `[store].acquire_timeout`
  can still cut the borrow sooner, and then the message names that setting. So the 2 s bound is
  never the `after Ns` of a message that ends with the clamp advice above.

#### `[cluster.vip]` — engine-managed virtual IP (ADR 0056, Windows-only)

**Windows-only.** Engine-managed VIP is a Windows feature at v1, and IPv4 only; IPv6 is deferred on every
platform. Every cluster keeps the external floating VIP or load balancer described in
[CLUSTERING.md](CLUSTERING.md) §"Client reconnect", because nothing in this build binds the address
(below). The settings themselves load on any platform, but Linux is
[not supported for v1](SYSTEM-REQUIREMENTS.md#linux-is-not-a-supported-v1-deployment-target).

**The engine checks this block at load and does nothing else with it yet.** No code in this build binds,
releases or announces the address. That controller is a later change, so the engine logs a WARNING at
load when `enabled` is on. Keep the external floating VIP or load balancer in front of the cluster until
then. The design, including what it can and cannot promise about split-brain on the wire, is
[ADR 0056](adr/0056-engine-managed-vip-failover.md).

Leaving the block out, or switching `enabled` off, changes nothing. A switched-off block is never
refused for the values it holds, but unknown keys in it are still refused, as in every section. The
block is file-only. There is no `MEFOR_CLUSTER_VIP_*` environment override, and such a variable is
refused at load like any other unrecognized key under a known section.

With `enabled = true` the engine **refuses to load** when:

- `[cluster].enabled` is not `true`, or `[store].backend` is not `postgres` or `sqlserver`;
- both `prefix` and `netmask` are set, or neither is;
- `address` is missing, is not IPv4, is in 0.0.0.0/8, is loopback, link-local, multicast or reserved,
  or is the network or broadcast address of its own subnet;
- `interface` is missing or blank, or has leading or trailing spaces, a double quote, or a non-printable
  character;
- `release_grace_seconds` is below 0, or is not below `[cluster].leader_fence_timeout_seconds`.

| Key | Type | Default | Notes |
|---|---|---|---|
| `enabled` | bool | `false` | turn engine-managed VIP on. Needs `[cluster].enabled = true` on a `postgres` or `sqlserver` store |
| `address` | str | _unset_ | the floating IPv4 address. Required when enabled |
| `interface` | str | _unset_ | this node's Windows connection name, for example `Ethernet0`. Required when enabled, and matched exactly |
| `prefix` | int | _unset_ | subnet prefix length, 1 to 32. Set this or `netmask`, not both |
| `netmask` | str | _unset_ | subnet mask in canonical dotted-decimal form, for example `255.255.255.0`. Must be contiguous; a hostmask such as `0.0.0.255` is refused. Set this or `prefix`, not both |
| `gratuitous_arp` | bool | `true` | announce the address with an IPv4 gratuitous ARP after binding it |
| `release_grace_seconds` | num | 2 | how long a newly promoted leader waits before it binds and announces the address, so an old leader that just fenced has time to let go of it. Must be `>= 0` and below `[cluster].leader_fence_timeout_seconds`. The default is held to that rule too, so a fence timeout of 2 or less needs a smaller explicit value |

Either mask form reaches the privileged helper (`mefor-net-helper`) as one dotted-decimal string, the
`mask` field of its `bind` request.

```toml
[cluster]
enabled = true          # [cluster.vip] is refused at load without this

[cluster.vip]
enabled   = true        # off by default; see the refusal list above
address   = "10.20.0.50"
interface = "Ethernet0"
prefix    = 24          # or netmask = "255.255.255.0", never both
# gratuitous_arp        = true    (the default)
# release_grace_seconds = 2.0     (the default; keep it below leader_fence_timeout_seconds)
```

### `[backup]` — scheduled DR backup / restore-verify
Engine-managed **scheduled + on-demand DR backup** of the config bundle and the SQLite store, written as
one AES-256-GCM `.mfbak` archive to a local/UNC destination (#60,
[ADR 0049](adr/0049-turnkey-dr-backup-restore-verify.md)). **Opt-in:** `enabled = false` (the default) is a
complete no-op. When enabled, the leader-gated `BackupRunner`
([pipeline/dr_backup.py](../messagefoundry/pipeline/dr_backup.py)) takes a **consistent SQLite snapshot**
(read-only against the live store — it never claims or mutates a staged-queue row), bundles the config dir
the running graph came from (the last applied reload's root, else `--config`), encrypts under the existing
store DEK (ADR 0019 KeyProvider), applies keep-N retention, runs a lightweight restore-verify, and records one PHI-free `dr_backup` audit row. **No cloud target** — local /
UNC only, so it adds no egress. On a **server-DB** store (Postgres/SQL Server) the *database* backup is
DBA-delegated (#52): config-only, or skipped, per `config_only_on_server_db`. **A config-only pass with no config to archive fails** as a `snapshot` failure, before it publishes an archive or prunes an older one, rather than publish an archive that would verify and take a keep-N slot while carrying nothing to restore (vault BACKLOG #5220). It fails at least when the config dir cannot be listed, when no config dir is loaded, when `include_config = false`, and when the walk adds no regular file, such as a dir that is empty or holds only links. On a server-DB store, where every pass is config-only, `enabled = true` with `include_config = false` and `config_only_on_server_db = true` is refused at load, by at least `serve`, `check` and the `messagefoundry backup` command, which turns `enabled` on for its own run. The same load refuses at least `restore`, `restore-verify` and `rotate-key`, and the error names the one-line fix, `[backup].include_config = true`. A pass forced config-only on SQLite (`messagefoundry backup --config-only`) is judged at run time only.

**On a passive DR standby (`[dr].enabled = true`, not activated) the engine starts no scheduled pass**
(vault BACKLOG #5712). A pass would write a `dr_backup` row, which the server-DB DR seed gate reads as
proof the database was restored from the primary. An activation starts them once its reload has
completed, **except on a server-DB box with `[dr].restore_token` set** (BACKLOG #5965; owner ruling
2026-11-26). There the box's own row would become the latest anchor the `[dr].restore_token` check
compares, so a later re-activation of the same restore would be refused as a stale vintage. Such a box
logs one WARNING per activation that its scheduled passes are paused while it is activated, so no
config-only archive of it is written meanwhile unless an operator runs the `messagefoundry backup`
command, whose row then becomes the token check's newest anchor. A SQLite DR box, which the load refuses
a `restore_token` on, and any box with no `restore_token`, back up while activated. What can still write such a row on a DR box, the `messagefoundry backup` command among them, is
stated once in the `dr_paused` comment of `BackupRunner`.

| Key | Type | Default | Notes |
|---|---|---|---|
| `enabled` | bool | `false` | opt-in master switch; a deployment with no `[backup]` is unaffected |
| `destination` | path | `""` | local or UNC destination dir (e.g. `D:/mefor-backups`). **Required (non-empty) when enabled.** A `<scheme>://` URL whose scheme is two or more characters (`s3://`, `https://`, `sftp://`, …) is **rejected** — there is no cloud or URL target — and so are the other shapes listed below. The check is `_is_local_or_unc_path` in [config/settings.py](../messagefoundry/config/settings.py), whose docstring is the source of record for what it refuses; the `[dr]` path keys share it (BACKLOG #5110). It refuses at least: a `:` anywhere but right after one leading drive letter (after any `\\?\` or `\\.\` prefix), so `my_s3://x`, `1s://x` and `s3:bucket` are refused, and so is a POSIX path holding a `:`; any of `< > " \| ? *` or a C0 control character (U+0000 to U+001F) inside the value, so a query such as `?sig=` is refused (a leading or trailing TAB, LF, VT, FF, CR or U+001C to U+001F is not refused by this rule); and an `@` in the first segment after a drive letter's `//`, as in `x://token@host`. The remedy for each is the same: name a local or UNC path, a directory for `destination` (`D:/mefor-backups`, `\\nas\mefor\backups`) and the file itself for a `[dr]` key that takes a file, holding none of those characters, with a `:` only after its drive letter. The refusal quotes no part of the value. A one-letter scheme reads as a drive letter, so a value such as `C://x`, `s://bucket/key` or `x://host/path`, with none of the refused shapes, passes the check and loads as a path. A value the check passes loads as a path, relative to the working directory of the process that runs the backup (`serve`, or the `messagefoundry backup` command) where it is not absolute, as `C://x` is not on POSIX. The value can reach at least the service log and a failed run's `dr_backup` audit row and alert, so keep a credential out of it |
| `schedule_at` | str | `"02:00"` | daily local `"HH:MM"` the scheduled backup runs at (the same clock grammar as `[retention].vacuum_at`). `""` = **on-demand only** (the `messagefoundry backup` CLI), no scheduled pass |
| `retention_keep` | int | `7` | keep-N: after a successful, **verified** new archive, prune the oldest archives beyond the newest N at the destination. `0` = keep all, which on an enforcing instance needs `[security].allow_keeping_backup_archives_indefinitely = true` or `serve` refuses (BACKLOG #1967). Only archives that passed every configured check are counted: a backup is written as `<name>.part` and renamed onto its canonical name after the verify, so a verify-**failed** archive keeps a `.failed` name and can evict a good one in neither this prune nor any later one. The flip side: `.failed` and `.part` files at the destination sit **outside** keep-N and nothing expires them — clear them yourself (ADR 0049) |
| `snapshot_method` | str | `vacuum_into` | `vacuum_into` (default; a defragmented copy) or `online_backup` (a page-for-page copy). Neither holds the store write lock for the copy (BACKLOG #1937). The copy still has costs, so an off-peak `schedule_at` remains sensible; ADR 0049 points to where they are stated |
| `include_config` | bool | `true` | bundle the running config dir (the last applied reload's root, else `--config`) into the archive, so the cold seed can carry the store **plus** the config that interprets it without assuming the DR box can reach the org's git repo. The archive holds every config file the walk listed only when `config_bundled` is true and `config_skipped_files` is empty. The manifest and the `dr_backup` audit row record `config_bundled`, the `config_dir` the pass read, `config_bundle_error`, `config_unreadable_files`, what `config_fingerprint` left out (vault BACKLOG #3765), and `config_skipped_files` with `config_skipped_count`, what the archive walk passed over (vault BACKLOG #5233); the `messagefoundry backup` summary carries `config_bundled`, `config_bundle_error` and, when it is not empty, the skipped list with its count. `config_bundled` is true only when the walk added at least one regular config file. A full pass whose walk adds none, such as over an empty config dir or one holding only links, still succeeds with the store snapshot and records `config_bundled: false` with `config_bundle_error: "no-regular-file"` (vault BACKLOG #5220). That value is a fixed token; every other `config_bundle_error` is an exception class name. What happens to a file the archive walk accepts and then cannot open or read is stated once, below. The walk passes over at least a symlink, on Windows a directory junction or volume mount point, a folder it cannot list and a file whose stat fails for any reason but absence, `ERROR_BAD_NETPATH` or `ERROR_BAD_NET_NAME` (below), so at least a share lost with another code, such as `ERROR_NETNAME_DELETED`, is passed over, and the run succeeds without them, except a config-only pass the walk then adds no regular file to, which fails (see the paragraph above this table). A filesystem mounted below the config dir on POSIX is not a link, and is walked. The walk adds each file from a handle it opened through no link below the config dir, and describes and fills the file's member from that handle, never by its name again, so a folder or a file swapped for a symlink, or on Windows a junction, after the walk checked it adds nothing from behind the link to the archive (vault BACKLOG #6573), outside at least the residuals below. A file swapped so is recorded as passed over; a folder swapped so may leave no record. A swap still reaches at least this, on POSIX and Windows alike: a folder swapped for a link while the walk lists it can put the names behind the link, never their bytes, in `config_skipped_files`, the audit row and the WARNING; the space estimate taken before the walk reads by name, so a swap can inflate it and refuse the backup for space. On POSIX a folder above the config dir, or the config dir itself, swapped for a link after the backup resolved the config dir is not detected, and the walk then reads what the link leads to; on Windows that holds for a folder above the config dir, only for a file added without the final-path check, as below, and for a file opened by name it holds for the config dir itself too. A hard link is not a link here, so a name swapped for a second hard link to another file is carried with that file's bytes. On Windows a file whose reparse point names no path, such as a cloud placeholder, is opened by name more than once, the last time through the placeholder's own filter after the open as itself checked it. That last open can follow a link swapped in since the open as itself, even to a UNC path, and so reach the host it names before the engine refuses what it reached. On Windows the walk also checks that each file's final path, every link resolved, is the config dir joined with the listed names, and passes the file over when the path read names another. When the query for that path fails with `ERROR_INVALID_FUNCTION`, `ERROR_NOT_SUPPORTED` or `ERROR_INVALID_PARAMETER`, which the walk reads as the volume being unable to report one, the file is added from its handle without that check. That is a reading, not a proof: `ERROR_INVALID_PARAMETER` in particular is a generic code, and the walk trusts it on any volume, NTFS included; any other failure of that query fails the backup, naming the file. For `ERROR_PATH_NOT_FOUND`, which at least a volume with no drive letter gives for every file, the failure also names the query and a remedy: if the volume has no drive letter, assign it one, or set `include_config = false`. One WARNING per pass counts the files added without that check, names at most the first 1000 of them and gives each Windows error code seen. On the backup's walk the config dir itself and each folder below it are held, and refused if they are a link, while the file is opened; once the file is open, each is checked again by its handle before it is released, and the file is refused if any of them now names another path. That re-check sees one instant, so where the final path cannot be read at least these still go undetected: a held folder emptied, made a link in place and made a folder again between the file's open and the re-check, whose link the open followed; and a folder above the config dir, as above. A file the walk accepts and then cannot open or read fails the backup, naming the file, except in at least these cases. When the open fails, that final-path failure and a hold of the config dir refused with one of the three codes below included, and the name is then gone, the file is left out unrecorded, and when the name then reads as no regular file, or as a link, it is passed over. On Windows, when a step of the open, the hold of the config dir included, fails with one of those three codes, which say the volume does not do what the step asked, the backup asks the config dir's volume whether it supports reparse points. Where the volume reports it does not, no link can be there, so the file is opened by name below the config dir as resolved, as before vault BACKLOG #6573, holding nothing, and counted in the same WARNING. Where it reports it does, the backup fails, naming the cause, the remedy and then the file, or the config dir when the step was its hold: fix the local filter driver or the share client that refused the step, or set `include_config = false`. A file whose name became something other than a regular file before that open, or whose open reached something other than a regular file, is passed over. Where the answer cannot be read, it fails the same way with the remedy to keep the config dir on a local NTFS or ReFS volume, or set `include_config = false`. Each of these refusals, and the config dir's own below, gives the cause and any remedy before the file or the config dir it names, so the 200-character cut the `dr_backup` audit row's error makes drops a long name rather than them. A network redirector or file-system driver that reports that support falsely is an unmeasured residual: the open by name follows any link there. For a file the walk listed, a share or network path that cannot be reached (`ERROR_BAD_NETPATH`, `ERROR_BAD_NET_NAME`), which Windows reports as a name not found, is no such case, nor is a second look at the name that fails for any reason but absence, nor a read that fails once the file is open: each fails the backup. A subfolder whose listing fails with either code is at least one exception: it is left out with no record, and the run succeeds. The failure of the backup covers at least a file the service cannot read, on Windows a config folder another process holds open for delete, which names the file, or the config dir itself so held, which names the config dir and the remedy (`in use by another process; close what holds it open, or include_config = false`), or that cannot be held for another reason while it is still there, which names the config dir; and on POSIX a file another process holds a conflicting kernel lease on, which fails rather than waits for the lease to break. A symlinked folder or a junction the walk lists as a folder is named in one WARNING at least where the walk reaches it (vault BACKLOG #5221); one inside a pruned editor candidate or backup staging folder is not. `config_unreadable_files` is what the digest met, fixed before the walk runs, not a census of the archive. With this on it names at least a folder the digest covers (`codesets/`, `environments/`) and could not list, or a file it covers and could not stat for any reason but absence, each of which the archive also lacks if the fault lasts to the walk, and a file locked only while the digest read it, which the archive carries. `config_skipped_files` is what the walk itself passed over, relative to the config dir, with `.` for the dir itself: the first of them by name, at most 1000 and at most 256 KiB of the manifest's JSON, with `config_skipped_count` the total, so this list cannot by itself push the manifest past its 1 MiB read cap. The entries other than a directory link the walk lists as a folder are also named together in one WARNING per pass; such a link is named in the WARNING above, and a dangling one, which the walk lists as a file, in this one. It names at least a file the walk did not add as a regular file, such as a symlinked `connections.toml` the digest read through, and a file it could not stat for any reason but absence, `ERROR_BAD_NETPATH` or `ERROR_BAD_NET_NAME`; a directory link it did not follow, or a folder whose `lstat` failed; and a folder it could not list, the config dir itself included, but not a subfolder whose listing Windows reports as a name not found, `ERROR_BAD_NETPATH` and `ERROR_BAD_NET_NAME` included, whether or not the digest covers it. It does not name at least a second hard link to a file the walk already added, which the archive stores as a link member and a restore writes as a copy of that file, a file gone by the walk's stat, a subfolder gone before the walk lists it, a config editor's lock file, or a candidate or staging folder the walk lists as a plain folder, nor each file below a link or a folder it names. When the config dir itself is gone or cannot be listed, a full backup still succeeds with the store snapshot, logs one WARNING naming the directory and the error class, and records `config_bundled: false` with that class; no alert is raised for it. A config dir lost after that read and before the walk is recorded instead as `config_bundled: false` with `"no-regular-file"` and `config_skipped_files: ["."]`. A config-only backup fails in both cases, as a `snapshot` failure, whether the read or the walk meets the fault. The `messagefoundry backup` CLI bundles its own `--config` argument instead |
| `verify_after_backup` | bool | `true` | run the lightweight restore-verify after every backup (open + `integrity_check` + row-count). On by default — a backup nobody has opened is a backup that silently doesn't restore |
| `full_restore_verify` | bool | `false` | the heavier verify: restore the snapshot to a throwaway temp DB, open it through the real `open_store` path **under this instance's live `[store]` settings** (only the path and the backend substituted), then decrypt and authenticate its cipher-covered cells and report how many were opened. A snapshot holding sealed cells that these settings resolve no key for is reported `KEY_MISMATCH`, not `FAIL` — the archive is fine, the key configuration is not. On-demand / opt-in extra, deliberately **not** the per-backup default |
| `config_only_on_server_db` | bool | `true` | on a Postgres/SQL Server store the DB backup is DBA-delegated (#52), so back up the **config bundle only**. `false` = skip the backup entirely on a server-DB store (not even a config-only archive) |
| `allow_unencrypted` | bool | `false` | audited escape permitting a **cleartext** archive on a **no-key** instance (the parallel of `[security].allow_unencrypted_phi`). Left `false`, a keyless instance **refuses** to write the archive rather than putting message bodies on disk in the clear. **This row used to say a PHI instance refuses regardless of the flag. That was never true of the code** — `BackupRunner` reads the key and this flag and nothing else, so on a keyless instance setting it would write a plaintext archive. Every instance carries patient data now ([ADR 0186](adr/0186-retire-the-synthetic-data-declaration-every-instance-carries-patient-data.md)), so configure `MEFOR_STORE_ENCRYPTION_KEY` instead of reaching for this. See the `[backup].allow_unencrypted` entry in [SECURITY-LOOSENING.md](SECURITY-LOOSENING.md) |

### `[dr]` — third-tier disaster-recovery standby
A **right-sized DR box** that activates only when the whole HA pair / site is gone and then runs **only the
high-priority feeds** in a deliberately degraded mode — the inverse of the dropped active-active scale-out
(it runs *less*, not more) (#61, [ADR 0048](adr/0048-third-tier-disaster-recovery-standby.md)). **Opt-in:**
`enabled = false` (the default) is a complete no-op. The cold seed is **two steps, and the engine does not do
the first one for you**: restore the `[backup]` `.mfbak` archive to the DR box's store path yourself with
`messagefoundry restore <archive> --to <store path>` (it refuses to overwrite an existing store), then
activate. On activation the engine restore-**verifies** that archive (fail-closed if the KeyProvider/DEK is
unreachable at the DR site), **refuses if the DR store does not carry the verified seed** — an empty store
means the restore never happened — starts only the connections whose resolved priority tier is at or above
`priority_threshold` (the rest report `status: "filtered"`), and is fenced by **acquire-VIP-or-abort**. **Activation is manual** — `POST
/dr/activate`, gated by the `dr:operate` permission; no health probe ever activates it, and no setting
brings a box up activated: a DR box always starts passive. `enabled` is read at engine start. `[dr].enabled`
**cannot be combined with `[cluster].enabled`** (refused at load): a warm DR-site engine is a non-promotable
cluster member, not a lease-contending DR box, and a `[dr]` box that is not activated is passive, so as a
cluster leader it would serve nothing.

| Key | Type | Default | Notes |
|---|---|---|---|
| `enabled` | bool | `false` | is this deployment a DR standby box at all? `false` = the normal run-profile (every connection starts, subject only to ADR 0031), byte-unchanged. A DR box also needs `seed_archive` or `seed_dir`, or the load refuses it (BACKLOG #5965). `true` makes the box *provisioned-but-passive* at every start: it binds **no** inbound listener, of any tier (vault BACKLOG #3140). ADR 0048's load balancer moves the VIP to the node that answers, so a passive box must answer on nothing. Each inbound reads `status: "filtered"`, and the start logs one WARNING saying why. The box also delivers nothing (vault BACKLOG #3262). No outbound is started: each reads `status: "filtered"` and holds its rows, and an operator start, stop or restart of one answers `409`. A DR box is seeded from a backup of the primary's store, which can hold rows the primary had not delivered, and the primary may still be alive and delivering them. The router and transform stages still run, so a restored row moves to the outbound stage and waits there. A handler's live lookup therefore still runs on a passive box, and a routing or transform failure still alerts. A reload or dry run still checks the listeners an activation would bind. So a config the activation would refuse is refused before the disaster. At start the box also reads the `tls_ca_file` of each outbound and each FTPS poller an activation would start (it skips at least an outbound another engine shard owns and a listener's client-verification CA), and one that is refused reads `status: "failed"` in place of `"filtered"` (vault BACKLOG #3263). A bind fault that only a bind can find, such as a port in use, shows only when the activation binds, and an outbound's `validate_directory` check runs only then too. Some outbound faults found at the activation fail that outbound only, and others still refuse the activation; the #3263 amendment of [ADR 0048](adr/0048-third-tier-disaster-recovery-standby.md) says which check runs when, and which is which. An operator start of an inbound still binds it, until the next reload parks it again or the close of its schedule window stops it. An alert rule's restart and the scheduler bind nothing. `POST /dr/activate` then turns the run-profile on in place: it re-applies the graph the engine is already running, parks every connection below `priority_threshold` (`status: "filtered"`), and keeps it parked across later reloads. While an outbound is parked, an operator start, stop or restart of it answers `409`. An alert rule's restart of a parked connection does nothing. On an activated box, `POST /dr/release` parks every inbound before it unbinds them and drains. When the drain ends it parks every outbound, so the released box delivers nothing, as on any passive box, closes their connectors, and the next reload starts none of them. A row the drain left, or one held on an outbound the profile parked, stays queued on this box, and the `dr.release` audit row counts them. The next activation delivers the ones on an outbound at or above `priority_threshold`. An `auto_start = false` outbound an operator had started is parked with the rest and then takes its own gate's answer, so only an operator start brings it up again. The others are for the operator to reconcile against the primary, as ADR 0048's fail-back runbook says. A failed release leaves the box active, with the run-profile's parks in place. It also parks a below-threshold inbound an operator had started, when the release stopped it and it is still down. Only an operator start binds that one again. The listeners at or above `priority_threshold` that it unbound stay down. `POST /config/reload` binds them again, and so can their schedule window or an alert rule's restart. A reload skips an `auto_start = false` one. The activation applies nothing from the config dir: it only digests it, for the audit record. If the running config dir on disk no longer matches the running graph, the `dr.activate` audit row records both digests and the engine logs a WARNING; only `POST /config/reload` applies those bytes. There is no startup latch: a DR box always starts passive, and only `POST /dr/activate` brings it up under the DR run-profile, so every activation verifies the cold seed, runs the takeover hook if one is set, and writes the `dr.activate` audit row. An activated box that restarts comes back passive, binding nothing, and alerts: when the newest `dr.activate`, `dr.release` or `dr.stay_passive` audit row for its own identity is a `dr.activate`, the start logs at ERROR and raises the `dr_restarted_passive` alert, critical unless a matching rule names its own severity, which closes the open `dr_activated` for the same box. A start that cannot read those rows raises it too. Each engine shard reads only its own rows, so each one that was activated alerts on its own. The box never re-activates itself: once the operator has confirmed the primary is not serving, the operator re-runs `POST /dr/activate`, which runs every check again, the seed verification and the seed-load check included, and closes the `dr_restarted_passive` alert. To leave the box passive instead, `POST /dr/release` on it runs the `release_hook` when one is set, writes a `dr.stay_passive` audit row and asks the alert to close, which is best effort, so read the alert list afterwards. A refused release, for example one whose audit write fails, writes no such row. It unbinds no listener and drains nothing, so an inbound an operator started on the box stays bound. On a passive box whose newest own `dr.activate`, `dr.release` or `dr.stay_passive` row is not a `dr.activate`, and whose start raised no alert, a release changes nothing: it writes no row and closes no alert. So a `dr_restarted_passive` alert an earlier start left open, on a start that raised none, stays open until an operator resolves it by hand, with `POST /alerts/{alert_id}/resolve` or the web console's Resolve on the alert, or a later `POST /dr/activate` under the same box label, run only once the operator has confirmed the primary is not serving, closes it. The release's response does not reliably tell a stay-passive release from one that changed nothing, so read the alert list, or the audit log for a `dr.stay_passive` row matching the call's host, actor and time; only a stay-passive release writes one, but an earlier release's row reads the same. A row the activated box took in and did not deliver stays queued on the box, for the operator to reconcile as after any release. The start misses at least an activation whose `dr.activate` row was never written (BACKLOG #5965). The `activate` row below says what the former startup latch did (BACKLOG #5965) |
| `activate` | | | **Removed, and refused at load** in the file, as `MEFOR_DR_ACTIVATE` or in code, `true` or `false` (owner ruling 2026-11-25, BACKLOG #5965). It was a startup latch: with `enabled` it brought the box up under the DR run-profile at engine construction, binding the priority feeds without the seed verification, the takeover hook (when one is set) or the `dr.activate` audit row. Delete the line, and once you have confirmed the primary is not serving, activate with `POST /dr/activate`. A box that used it to come back active after a restart now comes back passive, as the `enabled` row says |
| `activation_mode` | enum | `manual` | `manual` is the **only built mode** — the DR box promotes solely on the explicit, RBAC-gated operator action. `auto` (the box detects HA-pair loss and self-promotes) is named so a forward-looking config is explicit, but config load **rejects** it with a "not yet supported" error — never a silent no-op |
| `priority_threshold` | enum | `critical` | start **only** connections whose resolved priority rank is at or above this tier (`[delivery].priority` + a per-connection `priority=`). `critical` (owner-locked default) starts only the critical feeds; `normal` would also start normal-tier ones. A below-threshold connection reports `status: "filtered"` — distinct from ADR 0031's `"failed"`. An unknown value fails config load |
| `takeover_hook` | str | `""` | **optional** operator command run before binding the priority listeners. Exit 0 means "VIP acquired", and the activation goes on. Any other outcome **aborts activation**, and the `dr_activation_aborted` row says which of three cases it was (vault BACKLOG #3094). **The hook never started:** the engine could not start its process, or on Windows resume it into its job, before an error or the timeout. `vip_hook_ran` is false, and the reason says the VIP was not acquired. **It started and exited non-zero:** `vip_hook_ran` is true, and the reason says the VIP may have moved to this box, because the hook may have moved it before it failed. **It timed out:** it ran past `takeover_timeout_seconds` and was killed. `vip_hook_ran` is true, and the reason again says the VIP may have moved. This row is the source of record for those three cases. For an ADR 0047 load-balancer topology the passive LB is the fence and this is belt-and-braces only. `""` = no hook; a whitespace-only value is rejected at load (it would run an empty shell and "succeed"). **Both hooks run with an allowlisted environment**, which `pass_environment` below describes. This is not isolation: a hook runs as the engine's account, so it can still read what that account can, the engine's process and its key and store files among them. Trust a hook's author as you trust the engine's config |
| `release_hook` | str | `""` | the symmetric command run on `POST /dr/release` to hand the VIP back to the recovered primary. `""` = no hook; whitespace-only rejected at load |
| `pass_environment` | list of names | `[]` | Environment variable **names** both hooks are given, beyond what a shell needs to start (vault BACKLOG #2587). A hook gets an **allowlist**: the platform's start-up names, such as `PATH`, `SYSTEMROOT`, `TEMP` and `USERPROFILE` on Windows or `PATH`, `HOME` and the locale names on POSIX; on Windows the names that say where programs and shared data are installed, such as `ProgramFiles` and `ALLUSERSPROFILE`; and the names listed here. **No other variable crosses**, so list what the hook's own tools read, such as a cloud CLI's profile or a proxy. `PSModulePath` is not passed: PowerShell builds its own when it is unset. Nor is `PSExecutionPolicyPreference`, the process-scope execution policy a parent shell can set, so a PowerShell **script** hook runs under the execution policy the machine, Group Policy and the engine's account set; where that refuses scripts, give `-ExecutionPolicy` on the hook's command line or list that name here. Names only; the value comes from the engine's own environment when the hook runs, and a listed name that is not set there is logged as a WARNING, by name, when the engine starts with `enabled` and a hook configured, and again each time a hook runs. A hook that exits non-zero names this setting in its reason. A variable a hook needs that you did not list is not reported: the hook's own output is discarded, so test a hook under the service's environment before you need it. **Refused at load**: at least an entry that is not a variable name, such as `NAME=value`; any of the engine's own names, which are any `MEFOR_*` name and `VAULT_TOKEN` and `PGPASSWORD`; and `PYTHONINSPECT`, which leaves a child waiting at a prompt. `messagefoundry/childenv.py` (`pass_environment_refusal`) holds the rule. Under `[secrets].provider = "env"`, a name a secret-reference setting such as `[auth].ad_bind_password_secret` reads is refused too (in `[sandbox].pass_environment` as well). A connection secret a config module reads under another name is not known to the loader, so do not list one. A name you list reaches the hook with its value, so list a credential only when the hook needs it. `messagefoundry/childenv.py` (`hook_environment`) is the source of record for the full lists. Env: `MEFOR_DR_PASS_ENVIRONMENT`, comma-separated. |
| `takeover_timeout_seconds` | float (>0) | `30.0` | bound on the takeover/release hook **and** on the cold-seed restore-verify at the DR site, its KeyProvider-reachability check included: a hook or restore-verify that doesn't succeed within this **aborts activation closed**, with no silent retry-forever. The bound reaches the key probe only where the key resolves off the event loop, which it tries to do under `[store].key_provider` `vault` or `env`, whatever `encryption_key_file` holds, and `auto` or `dpapi` with no `encryption_key_file` set (vault BACKLOG #5888). The key resolves on the event loop at least under `host`, under `auto` or `dpapi` with a key file set, and under any provider when the engine cannot start a thread for the probe, which it logs as a WARNING. A key probe that hangs on the loop stalls the whole engine, activation included, and the bound cannot fire until the probe returns. A probe the bound abandons keeps its thread until the provider answers. It also bounds the activation's digest of the running config dir, taken only for the `dr.activate` audit row: a dir that does not answer in time is recorded as `unreadable` and does **not** abort the activation. It also bounds the activation's preflights (the trust anchors and, in `serve`, the connection key files), which **abort** it after the takeover hook when they do not finish in time. What that bound leaves out is in [ADR 0048](adr/0048-third-tier-disaster-recovery-standby.md), the amendment for vault BACKLOG #3094. A **takeover** hook that runs past it is killed, with the processes it started. If the engine cannot put the hook in a Windows job object, or cannot signal its POSIX process group, it logs one WARNING and the kill reaches only the hook's shell. The abort is recorded once the hook has exited, or after at most 5 more seconds (vault BACKLOG #2622). At least these escape that kill: on POSIX a process that leaves the hook's process group (`setsid`, and `sudo` in its default `use_pty` mode) or that the engine's account may not signal; on Windows, work the hook hands to another service, such as WMI or Task Scheduler. A **release** hook that runs past it is left to finish, as before. Under `supervise` on Windows it still ends if the supervisor process dies while its engine shard runs, because each engine shard runs in the supervisor's kill-on-close job (BACKLOG #5978) |
| `seed_archive` | path | `""` | the `.mfbak` archive activation **verifies** the cold seed against. With `enabled = true`, this or `seed_dir` must be set, or the load refuses the box: no activation could name a seed (BACKLOG #5965). A whitespace-only or space-padded value is refused too. Activation does not load it — on a **SQLite** store, restore it first with `messagefoundry restore <archive> --to <store path>` and name the same archive here, so activation can check the store actually carries it. `""` = the operator supplies the archive path in the `POST /dr/activate` request body instead (the runbook path), which needs `seed_dir` below. Local/UNC only, like the backup destination: the path check named under [`[backup]` `destination`](#backup--scheduled-dr-backup--restore-verify) refuses at least a `<scheme>://` URL whose scheme is two or more characters, and that row states what else it refuses and the remedy; a one-letter scheme such as `s://` passes it, and a value it passes loads here as a path, relative to the engine's working directory where it is not absolute. On a **SQLite** store a **config-only** archive cannot be a seed here and is refused: it carries no `store.db`, so nothing could have been restored from it — `messagefoundry restore --to` rejects one for the same reason, and with `--config-to` alone restores only its config bundle. On a server-DB (Postgres/SQL Server) store that refusal does not apply, and **`messagefoundry restore --to` is not part of the drill** — it rejects a config-only archive on *every* backend, so running it here is a hard error. There the DBA restores the live database natively and the archive named here is the **config bundle**, which by default is all a server-DB backup writes (`[backup].config_only_on_server_db`). That bundle restores with `messagefoundry restore <archive> --config-to <dir>` and no `--to` (vault BACKLOG #5233). Activation instead gates the restored **live database**, not the archive: `POST /dr/activate` must carry `dba_attests_restored=true` **and** the restored database must already carry prior `dr_backup` history, or activation **refuses closed**; `restore_token` below adds an optional vintage floor on top of those two |
| `seed_dir` | path | `""` | the **one directory** a `POST /dr/activate` request body may name an archive under (vault BACKLOG #2581). `""` (default) = a request may name **no** archive, and activation uses `seed_archive`. Must be an **absolute** path on the DR box; a relative one is rejected at load, and so is a whitespace-only or space-padded one (BACKLOG #5965). A request path is confined to this directory the way `[api].config_reload_roots` confines a reload path, and activation verifies the resolved path. A refusal aborts activation (422) with one generic message that names no part of the path; the `dr_activation_aborted` audit row records the path that was asked for. If this directory itself cannot be resolved within `takeover_timeout_seconds`, activation aborts and says so. `seed_archive` is operator configuration and is not confined by this key. The path check named under [`[backup]` `destination`](#backup--scheduled-dr-backup--restore-verify) refuses at least a `<scheme>://` URL whose scheme is two or more characters, and that row states what else it refuses and the remedy; a one-letter scheme such as `s://` passes it. A value it passes is still refused here unless it is absolute on the platform that loads the settings, as `C://x` is on Windows and is not on POSIX |
| `restore_token` | path | `""` | **opt-in server-DB DR restore token** (BACKLOG #223, [ADR 0102](adr/0102-server-db-dr-restore-vintage-completeness-attestation-residual.md)). A local/UNC path to a small JSON token the DBA places on the DR box recording the **expected** source-backup anchor of a native (Postgres/SQL Server) restore. When set, the server-DB seed gate cross-checks it against the restored database's own latest successful `dr_backup` archive — a **vintage floor** a bare boolean attestation cannot give: a stale or wrong native restore's latest anchor differs, so activation **refuses closed**. `""` (default) = off (the gate is byte-unchanged). On a SQLite store any value is refused at load, since no check reads it there, and so is a whitespace-only or space-padded value (BACKLOG #5965). The path check named under [`[backup]` `destination`](#backup--scheduled-dr-backup--restore-verify) refuses at least a `<scheme>://` URL whose scheme is two or more characters, and that row states what else it refuses and the remedy; a one-letter scheme such as `s://` passes it; on a server-DB store a value it passes loads as a path, relative to the engine's working directory where it is not absolute |

### `[approvals]`
Optional **dual-control (maker-checker)** approval for high-value actions (ASVS 2.3.5) — see
[SECURITY.md](SECURITY.md). **Off by default**; turning it on holds the listed operations for a
*distinct* second approver holding `approvals:approve`, with the requester unable to approve their own.

| Key | Type | Default | Notes |
|---|---|---|---|
| `enabled` | bool | `false` | turn on dual-control; off = every action executes inline as before |
| `operations` | list[str] | `["connection_purge", "dead_letter_replay"]` | which operations require approval; each must be a known op key (a typo is refused at startup). An empty list loads and holds nothing. With dual control on, a list that leaves out a default operation, or an empty list, is named as a [security loosening](SECURITY-LOOSENING.md) (vault BACKLOG #3123), and on an exposed instance `serve` warns about it at start, as it does about dual control off (vault BACKLOG #3474) |
| `expiry_hours` | num | 72 | a pending request can no longer be approved after this many hours (`0` = never expires). A value above `72`, or `0`, can be named as a [security loosening](SECURITY-LOOSENING.md) (BACKLOG #2489) |
| `min_dwell_seconds` | num (>= 0) | 2.0 | **(ASVS 2.4.2):** a pending request cannot be approved until it is this many seconds old. An earlier approve gets **409** and an `approval.too_early` audit row, and the request stays pending. `0` = no floor. With dual control on and requests expiring, startup refuses a floor as long as the expiry window. The check converts `expiry_hours` to seconds first. With `expiry_hours = 0`, any finite floor is accepted. A floor below `2.0`, or `0`, can be named as a [security loosening](SECURITY-LOOSENING.md) (BACKLOG #2489). The default is **provisional** and comes from published human-timing research. Where it comes from, and what the floor does not do, is in [SECURITY.md](SECURITY.md#dual-control-approval-for-high-value-actions-wp-l3-04-asvs-235) |

### `[integrity]`
Startup **self-attestation of the installed engine wheel** ([ADR 0041](adr/0041-load-path-attestation-and-change-attribution.md)
D3) — a runtime in-place-tamper tripwire (`messagefoundry/integrity.py`). At startup, and only at startup
(there is no on-demand surface), the
engine hashes every **loaded** first-party `messagefoundry` module file against the installed wheel's
`*.dist-info/RECORD` baseline; on **drift** (an attested file no longer matching its RECORD hash) it records
a hash-chained `startup_integrity` audit row and fires the `AlertSink`. A module file is any file Python
can import one from: source, a native extension, or a `.pyc` outside `__pycache__`. One with no RECORD
row is drift, and so are a link or a directory the walk cannot list under the package and a shipped
module that is gone (vault BACKLOG #2763, ADR 0041 AC-16). That is what the walk is built to catch, not
a proof that every planted file is caught. A `.pyc` reported beside a `.py` that still exists does not run, because
source wins, but no supported install leaves one there, so treat it as tampering. Compiled caches inside
`__pycache__` are **not** read, so a crafted cache there is not detected; that and the other residuals
are in the ADR 0041 2026-10-06 amendment. It also attests a short explicit set
of shipped security **data** assets (`_ATTESTED_ASSETS` in `messagefoundry/integrity.py`, BACKLOG #1432) --
the bundled common-password corpus and the packaged Semgrep handler rules -- because emptying one of those
neuters a control with no engine module edited at all. When the engine has **loaded** the web
console (`[security].serve_web_console` on), it attests that too: every file of the loaded
`messagefoundry_webconsole` package against the `messagefoundry-webconsole` wheel's own `RECORD`, under
the same rules and the same two keys (BACKLOG #1802). A console the engine has not loaded is not
attested, because its code never ran here. A loaded console that cannot be attested is treated like an
engine that cannot, with one exception: a console with no distribution of its own beside an engine that
declares itself editable is a checkout that installed only the engine, and shares its exemption. Its
audit row carries `"distribution": "messagefoundry-webconsole"`, and its alerts
use the subjects `webconsole-integrity` and `webconsole-unattested`. What the console arm covers, and
why, is ADR 0041 AC-15. It complements ADR 0036 (which guards
the *config dir*) by covering the installed *site-packages* an admin with venv-write + restart rights could
edit in place. Both keys default **safe**: attestation is on but **alert-only** (it never blocks startup), and
an **editable** install (`pip install -e .` — no RECORD baseline) is a **no-op**, so dev is never bricked.

| Key | Type | Default | Notes |
|---|---|---|---|
| `enabled` | bool | `true` | run startup attestation at all. On by default (alert-only is harmless); a **no-op** off an editable install. Set `false` only to suppress the check entirely (e.g. an unusual packaging where RECORD is known-stale) — you then lose the in-place-tamper tripwire. |
| `fail_closed_on_drift` | bool | `false` | when `true`, drift makes `serve` **refuse to start** (after recording the audit row + alerting), and so does an attestation that verified **nothing** — at least no `RECORD` baseline, a `RECORD` stripped of its package rows, the package loaded from outside the install root, or a package directory that is a link out of it, as [ADR 0041](adr/0041-load-path-attestation-and-change-attribution.md) AC-13 points to them (a pass that verified no file in the install cannot say the bytes are clean). Default `false` = **alert-only**: a legitimate reviewed in-place security hotfix (the documented vendored-parser patch contingency) would itself trip a RECORD mismatch, so fail-closed-by-default would brick a legitimate patch. Alert-only still logs a WARNING, records the row and alerts for both shapes. An install that **declares** itself editable (`pip install -e .`) is exempt either way, so dev is never bricked — and because that exemption silently cancels the opt-in, setting this on an editable install logs a WARNING naming the reason at startup (BACKLOG #1679). Opt in for hard enforcement on a locked-down instance. **Read the boundary before you record this as tamper-proof:** the baseline ships inside the same install the adversary would be writing, so it detects an *inconsistent* in-place edit and not a *consistent* one. Why no runtime anchor fixes that, where the out-of-domain anchoring actually lives, and what the resolution assumes about the install root are in [ADR 0041](adr/0041-load-path-attestation-and-change-attribution.md) D3, *"The baseline's trust domain"*. |
| `audit_verify_on_start` | bool | `false` | when `true`, the engine **re-walks the `audit_log` hash chain once at startup** (#190). **Alert-only for a failed verdict:** a broken chain logs a WARNING and, where an alert sink is configured, alerts through it, but **never** crashes startup — a refuse-to-start on a tripped tamper alarm would be a self-inflicted DoS. The `audit_anchor_file` read it arms can still fail startup; that row says when. Default `false` (opt in): on a very large `audit_log` the full re-walk adds startup latency, so it is not on by default. **On its own it is a bare walk, and a bare walk is blind to a truncated tail** (below) — set `audit_anchor_file` beside it to close that. **Read the two limits below before citing this as tamper detection.** |
| `audit_anchor_file` | str | `""` | path to a file holding one `COUNT:HEAD` anchor as written by `messagefoundry audit-anchor`. Empty (the default) leaves the startup walk exactly as it was. When set **and** `audit_verify_on_start` is `true`, the startup walk also compares the live chain against that anchor, which is **what lets it see a truncated tail** (BACKLOG #328). **The engine consumes it as a PREFIX, not as the CLI's exact seal** — `--expected-anchor` compares the *current* head and so diverges on the very next appended row, which a running engine produces constantly; this asks instead whether the recorded state was ever true and the chain has only **grown** since. It still catches a truncated tail and a mid-chain rewrite, and a **stale anchor stays valid** — it simply witnesses less, so re-anchor when you want the witness moved forward. **Alert-only for the faults it catches:** a missing or unreadable anchor, or one the parser refuses as malformed, logs a WARNING, names the file and the reason, lets the bare walk run, and **never fires the tamper alert**, because a config fault that raised a tamper alarm would train operators to ignore the real one. **The parser does not refuse every malformed anchor:** it refuses at least a malformed count, but passes a `vault:v` head (ADR 0138 `vault_transit`) through unchecked, so a `vault:v` anchor with a valid count and a malformed head is compared rather than refused, and on an intact chain it logs a truncation WARNING and, where an alert sink is configured, fires the `audit-chain-truncated` tamper alert. Check the anchor file before treating that alert as a truncated tail on a `vault_transit` store. The rest of that cost is stated in the `_audit_head_shape` docstring in [`store/store.py`](../messagefoundry/store/store.py). The refusal never quotes the file's contents into the log (a mis-pointed path is usually a path typo'd onto something else). **It can still fail startup:** the read does not catch every error the reader raises. At least a path carrying a NUL character raises: its `ValueError` escapes before any walk runs, so no audit check runs at all and `serve` does not start. The `Engine._load_audit_anchor` docstring states the same for the code; change the two together. `0:`, the anchor of an **empty** log, is reported rather than compared — it can witness nothing. Setting this **without** `audit_verify_on_start` is warned at startup: the anchor is never read. A truncated tail and a broken chain fire **different** alert subjects (`audit-chain-truncated` / `audit-chain`), so they route and throttle separately |

**The chain is *tamper-evident* only when the store is keyed.** With no store encryption key the cipher
is `IdentityCipher`, whose `audit_mac_key()` returns `None` — "no DEK → no derived key → the audit chain
stays the keyless SHA-256 chain" ([`store/crypto.py`](../messagefoundry/store/crypto.py)). An unkeyed
SHA-256 chain is a **corruption** detector: anyone who can write `audit_log` rows can recompute it end to
end, which is exactly the actor the control exists to catch. A keyed chain is an HMAC on an
HKDF-derived subkey (`mefor/audit-chain/v1`), which that actor cannot forge without the DEK; under
`cipher_provider = "vault_transit"` the MAC is computed **inside** Transit instead (`audit_mac_key()` is
`None` there **by design** — that is not the keyless case).

**Having a key today does not make an existing keyless chain keyed.** Which rows are keyed, and
what a store that holds a key does with a row that is not, is stated once, in
[ASVS-L2-PHASE0-CHANGES.md](ASVS-L2-PHASE0-CHANGES.md) section 4, the *Audit chain* row, and
[ADR 0194](adr/0194-refuse-to-start-a-keyless-audit-chain-at-the-store-open-seam.md) records how every
command refuses to start one without the opt-out. A store that has a key but opens onto keyless rows
logs an ERROR at open, fails `audit-verify`, and `GET /security/posture` lists it as the loosening
`audit_chain_unkeyed`. The startup loosening warning and `messagefoundry security show` do not read the
open store, so they do not show it. Check the key (`[store].encryption_key` / `encryption_key_file`)
and the posture read-out before you record "tamper-evident audit log" in a risk register. This
paragraph used to say that a key makes the chain an HMAC and that a normally-configured deployment
does get the keyed chain; both skipped the keyless-start case (BACKLOG #1906). **CORRECTED
2026-10-01:** it then said `messagefoundry rekey-audit` keys the rows written after it runs. That
command is removed, with the mark it set.

**And a bare walk does not catch a truncated tail.** `verify_audit_chain` detects modified or deleted
**older** rows, but deleting the **newest** rows leaves a prefix that still chains cleanly, so a bare
walk returns CLEAN after a tail-truncation. An attacker hiding what they just did truncates the newest
rows. `audit_verify_on_start` **on its own** is a bare walk and is therefore blind to exactly that.

**What closes it is an anchor, and there are now two ways to hold one**
([BACKLOG #328](BACKLOG.md)). `messagefoundry audit-anchor` prints `COUNT:HEAD`. Either pass it back by
hand as `messagefoundry audit-verify --expected-anchor COUNT:HEAD` (or `--expected-anchor-file PATH`),
or point `[integrity].audit_anchor_file` at the file and let **every startup** compare against it. The
anchor is a row count plus a digest — no PHI, no secret — so it is safe to hold in a ticket or an
object store, which is what makes it an *external* witness.

**The two consume it differently, and the difference is the whole reason the startup one can exist.**

**The CLI's `--expected-anchor` is an EXACT point-in-time seal.** It compares the count **and** the
head hash, so an anchor taken before any subsequent audit row reports `truncated or rewritten` on a
chain that merely **grew**. The head half is not redundant with the count: an attacker who cuts the
newest rows and forges the same number of replacements restores the count *and* leaves a chain that
walks cleanly, so the head hash is the only thing that differs. The sharp edge and that detection are
the same check.

**So the CLI check seals a chain AT REST between two offline readings — that is its whole workflow.**
Anchoring and immediately re-verifying compares a value to itself and proves nothing; re-checking an
*exact* anchor against a **running** engine alarms on every ordinary boot, because a running engine
writes audit rows. What sits between those two useless readings is a real control: **stop or quiesce
the engine, take the anchor, hold it somewhere the engine's operator cannot rewrite, and re-verify
while the chain is still quiesced** — across a maintenance window, a database move, a backup/restore,
or a hand-off between custodians. Anything that happened to the DB in that gap is what it detects. Do
not build a periodic job against a live engine on the **exact** comparison.

**`[integrity].audit_anchor_file` is the same artifact under a WEAKER comparison, and that is what
makes it survivable on a running engine.** It asks whether the recorded state was ever true and the
chain has only **grown** since — the head captured *at the recorded row position* against the recorded
one — so appended rows are irrelevant to it and it does not alarm on an ordinary restart. It still
catches the two shapes that matter: **fewer rows than recorded** (a truncated tail) and **a different
head at that position** (a mid-chain rewrite). What it gives up is the exact seal's sharpness about
*when*: it cannot tell you the chain is unchanged, only that it has not been cut or rewritten below
the anchor. Use both — the startup check for continuous coverage of every boot, the quiesced CLI check
for the custodial hand-offs above.

The full reasoning is the [`[retention]`](#retention) `audit_days` row, which is the source of record
for it. **An off-box log forward / tee remains the answer for continuous coverage, and neither anchor
check replaces it.** `audit_anchor_file` fires **at startup and only at startup**, so it detects a cut
made since the last boot — it says nothing about the window between two boots, and a host that never
restarts never checks. The tee is the only control that sees the trail as it is written.

### `[engine]`
**Not a section.** There is **no `EngineSettings` model**, so an `[engine]` block in
`messagefoundry.toml` is **refused at load** as an unknown section, like any other. Earlier versions of
this page listed `shutdown_timeout_seconds` and `data_dir` here as proposed keys; neither does anything.
The ASGI lifespan's `engine.stop()` is not bounded by a setting, and for relative paths use
`[environments].base_dir` / `serve --project-root` for `env()` value files, and `--db` / `[store].path`
for the store.

### `[service]` (NSSM / Windows)
The NSSM **install** knobs — auto-restart, stdout/stderr log paths — live in `scripts/service/`. The
section here is the engine's **read-only** report of its own Windows-service run state to the console
(L6a, [ADR 0065](adr/0065-web-ops-dashboard.md)): an unprivileged `sc query <service_name>` off the event
loop, surfaced at `GET /service/status` and gated by `monitoring:read`. There is deliberately **no
control** here — no start/stop/restart, the engine can't restart its own host over the API. Off by
default, and **file-only** (`[service]` has no `MEFOR_*` env layer).

| Key | Type | Default | Notes |
|---|---|---|---|
| `report_status` | bool | `false` | report the run state; off = no `sc query` ever runs and the route answers `state = "disabled"` |
| `service_name` | str | `""` | the Windows service to query. Letters, digits, space, `.`, `_`, `-` only (anything else is refused at load); empty = disabled |

### `[security]`
The **canonical, plain-language home for the high-value security posture switches**
([ADR 0118](adr/0118-secure-by-default-security-configuration-section.md)). Each switch **defaults to the
secure position**; loosening one is deliberate and **warned at `serve`** (see
[SECURITY-LOOSENING.md](SECURITY-LOOSENING.md) for what each opt-out gives up + its ASVS/NIST/HIPAA
mapping). This section **replaces** the scattered legacy keys — setting a moved key in its old section
(`[api].host`, `[api].serve_ui`, `[api].public_origin`, `[auth].require_mfa`,
`[auth].session_idle_timeout_minutes`, `[auth].session_absolute_hours`, `[store].allow_unencrypted_phi`,
`[egress].deny_by_default`, `[retention].messages_days`, `[retention].allow_unbounded_phi`,
`[diagnostics].audit_all_authz`, `[ai].production`) is **rejected at load** with a
pointer to its `[security]` replacement. `[auth].enabled` and `[ai].data_class` were removed rather
than moved, and are rejected at load as removed. Low-level *plumbing* (TLS cert paths, `[egress].allowed_*`
contents, `[retention].dead_letter_days`, DB identity, password policy, rate limits, AD/LDAP) stays in its
functional section.

Under the hood the loader **desugars** `[security]` into those internal fields, so every serve gate + the
`checks.py` commit/CI mirror keep enforcing exactly as before — **no shipped refusal is loosened**
(the *No-loosen rule*, [ADR 0092](adr/0092-posture-keyed-transport-hop-refusal-refuse-the-insecure-phi-hop.md) §5),
and a PHI weakening under **strict enforcement** (`enforcement = enforce`, the default) still fails closed
— byte-identical to the former production-PHI refusal
([ADR 0148](adr/0148-phi-default-posture-and-an-explicit-security-enforcement-level.md)).

> **Acknowledged exceptions — `enforcement = enforce` is not the whole answer.** The No-loosen rule
> ships with exactly two dedicated second-acknowledgment switches ([ADR 0140](adr/0140-two-acknowledged-production-phi-no-loosen-carve-outs-single-factor-admin-at-exposure-keyless-phi-in-production.md);
> [SECURITY-LOOSENING.md](SECURITY-LOOSENING.md) invariant 1), each of which drops **one** strict-enforcement
> refusal to a loud, audited warning that starts:
> `allow_unencrypted_phi_under_strict_enforcement` (keyless PHI at rest) and
> `allow_single_factor_admin_when_exposed` (single-factor sign-in on an exposed instance) — both rows below.
> The retention switches (`allow_keeping_phi_indefinitely`, each `allow_keeping_<tier>_indefinitely`)
> start under `enforce` too, outside those two — rows below.
> Separately, `enforcement = warn` downgrades **every** PHI serve-gate refusal at once. So confirming
> `enforcement = enforce` is necessary but **not sufficient**: read at least those values before recording
> a posture. Each is reported by `security_loosenings()` on `GET /security/posture`, so none is silent.

| key | type | default | meaning |
|---|---|---|---|
| `local_access_only` | bool | `true` | reachable only from this machine (loopback bind) |
| `listen_address` | str | `"127.0.0.1"` | bind address — used only when `local_access_only = false` |
| `require_encryption_for_remote` | bool | `true` | an off-loopback API bind needs an operator certificate ([SECURITY.md, Enforcement model](SECURITY.md#enforcement-model) states the rule), and an off-machine inbound listener needs TLS where its connector has it (raw-TCP and X12 have none). Setting it `false` is the config-file twin of `--allow-insecure-bind`. For the API it permits an off-loopback bind with no `[api].tls_cert_file` and no declared terminator: the engine then serves TLS on its generated self-signed placeholder ([ADR 0172](adr/0172-the-engine-always-serves-tls-minting-a-self-signed-certificate-on-first-run.md)), which no trust store vouches for, so a remote client can authenticate the engine only by pinning that exact certificate, handed over out of band. For an inbound MLLP, HTTP, DICOM SCP, raw-TCP or X12 listener it permits a cleartext bind. It rides the **same** clamp: it cannot relax either bind on a **PHI instance under `enforcement = enforce`** — note that is *enforcing*-PHI, not merely production, so a `dev` or `staging` box on shipped defaults is refused exactly like `prod`. It also does not reach `/ui` (the browser surface refuses an unprotected off-loopback bind under either escape) |
| `serve_web_console` | bool | `true` | mount the browser ops console at `/ui` — **on by default** ([ADR 0143](adr/0143-web-console-on-by-default-disableable-with-loopback-secure-context-browser-hardening.md)); set `false` to shrink to a JSON-only surface. Default-on applies to **local loopback** binds. On an **exposed** instance (a non-loopback bind, a declared TLS terminator, a set `[api].trusted_proxies`, **or** a set `web_console_public_address`) the two cases diverge and it matters which you are in: a **default-on** console — one you never asked for by name — **auto-degrades to JSON-only** with only a stderr warning, so `/ui` 404s on a cleanly-started engine; an **explicit** `serve_web_console = true` stays on and then must satisfy the exposure ladder or `serve` **refuses** (exit 2) — off-loopback `/ui` requires an operator `[api].tls_cert_file`, and behind a declared terminator it additionally requires `web_console_public_address`. So "explicit" is what stops the silent degrade; TLS and the origin are separate refusals on top |
| `web_console_public_address` | str | `""` | external origin when the console is exposed off-box (CSRF/CSWSH + WebAuthn RP-id) |
| `allowed_client_networks` | list[str] | `[]` | **`[BUILT]` ([ADR 0151](adr/0151-operator-surface-source-network-allow-list-security-allowed-client-networks.md)):** source-address allow-list for the **operator API + web console**. **Empty (the default) = no restriction.** Non-empty = a request whose client address is outside every listed network is refused **403 in middleware, before routing and before sign-in** (also covers `/ui`, `/ui/static`, `/ws/stats`). **One route is exempt for *every* source address, not just loopback: `/health`** ([`api/client_networks.py`](../messagefoundry/api/client_networks.py), `_EXEMPT_PATHS = {"/health"}`) — the tokenless liveness probe an off-box monitor or load balancer needs, and the reason this row's own diagnostic below works from a blocked address at all. Do not read the enumerated coverage as "every operator-surface route is address-gated". Entries are CIDR networks or bare hosts (`"10.20.0.0/16"`, `"2001:db8::/48"`, `"10.20.4.7"` → `/32`), IPv4 + IPv6 mixed; malformed entries are **refused at load** and valid ones are stored normalized (`10.1.2.3/24` → `10.1.2.0/24`). **Loopback is always allowed**, with no knob (the tray `/health` poll, an on-box browser, `messagefoundry check` and a container HEALTHCHECK cannot be allow-listed). **Operator surface only** — the ingest listeners keep their own peer restriction, a per-connection `source_ip_allowlist` set on the `inbound(...)` call or in `connections.toml`. Note the spelling: it is **not** a key of the `[inbound]` service-settings section (that section carries only the keys its catalog above lists), so writing `source_ip_allowlist` into `[inbound]` in `messagefoundry.toml` is **refused at load** — it used to be accepted silently and do nothing. **It matches the address uvicorn reports, so it is INERT behind an UNDECLARED proxy / NAT / a bridged container** — declare the proxy in `[api].trusted_proxies` (which needs `tls_terminated_upstream` or `tls_cert_file`, BACKLOG #2055) or this does nothing; `curl /health` and read `observed_client` to check. Setting it **tightens `[api].trusted_proxies` to single hosts** (a broad range would let every host inside it forge its own source address). Startup-only: a lockout costs a service restart. Defence-in-depth **behind** the host firewall, not the primary network control — read OFF-LOOPBACK-DEPLOYMENT.md first. Env: `MEFOR_SECURITY_ALLOWED_CLIENT_NETWORKS` (**comma**-separated). |
| `encrypt_stored_data` | bool | `true` | PHI encrypted at rest (key from the environment). `false` sets the **same** keyless-PHI opt-out as `allow_unencrypted_phi` (next row): a configured key still encrypts, and a keyless start meets the same refusals as it does under `allow_unencrypted_phi` ([SECURITY-LOOSENING.md](SECURITY-LOOSENING.md), BACKLOG #1906) |
| `allow_unencrypted_phi` | bool | `false` | audited escape: start a PHI instance with **no** key |
| `allow_unencrypted_phi_under_strict_enforcement` | bool | `false` | the **second acknowledgment** required to start a PHI instance keyless under strict enforcement ([ADR 0140](adr/0140-two-acknowledged-production-phi-no-loosen-carve-outs-single-factor-admin-at-exposure-keyless-phi-in-production.md)). Under `enforcement = enforce`, `allow_unencrypted_phi = true` on its own is **not** enough — `serve` still refuses to start (exit 2) unless this is also set, so the highest-risk posture (real PHI + strict enforcement) is never one flag away from plaintext at rest. Under `enforcement = warn` the single `allow_unencrypted_phi` flag still governs. With both set the instance starts with PHI bodies, summary/metadata and the error columns **unencrypted at rest**, and the startup AUDIT line names **both** flags. A **loosening** — `security_loosenings()` reports it, so it is never silent |
| `allow_single_factor_admin_when_exposed` | bool | `false` | permit **single-factor sign-in on an exposed PHI instance** (ADR 0140). With `require_mfa` explicitly off, and the instance exposed — a **non-loopback bind**, a declared TLS-terminating proxy (`[api].tls_terminated_upstream`), **or** a set `[api].trusted_proxies` (a loopback bind behind a proxy re-encrypting to an operator `tls_cert_file`; vault BACKLOG #2251) — a PHI instance under `enforcement = enforce` **refuses to start** (exit 2). Every account with no second factor enrolled, Administrators included, would then sign in over the network with a single factor. The one exception is an OIDC sign-in that carries an amr/acr claim checked while `[auth].oidc_require_mfa_claim` is on. The refusal, its exposure warnings and its AUDIT line name it only when this config has it. The `security_loosenings()` entry describes the switch, not one config, so it always names it. The gate reads at least exposure, `require_mfa` and `enforcement`, and never a tier or account kind. Setting this permits that start; it is recorded in a WARNING-level AUDIT line and the ordinary exposure warning still prints. A **loosening** — `security_loosenings()` reports it. **The exposure test does not consult the browser console** ([BACKLOG #326](BACKLOG.md); ADR 0140 amendment). It did, and that made the arm miss the topology this document recommends: a loopback bind behind a declared terminator with `serve_web_console` left at its default, where the ADR 0143 auto-degrade clears the console flag in place before the gate reads it. The exposed surface that authenticates with one factor is the **JSON operator API**, which the proxy serves whether or not `/ui` is mounted, so the predicate is the bind-and-proxy posture alone and the refusal fires on at least: an off-loopback bind; a declared proxy with the console left default-on; and a declared proxy with `serve_web_console = false`. **This refusal is one of at least two exceptions to the "a new refusal fires only on a new opt-in" scoping rule (another is the ADR 0199 store-login refusal)**, which the `require_memory_encryption_declaration` row below states — by owner ruling of 2026-08-04, recorded in the [ADR 0140](adr/0140-two-acknowledged-production-phi-no-loosen-carve-outs-single-factor-admin-at-exposure-keyless-phi-in-production.md) amendment, which is the single source for why. Nothing new gates it. **One residual is deliberately left open:** an **undeclared** proxy — `web_console_public_address` set with neither `tls_terminated_upstream` nor `trusted_proxies` — does not count as exposed here, because nothing was declared, so exposure would be an *inference*, and an inference must not refuse. It **warns** instead, on its own dedicated arm: on a PHI instance with `require_mfa` explicitly off, startup prints that if that origin is served by an undeclared proxy every account with no second factor enrolled is single-factor over the network, with the same OIDC exception, and this refusal cannot see it. Do **not** read the ADR 0068 §8 undeclared-proxy warning as that control — it is about the `/ui` session cookie and HSTS, and it is suppressed entirely when the ADR 0143 auto-degrade clears the console flag, which the same `web_console_public_address` triggers. **Prefer `require_mfa = true` — and know its scope.** Under the shipped `require_mfa_scope = "every_local_account"` it requires a second factor from **every** account, *not* only Administrators and (since BACKLOG #1144) *not* only local ones, so a non-interactive bearer-token service account becomes MFA-pending and cannot enrol unattended. **With `require_mfa` kept on, there is one remedy.** Set `require_mfa_scope = "administrators"` (itself reported as a loosening, and it leaves every Administrator in scope) — see that row below. **Making it a directory (AD/Kerberos) principal is no longer the other one:** directory identities used to be out of scope under either value, their factor delegated to the directory, and BACKLOG #1144 retired that. **mTLS is not one either.** A `[api].tls_client_cert_identities` mapping does grant a cert-identity that never meets the MFA gate, but that plane is admitted on exactly **one** route (`GET /service/identity`, `require_service_cert`) and carries no session, so an account "moved to mTLS" can read back its own identity and nothing else — it cannot replay, purge, poll status, or do any work a service account exists for. The `[api].tls_client_cert_identities` row above is the authority on that reach. An AD-only deployment is therefore in scope for **all** of its accounts — its directory principals, any local administrator, and any local service accounts |
| `allow_unverified_alert_smtp_tls` | bool | `false` | the **acknowledgment** required to start an enforcing PHI instance whose `[alerts]` SMTP hop does not authenticate the relay — i.e. `[alerts].email_use_tls = false` (cleartext) or `[alerts].email_tls_verify = false` (encrypted but accepts any certificate) ([#323](BACKLOG.md)). Covers BOTH shapes deliberately: cleartext is strictly worse than unauthenticated TLS, so gating only the second would hand an operator a bypass onto the worse posture. Without it `serve` refuses to start (exit 2); with it the start is permitted and named in a WARNING-level `AUDIT:` line. An **acknowledgment switch rather than the clamped `MEFOR_ALLOW_INSECURE_TLS` escape** the connectors use, because this cell is constructed outside the `active_hop_posture` scope, where that clamp reads no posture and so cannot carry an acknowledgment (since vault BACKLOG #2354 it refuses there; it used to be inert). A **loosening** — `security_loosenings()` reports it, so it is never silent. It covers a hop with **no login** only: with `[alerts].email_username` set, either shape is refused at load, so the SMTP AUTH password never crosses (vault BACKLOG #3533) |
| `allow_over_granted_store_principal` | bool | `false` | the **audited opt-out** from the refusal an over-granted store login earns under `enforcement = enforce` ([ADR 0199](adr/0199-an-over-granted-store-login-refuses-start-under-enforce-with-an-audited-opt-out.md), ASVS 13.2.2). The startup privilege preflight reads the `[store]` login's effective privileges; when it holds more than [`DEPLOY-SERVER-DB.md` §1.1/§1.2](DEPLOY-SERVER-DB.md) prescribes, `serve` refuses to start unless this is set. With it set the start goes ahead, a WARNING-level `AUDIT:` line names the switch, and the `store_privilege_preflight` audit row carries `over_grant_accepted: true`. It lifts that one refusal only: the warning and the `store_privilege_warning` alert still fire, an unobservable probe needs no opt-out (it only warns), and `[store].require_least_privilege = true` outranks it. SQLite never needs it. A **loosening** — `security_loosenings()` reports it. Env: `MEFOR_SECURITY_ALLOW_OVER_GRANTED_STORE_PRINCIPAL` |
| `allow_over_granted_vault_token` | bool | `false` | the **audited opt-out** from the refusal the gravest Vault grants earn under `enforcement = enforce` ([ADR 0216](adr/0216-the-gravest-vault-token-grants-refuse-start-under-enforce-with-an-audited-opt-out.md), BACKLOG #2903, ASVS 13.2.2). At every start `serve` probes each Vault token it uses, and a token holding a grant in the refusing class refuses the start unless this is set; [`SECURITY.md`](SECURITY.md), *What `serve` does with a Vault finding*, defines the two classes. With it set the start goes ahead, a WARNING-level `AUDIT:` line names the switch, and the `vault_privilege_preflight` audit row carries `over_grant_accepted: true`. It lifts that one refusal only: a warning-class finding and a probe stopped by a network failure, a timeout or a 403 only warn, and a probe that failed for any other reason, such as a code defect, refuses under `enforce` whatever this says. Under `enforcement = warn` nothing refuses. A **loosening** — `security_loosenings()` reports it. Env: `MEFOR_SECURITY_ALLOW_OVER_GRANTED_VAULT_TOKEN` |
| `allow_remote_debugging` | bool | `false` | the **named acceptance** that lifts the refusal `serve` and `supervise` make under `enforcement = enforce` to start with the interpreter's remote debugging (PEP 768) on (vault BACKLOG #2700). For a developer's console-script start, never a deployment: the shipped service launches start with the interface off. A **loosening**, reported; a start it lets through writes a WARNING-level `AUDIT:` line. When the refusal fires is stated once, in [SECURITY-LOOSENING.md](SECURITY-LOOSENING.md#remote_debug_enabled-and-remote_debug_unguarded-the-interpreter-accepts-a-script-from-another-process); what the acceptance leaves open and records is in [its own section](SECURITY-LOOSENING.md#allow_remote_debugging--true----start-under-enforce-with-the-interpreters-remote-debugging-on). Env: `MEFOR_SECURITY_ALLOW_REMOTE_DEBUGGING` |
| `require_nonstatic_credentials` | bool | `false` | **opt-in static-credential refusal** (ASVS 13.2.1, [BACKLOG #1182](BACKLOG.md)). Off by default, by owner decision (2026-09-23). When `true`, `serve` refuses to start while any backend hop the engine dials presents an unchanging credential or none and is not named in `static_credential_accepted`. The service-settings hops (`[store]`, `[alerts]`, `[auth]`, `[ai]`, `[secrets]`, `[logging]`) are checked before anything starts, and a refusal there exits 2. The connection graph is checked at the first load, where a refusal fails the server's startup, and at every `/config/reload`, where a refused reload leaves the running graph in place. Read once at start: a `/config/reload` judges the new graph against the value the engine started with, so an edit takes effect on restart. The refuse/warn split is `enforcement`, as for `[store].require_managed_identity`. Several hops have **no** compliant credential kind in the product, so with this on they can only run under an opt-out; the full list is in [`CONNECTIONS.md`](CONNECTIONS.md) §*Static credentials on every backend hop*. Not a loosening: it tightens. Env: `MEFOR_SECURITY_REQUIRE_NONSTATIC_CREDENTIALS` |
| `static_credential_accepted` | table | `{}` | the audited per-hop opt-outs for `require_nonstatic_credentials`: hop name to reason, e.g. `{ "OB_ACME_REST" = "partner offers HTTP Basic only" }`. Hop names are the ones `messagefoundry check`'s `static-credentials` line and `GET /security/posture` print: an outbound connection's own name, or a name with a prefix (`settings:` for a service-settings hop; `inbound:`, `fhir_lookup:`, `db_lookup:`, `reference:` or `proxy:` for the others). A blank reason is refused at load. Read only while the refusal is on. Then each honoured entry is logged at start by name and reason, never by secret; an entry that matches no hop is logged as doing nothing; and `security_loosenings()` names the set. Read once at start, like the rest of `[security]`: a `/config/reload` does not re-read it, so an added, changed or removed opt-out takes effect on restart |
| `memory_encryption_operator_declared` | bool | `false` | **`[BUILT]` ([ADR 0152](adr/0152-in-use-data-protection-for-phi-platform-memory-encryption-attestation-asvs-11-7-1.md) rung 2, ASVS 11.7.1):** the operator's **declaration** that this host provides hardware memory encryption (AMD SEV-SNP / Intel TDX), so PHI is protected in RAM **while it is being processed**. The engine cannot verify it — a local CPU flag is emitted by the OS whose integrity the requirement protects against — so this records **who took responsibility**, the same discipline as `MEFOR_TLS_REVOCATION_ATTESTED`. It is deliberately **not** called "attested": in confidential computing that word means a CPU-signed quote verified against the silicon vendor's root PKI (ADR 0152 rung 3, **not built**). An **exposed** PHI instance without it **warns and starts** — on every environment, at both `enforcement` settings; it refuses only if `require_memory_encryption_declaration` is also set. A **positive platform read-out does not substitute for it** (a read-out must never relax a control). **A loopback instance with no proxy declared or trusted is byte-identical** (never consulted) — the arm keys on exposure alone, and the synthetic half of that pair went with [ADR 0186](adr/0186-retire-the-synthetic-data-declaration-every-instance-carries-patient-data.md). A loopback bind behind a declared terminator counts as exposed here, and so does one behind a set `[api].trusted_proxies` (vault BACKLOG #2251). If the platform read-out positively contradicts this, the contradiction is **warned at start and reported** as `memory_encryption_readout_contradicts_declaration` on `GET /security/posture` — but **never refused** (the read-out is a self-report, not evidence, and has known false negatives: driver not loaded, container without the device node mapped, Azure CVM paravisor). **Setting this does not make the instance ASVS 11.7.1-compliant** — see the read-out note below the table. Env: `MEFOR_SECURITY_MEMORY_ENCRYPTION_OPERATOR_DECLARED` |
| `require_memory_encryption_declaration` | bool | `false` | **`[BUILT]` (ADR 0152 rung 2):** turn the row-12 warning above into a **refusal** — an **exposed** PHI instance with no `memory_encryption_operator_declared` then **refuses to start** under `enforcement=enforce` (and still warns under `warn`). **Opt-in by design, and the default is load-bearing:** the property is a **host** property the engine cannot observe on Windows (the read-out is always `null` there), a Windows guest gets it only as an Azure or Azure Local confidential VM ([SYSTEM-REQUIREMENTS.md](SYSTEM-REQUIREMENTS.md#hardware-memory-encryption--required-for-an-asvs-level-3-phi-deployment)), and "exposed" includes the recommended loopback-behind-proxy topology, so a refusal by default would stop an engine from starting over something its operator cannot change. Same scoping rule as `[security].allowed_client_networks`' companion refusal (ADR 0151): a new refusal fires only on a new opt-in. **At least three exceptions exist, and each is recorded:** the `allow_single_factor_admin_when_exposed` refusal above was corrected under BACKLOG #326 and fires with no new opt-in gating it — see that row and the [ADR 0140](adr/0140-two-acknowledged-production-phi-no-loosen-carve-outs-single-factor-admin-at-exposure-keyless-phi-in-production.md) amendment for the reasoning; an over-granted store login refuses under `enforce` with no opt-in, by the owner ruling [ADR 0199](adr/0199-an-over-granted-store-login-refuses-start-under-enforce-with-an-audited-opt-out.md) records (see `allow_over_granted_store_principal` above); and a Vault token holding the gravest grants refuses under `enforce` with no opt-in, by the owner ruling [ADR 0216](adr/0216-the-gravest-vault-token-grants-refuse-start-under-enforce-with-an-audited-opt-out.md) records (see `allow_over_granted_vault_token` above). Do not generalise any of them. Set it in an estate that has standardized on confidential-computing hosts and wants a missing declaration to be fatal. Env: `MEFOR_SECURITY_REQUIRE_MEMORY_ENCRYPTION_DECLARATION` |
| `organization_domains` | list[str] | `[]` | **`[BUILT]` (ASVS 3.7.3):** domains that count as **inside** your organization. The console interposes a "you are leaving this site" page, with a cancel, before any navigation to a destination **not** covered here. ASVS asks about destinations outside the application's **control**, and control is *organisational* rather than topological — your own AD FS is a different host, a different origin, and squarely yours — so this is a declared domain list, **not** a same-origin test. Matched on a **label boundary**: `hospital.example` covers `adfs.hospital.example` and **not** `evilhospital.example` (a bare suffix test would admit the lookalike, which is the failure that makes an interstitial worse than none). **Empty is the STRICT position, not the lax one:** with nothing declared, *every* absolute `http(s)` destination is treated as external and gets the page — including your own IdP. Declaring your domains here is the correct fix for that, **not** `external_link_allowlist`. Entries are bare domains, refused at config load unless they pass the host-name rule stated in the [`[egress]` `allowed_recipient_domains` row](#egress). So a URL, scheme or `*` wildcard is refused, because each looks right and matches nothing, and so is a dot at either end. No leading dot is needed, since subdomains already match. A single label is accepted, because an intranet name is often one label. So a bare public suffix such as `com` also loads, and it covers every host under it: no public suffix list is consulted, and an entry that broad declares the whole suffix inside your organization (BACKLOG #3765). Write an internationalized domain in its `xn--` form, which is how the console compares a host. One exception: a dotted-quad IPv4 address such as `10.20.30.40` is accepted, because an identity provider can be reached by address, and it matches only that address. An address that is not one host's, at least all of `0.0.0.0/8`, a multicast address and the reserved class E range with the limited broadcast address, is refused (BACKLOG #3075, #3765). The console also ignores such an entry if one reaches it any other way, so the interstitial shows. Loopback is one host's address, so `127.0.0.1` loads and covers only that address. `localhost` loads too, as a name, so it covers every host under it, such as `foo.localhost`, and where such a name resolves is up to the browser and the resolver. Use the address for the exact match. A partial, octal or hexadecimal form is refused. Env: `MEFOR_SECURITY_ORGANIZATION_DOMAINS` |
| `external_link_interstitial` | bool | `true` | **`[BUILT]` (ASVS 3.7.3):** show the "you are leaving this site" page at all. Setting it `false` means the console navigates off-site with **no notification and no cancel** — that is the control itself, so this is a posture decision rather than a convenience one, and `serve` prints a warning naming it at every start. The federated sign-in leg is affected: with the interstitial on and the IdP outside `organization_domains`, `GET /ui/oidc/start` renders the page and the flow is minted only on confirm (`POST`), which also closes the standing hole where any external page could begin a sign-in by linking to the start leg. Env: `MEFOR_SECURITY_EXTERNAL_LINK_INTERSTITIAL` |
| `external_link_allowlist` | list[str] | `[]` | **`[BUILT]` (ASVS 3.7.3) — WARNING: THE AUDITED ESCAPE, AND IT LOWERS SECURITY.** Destinations listed here are navigated to with **no notification and no cancel**, which is precisely what the requirement asks for. It exists for legitimate high-volume external destinations an operator does not want to declare as their own domain. Same entry rule as `organization_domains`, the IPv4 exception included, and the same label-boundary matching. Non-empty makes `serve` print a warning **naming every entry individually** — never a count, because "3 destinations exempted" is the shape of message that lets an entry nobody intended sit in a list for a year. **Prefer `organization_domains`**: declaring a domain you control is a statement about scope; allowlisting one you do not is a waiver. Env: `MEFOR_SECURITY_EXTERNAL_LINK_ALLOWLIST` |
| `require_sign_in` | | | **→ REMOVED** (vault BACKLOG #2719). Sign-in is always required, on every bind. Setting this key is refused at load, from the file or as `MEFOR_SECURITY_REQUIRE_SIGN_IN`, whatever its value. The loopback mode it used to allow named no person in the audit trail and could not repair an account. If every Administrator signs in through an outside service, keep a local Administrator ([SECURITY.md](SECURITY.md#keep-a-local-administrator)). |
| `require_mfa` | bool | `true` | second factor (native TOTP or a WebAuthn passkey), enforced as an **access gate** since ASVS 6.3.3 — an MFA-pending session is refused on *every* authorized route with `403` + `X-MFA-Required: 1`, and a browser session is redirected to `/ui/mfa`. **The enrolment path is a deliberate exemption, not a re-route:** `/ui/mfa` itself and the account/enrolment routes (`GET /ui/account`, the password and factor-enrolment routes) are declared `allow_mfa_pending=True` ([`messagefoundry_webconsole/_auth.py`](../messagefoundry_webconsole/_auth.py), `routes/account.py`), so a user with **no** factor enrolled is not stranded — send them to **`/ui/account`** to enrol. Such a user is MFA-pending too, so it cannot end sessions before it enrols (BACKLOG #1149); [SECURITY.md](SECURITY.md), under the self-service session routes, says what it is told. A local account that `require_mfa` and `require_mfa_scope` cover enrols **TOTP or a discoverable passkey first**, a factor with a way past the sign-in lock (ADR 0197 Amendment A, wave 2). Until it holds one, `POST /me/password` refuses with `enrol an authenticator app first` (403; a pending session that holds a passkey gets `X-MFA-Required` first), the console's password page redirects to `/ui/account?m=enroll_first`, and a passkey registration whose client reports it is not discoverable is refused. A directory account may enrol TOTP or a passkey. Say "redirected to", not "confined to": `/ui/mfa` renders a code field only once TOTP is enrolled and a passkey button only once WebAuthn is, so a zero-factor user who is told they cannot leave that page is looking at a page with no form. |
| `require_mfa_scope` | `"administrators"` \| `"every_local_account"` | `"every_local_account"` | **Which accounts must ENROL a factor** when `require_mfa` is on (ASVS 6.3.3). An account that has already enrolled one must satisfy it while it keeps one, under either value (an OIDC sign-in meets it while `[auth].oidc_require_mfa_claim` is on, the default) — this dial only decides who is required to enrol in the first place. `administrators` restores the pre-6.3.3 posture and is reported as a **loosening** on `GET /security/posture` (advisory, not a refusal: refusing to boot on it would break every existing deployment on upgrade). **The `every_local_account` value is wider than its name** (BACKLOG #1144): directory (AD/Kerberos) identities used to be out of scope under either value, and they are not any more — the directory legs assert no strength the engine can read, so a Kerberos session mints MFA-pending and its holder enrols an engine factor. The value's spelling is stale; renaming a `Literal` reaches the settings model, this table and the tests that pin both, which is its own coherent change rather than a rider on a security fix. **Operator note:** under the default a non-interactive **bearer-token service account** becomes MFA-pending and cannot enrol unattended. Two settings answer it, each with a limit. **Set this to `administrators`**, which frees only a **local** account that does not hold the Administrator role: the Administrator role stays in scope under either value, and a directory session that proved no factor stays MFA-pending under both. Or **set `require_mfa = false`**, which frees any account that has not enrolled a factor, whatever its role; on an exposed instance under `enforcement = enforce`, `serve` then refuses to start unless `allow_single_factor_admin_when_exposed` is set (see that row). An account that has enrolled a factor still owes it either way while it keeps one, with the same OIDC exception. With `require_mfa` off, or for an account `require_mfa_scope` leaves out (under `administrators`, any account without the Administrator role, directory ones included), the holder may remove its last factor. Under `administrators` with `require_mfa` on, a directory account that does so is still not single-factor: its next Kerberos session stays MFA-pending until it enrols again. Making it an AD principal is **no longer** an escape, and mTLS is not one either: a cert-identity is exempt from the MFA gate but is admitted on exactly one route (`GET /service/identity`), so it cannot carry a working service account (see the [`[api]`](#api) `tls_client_cert_identities` row). Env: `MEFOR_SECURITY_REQUIRE_MFA_SCOPE` |
| `sign_out_after_idle_minutes` | int | `30` | session idle timeout; `1` to `525600` (a year), refused at load outside that (BACKLOG #5772) |
| `max_session_hours` | int | `12` | session absolute lifetime; `1` to `8760` (a year), refused at load outside that (BACKLOG #5772) |
| `block_unlisted_outbound` | bool | `true` | deny-by-default egress — only allow-listed destinations send. Leaving it unset applies `true`, because the internal `[egress]` field defaults to deny too (see [`[egress]`](#egress)). `serve` still reads whether you **wrote** it, because its [`[egress]`](#egress) startup gate treats unset and written `true` differently |
| `delete_message_bodies_after_days` | int | `30` | bounded PHI-body retention; `0` = keep indefinitely ([what each record shows](SECURITY-LOOSENING.md#delete_message_bodies_after_days--0--allow_keeping_phi_indefinitely--true--unbounded-phi-retention)). **Leaving it unset does not apply 30 through the desugar** — the internal window stays `0`, and the `[retention]` startup gate then defaults it to 30 days on a PHI instance under **either** enforcement dial. This row used to say the gate refuses under `enforce` and auto-bounds only under `warn`; it does not — only an **explicit** `0` reaches the refusal. See the note under this table |
| `allow_keeping_phi_indefinitely` | bool | `false` | escape: unbounded PHI retention ([what each record shows](SECURITY-LOOSENING.md#delete_message_bodies_after_days--0--allow_keeping_phi_indefinitely--true--unbounded-phi-retention)). It covers the whole instance, and every connection's own keep-forever override too: see *Per-connection overrides* under [`[retention]`](#retention) |
| `allow_keeping_transform_state_indefinitely` | bool | `false` | the acknowledgement for `[retention].state_max_age_days = 0` (BACKLOG #1967). Without it or a window, an enforcing instance refuses to start. With it, the start writes a WARNING-level `AUDIT:` line naming the tier. A **loosening**. See the tier table under [`[retention]`](#retention) |
| `allow_keeping_search_presets_indefinitely` | bool | `false` | the same, for `[retention].search_preset_days = 0` |
| `allow_keeping_app_logs_indefinitely` | bool | `false` | the same, for `[retention].app_log_days = 0` while `[logging].log_dir` is set |
| `allow_keeping_backup_archives_indefinitely` | bool | `false` | the same, for `[backup].retention_keep = 0` while `[backup].destination` is set |
| `audit_all_authorization_decisions` | bool | `true` | ePHI access is **always** audited regardless of this switch; this adds full *authorization-decision* tracing on top. **On by default since BACKLOG #1277** (2026-09-02), which reversed the scoped `false` [ADR 0118](adr/0118-secure-by-default-security-configuration-section.md) §5 recorded on 2026-07-17: the flooding that default guarded against was attributed to console polling, and the console never reaches the gate. Setting it `false` narrows the trail to the state-changing surface, leaves every authenticated read unrecorded, and is reported as a **loosening**. Cost of `true`: one `auth.permission_granted` row per authenticated request on each `require()`-gated route, and **nothing prunes it** — `[retention].audit_days` is reserved and unenforced, so [`[retention]`](#retention) `audit_log_warn_rows` warns as the table grows, on by default. "Always audited" is about **coverage**, not about how hard those rows are to alter afterwards: the audit chain is only cryptographically tamper-*evident* on a **keyed** store, and its verify does not catch a truncated tail — see [`[integrity]`](#integrity) |
| `handles_real_patient_data` | | | **→ REMOVED** ([ADR 0186](adr/0186-retire-the-synthetic-data-declaration-every-instance-carries-patient-data.md)) — **every instance carries patient data** and the PHI gates apply unconditionally. Setting it is refused at load, with a message naming the per-gate switch to reach for instead. It turned off nineteen start-up gates on one line, each of which already had its own named, audited, separately-reported switch: `allow_unencrypted_phi`, `block_unlisted_outbound`, `allow_keeping_phi_indefinitely`, `allow_single_factor_admin_when_exposed`, `allow_unverified_alert_smtp_tls`, `[alerts].security_notifications_required`, a per-connection `cleartext_accepted`, a per-connection `tls_revocation_attested` with its mandatory reason (settable since [ADR 0173](adr/0173-tls-peer-revocation-checking-and-ocsp-stapling-across-terminating-and-originating-surfaces.md); audited at construction, and listed by `security_loosenings()` and `messagefoundry check`), the process-wide `MEFOR_TLS_REVOCATION_ATTESTED`, or the `enforcement` dial below. |
| `enforcement` | `enforce` \| `warn` | `enforce` | the serve-gate **refuse/warn dial** + the [ADR 0092](adr/0092-posture-keyed-transport-hop-refusal-refuse-the-insecure-phi-hop.md) escape-clamp key ([ADR 0148](adr/0148-phi-default-posture-and-an-explicit-security-enforcement-level.md) GIVEN 2). `enforce` (default) **refuses** every PHI serve-gate violation and shuts every blunt escape-clamp — byte-identical to the former production-tier behaviour; `warn` logs + continues and honours the escapes on the gates that read this dial (a loud loosening, named by `security_loosenings()`, whose list the start's best-effort `config_loaded` audit row records). At least the [Plaintext proxy hop](SECURITY.md#plaintext-proxy-hop) refusals, the [API revocation gate](SECURITY.md#api-revocation-gate) and the off-loopback `/ui` certificate refusal read no dial and still refuse. A gate's own `AUDIT:` line is per gate: at least the global body-window gate in [`[retention]`](#retention) writes none at `warn`. **Decoupled from `production_instance`** (env `MEFOR_SECURITY_ENFORCEMENT`) |
| `production_instance` | bool | *derived* | production-tier posture (was `[ai].production`). Derived from the environment name when unset (`prod` → yes; `dev`/`staging` → no). **Informational since [ADR 0148](adr/0148-phi-default-posture-and-an-explicit-security-enforcement-level.md)** — drives the AI data-scope ceiling, the DEBUG-log refusal, and reporting, **not** the serve-gate refuse/warn dial (that is `enforcement`) |

> **The Default column is the *field* default — for one row that is not what an
> unconfigured instance runs.** The loader desugars `[security]` **presence-gated**: only a switch you
> set *explicitly* is written through to its internal field, so an omitted switch leaves the internal
> default in place and lets the posture gate decide. With no `[security]` block at all, the other
> pass-throughs agree with their rows; this one does not. `block_unlisted_outbound` was a second
> such row until vault BACKLOG #2605 made its internal field default to deny:
>
> | Row | Reads as | Internal field with `[security]` absent | What an unconfigured PHI instance actually does |
> |---|---|---|---|
> | `delete_message_bodies_after_days` | `30` | `retention.messages_days = 0` | the [`[retention]`](#retention) gate defaults each *unset* window to 30 days on a PHI instance under **both** enforcement dials; an **explicit** `0` refuses to start (exit 2) under `enforce` and warns under `warn`. There is no synthetic instance left to exempt ([ADR 0186](adr/0186-retire-the-synthetic-data-declaration-every-instance-carries-patient-data.md)); the keep-forever opt-out is `[security].allow_keeping_phi_indefinitely`. This cell previously had the refuse / auto-bound split backwards |
>
> It is not a silent fail-open. Unless `[security].allow_keeping_phi_indefinitely` is set, an unset
> window is bounded at 30 days, and an explicit `0` is refused under `enforce` and warned under
> `warn`. With that opt-out set, an enforcing start writes an `AUDIT:` line instead. `serve`
> back-fills the `[security]` object from the resolved internal values before serving, so
> `GET /security/posture` reports the **effective** posture rather than this field default. But do
> not read the Default column as "what my unconfigured box is doing": **set the switch you intend to
> rely on**, and read the [`[retention]`](#retention) section for the row above. (An unrecognized
> `[security]` key is **refused at load**, from the file or the environment, so a typo stops the
> start. Check spelling against this table.)

**Editing is IDE-only**: the VS Code extension's *Edit Security Settings* command (which shells
`messagefoundry security show|set`) is the sole authoring surface. The **web console is read-only** — the
effective posture and the active loosenings are surfaced at
`GET /security/posture` (authenticated, `monitoring:read`). The `synthetic_relaxation` field went with
the declaration it described ([ADR 0186](adr/0186-retire-the-synthetic-data-declaration-every-instance-carries-patient-data.md)); a relaxed control is a per-gate switch now and is named
individually in `loosenings`. Authentication & RBAC *plumbing* remains in
**`[auth]`** (see [SECURITY.md](SECURITY.md)); the at-rest-encryption *key* is a secret supplied via
`MEFOR_STORE_ENCRYPTION_KEY` / `[store].encryption_key_file` ([PHI.md](PHI.md#3-encryption-at-rest)).

The section is read at engine **startup**, so an edited switch takes effect on the next engine restart
(`POST /config/reload` re-runs the `--config` graph, not `[security]`).

### The memory-encryption read-out is *not* a compliance claim

`GET /security/posture` also carries a **report-only** platform read-out beside the FIPS attestation
([ADR 0152](adr/0152-in-use-data-protection-for-phi-platform-memory-encryption-attestation-asvs-11-7-1.md)
rung 1): `memory_encryption_self_reported_capability`, `memory_encryption_self_reported_active`,
`memory_encryption_self_reported_mechanism` and `memory_encryption_readout_source`. On Linux these come
from `/proc/cpuinfo` flags (**capability** — "this silicon *can*") and guest device-node presence
`/dev/sev-guest` / `/dev/tdx_guest` (**activation** — "this guest *is*"), which are deliberately reported
as **separate fields** and never derived from one another. On **Windows the three self-reported
fields are `null`** (undeterminable): ADR 0152's 2026-07-22 Windows spike ruled out a Windows read-out,
and guessing would be worse than saying so.

**No value of any of these fields satisfies ASVS 11.7.1**, and none may be cited as though it did.
They are values the **host OS emits about itself**, and 11.7.1 exists precisely because that host may be
the adversary — a compromised kernel or hypervisor forges every one of them. Only a **CPU-signed
attestation report verified against the silicon vendor's root PKI** would be evidence; that is ADR 0152
rung 3 and is **not built**. Treat the read-out as configuration confirmation, never as proof.

**The response says so itself.** Every posture body carries `memory_encryption_note` — the same sentence
the startup warning prints — so the disclaimer travels with any copy of the artifact rather than living
only here. Two more fields are deliberately shaped so they cannot be quoted as compliance:
`memory_encryption_operator_declared` (named for what it is: an operator's word, not an attestation) and
`memory_encryption_readout_contradicts_declaration`, which is **tri-state**. `null` on that field means
*nothing was measured that could contradict anything* — the answer on Windows, on an AMD SME / Intel TME
host (memory-controller-wide encryption, which has no guest interface to find), in a container without
the device node mapped, and whenever nobody declared anything. A `false` means the read-out **agrees**,
and it is never emitted by vacuity.

**The property itself is a host requirement, not a switch.**
`memory_encryption_operator_declared = true` records a claim; it does not create memory encryption. An
ASVS **Level 3** PHI deployment must actually run the engine as a **confidential guest** on an AMD
SEV-SNP or Intel TDX host —
[SYSTEM-REQUIREMENTS.md](SYSTEM-REQUIREMENTS.md#hardware-memory-encryption--required-for-an-asvs-level-3-phi-deployment)
states the requirement and the (verified) availability picture, which today is **not reachable for a
Windows guest on on-premises Hyper-V or ESXi**. On a host that does not provide the property, the honest
configuration is **not** to set this: leave it unset, keep the startup warning, and assess 11.7.1
against your own deployment. *(Corrected 2026-08-02: this previously said "disclose 11.7.1 as
**Partial**" — pre-filling a verdict you had not reached, and one this project no longer holds.)*
Reaching for `[security].enforcement = warn` is the wrong lever — that is the global
refuse/warn dial and downgrades every other posture refusal at the same time; nothing about this control
requires it, because it never refuses unless you opt in via `require_memory_encryption_declaration`. The
step-by-step is in OFF-LOOPBACK-DEPLOYMENT.md
§ *In-use data protection*.

## Example

A **complete, startable** `messagefoundry.toml` for a loopback PHI instance on a SQL Server store,
run as `python -P -X disable-remote-debug -m messagefoundry serve --config <dir> --env prod` (the active environment is required and has
no default; `--env` is the CLI layer over `[ai].environment`, which is why it is not in the file).

**Two of these blocks exist only because a shipped serve gate refuses without them** — they are not
optional garnish. An earlier version of this example carried neither and would have hit `exit 2`
twice over. `[retention]` is here for a different reason, given on its own line below. This paragraph
previously said three blocks and four refusing gates; the retention gate stopped refusing over an
unset window when the 30-day auto-bound moved to both enforcement dials. The gates a stock PHI
instance meets, and what satisfies each:
**keyless PHI** → `MEFOR_STORE_ENCRYPTION_KEY` in the environment; **no counted egress list** → at least one
*counted* `[egress]` list, or `[security].block_unlisted_outbound = true` (see "Which lists the
startup gate counts" under [`[egress]`](#egress));
**unbounded retention** → nothing you must configure to boot: `serve` defaults each *unset* PHI
window to 30 days rather than refusing, and only an **explicit** `0` is refused (see
[`[retention]`](#retention)) — set `[security].delete_message_bodies_after_days` and
`[retention].dead_letter_days` anyway, so the windows carry your site's numbers instead of the
engine's floor; **no security-notification channel** → the `[alerts]` SMTP transport.
`[logging]` and `[api]` here are illustrative, not gate-required. `backend = "sqlserver"` also needs
the `sqlserver` extra + ODBC Driver 18 installed (see the note under [`[store]`](#store--message-store--db)).

```toml
# messagefoundry.toml
[store]
backend = "sqlserver"
server = "sql01.hospital.local"
database = "MessageFoundry"
auth = "sql"
username = "mefor_service"
encrypt = true
# The at-rest key itself is env-only: MEFOR_STORE_ENCRYPTION_KEY (see the shell block below).
# Without it a PHI instance — which is every built-in env name — refuses to start.

[security]
local_access_only = true                # loopback bind (ADR 0118; the bind host lives here, not [api])
delete_message_bodies_after_days = 30   # the PHI-body window (ADR 0118; NOT [retention].messages_days)

[api]
port = 8765

# REQUIRED on a PHI instance: with no counted allow-list set, and
# [security].block_unlisted_outbound not written true, serve exits 2.
[egress]
allowed_mllp = ["epic-adt.hospital.local:6661"]
allowed_db   = ["sql02.hospital.local"]
allowed_syslog = ["siem.hospital.local:6514"]   # the [logging] collector below
# Any transport left empty here refuses every destination of its type: deny-by-default is on
# unless [security].block_unlisted_outbound is written false. Enumerate what you actually send to.

# REQUIRED on every instance: no out-of-band security-notification channel is an
# exit 2 under the default [security].enforcement = enforce, on dev and staging as much as prod.
[alerts]
email_smtp_host = "smtp.hospital.local"
email_from = "mefor@hospital.local"
email_to   = ["oncall@hospital.local"]

[logging]
level = "info"
format = "json"                       # structured stdout (one JSON object per line)
# Setting forward_host turns forwarding ON by default (ADR 0080); forward_enabled = false opts out.
forward_host = "siem.hospital.local"  # ship a copy off-box to a syslog/SIEM collector
forward_port = 6514                   # RFC 5425 syslog-over-TLS default
forward_protocol = "tls"              # udp (default) | tcp | tls (native RFC 5425, no agent)
forward_tls_ca_file = "C:/mefor/siem-ca.pem"   # required for verified tls; refused with forward_tls_verify = false
# Opt-in startup clock-sync gate (ASVS 16.2.2) — warns on skew; add fail-closed to refuse start:
# require_time_sync = true
# ntp_peer = "ntp.hospital.local"

[retention]
# The inbound-body window is [security].delete_message_bodies_after_days above — setting
# messages_days here is REJECTED at load (ADR 0118). Only the plumbing keys stay in this section:
dead_letter_days = 90   # RECOMMENDED: left unset this is auto-bounded to 30 days; an explicit 0 is
                        # an exit 2 under enforce. Set it so the window is your number, not the engine's
# NOTE: vacuum_at / wal_checkpoint_seconds are SQLite-only and a documented NO-OP on this
# backend = "sqlserver" store — space reclamation is a DBA operation there. Deliberately not set.
```
```bash
# secrets via env (never in the file)
set MEFOR_STORE_PASSWORD=...
set MEFOR_STORE_ENCRYPTION_KEY=...   # `messagefoundry gen-key` mints one; without it, exit 2
```

## Build order (incremental)

1. ✅ **Done** — `ServiceSettings` model + loader (file + env + CLI precedence); `[api]`/`[logging]`
   and `[store] backend=sqlite|path|synchronous` wired into `serve` (`--service-config` + the
   `--db`/`--host`/`--port`/`--log-level` overrides).
2. ✅ **Done** — `[delivery]` defaults feed the default `RetryPolicy` (`DeliverySettings.retry_policy()`),
   alongside the ordering / internal-error / buildup-stall-saturation / priority defaults an outbound
   inherits when it declares none.
3. ✅ **Done** — `[store]` server-DB keys landed with the SQL Server **and** Postgres backends (both
   consume `server`/`database`/`username`/`pool_size`/`command_timeout`/`ssl_root_cert`); they are
   **implemented**, not accepted-but-ignored.
4. ✅ **Done** — `[retention]` purge/maintenance job (body-null + WAL/VACUUM, audited; `audit_days`
   reserved). `[logging]` structured-JSON `format` + off-box `forward_*` syslog shipping land
   (sec-offbox-log); PHI redaction is an always-on handler filter (no structlog).

## Open decisions (to confirm)

- ✅ **Decided and built** — **TOML file + env + CLI** as above, chosen for consistency with
  `pyproject.toml` and ops-friendliness; secrets via env.
- ✅ **Settled — the IDE authors, the web console reads.** Settings are **edited from the VS Code
  extension** (its *Edit Security Settings* command shells `messagefoundry security show|set`, which owns
  the TOML write) or by hand in `messagefoundry.toml`; there is **no settings-write API**. The web console
  is **read-only** on posture — `GET /security/posture` (authenticated, `monitoring:read`) surfaces the
  effective switches and active loosenings. This is the reverse of the split originally sketched here.
- Whether per-connection overrides (e.g. a connection's own retry) stay in code (today) or also move
  into settings. Recommendation: **keep per-connection logic in code**, service settings are defaults.
