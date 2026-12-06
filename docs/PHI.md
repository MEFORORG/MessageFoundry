# PHI Handling & Data Protection

MessageFoundry carries **Protected Health Information (PHI)** — full HL7 v2 message bodies
contain patient names, MRNs, dates of birth, orders, and results. This document is the single
map of **where PHI lives, how it is protected, what is built today, and what is planned**.

> **Carries PHI.** Identity, access control, and the audit of operator *actions* live in
> [SECURITY.md](SECURITY.md). This document covers the *data*: storage, transport, logging,
> retention, and de-identification. The two are complementary — read both.

Every section is tagged:

- **`[BUILT]`** — implemented and enforced in the running engine today.
- **`[ROADMAP]`** — designed/intended but **not yet enforced**; do not assume the protection exists.
- **`[MIXED]`** — partly built; the section says which parts.

---

## 1. Threat model & trust boundary

**`[MIXED]`**

**Trust boundary: the organization's private network.** MessageFoundry is deployed **inside a single
healthcare organization's private, trusted network** (on-prem / private cloud), behind its perimeter
controls (firewall, segmentation, VPN/NAC) — **never directly on the public internet** (the standard
clinical-interface-engine model). The trust boundary is therefore the **org's internal network + the
host's OS accounts**. The full operator-facing posture is [DEPLOYMENT.md](DEPLOYMENT.md).
A data-flow diagram of the trust zones is in
[SECURITY.md](SECURITY.md#trust-boundaries-and-phi-data-flow).

This is a statement about *trust*, not about the bind interface. Three planes sit at different exposure
levels:

- **Management plane** (console/IDE → API) — **loopback by default** (or a restricted management
  subnet); always **authenticated** (RBAC + audit). Smallest surface.
- **Data plane** (inbound MLLP / TCP / X12 / DB-poll feeds) — **network-bound in any real install**
  (feeds arrive from other systems on the LAN, not `127.0.0.1`), protected by **TLS on the wire**
  (MLLP-over-TLS), the ingress/`[egress]` allow-lists, and your network segmentation. PHI must
  not cross the LAN in cleartext — and can't accidentally: the bind-guards **refuse a non-loopback
  *plaintext* listener**, at least MLLP, raw TCP and X12 (ADR 0002 §0). An off-loopback API bind needs
  an operator certificate (§4).
- **Inbound web-service listener** (a partner calling *into* MEFOR) — **built**, as the inbound
  [`Http(...)` listener](CONNECTIONS.md#http-web-service-listener--http-inbound-only-adr-0023). It is a
  distinct surface with its own controls: TLS or mTLS, `source_ip_allowlist`, and `intake_auth`, which
  defaults to `none` and so checks no credential. Off loopback it refuses to start without TLS
  (the linked section says when a flag can relax that), and, under the default
  `[security].enforcement = enforce`, without an effective peer control. **CORRECTED 2026-10-03:** this
  said the listener was not built.

The security controls that only become material off-loopback (mTLS, certificate revocation,
off-box logs) each lean on the org's environment.
Its PKI issues the certificates and the CRL files the engine checks, its SIEM receives the forwarded
logs, and its network controls stay its own. Whether each control is in the engine, and what turns
it on, is in the
[security controls table](EARLY-ADOPTER-GUIDE.md#security-controls-built-on-by-default-and-not-built)
of the early-adopter guide. Each is documented per deployment — see
[DEPLOYMENT.md](DEPLOYMENT.md), and [§7](#7-logging--phi-redaction) for log forwarding.
The engine's second factor is not among them, because it does not depend on the bind. The same
table covers it. Which accounts that factor covers is stated in
[SECURITY.md](SECURITY.md#multi-factor-authentication-totp-wp-14).

| Actor / vector | In scope? | Mitigation |
|---|---|---|
| Operator using the console/API | Yes | Auth + RBAC + audit (built — [SECURITY.md](SECURITY.md)); step-up re-verification on sensitive ops (ASVS 7.5.3) |
| Local user reading the DB file directly | Yes | Owner-only file ACL (built, **SQLite store only** — on a server-DB store the `.mdf`/`.ldf`/tempdb permissions are the DBA's) + at-rest body encryption when a key is set (built — §3); volume encryption for the rest |
| Stolen DB file / backup | Yes | At-rest body + `summary`/`metadata` encryption (built — §3) + required volume encryption for WAL/temp |
| Database writer who holds no store key | Yes | Partly built: row seals on a store whose key is held in the engine, and cell tags on a keyed store under the default `[store]` settings. What each refuses, and what stays open, is [below](#a-database-writer-is-refused-only-where-a-seal-or-a-tag-covers-the-row) |
| PHI in logs / CI output / shell redirects | **Yes** | "Never log bodies" rule + global log redaction (`RedactionFilter`) + `safe_exc()` chokepoint + prod-DEBUG startup guard (built — §7) |
| Eavesdropper on the **internal LAN** (MLLP / API) | Yes | **API/WSS TLS is always on, except on a loopback bind behind a declared proxy on the same machine with no operator certificate; MLLP-over-TLS is built** (Gate #4, §4) — *enable MLLP TLS per connection*; the bind-guards refuse a non-loopback plaintext listener, and an off-loopback API bind needs an operator certificate ([SECURITY.md](SECURITY.md#enforcement-model)); + your network segmentation |
| Compromised internal host / lateral movement | Partly | Network segmentation + TLS + required auth + at-rest encryption; off-box log forwarding to your SIEM (set `[logging].forward_*` — [§7](#7-logging--phi-redaction)) for evidence beyond the host |
| **Public-internet attacker** | **Out of scope by design** | MEFOR is **not** internet-facing (trust boundary above); off-loopback exposure is internal-only and TLS-required |
| Misconfigured outbound destination | Yes | Destination allowlist (`[egress].allowed_*`, §4) |

**Note:** the management API is **loopback-default *and* always authenticated** (auth/RBAC/audit built
— [SECURITY.md](SECURITY.md)); the data plane is network-bound with TLS (above). Only *public-internet*
exposure is excluded by design.

### A database writer is refused only where a seal or a tag covers the row

The file ACL and encryption at rest above stop someone who reads the store. They do not stop a
**database writer**: someone who can change rows in the store but does not hold the store key.
A database administrator or a holder of a stolen database login can be one. So can a process on
the host that can write the SQLite file. SQL injection through an engine query is a route to the
same position. The owner named this actor in scope on 2026-10-01 (vault BACKLOG #2592).

A writer never needs the key to change a plaintext column. Without a seal, on a first deployment,
one inserted row would give it an administrator session, a role or a channel scope.

**Row seals** need a store key held in the engine's own memory, or, under the `vault_transit` key
provider, Transit's own `hmac` and `verify` under the audit key (ADR 0217 slice 1b-iii). A keyless
store writes and checks none. On a keyed store, the engine refuses at least these changes made
outside the store:

- a session row inserted or edited, in any column but `last_used_at`;
- an account inserted or edited: its `users` row, its role rows, or its passkey set apart from
  the sign count;
- a custom role inserted or edited;
- the Active Directory group-to-role or group-to-channel map changed;
- a dual-control approval request inserted or edited, such as its captured params or its requester.

**Cell tags** need a store key, `[store].aad_bind` on and `[store].allow_unmarked_ciphertext` off,
which are the defaults. They refuse at least these:

- a message moved to another channel, or a saved search moved to another owner;
- a queue row's routing fields changed under its encrypted payload.

A refused authority row grants nothing, and a refused approval request cannot be released. A
refused cell does not open, so its message or delivery is refused on read or dead-lettered. A
moved message still shows in the other channel's message list by its plaintext columns, with its
encrypted cells withheld. The engine keeps running. A refusal usually writes an `integrity.*`
audit row and raises an `integrity_drift` alert, with at least these exceptions. Under
`vault_transit`, a message or saved-search cell that Transit refuses with its AEAD authentication
failure is refused, audited and alerted as any other moved cell is, but Transit's other refusals
and its outages keep the cipher's own error for such a cell, with no integrity audit row or alert
(BACKLOG #5650). That reading holds only while Vault or OpenBao returns the AEAD library's own
error text, unwrapped, as every reason of a single decrypt's 400. That shape was not read from
either project's source at a commit, so a release that wraps or prefixes the text would turn such a
refusal back into the cipher's own error, unaudited and unalerted. A queue payload cell still
classifies through `is_tag_failure`, which counts every marked Transit value as held, so under
`vault_transit` any refusal of one Transit gave a verdict is dead-lettered and alerted as before.
Its audit detail's `cause` reads `tag` only for Transit's AEAD failure, and `unknown` for its other
verdicts. Under a cipher that names its keys, as the local AES-GCM cipher does, a queue payload
under a held key that the cipher refuses for any reason other than a failed AEAD check is read as
corrupt, not drift. It is still dead-lettered or refused, alerted, and on a claim audited as
`integrity.queue_tag_failed`, under its own alert subject, `queue-corrupt`; its WARNING is not
rate-limited (BACKLOG #5884). Every value the audit detail's `cause` takes, and what each says, is
defined once, in `QUEUE_TAG_CAUSES` in `store/queue_tag.py`, and each cause alerts under its own
subject, `queue_alert_table` there, so a wave of one cause does not hold back another's page
(BACKLOG #8264). **A known gap, with at least two causes:** a queue payload is dead-lettered with
the cipher's own error, and gets no `integrity.queue_tag_failed` audit row and no alert, when such
a cipher cannot read its marker, a damaged v4 salt for example, and when its marker reads but names
a key this process was not given, such as a retired key left out of the configured keys. The
second stops once that key is supplied, not by reading the marker, and a row already
dead-lettered under it stays dead until an operator replays it. A failure on which Transit gave no verdict about the row is
no tag failure, and the claim does not dead-letter the row (BACKLOG #5765, #5735). Which failures
are verdicts is stated once, in `_key_service_gave_no_verdict` in `store/queue_tag.py`. Only a row the pooled dispatcher claims through `claim_fifo_heads` takes the ADR 0070
infra-fault path, so a fault that lasts there stops the lane with a `connection_stopped` alert
under `infra_fault_policy = "stop"`, or raises `lane_stuck` under `retry_forever`. That covers the
FIFO lanes under the default `claim_mode = "pooled"`, and no other claim. Every other claim sets the
row aside for five seconds, and it is retried at least five seconds later, or up to about 30
seconds later under `per_lane_wake`, where the set-aside arms no wake and the retry waits for the
idle backstop. It is retried with no cap and no alert of its own while the failure lasts. A lasting
outage there is recorded by at least a WARNING log line per retry, and an alert that watches the
lane, such as `message_stall` or `queue_buildup`, may also fire. At least these claims take that path: every claim under `claim_mode = "per_lane"`, and under
`pooled` an unordered outbound lane's `claim_ready` (ADR 0066 D4) and the extra rows a batch
window claims through `claim_next_fifo`. Transit
gives the same AEAD refusal when the data key it is pointed at is not the one that sealed the cell,
so a recreated key, or another Vault's key of the same name, would read as a moved cell for every
such cell. An unmarked value refused in a message or saved-search cell is audited, and its alert is
the cipher's own unmarked-value refusal, which the cipher raises on every read, with no interval of
its own. Its audit row is written per row, as a moved cell's is; its WARNING once an hour per cell
column. A batch result's per-value error changes only the class of error the cipher-cell walk
records. On most of the read path, each process reports a row that keeps failing again only after
an interval: five minutes for a sealed row, and an hour for a message or saved-search cell's audit
row and WARNING.
A directory reconcile pass is an exception: the engine itself reports an AD map Vault transit
cannot verify or reach on every pass that meets it, with no interval of its own (ADR 0217). How a
session revoke reports a seal refusal, what limits those reports, and the gaps still open are
recorded in
[ADR 0217](adr/0217-an-unverifiable-transit-row-seal-is-denied-like-a-failed-one-and-the-ad-reconciler-ends-sessions-rather-than-holding.md)
and vault BACKLOG #8202; the alert sink's throttle settings are in
[CONFIGURATION.md](CONFIGURATION.md#alerts). What each refusal does is in the changelog entries for
vault BACKLOG #2592, #2593 and #3510, under 0.5.2 in [CHANGELOG.md](../CHANGELOG.md). The seal format is in
[`store/row_seal.py`](../messagefoundry/store/row_seal.py).

On a first deployment, a writer could still do at least these:

- **Put back an older sealed copy** of a row it kept, or of the whole database. A seal stops a
  forged row, not a rollback. Nothing inside the database stops a whole-database rollback. With
  `[logging].forward_*` set, the audit tee ([§7](#7-logging--phi-redaction), streams 3 and 4)
  sends the chain anchors off the host, where a collector could compare them.
- **Copy sealed rows in from another store** under the same key. The row seal key carries no
  store id yet. That pin is vault BACKLOG #3411.
- **Change authority rows and approval requests freely on a keyless store**, since no row seal
  is written there.
- **Move messages and re-route queue rows on a keyless store, or with `[store].aad_bind` off**,
  since no cell tag is bound there.
- **Blank an encrypted cell.** An empty value opens on any keyed store, so a writer can erase a
  message body without a refusal.
- **Change rows no seal covers.** At least these: a message's status, which could hide a failure;
  the delivered-key rows, which could make a delivery look like a duplicate and skip it; queue
  state and lane order; cluster rows; and `sessions.last_used_at`.
- **Delete rows.** A delete needs no key, so a writer can always destroy data and stop service.

---

## 2. Where PHI lives — data-at-rest inventory

**`[MIXED]`**

PHI is persisted in the **message store on the configured backend** — `[store].backend` selects
SQLite ([store/store.py](../messagefoundry/store/store.py), `_SCHEMA`), **SQL Server**
([store/sqlserver.py](../messagefoundry/store/sqlserver.py)) or **PostgreSQL**
([store/postgres.py](../messagefoundry/store/postgres.py)) through `open_store`
([store/base.py](../messagefoundry/store/base.py)). The store *is* the queue (one generic `queue`
table, `stage` = `ingress` | `routed` | `outbound`), so both the inbound message and the
per-destination outbound copy are retained durably. **The backends are not identical at rest** — the
per-row *Backends* column below states each tier's real coverage, and the deltas are summarised after
the table.

**Protection levels.** Every at-rest location is classified into one of five levels; each level's
*protection requirements* (encryption, integrity, who may read it by which permission/route, retention,
destruction) are documented in [§3](#3-encryption-at-rest) under the matching heading.

| Level | Meaning |
|---|---|
| **PL-1 · PHI body** | A full clinical message body (or a slice/copy of one). Highest sensitivity. |
| **PL-2 · PHI identifier / free-text fragment** | Derived identifiers (MRN, patient name) or free text that may embed message fragments. |
| **PL-3 · Authentication secret** | Not PHI, but a secret whose disclosure defeats an access control. |
| **PL-4 · Operational metadata (non-PHI)** | Ids, hashes, counts, config labels — deliberately **not** ciphered. |
| **PL-5 · Engine-unreachable substrate** | Journals, logs, version stores, indexes. The app-level AEAD **cannot** reach these; whole-DB / volume encryption is the only cover. |

| Location | Backends | Holds PHI? | Encrypted at rest? (cipher · cell-AAD · key path) | Protection level | Notes | Retention |
|---|---|---|---|---|---|---|
| `messages.raw` | all three | **Yes** — full inbound body | **Yes, when a key is set** — store cipher; AAD binds the row id and its `channel_id` (`message_cell_aad`, vault BACKLOG #2593); store DEK | **PL-1** | Preserved verbatim by design (operators must see what arrived), except that **a body a listener refuses before ingress, or a captured reply a loopback re-ingress refuses, may be stored as its head only**, with its length and `body_hmac` in `messages.metadata` (vault BACKLOG #2608, #4796). When, and which refusals, is stated once, in [CONFIGURATION.md](CONFIGURATION.md) under `[inbound].refused_body_allowance_bytes` | `` `[security].delete_message_bodies_after_days` `` |
| `queue.payload` (stage=`ingress`/`routed`) | all three | **Yes** — the raw body, **transient on the happy path** | **Yes, when a key is set** — store cipher; AAD binds the row id and its routing fields (`queue_payload_aad`, vault BACKLOG #2593); store DEK | **PL-1** | A second copy of the raw. On the happy path it is held only across the route→transform window: the `ingress` row is consumed at `route_handoff`, each `routed` row at `transform_handoff` (deleted, never kept). A stalled stage can hold several briefly — surfaced by the `queue_buildup` alert. **Two ways it stops being transient, and only one is now bounded.** A router or handler content fault calls `dead_letter_now` (`pipeline/wiring_runner.py:4996`, `:5030`), leaving a `dead` row that keeps its `payload` — that row now rides the dead-letter window like a dead outbound row, since `replay` re-queues it in place from its own payload. A row left **permanently pending** does not: `purge_message_bodies` excludes any message holding a pending/inflight row, so such a row pins its body and its message's body indefinitely — still an honest gap, see [§8](#8-retention--purge) | ``dead-only `[retention].dead_letter_days` `` |
| `queue.payload` (stage=`outbound`) | all three | **Yes** — transformed outbound body | **Yes, when a key is set** — store cipher; AAD binds the row id and its routing fields (`queue_payload_aad`, vault BACKLOG #2593); store DEK | **PL-1** | One row per destination; the persistent footprint | `` `[retention].dead_letter_days` `` |
| `shared_body.body` (store-once-deliver-many) | schema on all three; **rows written on SQLite only** | **Yes** — one transformed outbound body shared by N destinations | **Yes, when a key is set** — store cipher; AAD `("shared_body","body",hash)`; store DEK | **PL-1** | `hash` is the SHA-256 of the **plaintext** body (the content address). Refcounted: GC'd the moment the last referencing outbound row's body is purged. On SQL Server and Postgres the table is schema-parity only — `queue.body_ref` stays `NULL`, so no row is ever written. **Both** server backends nonetheless keep a read-side shared-body deref, in `_open_queue_body`, which `resend_to` and `outbox_payloads_for` use (with its own `cell_aad("shared_body","body",…)` decrypt). A row reaches it only when its payload opens under a tag of body kind `ref` (vault BACKLOG #2593). That deref is why the column stays **cipher-covered** on all three. It is **rotation-swept on all three**: `shared_body` has a pass in each backend's `reencrypt_to_active`, the server ones since BACKLOG #5611, though `body_ref` stays `NULL` on the servers. On every backend, outside the opt-out, a plaintext `shared_body` row stops the rotation; only SQLite seals that surface at open first | ``rides `[security].delete_message_bodies_after_days` `` |
| `attachment_chunk.ciphertext` (ADR 0105 / #149) | all three | **Yes** — one slice of a detached very-large document (e.g. a base64 PDF from OBX-5.5) | **Yes, when a key is set** — store cipher, **sealed per chunk on write**; AAD `("attachment_chunk","ciphertext",attachment_id,seq)`; store DEK | **PL-1** | The document is detached at ingress, content-addressed (`sha256` of the verbatim plaintext) and chunked; the message keeps only an `mfdoc:v1:ref:` handle. Read back via `GET /messages/{id}/attachments/{id}` (§3) | ``rides `[security].delete_message_bodies_after_days` `` |
| `attachment` header row (`content_type`, `total_bytes`, `refcount`, `created_at`) + `message_attachment` linkage | all three | **No** — size/type/linkage only | No (metadata, deliberately not ciphered) | **PL-4** | The linkage row is the security crux of the download route: it scopes a content address to a message the caller may already read. A row a child message inherited from its parent (`inherited`, BACKLOG #5099) serves delivery and retention only and grants no download; ADR 0105 says why | ``rides `[security].delete_message_bodies_after_days` `` |
| `response.body` (ADR 0013 captured replies; ADR 0021 `kind='ack_sent'`) | all three | **Yes** — the partner's reply body, or the ACK/NAK the engine returned | **Yes, when a key is set** — store cipher; AAD `("response","body",message_id,destination_name,response_seq)`; store DEK | **PL-1** | Composite PK, so it rides its own migration/rotation pass. An **ACK body is stored only when the store cipher is active** — on a keyless store it is `NULL` rather than plaintext (fail-safe), and a NAK never stores a body at all | ``rides `[security].delete_message_bodies_after_days` `` |
| `[store].uploads_dir/*.blob` + `*.meta` — the cipher cells `uploaded_file.body` / `uploaded_file.meta` (offline uploaded logs, ADR 0134) | all (filesystem, not the DB) | **Yes** — an operator-uploaded diagnostic message file, held for offline browsing decoupled from any connection | **Yes, when a key is set** — the **same store cipher** (`build_store_cipher`); AAD `("uploaded_file","body")` / `("uploaded_file","meta")` + `file_id`; store DEK. **identity/plaintext-on-disk otherwise** (the File-connector-spill tier below) | **PL-1** | A PHI-at-rest location **outside** the message store, opt-in (unset ⇒ the subsystem is disabled — no surface). On-disk identity is a random 32-hex `file_id` (path-traversal guard); the operator filename is display-only. Every access is `files:*`-gated, browse is step-up + PHI-hop-guarded, all audited (metadata only). No upload audit row carries the file name, which an operator may have chosen to hold a patient identifier: a stored file is named by its `file_id`, and a refused one by its reason (vault BACKLOG #2619). `rotate-key` re-seals each upload it can read under the active key, and seals a plaintext one, except at least a plaintext sidecar over a body that is missing or is not text, or over a body it could not read. **On a keyed store a plaintext upload is refused on read until it does** (BACKLOG #1169, owner ruling 2026-09-23; see [§3](#3-encryption-at-rest), which also names the plaintext upload it never seals and how retention still removes it, BACKLOG #2322). The dir is created `0o700` and the sidecar written `0o600` **best-effort, and both are no-ops on Windows** — the engine applies no ACL here (it does not call the `_secure_file` enforcer). **Retention + quotas (ASVS 5.2.4):** uploaded files auto-prune after `[store].uploads_retention_days` (default **30**) — swept by a periodic task, which each save wakes under `serve`, and at save time in an app with no such task (BACKLOG #3184). A pruned pair is audited (`upload.prune`, file_id + uploader only, never content). Which pairs a pass counts as pruned is stated once, in `uploads.UploadStore.prune_expired`. **Not every removal gets a row.** At least these go unaudited: a file the orphan sweep removes as a write leftover (it reads no metadata for one, so it is a count and a WARNING; for a body it establishes that the file system reported no sidecar, not that no metadata exists, and its only age test is an mtime past `uploads._ORPHAN_MIN_AGE_SECONDS`, so on a first deployment at least a wrong answer, a sidecar landing after that check, a sibling engine shard's write stalled past that floor, or a body restored with its mtime kept could unlink a live upload's body with no `upload.prune` row, and a new link to an old file past the floor could have its own name unlinked (a symlink or junction loses only the link name, and a hard link loses one name while the data survives under the other), as `uploads.UploadStore._sweep_orphans_sync` states); a pair a runner sweep removed and had not audited when its bounded shutdown wait ran out (5 s at most, `uploads._DEFAULT_STOP_TIMEOUT_SECONDS`; under `serve` it is a share of its teardown step's bound, which is shorter). The runner then cancels the sweep and logs each such `file_id` at ERROR. An audit call that raises is logged per file. A save-time sweep that shutdown cancels, while it finishes for a cancelled request, is logged at ERROR (BACKLOG #2261). A save cancelled after its file landed removes that pair, since no `upload.create` row was written for it (BACKLOG #2262). A removal the filesystem refuses is logged at ERROR. The `upload.create` row, and a delete with its `upload.delete` row, run as operations the request deadline does not cancel, and a creation row that fails removes the pair (vault BACKLOG #3178). When the shutdown drain cancels a delete, it waits for the unlink and its `upload.delete` row as long as the drain's grace allows; a row write that then ends without landing, as on the store `engine.stop()` closes, is logged at ERROR with its `file_id`, and one that never ends is not (vault BACKLOG #3740 item 1). A failed creation row cannot be told from one that committed and then raised, so its removal writes an `upload.delete` row of its own, as `system`; a removal the filesystem refuses writes none. What that row carries, and how a cancel bounds it, are stated once in `api.app._discard_and_record` (vault BACKLOG #3740 item 2). The shutdown drain can still cancel that removal before it finishes, which leaves a stored file that may have no creation row and logs its `file_id` at ERROR. Per-uploader caps `[store].max_upload_files_per_user` (default **100**) / `[store].max_upload_total_bytes_per_user` (default **250 MiB**) bound the at-rest volume; a would-be over-quota upload is refused **HTTP 409** with an `upload.reject_quota` audit before anything is written (defaults-ON, `ge=1` floors). The quota is scoped to the **`uploads_dir`, not to the process** — the sidecar scan is uncached, so engine shards sharing one dir enforce **one** budget between them (measured 2026-08-10); engine shards given separate dirs get separate budgets by construction. The check and the write it authorizes are one critical section per process, and an engine shard mid-upload is held as an atomic reservation on the unified store every engine shard shares (`Store.reserve_upload_quota`). Each upload reserves, reads the in-flight total back, then scans the disk, and is refused unless the disk, the other engine shards' in-flight uploads and this file all fit (ASVS 2.3.4, BACKLOG #1941). The residuals that survive it, and their bounds, are stated once in `uploads.UploadQuotaError`. Harden the dir + volume encryption ([§10](#10-secure-deployment--operations-checklist)) | `` `[store].uploads_retention_days` `` |
| `[backup].destination/mefor-backup-*.mfbak` (ADR 0049 DR backup) | all three | **SQLite: Yes** — a consistent store snapshot (full inbound + outbound bodies) + the config bundle. **SQL Server / Postgres: Possibly** — the config bundle alone, which can carry bodies, as this row's Notes cell says | **Yes** — `.mfbak` chunked-AEAD codec under the **store DEK** (`resolve_active_key`); an identity-cipher (no-key) box is **refused** unless `[backup].allow_unencrypted` writes a `.mfbak.plain` | **PL-1** | On a **server-DB store `snapshot_to` raises `DbaDelegatedError`**, so the BackupRunner writes a **config-only** archive — or skips entirely when `[backup].config_only_on_server_db = false`. There is therefore **no `.mfbak` containing message bodies on SQL Server or Postgres**, except at least one whose config dir holds body-bearing files the walk bundles, such as a store restored into it, or a restore's leftover staging directory that lost its `.lock` file (see the `mefor-restore-*` row below); the DB-tier backup there is `BACKUP DATABASE` / Always On / `pg_dump` / PITR, infra-owned. Where bodies *are* present it is a second at-rest PHI copy, bounded by keep-N retention; unlike `uploads_dir`, it is **not** re-encrypted by `rotate-key`. The share's own ACLs are infra-owned. **The keep-N bound covers the CANONICAL name only** — a `.failed` or `.part` archive at the same destination is deliberately outside the candidate set (ADR 0049, BACKLOG #1587) and nothing expires it; see [§8](#8-retention--purge)'s honest-gaps table | ``keep-N `[backup].retention_keep` `` |
| `mefor-backup-*` / `mefor-verify-*` staging dirs (ADR 0049, BACKLOG #1174): **SQLite** — the store's own data dir; **SQL Server / Postgres** — `.mefor-staging` under `[backup].destination`; a **standalone verify** (`restore-verify`, the DR cold-seed activation) — a private `mefor-verify-*` dir under the OS temp dir | SQLite carries bodies; server backends the config bundle alone, which can carry bodies, as the `.mfbak` row above says | **Yes** — a full store snapshot and its tar, and on verify a **decrypted** archive | **No** — the snapshot keeps the store's own column cipher, but the staging tar and the verify extraction are **plaintext on disk**. **SQLite store:** the engine applies the store's own best-effort `_secure_file` to each staged tar and extracted store as soon as it exists and before its first byte, as `mefor-restore-*` does, and `snapshot_to` applies it to the snapshot once its copy completes. On Windows, where its ACL write succeeds, it leaves the file a protected list allowing the account the process runs as, with the exceptions and fallbacks `_secure_file`'s docstring states ([store/store.py](../messagefoundry/store/store.py)); it does not change the file's owner (ADR 0163). **SQL Server / Postgres:** each run's dir under `.mefor-staging` is created by `mkdtemp` and must come out owner-only (mode `0700` on POSIX; on Windows a protected DACL naming only SYSTEM, Administrators, OWNER RIGHTS and its owner), and each staged file gets `_secure_file` before its first byte. The `.mefor-staging` dir itself still inherits what the destination grants, and holds no plaintext of its own. **Standalone verify, any backend:** the dir is created by `mkdtemp`, so it is mode `0700` on POSIX and on Windows carries the protected DACL Python writes for that mode (SYSTEM, Administrators, OWNER RIGHTS, measured on 3.14.6), and each staged file gets `_secure_file` before its first byte. **All of these, since BACKLOG #1174:** each run's dir, in the data dir, in `.mefor-staging` and under the temp dir alike, must come out owner-only, or nothing is staged. On a volume that reports modes or ACLs the engine did not ask for, a backup fails with a reason naming the dir, and a standalone verify returns `FAIL` saying the volume, not the archive, is at fault. Volumes that can do this include, for example, a CIFS or Samba share without POSIX extensions, WSL `/mnt/c` without `metadata`, a Docker Desktop bind mount of a Windows path, and FAT or exFAT. A backup's own verify refused this way leaves the written archive unpublished at its staging name, not quarantined. The check trusts the owner the file system reports, and on POSIX reads mode bits only, so a server-set owner or an inherited macOS or NFSv4 extended ACL can pass it | **PL-1** | A backup snapshots the store into a `mefor-backup-*` dir and tars it **plaintext** there before sealing it into the `.mfbak` (`pipeline/dr_backup.py`), and `[backup].verify_after_backup` (**default `true`**) decrypts the archive straight back out to a `mefor-verify-*` dir on **every** run — independent of `full_restore_verify`. `restore-verify` and the DR cold-seed activation do not stage there. They stage in a private dir under the OS temp dir (`%TEMP%` / `TMPDIR`) of the account that runs them. So they do not write to the archive's own directory, which on a DR box may be a read-only share. Nor do they write beside `[store].path`, the current directory under the default relative path. The exceptions are an archive or store that sits in the temp dir itself, and a box with no writable temp dir, where Python falls back to the current directory. That dir needs about twice the archive's size free on the temp volume while it runs; the verify checks that first and returns `FAIL` naming the volume, not the archive, when it is short (a backup checks its own staging and destination volumes the same way, and fails with kind `space`); on a RAM-backed `/tmp` it is held in memory and can reach swap. Each dir holds a lock file for its whole run and is removed on success, on an exception and on cancellation; a build cancelled on the event loop keeps running on its worker thread, which removes the dir once it lets go of the files. **A crash or `SIGKILL` still leaves the dir behind**, and the OS releases its lock with the process. The **next backup** removes it. A standalone verify's dir is removed by the next standalone verify, or the next backup, that runs under the same account and temp dir. Every sweep, a backup's of its own staging root as well as both sweeps of the temp dir, goes by one owner, because the temp dir can be shared and `.mefor-staging` inherits what the destination grants (BACKLOG #2420). That owner is the one a new dir of the run's account gets, as a probe, the effective uid on POSIX, or the run's own lock file reads it, as below, except where no probe answered: the fallbacks below then go by the owner a new entry gets as read without a write, on a volume proven local, or by the process's own owner where the staging root carries it, which on a share whose server sets the owner is not the owner a new dir there gets. A sweep takes no dir whose owner, as the sweep reads it, is any other than the one it goes by; what the owner rule leaves open, below, says where that read and the acts after it can still reach another object. The sweep logs one whose `.lock` file it can see; a dir with no `.lock`, one whose `.lock` it cannot see (at least on POSIX, a dir this account cannot search, where the check for `.lock` answers absent), and another owner's leftover `mefor-owner-probe-*` dir or file, are skipped without a log line. A backup learns the owner a new entry in its staging root gets from a `mefor-owner-probe-*` probe it makes and removes there, and sweeps its staging root by that owner before its space check, not by the process's own owner, which on a share whose server sets the owner another principal's dir can carry (BACKLOG #4988). The probe is an empty file created with `O_EXCL`, and its owner is read through the descriptor that created it, never by path: `fstat` on POSIX, `GetSecurityInfo` on its handle on Windows, where the probe is also opened delete-on-close, so closing the handle removes it wherever a rename has put it, and is created with a protected access list naming only SYSTEM, Administrators and the creating account, so no entry inherited from the staging root lets another account re-own it before its owner is read; a probe whose list does not read back from its handle as protected and as asked, or cannot be read back, is refused, and counts as one that could not be created, except that no local-volume fallback follows it, as below. Once its own dir is open, a run sweeps the staging root again, when no sweep has gone by that owner yet, by the owner of the lock file it created in its dir, read through that file's descriptor the same way. A standalone verify sweeps the OS temp dir by the owner of the lock file it created in its own dir, read the same way. When the probe cannot be created, as on a volume out of inodes, or its owner cannot be read, the run logs a WARNING, and its early sweep goes by another owner, or is off (BACKLOG #6633). On a volume proven local it goes by the owner a new entry there gets, read without a write, whoever owns the staging root: on POSIX the effective uid, on Windows the process token's default owner. That never follows a Windows probe that was created but refused because its access list did not read back as asked, or could not be read back: the root-owner gate below applies then, whatever the volume. On any other volume, a network share and one whose kind cannot be read included, it goes by the process's own owner only when the staging root itself carries it, as a root this account made does not on a share whose server sets the owner. The volume, and on such a volume the root's owner, are read through a descriptor opened on the root: on POSIX following a link, as the sweep does; on Windows opening a link or junction as itself and refusing it. A volume is proven local on Windows where its device is a disk that is not remote and it holds NTFS or ReFS, and on Linux where its file system is one of the local disk file systems `restricted_file.py` allows for a key host file, or tmpfs or ramfs; on every other POSIX platform no volume is, so the root-owner gate applies there. Otherwise that sweep is off for the run, and the run logs a WARNING saying so. A staging root that is itself the OS temp dir, such as a SQLite store kept there, is also swept by the OS temp dir's rule below. When the probe answered nothing and the space check finds the run short, it probes once more, sweeps by that owner when no sweep has gone by it yet, and checks the space once more before it refuses with kind `space`. **What the owner rule leaves open, at least:** on POSIX the sweep reads the owner that decides, opens `.lock` and tests `.lock-held` through the dir it opens with `O_NOFOLLOW`, relative to that descriptor (BACKLOG #2420), except where the platform has no `O_PATH` and that open is refused for want of read permission, where it goes by path as before. On Windows the sweep does all three by path, as before, so a dir swapped for a junction after its owner is read still has its lock opened and its marker tested in the junction's target, and its lock open follows a link planted at `.lock`. On POSIX it lets that dir go before the teardown, which goes by path, so an account that can rename entries in `.mefor-staging` can still swap its own dir in between. The teardown's truncation then still empties nothing outside the dir it opens, but on Windows its whole removal pass still deletes by path, through the verbatim (`\\?\`) path, so a name Win32 would rewrite, such as `sub.` beside a junction named `sub`, is removed as itself and not as the junction (BACKLOG #2420), but a dir below it swapped for a junction during that pass can still be followed. On POSIX an entry whose removal was refused gets no mode change and no second removal by its full path (`_clear_readonly_and_retry`). The re-mark goes the same way. On Windows, and on POSIX where the dir is open, it creates `.lock` and `.lock-held` only where no entry has that name, and on POSIX, where the directory is open, the exclusive create does not follow a planted link; on Windows, and where POSIX goes by path, a dir swapped for a junction or link after the checks still has both files created in the target. On Windows, a server that ignores the list a create asks for, where another account re-owns the probe and writes the asked-for list back before the engine reads it back, is not detected. The staging root's owner probe is a write. When it cannot be created, or is refused for its access list, the staging root is not on a volume proven local, or its probe or another owner probe that run, such as the OS temp dir's, was so refused, and the root does not carry the process's own owner, as on a full share whose server sets the owner, nothing sweeps that root before the space check, so the run refuses with kind `space` until someone frees room by hand, even where what fills it is this account's own killed run. That fallback trusts the staging root's owner: on a share whose server sets the owner, a staging root another principal made carrying the process's own owner passes it, so a run that cannot create its probe there sweeps by the process's owner. On a volume proven local it trusts that a dir carrying the owner a new entry gets was made by an account that gets that owner, which an account able to set another account as an object's owner, such as one holding the restore privilege, can make untrue, as can a user-mode file system on Windows that calls itself NTFS on a local device, which the volume check does not catch. The OS temp dir is swept by the owner a new dir of the process gets there: on POSIX its effective uid, on Windows the owner of a probe file made in the OS temp dir, read from its handle as above; when that write fails, as on a full volume, it goes by the owner a new entry there gets, read without a write, where the OS temp dir is on a volume proven local as above, and otherwise that run does not sweep the OS temp dir at all (BACKLOG #6633). Otherwise includes at least an OS temp dir that is itself a link or junction, which is opened as itself and refused, a temp dir not on a volume proven local, and a probe refused for its access list, the OS temp dir's own or, earlier that run, another such as the staging root's, as above. The run logs why it does not sweep the OS temp dir, at least: a WARNING for the failed or refused probe, then where it got that far a WARNING for a link or junction temp dir or an INFO line for a volume not proven local, and a WARNING that the OS temp dir is not swept. On a mount that reports one owner for every object, such as a CIFS `uid=` mount, a Samba `force user` share, or an NFS export with `root_squash` or `all_squash` mapping clients to one account, the owner cannot tell accounts apart, so another client of that mount can still plant a dir the sweep takes. On Windows the owner is the process's default owner: for an elevated process that is Administrators, so elevated runs of any admin account, and SYSTEM, can share one owner, while a non-elevated run of the same user does not. The sweep takes only a dir whose lock it can acquire and that holds the marker a run creates once it holds its lock, and it never goes by age, so a sibling engine shard's live run survives it. The sweep never runs at `serve` start. A dir whose removal is refused — on Windows, a scanner or indexer still holding a file — is retried for about two seconds, then every file in it is truncated to zero bytes in place (BACKLOG #1721). Truncation empties the FILE; the disk blocks it freed still hold the bytes until reused, and only FDE on that volume covers them ([§10](#10-secure-deployment--operations-checklist)). At least these refuse the truncation too, and leave the file full and reported: a holder that denies write sharing or has the file mapped, and on POSIX a lease on the file, because the `O_NONBLOCK` open fails rather than wait for the lease to break. If a file can be neither removed nor emptied, the verify says so and names the dir (a `PASS` becomes `FAIL`, another verdict keeps its status, and an exception carries the dir as a note), and a backup run still publishes its good archive but raises a `backup_failed` alert of kind `cleanup`, under its own subject `dr_backup:staging`, and names the dir in its audit row; either way the next sweep of that dir's root retries it. A hard-linked file is reported, never truncated. The truncation empties the file it opened and checked, never a name it checked a moment earlier (BACKLOG #2420): on POSIX the walk goes by directory descriptor and each file is opened with `O_NOFOLLOW`, though an entry whose type the walk cannot read is taken for a file, so if it is a dir nothing in it is emptied, and it is reported as not walked, as a file that could not be emptied is, rather than logged as every file emptied (BACKLOG #4989); on Windows each dir and file is opened without following a link or junction, each dir is held open, with every dir above it, from before it is checked and listed until its files are emptied, so none can be renamed in between (BACKLOG #4992), and one whose final path lies outside the dir is not truncated, and is reported without its name; that test runs on the file opened as itself, before its filter is let serve it. A held dir that is empty can still be turned into a junction in place: that needs only write-attributes access, which no share mode denies, so the hold cannot stop it (measured). Its listing then follows the junction, so a name from outside the dir can still reach the report, at least when that file is hard-linked, or is a dir by the time it is checked (reported as not walked, BACKLOG #4989), or its stat, its open or its final-path query fails, or it is gone from its name by then, or its name is one Windows rewrites (BACKLOG #2420), each of which comes before that test, and when a dir listed that way then cannot be held, which also logs its path. Such a file is still not truncated. On Windows a name Windows would open as another object, at least one ending in a dot or a space and a reserved device name such as `NUL`: a file or dir so named is reported, and a staging dir so named is not removed, emptied or re-marked, and is reported, because each by-path act on it would reach the other object (BACKLOG #2420). A sweep still reads such a candidate by path before that refusal: its owner through the rewritten name, so from the other dir, and its lock file and marker from whichever dir the rewrite reaches. The sweep's removal of a leaked empty `mefor-owner-probe-*` entry also goes by the rewritten name, so it can remove another entry than the one it found empty. Holding a dir fails in at least two cases, and that dir is then reported as not listed, with nothing in it emptied: another handle with delete access is open on it, such as a concurrent removal, or another handle that denies read sharing is. A cloud, deduplicated or tiered file is still emptied. The fail-safe checks it as itself before its own open lets its filter serve it. Its filter still serves it first in at least two cases: a file renamed into its name between that check and that open, refused only afterwards, and the removal attempts before the fail-safe, whose retry of an entry it could not remove (`_clear_readonly_and_retry`) stats that entry by name. A link, or a name swapped for one, is never truncated through. A hard link made after that check names the file the engine checked, so that file is emptied under that name too. **Still unbounded, at least:** a dir left behind when no further backup runs (an on-demand-only box, or `[backup].enabled` turned off), a standalone verify's dir when no later standalone verify or backup runs under that account and temp dir (the engine's backups never sweep an operator's profile temp), a dir something still holds open each time the sweep runs, a dir whose removal is refused on a Windows volume that cannot report a file's final path, such as a VirtualBox shared folder, WebDAV or some RAM disks (the truncation empties nothing there rather than go by path, and logs a WARNING saying so, naming no file), a dir the engine's account cannot open (such as one an administrator's interactive run left; the sweep logs one whose `.lock` it can see, as another owner's dir or as a lock it cannot open, but at least on POSIX a dir this account cannot search shows it no `.lock`, so it is skipped without a log line), a dir in a staging root that another account owns, even one the engine could open (the sweep logs one whose `.lock` file it can see), a dir on a destination that cannot lock at all (it is staged unlocked and never swept), a dir left in the instant between its creation and its lock (it holds no plaintext yet, and the sweep cannot prove it abandoned), and the freed blocks above | `UNBOUNDED — honest gap` |
| `mefor-restore-*` staging dirs (the **destination** volume, ADR 0049 / BACKLOG #1717) | **SQLite**, beside `--to`; and on **any** backend beside `--config-to`'s resolved path, when `restore <archive> --config-to <dir>` with no `--to` restores a config-only archive's bundle (vault BACKLOG #5233) | **Yes** — the whole decrypted archive, then the whole extracted `store.db`. On the config-only route, the decrypted archive alone: its config bundle, which can carry secrets, and no store. The decrypted archive also carries its manifest, whose fields include at least the operator's config directory path and the relative names of the config entries, at least files, folders and links, the backup passed over or could not read. The list of what the walk passed over is capped, with the total beside it, so past the cap it does not name every entry (the `include_config` row of `docs/CONFIGURATION.md` states the cap); `config_unreadable_files`, what the config digest could not read before the walk ran, is not capped. An archive that carries a store is refused there: at its first tar member, before any of it is staged, when the store leads the archive as the backup writes it; otherwise after the decrypt, by the store member itself, once the whole archive is staged | **No** — the staged archive is **plaintext on disk**, and on the store route so is the extracted store; the config-only route stages the archive alone. The engine calls the store's own best-effort `_secure_file` on the archive and on the extracted store as soon as each exists and before its first byte, as it now does for the SQLite backup and verify staging in the row above. SQLite's own sidecars of the extracted store, made in the staging directory while the restore drops its salt and marks it, get no `_secure_file`: at least its `-journal`, which a crash mid-write leaves holding page images. On POSIX `_secure_file` is `chmod 0600`. On Windows it grants Full Control to the SID `_current_user_sid()` reads from the process's own token, never a name from an environment variable (vault BACKLOG #5612). On this operator-driven path that is whichever account runs `restore`: normally the operator's own account, not the service account. On Windows, where its ACL write succeeds, it leaves the file a protected list allowing the account the process runs as, with the exceptions and fallbacks `_secure_file`'s docstring states ([store/store.py](../messagefoundry/store/store.py)); it does not change the file's owner (ADR 0163). It logs and changes nothing at least where `_current_user_sid()` cannot read the token, where the DACL write is refused with access denied, and on an `OSError`; the file then keeps what it inherits from the staging directory on Windows, and its creation mode under the umask on POSIX. On the store route, once the store is placed by a hard link, the staged store shares the published store's ACL (ADR 0163), so a leftover can be readable by whoever that ACL grants | **PL-1** | `messagefoundry restore` stages beside its destination rather than in `%TEMP%`: beside `--to` on the store route, and on the config-only route beside `--config-to`'s **resolved** path, so where `--config-to` itself is a link the directory lands beside the link's target, not beside the path named, and a leftover is reported under its resolved path. On the store route that lets the restored store be published by a hard link, where the volume supports one, instead of a second multi-GB copy; the config-only route publishes no store, and writes the bundle's files into `--config-to` itself. Either way the exposure moves off the shared temp volume and onto the destination's volume. The per-run directory is made, locked and checked the way the backup and verify staging in the row above is (`_open_staging`, BACKLOG #5617): it must come out owner-only, or the restore refuses with kind `destination`, naming it, and stages nothing. [§10](#10-secure-deployment--operations-checklist) names no item for this directory: its data-directory item reaches it only where `--to` sits in the data directory, and nothing there names the config-only route's directory beside `--config-to`. What an operator can do is restore onto a volume that keeps a directory's mode or ACL, as the backup's own refusal in the row above asks, cover that volume with volume encryption, as §10 asks of the data volume, and delete a leftover directory by hand. What happens to the directory after that, from its removal and teardown through the spare markers, the exit codes and the sweeps to what stays unbounded, is stated once, in [§3's restore staging lifecycle](#the-restore-staging-lifecycle) | `UNBOUNDED — honest gap` |
| File-connector output / spill dirs (`.hl7` destination output, `.error`) | all | **Yes** — plaintext on disk | **No** — no cipher at all on this path | **PL-1** | Written by the File transport; treat the directory as PHI and cover it with volume/share encryption + an ACL | `UNBOUNDED — honest gap` |
| File-source archive (`.processed`, the inbound's `processed_subdir`) | all (filesystem, not the DB) | **Yes** — a clear-text copy of every inbound payload | **No** — no cipher at all on this path | **PL-1** | Written by the File source when `after_read = "move"` (the default). The fourth auto-bound window (owner ruling A2 of 2026-10-08, BACKLOG #1188): an unset window takes the body window's 30 days on a PHI instance, and an explicit `0` is refused under `enforce` unless `[security].allow_keeping_phi_indefinitely` is set. Keyed on **archive** time: the File source sets each copy's mtime as it archives it, so a partner's preserved old mtime cannot age a fresh copy out early. On POSIX the sweep keys on the later of mtime and ctime, so a stamp the engine may not make (a partner-owned drop) does not age the copy early, because the archive move sets ctime. Any later change to the copy's metadata (a `chmod`, `chown` or ACL change) also sets ctime and restarts its window; on Windows a failed stamp logs a warning and the copy ages from its own earlier mtime. The retention pass deletes regular files one level deep, never through a link, and only for a File inbound whose listener is bound and whose `after_read` is `"move"`, so a stopped or undeployed inbound's archive waits until it runs again. It skips an archive directory that is, or holds, the watch or `.error` directory of any inbound in the configuration or the target directory of any File outbound, or one of the engine's own directories, and deletes nothing in the further cases listed under `processed_archive_days` in [CONFIGURATION.md](CONFIGURATION.md), and treats every regular file in the directory as an archive, so give `processed_subdir` a directory of its own. Cover the volume with encryption + an ACL meanwhile | `` `[retention].processed_archive_days` `` |
| Application log files (`[logging].log_dir`; under NSSM, `<DataDir>\logs\service.out.log` and `service.err.log`) | all (filesystem, not the DB) | **Possibly** — redaction is best-effort; a single-token identifier can survive it | **No** — plaintext on disk, no app-level cipher | **PL-1** | NSSM captures stdout/stderr; the engine writes a log file of its own only when the opt-in `[logging].file` is set (#122, ADR 0162 — same handler filters, engine-owned rotation, refused inside `log_dir`), together with the `*.broken-*` files a write failure rolls aside, which sit outside `log_dir` and are therefore NOT swept by `[retention].app_log_days`. The defence is the handler filters + `safe_exc()`/`safe_text()` + the never-log-bodies rule ([§7](#7-logging--phi-redaction) row 1), and the residual is stated there. The directory ACL is the NSSM installer's **best-effort** `icacls /inheritance:r`; age deletion is `[retention].app_log_days` (files by **mtime** — content is never read, so nothing selective happens here) and optional in-place gzip is `[retention].app_log_compress_days` (the compressor **does** read a file's bytes to archive + integrity-verify them, but only in-process — nothing is logged, and the archive stays inside the same ACL'd directory at the source's mtime). A support bundle copies a tail of this file, at most 500 lines by default, out of the ACL'd directory entirely ([§7](#7-logging--phi-redaction)). Cover the volume with FDE ([§10](#10-secure-deployment--operations-checklist)) | `` `[retention].app_log_days` `` |
| Off-box forwarder spool (`[logging].forward_spool_dir`; default `log-spool/<engine or shard id>` beside `[store].path`, and `log-spool/supervisor` for the `supervise` process) | all (filesystem, not the DB) | **Possibly** — it holds the same redacted text the forwarder sends, and redaction is best-effort | **No** — plaintext JSONL on disk, no app-level cipher | **PL-1** | BACKLOG #1966, ADR 0200. Records the off-box collector has not yet taken (down, backing off, or still queued at shutdown), kept in order and sent when it answers again, best effort (ADR 0200 states the limits). The spool is fed from the far side of the forwarder hand-off queue, so it only ever holds text the handler filters already processed; a test plants a PHI-shaped value and proves only its redacted form lands. The directory is created `0o700` and segments `0o600` best-effort (no-ops on Windows, where it inherits the parent ACL). A segment is deleted once every entry in it is sent. Bounded by **size**, not age: when full the newest record is dropped and reported. `0` turns the spool off. Cover the volume with FDE ([§10](#10-secure-deployment--operations-checklist)) | `` `[logging].forward_spool_max_bytes` `` |
| `messages.summary` | all three | **Yes** — MRN / patient name / order | **Yes, when a key is set** — store cipher; AAD binds the row id and its `channel_id` (`message_cell_aad`, vault BACKLOG #2593); store DEK (EF-3) | **PL-2** | Ingest-derived; no SQL search or index exists on it, so encrypting it costs nothing. NULL/blank stay as-is | ``rides `[security].delete_message_bodies_after_days` `` |
| `messages.metadata` | all three | **Yes** — at least operator/handler-attached values; for a body refused before ingress, or a refused loopback re-ingress, its length and `body_hmac`, a keyed digest of it or `null`, never a plain hash (vault BACKLOG #2608, #4796); and the intake context a source handed over with a received body, which can hold how the sender was admitted, a verified client certificate subject that can name a person, and a poll source's file path, and holds no socket address, the peer's or the listener's (vault BACKLOG #2607; owner ruling 2026-11-22). A value the intake context records verbatim can still contain an IP: at least a certificate subject naming one, and a file path under a UNC directory spelled by IP. When each refused-body field is recorded, and why, is stated once, in [CONFIGURATION.md](CONFIGURATION.md) under `[inbound].refused_body_allowance_bytes` | **Yes, when a key is set** — store cipher; AAD binds the row id and its `channel_id` (`message_cell_aad`, vault BACKLOG #2593); store DEK (EF-3) | **PL-2** | **Nulled by `purge_message_bodies` on the `[retention].messages_days` window, in the same statement as the body** (ASVS 14.2.7) — see [§8](#8-retention--purge) | ``rides `[security].delete_message_bodies_after_days` `` |
| `messages.error` | all three | **Possibly** — may embed raw fragments from exceptions | **Yes, when a key is set** — store cipher; AAD binds the row id and its `channel_id` (`message_cell_aad`, vault BACKLOG #2593); store DEK (WP-5) | **PL-2** | Also `safe_exc()`-redacted **before** write. NULL/blank values stay as-is | ``rides `[security].delete_message_bodies_after_days` `` |
| `queue.last_error` | all three | **Possibly** — same | **Yes, when a key is set** — store cipher; AAD `("queue","last_error",id)`; store DEK (WP-5) | **PL-2** | Same double defence (`safe_exc()` then cipher) | ``rides `[security].delete_message_bodies_after_days` `` |
| `message_events.detail` | all three | **Possibly** — per-message disposition detail | **Yes, when a key is set** — store cipher; AAD `("message_events","detail",message_id,ts,event)`; store DEK | **PL-2** | `id` is AUTOINCREMENT/IDENTITY and unknown at INSERT, so the AAD binds the natural tuple and the column rides its own composite migration/rotation pass. `safe_text()`-scrubbed before write | ``rides `[security].delete_message_bodies_after_days` `` |
| `response.detail`, `response.resp_headers` | all three | **Possibly** — reply diagnostics / partner response headers | **Yes, when a key is set** — store cipher; AAD `("response","detail", …)` / `("response","resp_headers",message_id,destination_name,response_seq)`; store DEK | **PL-2** | On both row kinds, an `ack_sent` row and an outbound reply row, `detail` is scrubbed and bounded by `safe_text(detail, limit=200)` before the cipher; §3's PL-2 block states that bound. Only a reply row carries `resp_headers`, and the store does not scrub it; §3's PL-2 row for it says what covers it (BACKLOG #2984) | ``rides `[security].delete_message_bodies_after_days` `` |
| `state.value` (ADR 0005 transform state) | all three | **Possibly** — a correlation map (e.g. MRN→surrogate) written by a Handler | **Yes, when a key is set** — JSON-encoded then store cipher; AAD `("state","value",namespace,key)`; store DEK | **PL-2** | Composite PK; own migration/rotation pass. **No read API** — reachable only from a Handler via `state_get`/`state_set` | `` `[retention].state_max_age_days` `` |
| `reference.value` (ADR 0006 versioned lookup snapshots) | all three | **Possibly** — a snapshot row may be patient-keyed | **Yes, when a key is set** — store cipher; AAD `("reference","value",name,version,key)`; store DEK | **PL-2** | Composite PK; own migration/rotation pass. **No read API.** **`[retention].reference_snapshot_days`** — `purge_reference_snapshots` DELETEs the rows of a set config **no longer declares** whose active version was synced before the cutoff (`0` = keep forever, the default) ([§8](#8-retention--purge)). **Orphan-only, and the limit is the point:** a set that IS still declared is never touched however old its `synced_at`, because its snapshot is live data the engine serves — so the normal case, a wired set holding live PHI, is still bounded by nothing. Do not restate this as a plain window over `reference.value` | ``orphan-only `[retention].reference_snapshot_days` `` |
| `search_presets.criteria` (ADR 0136 saved Log-Search filters) | all three | **Yes** — the operator's saved `content` / `field_value` needle is PHI-shaped by construction | **Yes, when a key is set** — store cipher; AAD binds the row id and its `owner_user_id` (`preset_criteria_aad`, vault BACKLOG #2593); store DEK | **PL-2** | Never returned by the API: `GET /search/presets` lists names + timestamps only; the needle is loaded server-side by `GET /search/layered`. **`[retention].search_preset_days`** — `purge_search_presets` DELETEs the whole row past the window on every backend, keyed on last-**used** — the later of `updated_at` and `last_used_at`, #306 (`0` = keep forever, the default) ([§8](#8-retention--purge)) | `` `[retention].search_preset_days` `` |
| `connection_event.reason` (#46 transport/lifecycle log, **default on**) | all three | **Possibly** — a free-text diagnostic fragment | **Yes, when a key is set** — store cipher; AAD `("connection_event","reason",connection,ts,kind)`; store DEK | **PL-2** | Defended twice: the emit site passes a `safe_exc()`-scrubbed string and the store re-applies `safe_text(reason, limit=200)`, the bound §3's PL-2 block states. IDENTITY `id`, so its own composite pass. Every other column is bounded engine/config metadata **except `peer_host`** (its own PL-4 row below) — the table carries no frame, body or HL7 field value. The route is read under `monitoring:read`, **not** a PHI permission, so `reason` alone is gated on `messages:view_summary` and masked until a per-event reveal (BACKLOG #2443; [§7](#7-logging--phi-redaction)) | `` `[retention].connection_event_retention_hours` `` |
| `connection_event.peer_host` | all three | **No** — a network address; identifies a *host*, not a patient | No (metadata, deliberately not ciphered) | **PL-4** | The connecting peer's IP, taken from the socket; `NULL` for outbound/unknown. Personal data, not PHI — the **same class and the same decision** as `audit_log.client` / `sessions.client`: plaintext so it stays greppable for incident response. Returned to operators by `GET /events` under `monitoring:read`. Purged with its row by `[retention].connection_event_retention_hours` | ``rides `[retention].connection_event_retention_hours` `` |
| `alert_instance.reason` (ADR 0044 operator alerts) | all three | **Possibly** — the alert's free text: `connection_error`'s `_detail`, which is stored here and which no `[alerts]` transport sends (BACKLOG #5021), and otherwise the event's `detail` or `reason` | **Yes, when a key is set** — store cipher; AAD `("alert_instance","reason",event_type,connection)`; store DEK | **PL-2** | `safe_text(reason, limit=200)` before the cipher, the bound §3's PL-2 block states. The AAD binds the de-dup grain, so the same AAD covers both the INSERT and the re-fire upsert UPDATE that never sees the `id`. The route is read under `monitoring:diagnose`; `reason` alone is gated on `messages:view_summary` and masked until a per-alert reveal (BACKLOG #2443; [§7](#7-logging--phi-redaction)) | ``rides `[retention].connection_event_retention_hours` `` |
| `users.totp_secret` | all three | **No** — not PHI | **Yes, when a key is set** — store cipher; AAD `("users","totp_secret",id)`; store DEK | **PL-3** | The base32 TOTP MFA seed, prefixed by the parameters it was enrolled with (`totp1:<algorithm>:<digits>:<period>:`, BACKLOG #3422; a cell without the prefix is a bare seed). The seed is returned **once**, when enrollment stages it. §3's PL-3 block says how. **This cell said "Never returned by any API response model" until BACKLOG #1185 corrected it.** Its siblings `users.password_hash` and `users.totp_recovery_codes` are **argon2id one-way hashes** and are deliberately **not** ciphered | `keep-forever by design` — it lives and dies with the user row |
| `queue.handler_name` / `destination_name` / `channel_id` | all three | No — names, not bodies | No (metadata, deliberately not ciphered) | **PL-4** | The handler the transform worker runs; the destination the delivery worker drains | `n/a — not PHI` |
| `messages.control_id`, `messages.message_type` | all three | Low (MSH-10/MSH-9) | **No** — plaintext by design | **PL-4** | Needed plaintext for dedup/routing/indexes (`ix_messages_control`). Covered only by the whole-DB / volume layer | `keep-forever by design` — dedup/routing keys that live and die with the message row |
| `messages.origin`, `messages.origin_actor` (vault BACKLOG #2615) | all three | **No** — a fixed label and a username, never message content | **No** — plaintext by design | **PL-4** | How the row came to exist: `partner`, `operator_edit`, `operator_upload` or `reingress`, and for the two operator origins the acting user. Written at insert and never updated. Plain on purpose, because it must outlive the body and the ciphered `metadata`, which retention blanks. `NULL` on a row written before the column existed means not recorded. See [§6](#6-audit--accountability) | `keep-forever by design` — provenance that lives and dies with the message row |
| `audit_log.detail` | all three | Low — exposed IDs/counts, not bodies | **No** — plaintext by design | **PL-4** | JSON metadata about PHI *access* and other actions, not the PHI itself. Its writers store at least filter shapes, counts and ids. Some also store more: an edit-resend row holds **keyed** HMAC-SHA256 digests of the original and the edited body, and an upload-inject row one of the injected body. Without the store key a digest cannot be recovered or tested against a guess ([§6](#6-audit--accountability), vault BACKLOG #2615). And some store bounded engine-authored text: at least the `connection_test` and `connection_credential_test` rows carry the probe outcome, a fixed line or `safe_text()`/`safe_exc()`-scrubbed connector error text (BACKLOG #2372). Some store a client address beside the row's own `client`: at least the federated step-up's `auth.reauth` row, whose `start_client` is the address that started the step-up and whose `client_moved` says whether the callback came from another host (BACKLOG #2160, vault BACKLOG #3145). And the directory enrolment code's `auth.enrolment_code_spent_notice` row, written under the issuing Administrator's name, names the client address the spend came from ([ADR 0207](adr/0207-a-single-use-enrolment-code-for-a-directory-account-s-first-engine-factor.md) Amendment A, vault BACKLOG #2609). And an inbound HTTP listener's intake-refusal row (ADR 0154 D6), behind a proxy the connection lists in its `trusted_proxies`, adds `; forwarded_for=<address>`, the client address that proxy forwarded, while its `client` stays the proxy (BACKLOG #5525). None stores a message body. *Corrected 2026-10-07:* this said the writers "only ever store filter shapes, counts and ids" | `keep-forever by design` — 45 CFR 164.316(b)(2)(i) six-year documentation retention. **Not** chain-breakage: which rows a delete removes decides that, and the reasoning is stated once, in the `audit_days` row of [CONFIGURATION.md](CONFIGURATION.md#retention) |
| `audit_log.client` (ADR 0150) | all three | **No** — a network address; identifies a *host*, not a patient | No (metadata, deliberately not ciphered) | **PL-4** | The caller's client address — the "from where" of an audited action; `NULL` for engine-internal/`system` writes. **Personal data, but not PHI**, and exactly what HIPAA §164.312(b) audit controls exist to capture. Plaintext by decision: it must stay greppable/indexable for incident response, it already appears in the clear in `sessions.client`, and it is folded **inside** the tamper-evident hash chain — so it carries **integrity** protection even without confidentiality. Widens a store-file compromise from *who did what* to *who did what from where*; volume encryption + owner-only ACLs on whichever host owns the files — the engine's own `_secure_file` covers the **SQLite** store only ([§10](#10-secure-deployment--operations-checklist)) — are the control | `keep-forever by design` — same `audit_log` row lifetime as `detail`; the value is folded **inside** the hash chain |
| `delivered_keys` (H2 idempotency ledger) | all three | **No** — hashes + ids only | No (deliberately not ciphered — nothing to protect) | **PL-4** | One row per completed outbound delivery: a SHA-256 `delivery_key` over non-PHI ids + a replay-stable seq, plus `outbox_id`/`message_id`/`destination_name`/`delivery_seq`. **Never a body or any PHI** — `control_id` is only *folded into the hash input*, never stored in the clear here. Lets the FIFO claim skip-and-complete a re-claimed already-delivered head without re-sending | `keep-forever by design` — the idempotency ledger a re-claimed already-delivered row checks instead of re-sending |
| `state.namespace` / `state.key` | all three | **Possibly** — a Handler that keys correlation state on a raw MRN stores that identifier here in the clear | **No** — plaintext by construction: the pair is the composite primary key **and** the AAD input for `state.value`, so it cannot be ciphered without losing the lookup | **PL-4** | Authors must key state on a **surrogate, never a raw identifier**. Covered only by the whole-DB / volume layer. Rides `[retention].state_max_age_days` with its value | ``rides `[retention].state_max_age_days` `` |
| `reference.name` / `reference.version` / `reference.key` | all three | **Possibly** — §2's `reference.value` row notes a snapshot row may be patient-keyed; the key column is where that identifier would sit | **No** — plaintext by construction, same reason as `state` | **PL-4** | Same rule: key reference sets on a surrogate. The key columns ride the same delete: `purge_reference_snapshots` removes whole rows of an **undeclared** set, so these go with the `value` they key. A **declared** set is never touched — same orphan-only limit as `reference.value` above | ``orphan-only `[retention].reference_snapshot_days` `` |
| `sessions.token_hash` / `client`, `resend_log`, `processed_files`, `pending_approvals.params`, `webauthn_credentials.public_key` | all three | **No** | No (deliberately not ciphered) | **PL-4** | Session tokens are stored as SHA-256 only; `processed_files` holds a hashed derived file key, never a path; approval params carry connection names / channel ids / a config dir by construction; COSE public keys (ADR 0068) are **verification material, not secrets** and are explicitly excluded from the cipher and from rekey | `n/a — not PHI` |
| `session_lineage` (`retired_hash` / `successor_hash` / `retired_at`, vault BACKLOG #3028, ADR 0210) | all three | **No** | No (deliberately not ciphered) | **PL-4** | Two SHA-256 session token hashes and a time, the same class as `sessions.token_hash`: which hash an elevation retired and which replaced it. Followed only by the store's revoke, at a sign-in's supersession or a sign-out (BACKLOG #3715), never by a session read, so a retired hash authenticates nothing; not sealed, because a forged link can only direct a revoke. The session reaper deletes a link only once its age on the store's clock is past the window the supersession follows it for plus the reaper's step tolerance (600 s), and can keep it longer (section 8) | `n/a — not PHI` |
| `connection_flag` (`connection` / `direction`, BACKLOG #2623) | all three | **No** | No (deliberately not ciphered) | **PL-4** | The operator's object-of-interest flag. A row is the flag, so it holds a connection name and a direction and no other value. Read only by the connections dashboard. Not sealed: it drives no engine path. It does feed the console's Flagged-only filter, and select-all honours that filter, so a database writer could shape a bulk action's target set, and an operator still presses Go. Accepted residual by the owner's ruling of 2026-11-01; [ADR 0007](adr/0007-gui-manageable-connections-toml.md), amendment of 2026-10-31, records what bounds it. `tests/test_connection_flag_readers.py` fails on a new reader it can see; its docstring says what it cannot. | `n/a — not PHI` |
| `known_login_addresses` (`user_id` / `address` / `first_seen` / `last_seen`, vault BACKLOG #2145) | all three | **No** — a network address tied to an account; identifies a *host*, not a patient | No (metadata, deliberately not ciphered) | **PL-4** | The first-seen sign-in address baseline (BACKLOG #288): one row per host an account finished a sign-in from, or, in the cases [SECURITY.md](SECURITY.md) Table A lists, passed a step-up or confirmed a factor enrolment from, keyed on the account id. **Personal data, not PHI** — the same class and the same decision as `sessions.client` and `audit_log.client`. Read only by the sign-in signal; **no API surface**. Each write to the account's record, even one that re-records a known address, is followed by a prune of its rows past the signal's 90-day lookback. An event that writes nothing prunes nothing, such as a sign-in that still owes a factor. A failed prune deletes nothing either. So a dormant account keeps its stale rows until its next write. An administrator's password or MFA reset, or a `provision-admin` takeover, deletes the account's rows and leaves one marker row holding no address, which no prune deletes (vault BACKLOG #2946, #3849). `delete_user` removes every row with the account, and the account's foreign key cascades to any row a racing write leaves | `n/a — not PHI` |
| `secret_rotation_meta` (`secret_key` / `fingerprint` / `tracked_since` / `last_rotated`), the cipher cell `secret_rotation_meta.fingerprint` | **All three backends** (#1186 — SQLite `MessageStore`, `SqlServerStore` and `PostgresStore` each create the table at open and implement the `SecretRotationMetaStore` protocol) | **No** — non-secret rotation state: a **keyed MAC** (one-way — never the secret value) + ISO dates only | **Yes, for each non-DEK `fingerprint`** — a store-cipher cell (BACKLOG #3472, [ADR 0213](adr/0213-seal-the-secret-rotation-fingerprint-as-a-store-cipher-cell.md)) holding a random per-row HMAC key, the value's MAC and the row's `secret_key`; AAD `("secret_rotation_meta","fingerprint",secret_key)`; store DEK. The DEK row's `fingerprint` (its one-way key id) and the dates are plaintext, and so is the rotation record's row (`rotate-key:incomplete`, BACKLOG #3737), which tracks no secret and holds a key id or a blank | **PL-4** | ASVS 13.3.4 rotation watcher (BACKLOG #282). Sealed so that obtaining the rows without the store key gives nothing to test a guess of a low-entropy secret against, and so that `rotate-key` re-seals rather than moves it. Its AAD is built in `store/crypto.py`, so the per-backend counts below leave it out. Written on a keyed store; absent on a keyless or `vault_transit` one | `n/a — not PHI` |
| SQLite DB file + `-wal` / `-shm` / temp files, and every index | SQLite | **Yes** (mirror the above) | **No** — the app cipher cannot reach them | **PL-5** | WAL/shm hold recently-written PHI outside any app-level encryption. Cover: SQLCipher (whole-DB) and/or FDE on the engine host's data volume. A purge zeroes what it frees, and the WAL truncate is tried hourly, both by default; what they miss is in [§8](#8-retention--purge) (vault BACKLOG #2619) | `n/a — not PHI` |
| SQL Server `.ldf` **transaction log** + the **tempdb version store**, and every index | SQL Server | **Yes** (row images of `messages`/`queue`, ciphertext columns **plus** the always-plaintext `control_id`/`message_type`) | **No** — outside the app-level AEAD entirely | **PL-5** | The engine itself makes this load-bearing: it **force-enables `READ_COMMITTED_SNAPSHOT` and `ALLOW_SNAPSHOT_ISOLATION`** on the store database at open, so tempdb's version store holds row images for the lifetime of every open snapshot. The `.ldf` holds every row image for the same reason. Additional tempdb objects: the `#eligible` temp table used by `purge_message_bodies` and the FIFO-claim table variables (ids only, non-PHI). Cover: **SQL Server TDE at the database + FDE on the *SQL Server host's* volumes** — **not** BitLocker on the engine host | `n/a — not PHI` |
| PostgreSQL WAL (`pg_wal`), base files and every index | Postgres | **Yes** (mirror the above) | **No** — outside the app-level AEAD | **PL-5** | Cover: cluster-level / filesystem encryption on the database host, infra-owned | `n/a — not PHI` |

> **Retention column — vocabulary (ASVS 14.2.7).** Every cell is exactly one of eight forms. The serve
> gate's tier list and the §2↔§8 drift test are GENERATED from these, so there are no prose variants —
> a hand-typed tuple with a longer literal is the same defect this column exists to remove.
>
> - **`[section].window`** — bounded by its **own** named window, cited exactly as an operator types it.
> - **rides `[section].window`** — no window of its own; deleted or nulled by another tier's purge.
>   Valid **only** when §8's row for that window names this table/column in its Mechanism cell. This is
>   the form most likely to be wrong, because it asserts coverage that lives somewhere else.
> - **orphan-only `[retention].reference_snapshot_days`** — `reference.*` only: purged **only** when
>   config no longer declares the set. A **declared** set is never touched, whatever its age.
> - **dead-only `[retention].dead_letter_days`** — `queue.payload` at `ingress`/`routed` only: blanked
>   **only** once the row is `dead`. That is the whole of what the window reaches at those stages, and a
>   plain window claim over the tier would be false — a row left permanently **pending** is bounded by
>   nothing. Same shape as **orphan-only**: one state of the tier is covered and the other is not, so
>   the residual stays listed in [§8](#8-retention--purge).
> - **keep-forever by design** — a deliberate decision, not a gap; the clause after the dash is the reason.
> - **n/a — not PHI** — PL-4 operational metadata or PL-5 engine-unreachable substrate.
> - **keep-N `[backup].retention_keep`** — bounded by a **count** of retained artifacts, not an age window.
> - **UNBOUNDED — honest gap** — no purge covers this tier. Stated plainly on purpose: an honest gap is
>   worth more than a coverage claim that cannot be evidenced, and every one of these is also listed in
>   [§8](#8-retention--purge).
>
> Machine-readable by construction: the form keyword is **un-backticked** and the setting is
> **backticked**, so one pattern extracts the window from every bounded form, and the three prose forms
> contain no backticked setting at all.

**Two live fields take a stored column's rating (BACKLOG #1185).** `ConnectionRow.error` (on
`GET /connections`) and `ConnectionMetadata.error` (on `GET /connections/{name}/metadata`) are not
stored columns, so neither has a row in the table above. Each carries a live string: why a connection
failed to start (ADR 0031), or why the DR run-profile parked it (ADR 0048). The start-failure string
is `safe_exc()` text. The runner stores it through the `connection_stopped` alert, so its stored
copy is `alert_instance.reason`. **Both fields are rated PL-2, the level of `alert_instance.reason`.**
The rating is on the FIELD, not only on the start-failure string. So both routes are served
`Cache-Control: no-store`. `tests/test_no_store_phi_coverage.py` binds each field to
`alert_instance.reason` and reads the level out of that column's row above. Both routes need only
`monitoring:read`, which is not a PHI permission. So `ConnectionRow.error` is gated on
`messages:view_summary` (BACKLOG #2443, owner ruling R12): null without it, a fixed `****` with it,
and whole only on the audited `reveal=<connection name>` act on `GET /connections`.
`ConnectionMetadata.error` is gated and masked the same way, whole only on the audited
`reveal=true` act on `GET /connections/{name}/metadata`. *Corrected 2026-10-01:* this said that
field was not yet gated; the gate change that closed it is in [SECURITY.md](SECURITY.md)
"Field-level (property) authorization".

**`ConnectionTestResult.detail` is rated PL-4, the level of `audit_log.detail` (BACKLOG #2372).** It
is the reply of `POST /connections/{name}/test` and `POST /connections/{name}/test-credential`, a
live string with no table row. Its stored copy is `audit_log.detail`: both routes write it into
their `connection_test` or `connection_credential_test` audit row. It says why a reachability
probe failed or could not run. The probe sends no message, so no message content can reach it.
`_run_connection_test` in `api/app.py` fills it with a fixed line (at least not deployed, timed
out, the trust-anchor refusal, or a store that stopped that check) or with a wiring or connector
error passed through `safe_text()` or
`safe_exc()`. The connector errors name the endpoint, an HTTP status, or a socket or driver error.
No probe echoes a reply body. At least the REST, FHIR and DATABASE probes are a `HEAD`, a
`GET /metadata` and a `SELECT 1`. A peer can still choose some of the text, such as a socket
error reason, or a server's error text a connector's own error quotes. `safe_exc()` withholds the
message of an error whose class is, or inherits, a database driver's own (vault BACKLOG #8153). It
does not withhold, at least, one a driver raised as a builtin type, one wrapped in another
library's class, one whose text another error's message quotes, or an engine class marked as
carrying only the engine's text. **So the field carries operational metadata, and no `no-store`
is stamped on either route.** Both routes need `connections:test`. The rating leans on the rule that a connector's
exception never interpolates a credential value: `safe_*` scrubs PHI shapes and bounds the length,
and has no notion of a credential. `tests/test_no_store_phi_coverage.py` binds the field to
`audit_log.detail`.

**Per-backend cipher coverage, stated exactly.** The store cipher covers **18** `(table, column)`
pairs on SQLite. **SQL Server** covers 17 = the SQLite set **minus** `shared_body.body` (never written
there). **Postgres** covers 17 = the SQLite set **minus** `shared_body.body`. Each count leaves out
`secret_rotation_meta.fingerprint`: its cell AAD is built in `store/crypto.py`, not in a backend
module, though each backend's `reencrypt_to_active` re-seals it (BACKLOG #3472). SQL Server's count was
18 until the legacy `outbox.payload` was retired (below); the two server backends now carry the same
set. One asymmetry remains and is worth knowing: neither SQL Server nor Postgres sweeps
`attachment_chunk` in its *on-open* plaintext→cipher migration (only in `rotate-key`), which is
harmless today because `put_attachment` always seals on write, but means a legacy no-key→key
transition would not sweep chunks the way SQLite's does.

**The legacy SQL Server `outbox` table is gone (ASVS 14.2.7), and that closed two real gaps.** It was
recreated by the schema pass on every open and read by nothing, so a store upgraded from the
pre-staged-pipeline layout kept full outbound PHI bodies there that no purge on any backend reached —
while `messages.raw` blanked on its own window, so the message read as purged. It also sat outside
`reencrypt_to_active`, so a key rotation that retired the old key left those bodies undecryptable.
Both close the same way: a guarded statement in the SQL Server schema batch folds surviving rows into
`queue` as `stage='outbound'` — payload carried over verbatim, so encryption at rest is preserved —
and then `DROP`s the table. Migrated rows are ordinary outbound queue rows, bounded by
`[security].delete_message_bodies_after_days` / `[retention].dead_letter_days`, swept by the on-open
cipher migration and rotated by `reencrypt_to_active`, so the tier no longer needs its own row here.
SQLite already performed the equivalent migration (`_migrate_outbox_to_queue`); Postgres never had the
table.

**The body cipher `[BUILT]`.** Each backend routes the columns above through the store's `_cipher`
([store/crypto.py](../messagefoundry/store/crypto.py)) on write/read — **AES-256-GCM when a store key
is configured, identity otherwise** — so encryption is transparent to callers. Existing plaintext rows
are migrated in place on first start with a key. **§2 is the normative inventory**; §3 groups the same
cells by protection level rather than redefining the set, and `tests/test_phi_at_rest_inventory.py` pins **both** sections to the
store's cipher registry — derived from the `cell_aad(...)` call sites and each backend's own
`_CIPHER_COLUMNS` / migration / rotation passes — so they cannot diverge. See
[§3](#3-encryption-at-rest).

**Cell binding is ON by default** (`[store].aad_bind = true`, ADR 0148 GIVEN 1). Every write site
above passes a cell AAD and, on the shipped default, that AAD is **bound** — writes use the `mfenc:v4`
writer (`mfenc:v2` before ADR 0196). Setting `aad_bind = false` selects the frozen `mfenc:v1` writer, which binds no associated data
(the AAD is then computed and ignored), and is a **declared loosening** that `security_loosenings()`
names. The AAD is bound unconditionally under `[store].cipher_provider = "vault_transit"` (`mfenc:v3`,
where it is forwarded to Transit). See [§3](#3-encryption-at-rest).

**Body format is irrelevant to the at-rest tier — they all ride the same cipher.** The `raw`/`payload`
rows above are payload-agnostic, so non-HL7 PHI bodies are stored through the **same encrypting store
path** (no separate at-rest tier):

- **DICOM objects `[BUILT]` (ADR 0025).** A received DICOM object is **PHI** — the header carries
  PatientName / MRN / DOB — and is stored through the store cipher like any other body, never logged at
  INFO+, egress-allowlisted, and TLS off-loopback. Logs/errors carry only **routing-safe identifiers**
  (SOPClassUID / Modality / UIDs / AE title), never the dataset or element values, except where
  [DICOM.md](DICOM.md) section 5 says otherwise. That rule covers
  third-party library loggers too, such as pynetdicom's and pydicom's, and a peer-sent value either
  library refuses or flags as non-conformant must never be logged verbatim (owner ruling 2026-11-03,
  BACKLOG #5081). The DICOM transport applies default-deny on those libraries' loggers (BACKLOG #6637),
  which meets that rule only within the limits in [DICOM.md](DICOM.md) section 5.
  The pin tests fail when either library's version changes in the environment they run in,
  which is not a site's own install. The default-deny rule, what a withheld library line keeps,
  what stays, what an operator loses and the limits are in [DICOM.md](DICOM.md) section 5. (Pixel
  data can carry *burned-in* PHI, but **pixel-data handling is out of scope.**)
- **Base64-carried binary bodies `[BUILT]` (ADR 0028).** A base64-encoded body is **still PHI** —
  encoding is not obfuscation — so the never-log rules (§7) apply unchanged. Base64 inflates size by
  ~33%, so **size/retention budgets (§8) measure the encoded size.**

**File permissions `[BUILT — SQLite only]`.** `MessageStore.open()` restricts the DB and its
`-wal`/`-shm` siblings on every open — POSIX `chmod 0600`; on Windows, `icacls` through
`_secure_file()` ([store/store.py](../messagefoundry/store/store.py)), **except** in a data
directory hardened the way `install-service.ps1` leaves it (the exact test is stated once, in the
ADR 0163 note linked below). There each file gets an explicit, protected DACL naming only the
principals the directory allows. What that widens and narrows, and why it was accepted, is stated
once in the
[ADR 0163](adr/0163-first-run-provisioning-without-a-default-account-the-not-present-arm-via-an-engine-consumed-request.md)
note of 2026-09-24, and the further widening to one named run-as user account in its note of
2026-11-05. It is best-effort and non-fatal: a skipped or failed restriction is **logged**
(STORE-2). **This is the SQLite tier only.** On SQL Server / Postgres the engine creates no database
file and applies no ACL — permissions on `.mdf`/`.ldf`/tempdb/native backups are entirely the DBA's.
The `[store].uploads_dir` tier is weaker still: `uploads.py` uses `mkdir(0o700)` + `chmod(0o600)` under
a suppressed `OSError` and never calls the `_secure_file` enforcer, so **on Windows the uploads directory has
no engine-applied ACL at all**. The File-connector spill dirs likewise remain operator-owned — harden
all of these per [§10](#10-secure-deployment--operations-checklist).

**Key files `[BUILT]`.** A file that holds a key is not tightened after the fact. The engine
creates it restricted, in the call that creates it, and refuses to replace a file or link already at
that name. This covers the DPAPI store key file that `protect-key` writes and every TLS private key
the engine writes: the pair it mints for the API, `cert self-signed` and `cert import`. On POSIX the
file is created with mode `0600`. On Windows its access list names SYSTEM, Administrators and the
account that created it, plus read for the one account `protect-key --grant-account` names, and it
does not inherit from the directory. If the file cannot be created that way, the command fails and writes no file
([restricted_file.py](../messagefoundry/restricted_file.py)).

`serve` and `supervise` also check key files before they use them: the store key file, when
`[store].key_provider` loads it, the TLS key the engine minted, and an `[api].tls_key_file` you
supply. With no `[api].tls_key_file` the key is in the certificate PEM, so `[api].tls_cert_file`
is checked instead. If a broad group can read or change the file, or its access cannot be read, the
engine refuses to start under `[security].enforcement = "enforce"` and warns under `"warn"`. Every
other command that reads the store key file, such as `provision-admin` and `rotate-key`, logs a
warning and goes on.

A connection's key file is checked each time the engine is about to run a graph: at the start, on
every reload that applies one, and on a DR activation, which re-applies the running graph. The
check resolves `env()` against the values that load uses, and reads the files off the event loop.
That is at least `tls_key_file` on MLLP, the HTTP listener,
DICOM and FTPS, and `Soap(client_key_file=...)`. Where a TLS connection leaves `tls_key_file`
unset, or its `env()` value blank, the key is in its certificate PEM, so `tls_cert_file` is
checked instead. A connection that loads no TLS identity has neither file checked.
Under `"enforce"` a file a broad group can read would refuse the start, or the reload or activation,
which keeps the running graph, and `supervise` would refuse such a graph, judged whole, before it
starts an engine shard. Under `"warn"` each engine shard logs it, and `supervise` refuses nothing.
Each engine shard checks its own inbound connections and every outbound one. A connection with
`deployed = false` is not checked until a reload deploys it. A value that holds PEM text rather
than a path is not checked
([key_file_access.py](../messagefoundry/config/key_file_access.py), BACKLOG #3402).

**What this does not cover.** Know these before you rely on it:

- On Windows the check looks for known broad groups: at least Everyone, Authenticated Users, the
  local Users group and the logon classes such as INTERACTIVE. It is a list of known groups. It
  does not prove that only the accounts you meant can reach the file. `protect-key
  --grant-account` refuses the same list. A name it is given must resolve to a user account, a
  well-known account or a computer account; a name of any other kind is refused, at least a group,
  an alias, a domain and one that resolves to no live account, and for a name that resolved the
  refusal names its kind. A well-known account here includes SYSTEM, a
  virtual service account, and well-known groups Windows reports the same way. Among those, at
  least the broad groups on the list above and an application package are refused, and other
  well-known groups are admitted. A computer account is admitted
  because a group managed service account may resolve as one, so **a plain computer account
  (`DOMAIN\HOST$`) is admitted too**. Do not grant a host's own machine account to reach its local
  services: nothing here shows that a local SYSTEM or NETWORK SERVICE token carries the machine
  account's SID, so name the account the service runs as, such as the gMSA.
- On Windows it refuses a key file whose owner is one of those groups or an application package,
  or whose owner cannot be read, since an owner may rewrite the access list (vault BACKLOG #5657).
  This check does not vet an ordinary allow entry for an account that is neither, one you made
  yourself included. The list counts at least one account, IUSR, as such a group. The owner screen names
  owners it refuses, never owners it allows, so your own TLS key may be owned by the administrator
  who copied it in. LOCAL SERVICE and NETWORK SERVICE are accounts that many services share, and
  the check does not count them as such groups. At least two kinds of key file are held to a
  stricter owner rule. One is the key at the path where the engine mints its TLS key, when
  `serve` or `supervise` starts with no `[api].tls_cert_file` and no
  `[api].tls_terminated_upstream`, and so mints or reuses that pair. Otherwise this rule does not
  apply to that path. The rule: that key must be owned by the engine's own account, SYSTEM or
  Administrators, whoever wrote it. An engine running as LOCAL SERVICE or NETWORK SERVICE shares
  that account with other services, and a key that account owns is accepted, though that owner
  does not show the engine made it. With an operator certificate, the file `[api].tls_key_file`
  names, or `[api].tls_cert_file` when no key file is set, is judged as a key file you supply, by the
  owner screen above rather than this rule, even where it names the mint path. Another is the key
  custody host and handoff files. A separate check,
  `key_file_handle_problem` ([restricted_file.py](../messagefoundry/restricted_file.py)), refuses
  them at least when an account other than SYSTEM, Administrators or the engine's own owns them,
  or when their access list is not exactly SYSTEM and Administrators with full control and the
  engine's own account with full control for the host file, or with read and delete for the
  handoff file.
- **The folders above a key file** (vault BACKLOG #5656, #5657). On Windows the check also reads
  the owner and access list of the folder that holds the key file, in most cases where its path
  resolves to, after any junction, link or `subst` drive, and refuses the key file when one of
  the groups above or an application package may delete a file in that folder, change its access
  list or take it over, or when that folder's owner is such a group or cannot be read
  (`FILE_DELETE_CHILD`, `WRITE_DAC`, `WRITE_OWNER` or `GENERIC_ALL`). A folder whose access list
  the engine's account may not read is refused: give that account read access to the folder's
  permissions. On both platforms the check also refuses at least a junction or link its walk
  finds on the key file's path that an account it does not trust could change or re-point,
  through the link itself or a folder that holds it or lies above it. On Windows it trusts at least
  SYSTEM, Administrators, TrustedInstaller and the engine's own account, unless that is LOCAL
  SERVICE or NETWORK SERVICE or cannot be read; on POSIX, root and the engine's own account. A
  folder above the one that holds the key file is not judged by owner or access unless a junction
  or link on the path sits in it or below it, so the folders on a link's target side usually are
  not. A file in the secrets directory is the exception: the directory is checked as a path of its
  own. Where the folder that holds the key file is
  read, and what is refused on a network share or a mapped network drive, is in the 2026-11-17
  entry of the
  [ADR 0214 amendments](adr/0214-a-secrets-directory-and-one-accessor-for-the-engine-s-secret-class-settings.md#amendments),
  under *The share rule*. It is not a complete check of the file's surroundings. Do not rely on
  this check alone. Restrict the
  secrets directory and every folder above it yourself, and the folder that holds each key file
  and every folder above it.
- On POSIX the check refuses at least a key file whose own name is a link, one owned by an account
  other than the engine's own or root, one whose mode has a group or other read or write bit,
  whoever is in the group, and one held in a directory that such an account owns or that a group or
  other may write without the sticky bit (vault BACKLOG #5636). Where it can read
  `/proc/self/mountinfo`, as on Linux, its walk of the key file's path also refuses a path on at
  least an NFS, CIFS or SMB, 9p, virtiofs or FUSE mount, where something other than the owner and
  mode bits decides who reaches the file (vault BACKLOG #5657); on Linux, where that file cannot be
  read, the path is refused. It does not judge mount types where it cannot read that file, for
  example on macOS and the BSDs, whose mount tables it does not read. The secrets directory's own
  check refuses such a mount on its path too, under either enforcement setting. The list of types
  is open: it does not judge at least a type it does not name, a `9p`, `virtiofs` or
  `fuse-overlayfs` mount at `/`, as a sandbox's root can be, a network file system beneath an
  overlay mount, or a file in the secrets directory that is a mount of its own. On Linux, unless
  the check refuses the path for something else, the path is answered as not fully checked, as
  where that file cannot be read (vault BACKLOG #5636), in at least these cases: the file reads
  but lists no mount under a part of the path, as in a chroot whose root is not a mount; the path
  ends on an automount point not mounted yet; only one of the check's two reads of that file,
  before and after its walk, succeeds; or those two reads place the path on different mounts, and
  then the second walk this sets off visits different folders or files than the first, or a third
  read of the file fails or places the second walk's path on different mounts than the second read
  did. It does not detect at least a link on the path re-pointed after its last walk, a mount on
  the path made or removed after its last read of that file, or a mount made and removed again
  between two of its reads. Keep key files on a local file system. It reads no
  access list itself, so it can pass a key that a file system of a type it does not judge, or an
  access list such as an NFSv4 or macOS one, lets another account reach. Check
  those yourself. A directory a group or other account may write is accepted
  when it has the sticky bit, since that bit keeps them from deleting or renaming a file they do
  not own. The engine
  mints its own TLS key beside the store. **When it mints its own pair and the store directory does
  not exist yet, the engine creates it on POSIX with no group or other write bit (`0755` at most,
  whatever the umask), so a client running as another account can still read the certificate it
  pins.** It creates no directory when an operator certificate or an upstream terminator is
  configured. A store directory that already existed keeps its mode, and if a group or other
  account may write it without the sticky bit, the generated-key check reports it as it reports
  the key: under `"enforce"` the start is refused with exit 2, under `"warn"` it is a warning.
  Remove the write bits with `chmod go-w` on the directory, or, where the refusal names its owner,
  `chown` it to the account the engine runs as. The log spool, which often creates the store
  directory first, gives the directories it makes above its own no group or other write bit too.
  A group that may write the store directory could also replace the
  certificate clients pin, the mint lock and the store itself, which this check does not look at.
  A volume that makes every file group-readable on each mount, such as a Kubernetes volume with
  `fsGroup`, widens the key and its directory again on every mount, so every start after the first
  refuses a key on it, the engine's own included.
  Supplying your own certificate does not avoid this under `"enforce"`: an `[api].tls_key_file`
  on such a volume is judged by the same test. A Kubernetes Secret volume is one such volume, and
  it serves each file as a link. The shipped manifests (`docker/k8s/statefulset.yaml`,
  `docker/k8s/ha-postgres.yaml`) therefore mount the Secret only on a `copy-tls` initContainer.
  A `tls-dir` initContainer makes `/etc/mefor/tls/engine` at `0700` as uid 10001, and `copy-tls`
  copies the API pair there at mode `0600`, owned by the engine's account, because the kubelet
  sets the `emptyDir` root's mode. The engine mounts that `emptyDir`, not the Secret. A key you add
  for a connection has to be copied the same way.
- The create has no warn mode. On a filesystem that cannot hold the restriction, such as a FAT
  volume or a mount that reports every file as mode `0777`, the engine cannot mint its TLS key and
  does not start, whatever `[security].enforcement` says. Put the store on a filesystem that holds
  permissions, or supply your own certificate.
- It does not look at, at least: the syslog forwarder's client key, a `Database` connection's
  `odbc_params` `sslkey`, a `smart_private_key` on a connection or a `FhirLookup`, a signing key
  such as `sign_private_key` or `Direct(signing_key=...)`, and a path in
  `[auth].oidc_client_private_key`. Restrict those yourself. `Sftp(private_key=...)` holds key
  text, not a path, so it has no file to check.
- A connection's key file is checked when a graph is about to run, not each time a connection
  starts. A key file that was missing then passes, for the connection's own build to refuse, so an
  operator start of that connection after the file appears would not check it. Nor would a
  clustered standby that takes leadership and starts the graph it loaded earlier. A dry-run reload
  checks nothing, because it starts no connection.
- The check judges every connection in the graph, including one a DR activation's priority
  threshold would park, so under `"enforce"` such a connection's key file would refuse the whole
  activation.
- A key file is created for the account that creates it. `cert import` and `cert self-signed` have
  no grant option, so run them as the account that will read the key, or grant that account
  yourself. If an administrator runs `serve` by hand before the service first starts, the minted
  TLS key is readable by that administrator and not by the service account. Delete the pair and
  let the service mint its own.

**Git hygiene `[BUILT]`.** `.gitignore` excludes `*.db` / `-wal` / `-shm`, generated message corpora,
and logs, so runtime PHI is never committed. Keep it that way — never `git add -f` a database or a
real message file.

### The test harness's own at-rest data (`harness/`)

**`[MIXED]`** — the harness is a separately distributed wheel, and the owner ruling of 2026-10-02
put it inside the ASVS assessed scope. Its at-rest data is inventoried here, apart from the engine
table above, because the harness chooses where it lives, what protects it and how long it stays.
Most of it is ordinary files written with whatever mode the harness code chose. At least three kinds are
databases: the engine stores the load rigs start, which hold the engine tiers above but which the
harness creates for a run and never removes; the engine store the e2e smoke starts, which it removes
at the end of a run that reaches its teardown, as its row says; and the SQL Server tables the database scenarios create. Each row is rated on the five-level scale above, at the level of the engine tier it
matches where there is one (the TLS private keys, at least two, have none and are rated PL-3 as authentication
secrets), and §3's per-level blocks list it. The census was taken from the code under `harness/` on 2026-10-03, and the `mefor-e2e-smoke-*`
row was added from `harness/e2e_smoke.py` on 2026-11-25; the rows below are
**at least** what the harness writes; a writer added later is not covered until it is added here.

**This table is the single statement of each harness store's facts.** §3, the threat matrix, §8,
§10 and §12 point here rather than restating them.

**Synthetic by default, and at least five stores can take a real body.** Most harness commands generate their messages
(`messagefoundry_toolkit.generators`), so on a developer box most bodies below are synthetic. At least five take
whatever the operator feeds them: the reconcile capture and its compare report, which the
shadow-phase procedure runs against a migrating site's real outbound stream; the Corepoint export
that compare reads beside the capture; the file drop, which the GUI's Compose tab feeds with
any text an operator pastes; and the e2e smoke's store, which holds at least the `--message` body once this run's engine accepts it and what the graph's started inbounds receive during the run. In a checkout `--message` defaults to a synthetic sample; an installed harness has no default message. On a deploying site that runs them against a real feed, those stores
**would hold PHI**. MessageFoundry has no production deployment today, so no harness file holds a
site's PHI now; the gaps below are defects in the shipped code, not live exposures.

**No harness store holds a password or a session token.** The rig Administrator's password lives
only in process environments and process memory (`harness/load/rigadmin.py` writes it to no file), the `--token`
flag and the GUI's sign-in session are held in memory, and the SFTP share's and the database
scenarios' credentials are read from the environment. A rig engine's own store holds the rig
account's argon2id hash and hashed sessions, which are the engine's `users` / `sessions` tiers
above. The harness-written secrets are at least the load harness's TLS private key in the
`mefor-harness-tls-*` row below and the e2e smoke's `api-key.pem` in the `mefor-e2e-smoke-*` row.

**Permissions, read once.** "Default mode" below means the file or directory was created by an
ordinary `open` / `write_text` / `write_bytes` / `mkdir` with no mode argument: the process umask
on POSIX (commonly `0644` for a file and `0755` for a directory) and the parent directory's
inherited ACL on Windows. `mkdtemp` makes a directory with mode `0700` on POSIX and, on Windows,
with the protected DACL Python writes for that mode, as the backup staging row above states; what
is created inside such a directory inherits that DACL on Windows. `mkstemp` makes a file with mode
`0600` on POSIX. No harness writer calls `restricted_file` or the engine's `icacls` enforcer.

**How the last column grades.** None of these stores has a cipher of its own, so a PL-1 or PL-3 row
is graded on the two controls the harness does or does not apply: access restricted to the account
that ran it, and a bound on how long the data stays. **Yes** means both, **Partly** one, **No**
neither. Whether the bodies are synthetic does not change the grade; it is stated in the Holds
column, because the same code would hold a real body on the paths an operator can feed. A PL-4 row
is graded against PL-4 instead, which asks for no cipher and accepts metadata kept indefinitely, so
it reads **Yes** when it holds metadata only.

| Harness store | Written by | Holds | Permissions as written | Retention | Protection level | Meets its level? |
|---|---|---|---|---|---|---|
| `reconcile capture --out` JSONL (`harness/reconcile/capture.py`, `CaptureSink`) | the reconcile capture subcommand | **Whole message bodies** — one JSON line per message an engine outbound delivered to the sink: `control_id`, the verbatim `raw` body, `received_at`. An unparseable delivery is captured too. Its docstring places it in the shadow phase, against the migrating site's real outbound stream | **Default mode**, for the file and the parent directory it creates. Opened in append mode, so a restart adds to it | **None** — never rotated, truncated or deleted by the harness. `compare` reads it and leaves it | **PL-1** | **No.** Default mode and no retention, over plaintext whole bodies. `CaptureSink` takes an `anonymizer` argument and fails closed when it raises, but the CLI passes none and has no flag for one, so the command line always writes raw bodies. The documented example path, `captures/<connection>.jsonl` relative to the working directory, is not matched by `.gitignore` (measured with `git check-ignore`), so a capture run from a checkout lands in an untracked, unignored file |
| `reconcile compare --report-json` (`harness/reconcile/report.py`, `render_json`) | the reconcile compare subcommand | **Body slices** — per mismatched pair, the match key (MSH-10 by default, any field under `--key`) and each difference's `left` / `right` values: a field value, or a whole verbatim segment for a segment present on one side only. Plus the key lists of unmatched and duplicate messages, which are MRNs under `--key PID-3`. `compare` also prints up to 20 mismatched messages' differences, up to 20 unmatched keys of each side and up to 20 duplicate keys to stdout on every run, report or not | **Default mode**, file and parent directory | **None** | **PL-1** | **No.** Default mode and no retention, over slices of the same real-feed messages as the capture. Its other input, the Corepoint export named by `--corepoint`, is written by the operator, not the harness, and is a PL-1 copy of its own; its documented example path, `exports/<connection>.hl7`, is not matched by `.gitignore` either |
| `MEFOR_BENCH_KEEP_NODE_LOGS` node logs (`harness/load/failover.py`, `EngineNode`; set per rung by `shardcert-engine-ladder`, to an `r<n>` or `soak` subdirectory of its `--keep-logs-dir`, default `./shardcert-ladder-nodelogs`, and otherwise read from the operator's environment by at least `shardcert` and `shardcert-engine`) | load rigs that start an engine node | The node engine's whole stdout and stderr: its application log, redacted as §7 describes and no further, over the rig's synthetic load corpus | **Kept mode:** `<dir>/<node_id>.log` at **default mode**, directory too. A shardcert kill leg in kept mode also writes `<dir>/restart/<node_id>.log` (opened `wb` by `harness/load/failover.py` `EngineNode.__init__` when `harness/load/shardcert.py` `_restart_killed` builds the restart node), the restarted engine shard's whole stdout and stderr, through a new `EngineNode`: same mode, its `restart` directory too, and kept on `stop()` like the rest, though no harness code reads it after the run. The killed node's pre-kill log is `<dir>/<node_id>.log`, one directory up. A later run on the same `<dir>` that starts the same engine shard rewrites `<dir>/<node_id>.log`. It rewrites the restart log only once it kills that engine shard, sees the killed process exit, and `_restart_killed` builds the restart node. Every other later run leaves the earlier run's restart log in place, including one whose kill leg targets that engine shard but never fires, and one where `_restart_killed` raises because that engine shard's exit had already been reaped when it was killed or `wait_exited` timed out. At least `shardcert-engine --kill` writes a restart log, and so does a direct call to `run_shardcert` or `run_shardcert_engine` with `kill=True`. No ladder writes one today: `shardcert --rate-ladder` and `shardcert-engine-ladder` both pass `kill=False`. **Variable unset:** a `NamedTemporaryFile` in the OS temp dir, mode `0600` on POSIX | **Kept mode: none** — kept on purpose for post-run phase timing. Variable unset: unlinked at the node's `stop()`, so a harness crash or `SIGKILL` leaves it | **PL-1** | **No in kept mode**, where the engine's own log tier gets `[retention].app_log_days` and an installer ACL. **Partly** with the variable unset: restricted on POSIX, removed on a clean stop |
| `mefor-estate-*`, `mefor-connscale-*` and `mefor-ingress-probe-*` rig store dirs; the `--db` file of a SQLite multishard run; and a rig's server-DB store named by its `MEFOR_STORE_*` environment | the load rigs (estate, connscale, the ingress probe, multishard, failover, shardcert, the batch drive) | A whole engine store holding every tier in the engine table above for the run's synthetic traffic, plus, on a rig that signs in, the rig Administrator account | The temp dirs are made by `mkdtemp`, and the store file and its `-wal` / `-shm` get the engine's own SQLite `_secure_file` when the engine opens it. A `--db` path is wherever the operator names, and a server-DB store's permissions are the DBA's | **None after the run** — the harness never removes these dirs (connscale makes one per matrix cell) and never purges a server-DB store it drove. While a node runs, its engine's own retention settings apply | **PL-1** | **Partly** for a SQLite store: the file is restricted, but nothing bounds it. **No** for a server-DB store, which the harness neither restricts nor purges. No rig supplies a store key, so the bodies are plaintext in the file; a node started through `EngineNode` also defaults `MEFOR_SECURITY_ALLOW_UNENCRYPTED_PHI` to `true`, the audited escape that lets a keyless store start. While a rig runs, its engine serves the store over its API to whatever sign-in that rig configured |
| `dbo.mf_harness_inbox` / `dbo.mf_harness_outbox` (`harness/drivers/_database.py`) | the database scenarios (SQL Server only) | **Whole message bodies** in a `payload NVARCHAR(MAX)` column: the driver inserts each scenario message into the inbox, and the engine's DATABASE outbound writes its output into the outbox | The SQL Server's own grants, which are the DBA's; the harness applies none | **None** — the harness marks an inbox row `DONE` and never deletes a row from either table | **PL-1** | **No** — no harness control on access and no bound. Scenario bodies are generated |
| `mefor-harness-tls-*` dir (`harness/load/tlsmat.py`) | the load harness: every `EngineNode` start, and the engine poller when it reads a loopback `https` URL with no CA file named, so a load run against an engine the operator started mints one too | A self-signed API certificate and **its private key**, minted once per harness process and inherited by child harness processes through the environment | `mkdtemp` dir. The key file is written at default mode inside it and then `chmod 0600`, which sets the POSIX mode and changes nothing on Windows, where the file keeps the directory's DACL | **None** — never removed | **PL-3** | **Partly.** Restricted by its directory, but not created through `restricted_file` as the engine's key files are, and never deleted. It is a throwaway anchor for loopback rigs: disclosure lets a local reader impersonate a rig engine, not a deployed one |
| `mefor-e2e-smoke-*` dir (`harness/e2e_smoke.py`, `run`) | the end-to-end smoke, `python -m harness.e2e_smoke` | The run's whole engine store (`store.db` and its `-wal` / `-shm`), holding at least the `--message` body once this run's engine accepts it (in a checkout, by default the synthetic `samples/messages/adt_a01.hl7`; an installed harness has no default message) and what the graph's started inbounds receive during the run, and the rig Administrator account provisioned with a per-run password; `engine.log`, the engine's whole stdout and stderr; the engine's working directory, so a `File` outbound's relative output lands here (an absolute-path `File` outbound, or a network outbound, delivers the body outside the directory, with `MEFOR_SECURITY_BLOCK_UNLISTED_OUTBOUND` set to `false`, which [`[egress]`](CONFIGURATION.md#egress) explains; when the `--inbound` connection reports no port, as one whose port comes from `env()` does, the smoke sends the body to whatever process listens on loopback `--mllp-port`, which need not be this engine; and the teardown removes none of that); and a self-signed loopback API certificate with **its private key** (`api-key.pem`), minted per run | `mkdtemp` dir. The key file is created empty with `key.touch(mode=0o600)` before the key is written, which gives mode `0600` on POSIX (less the umask) and sets no ACL on Windows, where the file inherits the directory's protected DACL as *Permissions, read once* above states. The store file and its `-wal` / `-shm` get the engine's own SQLite `_secure_file`. No store key is supplied, and `MEFOR_SECURITY_ALLOW_UNENCRYPTED_PHI` is set to `true`, so the bodies are plaintext | **Removed by the run's teardown, which can be skipped**: `run`'s `finally` stops the engine and removes the directory whether the run passed or failed, retrying `rmtree` for about 2 seconds in case Windows still holds the store file. If the removal still fails it prints a WARNING naming the path and fails the run as `teardown` when no step failed first. At least these skip the teardown and leave the directory: a SIGKILL of the smoke, or a caller timeout that sends one; on Windows a `TerminateProcess`, such as `Popen.terminate()`, or a CI cancel when it ends the process that way; a signal that kills the process with no handler turning it into an exception, such as SIGQUIT, or SIGTERM and SIGHUP when `run` is called without `main` or `main` runs off the main thread; a handled signal in the instant before the `finally` holds signals; and a crash or power loss. On POSIX the engine then outlives the smoke and keeps serving the store | **PL-1** (the store), **PL-3** (the key) | **Partly.** Restricted by its directory and removed at the end of a run that reaches its teardown; the residual the Retention column names is unbounded. The key is not created through `restricted_file`, and it is a throwaway anchor for one loopback engine |
| `harness-sftp-*` SFTP share root (`harness/sinks/_sftp_server.py`, `SftpShare`) | the remotefile scenarios | The bodies the engine's REMOTEFILE outbound delivers and the remotefile driver uploads, which are generated | `mkdtemp` root. Its two served directories are created at default mode inside it; a file a client creates is opened `0o600`, and a directory a client creates `0o700` | Removed by `SftpShare.stop()`, retried, then a WARNING naming the dir if it cannot be; a crash or `SIGKILL` leaves it | **PL-1** | **Partly.** Restricted by its root and removed on a clean stop; the crash residual is unbounded |
| `remotefile_known_hosts` file (default `./harness_io/remotefile/known_hosts`) | the SFTP share, on start | Public host keys pinned for the share's loopback address | Rewritten through `mkstemp`, keeping the previous file's mode; the first write gets `0600` on POSIX | **None** | **PL-4** | **Yes** — public keys, not secrets |
| Fuzz failing cases, `messagefoundry-harness-fuzz-*` or `--fuzz-out` (`harness/fuzz/campaign.py`) | the fuzz campaign | **Whole mutated message bodies**, one `.bin` per failing case, generated from the seed and iteration | The default dir is made by `mkdtemp`; each case file is written at **default mode**. A `--fuzz-out` dir is wherever the operator names | **None** | **PL-1** | **Partly** in the default dir, which restricts it; **No** under a `--fuzz-out` that does not |
| `drop_atomic` file drop dirs (`harness/drivers/file.py`, used by the scenario file driver and the GUI File tab) | the scenario file driver and the GUI | A whole message per file: a generated one, or the Compose tab's pasted text | Each file is created by `mkstemp` and hard-linked to its final name, so it keeps mode `0600` on POSIX; the dir is created at default mode | Consumed by the engine's File inbound, after which the engine's File-connector row above governs. A file no inbound polls stays indefinitely | **PL-1** | **Partly.** Restricted per file on POSIX, with no bound of its own |
| `pytest-of-<user>` basetemp dirs left by the acceptance runner's pytest child (`harness/acceptance/runner.py`) | the acceptance matrix | The backing test suites' temporary stores and synthetic messages | pytest's own: the parent dir is created mode `0700` | pytest keeps its most recent three runs by default | **PL-1** | **Yes** |
| `MEFOR_COORD_DIR` coord files (default `C:\mefor_coord`, `harness/load/coord.py`) | the two-box load rigs | `<run_id>.<name>.json` handshake messages: ports, shard ids, timestamps, counts and synthetic topology labels. The module's own rule is never a control id or a body | **Default mode**, file and directory; often a shared mount between two boxes | Cleared per message name when the next run with the same `run_id` starts; otherwise **none** | **PL-4** | **Yes** |
| `--report-json` / `--report-csv` / `--report-md` / `--report-compare` run reports, the acceptance `--xlsx` write-back and the `mefor-batch2box-*` per-process report dirs | the load, scenario, acceptance and batch commands | Counts, latencies, verdicts, ids and probe detail text; their writers state metadata only. **Except** the reconcile compare `--report-json`, which is PL-1 in its own row | **Default mode** (a batch report dir by `mkdtemp`) | **None** | **PL-4** | **Yes** |
| Qt `QSettings` (`harness/_console_widgets.py`) | the GUI | Table column layout | The platform's own settings store (the registry on Windows) | Kept until removed | **PL-4** | **Yes** — no message data |

Files the harness deletes in the same call are not listed: at least the acceptance runner's own
`TemporaryDirectory` and its `NamedTemporaryFile` write probe. The `mefor-e2e-smoke-*` dir is
listed although its teardown deletes it, because at least the cases its Retention column names
skip that teardown and leave it behind. The scenario sinks for the network
transports (MLLP, TCP, HTTP and the like under `harness/sinks/`) hold what they receive in memory;
the file sink reads a directory the engine writes, which is the engine's File-connector row, and
the database sink reads the scenario tables above.

### At-rest threat-coverage matrix

**`[MIXED]`** — which encryption layer covers which at-rest threat, per backend. The layers are
**distinct and complementary**: application-level **AEAD** (the `mfenc` column cipher, §3) protects
specific PHI columns *inside* the database engine; **whole-database / native encryption** — SQLCipher
for SQLite, **TDE** for SQL Server — protects the entire file/database including indexes and journals;
**FDE** (full-disk: BitLocker / LUKS) protects everything on the powered-off volume. They cover
different attackers, so the column below is "which threat does each layer answer," not a ranking.

| At-rest threat | App-level AEAD (`mfenc`, §3) | Whole-DB layer | FDE (BitLocker / LUKS) |
|---|---|---|---|
| Stolen powered-off disk / backup volume | Covers ciphered columns | Covers whole DB (incl. indexes, WAL) | **Covers everything** |
| Live file/backup copy from a running host | **Covers ciphered columns** (key not in the file) | Covers whole DB if its key isn't on the host | Does **not** help (volume is mounted/unlocked) |
| `summary`/`metadata` (MRN, patient name) | **Covered** (EF-3 — ciphered like `raw`) | Covered | Powered-off only |
| Plaintext residual columns (`control_id`, `message_type` — low-sensitivity routing/dedup keys) | **Not** covered (by design — these stay plaintext for indexing) | **Covered** | Powered-off only |
| Journals + version stores — SQLite `-wal`/`-shm`/temp; **SQL Server `.ldf` + tempdb version store**; Postgres `pg_wal` (**PL-5**) | Not covered (app cipher can't reach them) | **Covered** | Powered-off only |
| Test-harness stores ([harness table above](#the-test-harnesss-own-at-rest-data-harness)), at least the reconcile capture and its compare report | **Not covered. Known gap:** no harness file has a cipher, and the rig stores run with no store key | **Not covered** for the harness files, which are not a database, or for a rig's SQLite store, where no rig turns SQLCipher on. For a rig's server-DB store and the scenario tables it is the DBA's TDE, as for the engine's own server store | Powered-off only; a live copy reads them in the clear |

**Per-backend whole-DB layer.** SQLite = **SQLCipher** (the documented whole-DB alternative, §3) —
a native dependency that replaces the connect path. SQL Server = **TDE** (Transparent Data
Encryption), configured **at the database by a DBA**, *not* by MessageFoundry — it is the SQL Server
native whole-DB layer and is what covers the low-sensitivity plaintext columns (`control_id`/
`message_type`), indexes, the `.ldf` transaction log and the tempdb version store. Postgres = cluster
or filesystem-level encryption on the database host, likewise DBA-owned. (Do not conflate them:
SQLCipher is the SQLite layer; TDE is the SQL Server layer — there is no SQLCipher on SQL Server.)
**And note where the FDE has to live:** on a server backend the PL-5 surface is on the *database
host's* volumes, so BitLocker/LUKS on the **engine** host does not cover it. MessageFoundry's own
at-rest control is the app-level AEAD; the whole-DB and FDE layers are **deployment prerequisites**
(§3, §10) — and they are **unenforced prose**: there is no `[security].volume_encryption_declared`
setting at HEAD (only `memory_encryption_operator_declared` /
`require_memory_encryption_declaration`), so nothing in the engine checks that they are on.

---

## 3. Encryption at rest

**`[BUILT]` for message bodies; volume encryption for the remainder.**

**Layered: application-level AEAD through the store cipher, plus required volume encryption** — chosen
for defense-in-depth without swapping the `aiosqlite` connector.

1. **Application-level AES-256-GCM `[BUILT]`.** The store's `_cipher`
   ([store/crypto.py](../messagefoundry/store/crypto.py)) encrypts the cipher-covered columns.
   **[§2](#2-where-phi-lives--data-at-rest-inventory) is the normative list** — 18 `(table, column)`
   pairs on SQLite, 17 on SQL Server, 17 on Postgres, plus the two `uploaded_file` sidecar cells and the
   `secret_rotation_meta.fingerprint` cell on every backend. The
   per-level blocks below group that same set; they do not redefine it, and CI pins the counts **and**
   the membership of both sections to the store's cipher registry, so they cannot diverge. Stored format
   `mfenc:v1 ‖ key_id ‖ base64(nonce ‖ ciphertext ‖ GCM tag)` — the GCM tag
   also satisfies the HIPAA *integrity* safeguard (tamper-evidence), and the prefix lets reads tell
   ciphertext from legacy plaintext (and from a retention-purged blank `''`, which is never ciphered).
   A one-time migration encrypts existing rows in place on first start with a key.
   **Crypto-agility (M9, additive — CRYPTO-1).** The cipher is **version/alg-dispatching**: it decodes
   `mfenc:v1:<key_id>:<b64>`, `mfenc:v2:<alg>:<key_id>:<b64>` and the current writer's
   `mfenc:v4:<alg>:<key_id>:<salt>:<b64>` (`alg` names the AEAD), and **fails closed** (`CipherError`)
   on an unknown marker version or an unknown/unsupported `alg` — never a silent pass-through or mis-decrypt. **AES-256-GCM is the only
   algorithm registered in the in-process cipher** and the **v1 writer is frozen byte-identical** (a
   frozen-fixture test pins it). The store's find-all/migration scans anchor on the
   version-agnostic `mfenc:` prefix (so every version is recognised as already-encrypted), and the
   rotation scan anchors on the cipher's active-format prefix through the key fingerprint and, for v4,
   the store salt (so a v4-active rotation matches its own rows and terminates).
   **Cell binding — `[store].aad_bind`, default ON (ASVS 11.3.3, ADR 0019 as amended by ADR 0148
   GIVEN 1).** Every store write site passes `cell_aad(table, column, *pk)` (the tuples are documented
   per row in §2), and on the shipped default new writes are **`mfenc:v4` with the cell AAD bound**
   (`mfenc:v2` before ADR 0196; the AAD is the same, and v2 values still read): a
   ciphertext cut-and-pasted from one cell into another fails the GCM tag (dead-lettered, never silently
   accepted). Setting `aad_bind = false` selects the **frozen `mfenc:v1` writer, which passes no
   associated data — the AAD is then computed and ignored, and at-rest values are NOT cell-bound**; that
   is a declared loosening, named by `security_loosenings()`. Legacy `v1` rows stay readable (dual-read)
   and **`messagefoundry rotate-key` upgrades them v1 to v4**, so the default is safe on an existing store
   and reversible. `aad_bind` has no effect without an encryption key (the identity cipher has nothing
   to bind).
   **Each store seals under its own data key (ASVS 11.3.4, [ADR 0196](adr/0196-a-fresh-or-rewound-store-must-not-restart-a-store-key-s-aes-gcm-invocation-count.md),
   BACKLOG #2070).** The cell-bound writer does not seal under the DEK itself. It seals under
   `HKDF-SHA256(DEK, info = "mefor/store-data-key/v1" || salt)`, where `salt` is 16 random bytes the store
   mints on its first keyed open (the one-row `store_salt` table) and `messagefoundry restore` replaces.
   The AES-GCM invocation bound (`cipher_meta`) counts that sub-key. So a store that is deleted and
   recreated, wiped, pointed at an empty server database, or restored from an archive is a new key, and
   its count starting at zero is true rather than a reset of a used key. Every `mfenc:v4` value names its
   salt, so an upload, a moved-aside store or a restored one opens with the DEK alone, and losing the
   salt row strands nothing. `.mfbak` archives (format version 2) are sealed under the same sub-key and
   record its salt in their header. **At least these limits remain.** A store copied or rolled back
   outside the engine (a file copy, a VM snapshot, a DBA restore of a server database, a staging copy
   given the production key) keeps its salt and its row, so its count can still read low; ADR 0196
   accepts that. And `aad_bind = false` keeps the frozen v1 writer, which has no salt field and seals
   under the DEK, so the old reset stays open on that setting.
   **An unmarked value is refused — `[store].allow_unmarked_ciphertext`, default OFF (ASVS 11.3.3,
   BACKLOG #1169).** A keyed store reads a cipher column only as `mfenc:` ciphertext. A non-blank value
   with no marker is refused with a `CipherError` and raises an `integrity_drift` alert under the
   `store-cipher` subject, which names the table and column and never the row or the value. It is a
   stripped marker or a planted row: cell binding catches a moved ciphertext because it has a tag to
   fail, and a downgrade to plaintext has no tag, so only this refusal protects it. A purged `''` is
   never refused. The keyed open still seals legacy plaintext, one `(table, column)` surface at a time,
   but only while that surface is unsealed. **A surface is sealed once the store has recorded it as
   keyed, or once it holds ciphertext** (BACKLOG #3383, owner ruling 2026-10-10). The record is a row
   in the `keyed_surface` table on all three backends. A writable keyed open that finishes its sweep
   records every surface, empty ones included. A read-only open records nothing. A surface the open
   seals gets its record inside that seal's one transaction. So a crash leaves a surface all sealed
   or all unsealed, record included, and the next open finishes the job. Setting the switch `true`
   restores the old behaviour and is a declared loosening. Unmarked values then read back as
   plaintext, and the open seals every one, recorded surface or not. A blank value is not sealed,
   with one exception: an open that finds `queue.payload` unsealed also seals a `pending` or
   `inflight` inline row whose payload is `''`, other than a `response` re-ingress token, because a
   keyless store writes an empty body that way and a keyed claim refuses a blank (vault BACKLOG
   #3495). That row stays owed work and is delivered as an empty body. On a surface that is already
   sealed, a blank live row stays refused at the claim, and the switch does not change that.
   **At least these limits remain.** The DIRECT S/MIME enveloped body is not covered. A row planted
   before the open that first records its surface, on a surface with no ciphertext, looks exactly
   like legacy plaintext. So that open seals it. A surface that already holds ciphertext refuses it
   instead. After that open, a plant is refused even on a surface that holds no ciphertext. That
   covers a table that has emptied out (`queue.payload`, `state`, `alert_instance`). It also covers a
   column every purge has blanked, and one never written (`users.totp_secret` before the first MFA
   enrolment). The earlier design read "sealed" from the surface's own ciphertext alone. It sealed a
   plant on such a surface as legacy data. Values a later keyless run of the same store writes are
   refused the same way; the switch above seals them for one open. Also note that a planted `state` or `reference` value
   on a sealed surface stops the store from opening, since the open reads those tables eagerly. `serve`
   arms the alert before the open, so that refusal alerts too, and so does a planted row the open
   finds and leaves in place. The retention document-strip pass skips a refused row and carries on.
   **A plaintext upload is refused until `rotate-key` seals it (owner ruling 2026-09-23, BACKLOG
   #1169).** The uploaded-file store under `[store].uploads_dir` shares the store's cipher. When a site
   first enables a key, the uploads it already holds are plaintext files. On a keyed AES-GCM store each
   one is refused on every read, and raises an `integrity_drift` alert
   under its own `upload-cipher` subject, naming only the `uploaded_file` surface and never a file. The
   subject is separate from `store-cipher` so that expected upload refusals cannot throttle or mute a
   planted store row. A refused upload drops out of the listing. A by-id route answers **HTTP 423**
   with the fix to a holder of `files:access_any`, and the same 404 as an absent id to everyone else,
   because the owner cannot be read to check ownership. To bring it back, stop the engine and run `messagefoundry rotate-key`, which seals it under the active key and
   prints how many plaintext uploads it sealed. The engine never seals them at startup, because a
   whole-directory crypto pass is unbounded boot-time work. Instead `serve` logs one WARNING at
   startup with the **count** of plaintext uploads and that instruction, and never a filename. This is
   fail-closed, like `[backup].allow_unencrypted`, which ships `false`.
   `[store].allow_unmarked_ciphertext = true` restores the upload passthrough too.
   **A key-service outage is not a refusal (BACKLOG #3734).** Under `vault_transit`, where a by-id
   route would answer 423, a Transit outage answers **HTTP 503** with `Retry-After` instead, to the
   same callers; everyone else keeps the 404. An upload during an outage answers 503 too. Nothing is
   stored or removed. A value Transit refuses, a failed tag among them, still answers 423.
   **At least these upload limits remain.** `rotate-key` seals every plaintext upload it can, a planted one included,
   because new sealed uploads sit beside legacy ones and this surface has no "already sealed" evidence
   to tell them apart. The refusal before it, its alert, and the startup count the operator checks
   against the sealed count are the controls. **Until it is sealed, a refused upload is also outside
   the retention prune and the per-uploader quota, and cannot be deleted through the API**, because
   each of those must read its metadata first. They refuse it on purpose: a plaintext sidecar is not
   bound to its path, so trusting it would let a planted one name another upload for the prune to
   delete, lift a quota with a negative size, or fail every save. One kind `rotate-key` never
   seals is pruned, billed to the quota, and can be deleted through the API all the same, as the
   paragraph on that kind below says. `rotate-key` stamps the key's rotation date only when the key
   actually changed, so running it with the same key to seal uploads does not reset the key-age
   clock. It also writes no stamp, and exits non-zero, when it skipped an upload or its audit-chain
   step did not complete (BACKLOG #3181). **It refuses a configured `uploads_dir` it cannot list
   before it writes anything (BACKLOG #4940),** with exit 2, because a volume that is not mounted
   reads the same as one with no uploads, and its uploads may still be under the prior key. One that
   its uploads pass cannot list, after that check passed, aborts the run with exit 1 before the
   audit chain step: that is not a skip, so the chain does not roll and nothing is stamped. The
   directory is created on the first upload, so a site that has never stored one creates it,
   empty, and re-runs. **Create it readable only by the account the
   engine runs as:** the engine creates the directory with mode 0700 where the OS honours that, and
   never tightens one that is already there. **It refuses only a path it cannot list: it cannot
   tell a directory it can list from the one that holds the uploads.** When `uploads_dir` names a listable directory other than that
   one, it re-seals only what that directory holds, then prints OK, stamps the key and closes the
   rotation record while the real uploads may still be under the prior key. At least these reach
   that: a volume that is not mounted over an empty mount point, which reads as no uploads; a
   directory an upload created at that path while the volume was not mounted, where it re-seals
   that upload alone; and a relative `uploads_dir` read from a directory other than the one `serve`
   uses, where the run prints a note naming the path it read. Before retiring the prior key, confirm
   the volume is mounted and the path is the one `serve` uses. **A `serve` start does not stamp a
   changed key while the rotation record names it or cannot be read (BACKLOG
   #3737).** `rotate-key` opens a rotation record in `secret_rotation_meta` inside the store open,
   before the open's first write under the key (BACKLOG #4936; steps that write nothing under the
   key can run before it, at least the schema step and, on SQL Server, the database option switch),
   and closes it only when a run completes,
   so a run killed or failed after that point leaves it open. **A sealed record under a key the run
   was not given stops it (vault BACKLOG #5635).** When a user, role, open approval or directory-map
   seal names a key the run does not hold, a pre-flight read finds it before any re-seal or cell
   pass writes, and the store pass aborts having written nothing, naming the tables and the seal
   key ids; the command exits 1 with nothing rolled or stamped. Neither that read nor the check
   after the re-seal passes, which reads the tables it checks once, is atomic against a writer
   running alongside. A seal such a writer commits during the run may be missed, or counted with
   the refused records, rather than stopping the run, or it may stop the run after the re-seal
   passes have committed under the active key, which you must then keep. Those tables are read
   again after the cell passes and right before the audit roll: more seals under another key there
   than the re-seal passes refused stops the run before the roll, exit 1, with nothing stamped.
   That compares counts and covers those four tables only, never a message cell or an uploaded
   file, so it is no check that nothing else wrote. So stop the engine
   before rotating, and before dropping the prior key.
   Supply that key and re-run, or remove a record no key you hold opens. When a start finds that the key in
   use differs from its stamp, or has none, and the record names that key or cannot be read, `serve`
   logs a WARNING and reads the key's age from the prior date, or from the date the record opened
   where there is none. On a key that matches its stamp it says nothing about the record. Under
   `[security].enforcement = enforce` that date can refuse the start
   ([`[secret_rotation]`](CONFIGURATION.md)). **A changed key the audit chain has not rolled to is
   held too (BACKLOG #4942, #4936).** `rotate-key` rolls a keyed audit chain only after both data
   passes, so on a store with a keyed chain a start that finds a changed key and a chain not yet
   rolled to it opens the rotation record for that key itself, writes no stamp, and logs a WARNING.
   A record already open for another key is kept rather than replaced, and still holds that key
   when it comes back, since a run may have rolled the chain to it with an upload still under the
   prior key. A `rotate-key` run on a third key replaces it, and a start on a keyed chain then still
   holds the rolled key, because it holds a changed key whenever a record stands open for another
   key. That covers at least a start between setting the new key and
   the first run, a run killed inside the store open before it opened the record, and a key changed
   by hand; each is held until a run completes. A key changed with no record still stamps on a
   store with no keyed chain to ask, such as one whose audit rows open with no genesis row naming
   its key, so there a stamp proves only a changed key. On such a store, do not start `serve`
   between setting a new key and running `rotate-key`: that stamp stands however the run ends. On a
   store with a keyed chain, do not start `serve`, or run any other command that writes an audit
   row, on the new key alone before a run's roll succeeds: the chain's current range is then under
   a key it does not hold, so it keys new audit rows under the new key, those rows never verify
   inside that range, and no later `rotate-key` can roll the chain. **A roll that refuses for good holds the key for good (BACKLOG #4934, #4935).** The roll
   verifies the whole chain first, so a chain whose rows do not verify, or whose rows open with no
   genesis row, refuses under every key, a new one included, and the record stays open. A newest
   range under a key that is not configured is not one of these, though `audit-verify` reports it
   too: put that key back in `MEFOR_STORE_ENCRYPTION_KEYS_RETIRED` and re-run. Where a run that
   opened the record meets a refusal for good, it names at least two ways out:
   `[secret_rotation].store_key_last_rotated`, set to the date of a run that re-sealed the data with
   no skip, and `[secret_rotation].enforce_store_key_expiry = false`, which lifts only the start
   refusal and is a named security loosening.
   **After a run whose roll succeeded on a keyed audit chain, moving it to a new key, you cannot go
   back to the prior key (owner ruling 2026-10-30, BACKLOG #3737).** A skip does not stop the roll,
   so an engine started on the new key alone keeps a chain that verifies. A key opens one audit
   range, so the prior key can never open another. `rotate-key` under it re-seals the data and then
   refuses at the audit step, and leaves you worse off. A skip clears when you fix its cause, or
   remove that upload's two files, and re-run: the roll is then a verified no-op and the stamp
   follows. For a skip whose sidecar every reader refuses, as below, remove that upload's files
   only deliberately: the sidecar may hold a value under the prior key, so keep that key until the
   sidecar is fixed or so removed. `rotate-key` gives its advice to remove an upload's two files
   only for its other skips. A new key is only for leaving this key, and clears no skip. Keep the prior key in
   `MEFOR_STORE_ENCRYPTION_KEYS_RETIRED` until a run completes, because a skipped upload may still be
   under it. **To read the chain,** run `messagefoundry audit-verify` with the new key active and the
   prior key retired. If it warns that the audit chain's current range is keyed under a retired
   store key, the chain has not rolled, so you may put the prior key back, with the new key in
   `MEFOR_STORE_ENCRYPTION_KEYS_RETIRED` because values may already be under it, and re-run. If it
   gives no such warning, or you cannot tell, do not put the prior key back: go forward. **Some skips need a person (BACKLOG #3737).** A sealed value the
   key it names does not open is skipped on every run, because no key will ever open it. Restore
   that upload, or remove its two files from the uploads directory. A sidecar every reader refuses
   before decrypting, as below, is skipped on every run too, but it is neither decrypted nor
   looked inside, so it may hold a value under the prior key: do not retire that key until the sidecar is fixed, as by restoring
   it, or deliberately removed. The log names each skipped file. For a sealed value no key opens,
   it also says whether the key its marker names is configured, where the marker names one; for a
   refused sidecar it names the refusal instead, not whether any key is configured. A file
   larger than an upload can be is skipped too, and only its first bytes are read. A body that
   starts with the active key's marker reads as already current instead, and is not reported; a
   sidecar does not, since it is decoded whole first. If a skipped
   one is a real upload from before `[store].max_upload_bytes` came down, raise that setting for the
   run. **A symlink at an upload's
   path is not followed, and it is a skip**, because its target may be a real upload under the
   prior key. Put the file back, or remove the link. **Anything else there that is not a regular
   file, such as a FIFO or a directory, is not opened and is not a skip**, because it holds no value.
   The command counts them in a note, and you remove them by hand. **A body that is missing is treated as lost, not as
   waiting.** The run completes, and if that body later returns under a key you have since retired,
   no key reads it. So keep the prior key for as long as a missing body may come back.
   **An upload that a running engine deletes or prunes while `rotate-key` runs is not brought back
   (BACKLOG #3181), as long as both can take the lock below.** `rotate-key` refuses a running
   engine only on SQLite. So the engine's removals of an upload (delete, the retention prune and the
   cleanup of a failed upload) and each re-seal write hold one lock file in the uploads directory,
   `.mefor-edit.lock`, and the re-seal replaces a file only while it is still the one it read. Such
   an upload counts as a skip, so the run exits non-zero; re-run it. The lock file holds no data.
   Leave it in place. At least two cases are not covered: a file system that cannot lock, where both
   sides log a warning and go on without it, and an engine that cannot take the lock.
   **Run `rotate-key` as the account the engine runs as.** A lock file that another account created,
   such as root or an administrator, cannot be taken by the engine. The engine still removes uploads
   without it, so retention and delete keep working, and it logs an ERROR naming the
   lock file and that likely cause. A `rotate-key` that cannot take the lock at its first check,
   such as a held, refused or timed-out lock, writes nothing, and fails if any
   upload still needs a write. One that cannot take it at a later write skips that file. To fix a lock file another
   account owns, give it to the engine's service account, or delete it while neither the engine nor
   `rotate-key` runs.
   **At least one kind of refused upload is never sealed, so it is kept inside retention another way
   (BACKLOG #2322).** It is a plaintext sidecar over a body that is missing or is not text. Sealing it would list an
   upload with no usable body, and would seal a planted lone sidecar too, so `rotate-key` leaves it
   and reports it apart from `skipped`. It is still refused on every read and never listed. The prune
   removes both files once the sidecar's **mtime** passes the retention window, or is more than a day
   in the future. The quota bills it to the uploader its sidecar names, at the body's size on disk.
   When the prune removes its body, the audit row, like the store's `delete()`, carries its path id
   with blank owner fields, since its owner cannot be verified. A missing body leaves no row, as for
   any body-less pair. An operator holding both `files:access_any` and `files:delete` can also
   delete it through `DELETE /uploads/{id}`, after step-up, which writes the same blank-owner
   `upload.delete` row. Its owner cannot,
   and gets 404. At least these are still outside retention, and the API cannot delete them: a
   plaintext sidecar over a body that is oversized and not text, or is not a regular file. A
   blank sidecar, or one that is not UTF-8, is the damaged kind below. A plaintext
   sidecar that is not UTF-8 only past that part is removed by the prune at expiry, and since
   BACKLOG #5388 the same override holder can delete it through the API too: the read's decode
   error is refused as damaged, and the delete then classes it. A plaintext sidecar refused as
   oversized (below) over such a body is classed the same way.
   **On every cipher, a sidecar that is damaged or out of shape is not trusted (BACKLOG #5387,
   #5388).** At least these are refused: one that is blank, not UTF-8 or not a JSON object, one
   whose `file_id` is not its own path id, a count that is negative or above 2^53, an
   `uploaded_at` that is missing, not a number, earlier than 2026-01-01T00:00:00Z, or above 2^53,
   a text field that is not a string, is longer than the store allows, or holds a lone surrogate,
   and a sidecar larger than 128 KiB on disk. A plaintext sidecar longer than the longest whose
   seal still fits 128 KiB, about 96 KiB once its padding is skipped, is refused the same way, on
   every cipher. Each reader bounds what it reads of a sidecar, so a planted large one cannot
   exhaust memory under the quota lock. The listing scan, the by-id reads, the startup count and
   `rotate-key` read no more than about 128 KiB. The check that classes an upload `rotate-key`
   cannot seal reads up to 64 Ki characters, at most about 256 KiB. The floor is before this engine's first release, so no
   sidecar the store wrote is older. The check reads no clock: an `uploaded_at` far ahead is not a defect, since after a
   host clock is stepped back every genuine upload is dated ahead, so such an upload is still
   listed, billed by the quota and readable by its owner. A missing `uploaded_at`, or one before
   the floor, such as 0, a negative one or a small positive one, is refused rather than read as
   decades old, which the prune would take as past every window and delete on its first pass;
   refused, the pair is aged by its mtimes as below. A planted `uploaded_at` after the floor but
   older than the retention window is not refused, since no rule that reads no clock can tell it
   from a genuine old upload; planting it needs write access to the store, which can delete the
   body anyway. An upload never writes an over-long or surrogate field, an `uploaded_at` the
   reader refuses, such as one from a clock set before the floor, or sealed metadata larger than
   128 KiB: the save refuses it up front, and the API answers 400 with nothing stored.
   **A UTF-8 byte-order mark and JSON whitespace around a sidecar's value are skipped (BACKLOG
   #5387).** Every reader skips them, `rotate-key` and the startup count included, so a sealed
   sidecar that gained them still reads as sealed under its key and is never taken for a damaged
   one. A sidecar that holds nothing else is blank, the damaged kind. **`rotate-key` skips a
   sidecar every reader refuses before decrypting, whatever it holds (BACKLOG #5387).** At least
   one over 128 KiB, one that is not UTF-8, such as a UTF-16 re-save with its byte-order mark,
   and a plaintext one past that seal bound are such. `rotate-key` does not decrypt it or look
   inside it for a key's marker, so padding, a stray byte, a re-encoding or text around a value
   sealed under a prior key cannot make such a sidecar read as holding nothing. That covers only a
   sidecar the readers refuse: a prior-key value behind a stray prefix that still decodes as UTF-8,
   such as a BOM-less UTF-16 re-save or a leading `x`, reads as plaintext, and `rotate-key` seals it
   within the plaintext bound and completes, so the prior key would then not open it. A sidecar that
   starts with the active key's marker is decoded before it is taken as current, so one that is not
   UTF-8 past the marker is such a skip too. Each is counted in `skipped`, so the run exits non-zero, writes no
   rotation stamp, and the rotation stays open until the sidecar is fixed or deliberately
   removed. That holds over any body, one that is missing or is not text included, so such a
   plaintext sidecar is not the never-sealable kind `rotate-key` reports apart, though the prune
   and the delete class it as that kind. The command's error names how many of its skips are
   such a sidecar, says it may hold a value under the prior key, and says not to retire that key
   until each is fixed or deliberately removed. Its advice to remove an upload's two files, in
   that error and in its closing note after the audit roll, is given only when some skip is not
   such a sidecar, and says it covers only those other skips. The retention prune and the API
   delete still class such a plaintext sidecar over a lost body as the never-sealable kind and
   remove it; that is an open finding. Among the sidecars `rotate-key` leaves as they are without
   a skip is at least one that provably holds nothing: read in full within 128 KiB, it is empty,
   or only a byte-order mark and whitespace. One that is not a regular file is another, counted in
   the note on such files above. Over a body the run does not skip, `rotate-key` counts a sidecar
   that holds nothing apart from `skipped`, as `damaged`, so it does not hold the rotation open.
   The command's output does not report that count, and the log names each such upload. The
   startup count counts none of these kinds' sidecars, as `rotate-key` seals none of them, and
   counts the plaintext body under one where `rotate-key` would seal it. It also counts at least a
   body whose first bytes it reads but whose whole read then fails for a cause other than
   decoding, which `rotate-key` skips, so the startup count can exceed what that run seals.
   **A part the filesystem refuses the engine is not damaged (BACKLOG #5388).** At least a
   permission or an ACL the engine lacks, and on Windows a file another program holds open, are
   answered on a by-id read where a damaged file's 423 would be, with a 423 whose own text says
   the file is not known to be damaged and does not invite a delete. The listing scan skips such a sidecar and logs it, and the prune never
   ages it, so it stays until the cause is fixed. Any other I/O error on that read, such as too many
   open files, is answered as a server error, since a retry may pass.
   Apart from the never-sealable kind above, which the quota still bills, a refused sidecar is
   left out of the listing and the quota, and the API answers 404 to its owner and 423 to an
   override holder, with text naming the file as damaged and saying it is not served. That text
   promises no removal, because at least the cases kept out of retention below are not removed,
   and the delete it says may be refused does succeed for the non-UTF-8 never-sealable kind above.
   The web console's `/ui` page shows its own notices for a damaged file, which name no
   `rotate-key` and offer no key as a fix, and for a file the filesystem refused the engine. Each
   damaged notice says that, where the store has had an encryption key, at least a damaged file
   whose sidecar is oversized, not UTF-8 or plaintext too long to seal may still hold a value
   under a prior key, which should not be retired until each such file is fixed or deliberately
   removed. It picks them by the kind of
   refusal the engine's 423 carries on the exception, not by the 423's text. Its notice for a
   refused delete promises no removal: it says the prune removes some damaged files, and names at
   least the kinds kept out of retention below. A damaged sidecar is not otherwise left out of
   retention: the prune removes the pair once the later of its
   sidecar's and its body's **mtimes** passes the retention window, never by the time the sidecar
   claims. Unlike the never-sealable kind, a pair dated ahead is not pruned early, so a damaged
   pair whose mtimes are set ahead stays on disk until they pass.
   The prune logs each such removal as one of a refused sidecar, and its audit row carries blank
   owner fields. A sound sidecar whose `uploaded_at` is more than a day ahead of the prune's clock
   is aged the same way, by its pair's mtimes and never by an mtime ahead of the clock, since that
   stamp alone would never pass the window; its audit row carries the sidecar's own owner fields,
   and the prune logs it as one whose `uploaded_at` is ahead of the clock. Neither kind is
   always removed once its mtimes pass the window: a `rotate-key` run that re-seals either half
   writes it through an atomic replace, which resets that half's mtime, so a pair re-sealed at
   least as often as the retention window is kept. A damaged sidecar with no body leaves no audit row, as for any body-less pair, so
   that log line is its only record. A sidecar the cipher declines is not
   this kind: a key rotated away must not destroy data, so it waits for `rotate-key` as above. At
   least a sidecar that is a link or is not a regular file, such as a directory or a FIFO, and a
   body that is a directory, are still outside retention, and the API cannot delete them either,
   so an operator removes them by hand, which leaves no audit row.
   **Under `cipher_provider = "vault_transit"` a plaintext upload still reads back as plaintext.**
   `rotate-key` refuses to run in that mode (BACKLOG #1165, #2109). So no command could ever seal the upload, and refusing it
   would strand the file for good. The transit cipher still refuses unmarked values in the store's own
   columns.
   **A third at-rest tier ships — `[store].cipher_provider = "vault_transit"` (`mfenc:v3`, ADR 0138).**
   This does not merely source the key: it **replaces the cipher object**
   ([store/crypto_transit.py](../messagefoundry/store/crypto_transit.py)), so every encrypt/decrypt runs
   **inside Vault/OpenBao Transit** and the data key never enters engine heap. Values carry a third
   marker, `mfenc:v3:` + Transit's own `vault:v1:` ciphertext; the cell AAD is forwarded as Transit's
   `associated_data`, so **`v3` is cell-bound regardless of `aad_bind`**; and the audit-chain MAC is
   computed inside Transit. Missing config or an unreachable/unknown Transit key **fails closed** at
   `open_store` (`serve` refuses to start) — never an in-process fallback. Caveat worth knowing: the
   Transit-backed audit MAC reaches **all three** backends (`audit_mac_fn`). This bullet previously said SQLite-only — that
   was the PRE-#301 state stated as current, and it was wrong in the direction that flatters nothing:
   `TransitCipher.audit_mac_key()` returns `None` **by design**, so a server backend given only
   `audit_mac_key` had no keying secret at all. #301 threads `audit_mac_fn` alongside it, which is
   what closed it: `open_store` in `store/base.py` hands both to `_open_backend`, and that function
   forwards both to each backend's `open`. This claim is a row in the backend-reach registry in
   `tests/test_phi_at_rest_inventory.py`. The test reads the path from the code: `_open_backend` must
   pass `audit_mac_fn` to each backend's `open`, that `open` must pass it to the constructor, and the
   constructor must store it as `self._audit_mac_fn`. It does not check that `open_store` passes a real
   function rather than `None`, nor that the audit append path reads the attribute. **So it binds only
   that the MAC is delivered to every backend.** What the GCM tag and the cell AAD protect, and what the
   audit MAC detects, are per-column and audit-chain integrity claims. The registry cannot express them,
   so it leaves them unbound. `docs/ASVS-L2-PHASE0-CHANGES.md`
   §"Audit chain" carries the accurate wording — the digest primitive is *"shared verbatim by all three
   backends"*. **What IS unkeyed is the KEYLESS posture, not a backend:** with no store key,
   `IdentityCipher.audit_mac_key()` in `store/crypto.py` returns `None` and the chain stays keyless
   SHA-256 — tamper-evident against a careless edit, not forgery-resistant against anyone who can write
   the table. That is not the shipped default, which refuses to `serve` without a store key (item 2
   below). A key alone still does not key a chain whose first row was written keyless; the
   `docs/ASVS-L2-PHASE0-CHANGES.md` §"Audit chain" row says when the chain is keyed.
2. **Key management + rotation `[BUILT]`.** The key is a base64 32-byte secret from the **environment**
   (`MEFOR_STORE_ENCRYPTION_KEY`), never the TOML file — reusing the existing secrets convention
   (cf. `MEFOR_STORE_PASSWORD`). Mint one with `messagefoundry gen-key`. On Windows it may instead live
   in a **DPAPI-protected key file** (WP-11d, ASVS 13.3.1) — `messagefoundry protect-key` writes a
   machine-bound ciphertext that `[store].encryption_key_file` is `CryptUnprotectData`'d from at
   startup, so no plaintext key sits in the service environment (see [SERVICE.md](SERVICE.md)
   §"Protect the store encryption key at rest"). With no key set, values are
   stored as-is (backward compatible). The cipher is a **keyring** (WP-5, ASVS 11.2.2): the embedded
   `key_id` is a SHA-256 fingerprint of the key, so it self-identifies; it encrypts with the **active**
   key and decrypts with whichever configured key matches (active + any decrypt-only keys in
   `MEFOR_STORE_ENCRYPTION_KEYS_RETIRED`). **Rotation** = set the new active key, keep the prior key in
   `…_RETIRED`, run **`messagefoundry rotate-key`** (offline) to re-encrypt every value under the new
   key, then drop the retired key. `rotate-key` also opens a new range of the audit chain under the new
   key and verifies the chain first; do not drop the retired key until it exits 0 and prints its audit
   line as `OK:` ([ADR 0193](adr/0193-audit-chain-key-ranges-survive-a-store-key-rotation.md),
   BACKLOG #1904). The same pass re-seals the secret-rotation watcher's fingerprint cells, so the
   engine's first start after the rotation needs no retired key to tell an unchanged secret from a
   rotated one, under the Windows service too (BACKLOG #3472,
   [ADR 0213](adr/0213-seal-the-secret-rotation-fingerprint-as-a-store-cipher-cell.md)). A cell no
   configured key opens is left as it is; the next start keeps that secret's dates and seals a new
   one. The same command re-seals the uploaded-file store, and on a first key-enable it
   seals the plaintext uploads a keyed store refuses until then (BACKLOG #1169). An undecryptable
   value (corrupt blob / missing key) is contained —
   the row is dead-lettered, never crashes a worker.
   **The key-age clock restarts with a new store, and under ENFORCE that clears the expiry refusal
   (BACKLOG #1004, ADR 0196).** The DEK's age is stamped in the store's own `secret_rotation_meta`, as
   `tracked_since` and `last_rotated`. A store with no stamp gets today's date, which is a floor, not
   the key's true age. So recreating the store under the same DEK restarts the clock. So does
   restoring an archive taken before the last rotation: the archive's stamp names the old DEK, and the
   changed fingerprint reads as a rotation today. Under `[security].enforcement = ENFORCE`, either one
   clears the `store_key_max_age_days` refusal for a DEK that is really past it. ADR 0196 accepts this
   rather than refusing every fresh store. **To keep the true age, set
   `[secret_rotation].store_key_last_rotated`** to the date the DEK was made, and keep it through a
   recreate or a restore; the engine uses that date instead of its own stamp. The age is always keyed
   on the DEK's fingerprint, never on a store's derived key.
   **Fail-closed (secure-by-default; H3, OWASP *Fail Securely* / SDS §4.3 PW.9):** `serve` **refuses to
   start with no key on ANY instance** — the refusal is gated on **neither** a data class **nor** the
   environment label, so a custom-named dev/test box holding near-real PHI fails closed
   exactly like `prod`/`staging` (closing the EF-3 perception gap where non-prod only warned). Since
   [ADR 0148](adr/0148-phi-default-posture-and-an-explicit-security-enforcement-level.md) (GIVEN 1) **all
   three built-in envs (`dev`/`staging`/`prod`) derive PHI**, so the default/CI path is key-required too — a
   key is required on **every** instance: [ADR 0186](adr/0186-retire-the-synthetic-data-declaration-every-instance-carries-patient-data.md) retired the synthetic declaration, so no
   box can opt out of this gate as a class. Two further explicit overrides:
   `[store].require_encryption = true` forces the refusal past the audited opt-out below; `[security].allow_unencrypted_phi = true` is the loud, **audited** opt-out that
   lets a PHI instance start keyless anyway (it still emits the UNENCRYPTED-at-rest warning, and
   `require_encryption` wins over it) — and under **strict enforcement** (`[security].enforcement = enforce`,
   the default) keyless PHI additionally requires the second ack
   `[security].allow_unencrypted_phi_under_strict_enforcement = true` ([ADR 0140](adr/0140-two-acknowledged-production-phi-no-loosen-carve-outs-single-factor-admin-at-exposure-keyless-phi-in-production.md) / ADR 0148). The effective posture (encryption on/off, key **source**, key **fingerprint**,
   per-backend column coverage) is surfaced at the authenticated, `MONITORING_READ`-gated
   **`GET /security/posture`** route (M5) — never key bytes; every access is audited. The view carried a
   `data_class` field until ADR 0186 removed it with the declaration behind it.
3. **Pluggable key sourcing — the KeyProvider seam `[BUILT]` (ASVS 13.3.3; ADR 0019 amended 2026-06-18,
   PR #377).** Where the DEK *comes from* is now routed through a pluggable **KeyProvider** seam
   ([store/keyprovider.py](../messagefoundry/store/keyprovider.py)) selected by the `[store].key_provider`
   setting — built-in `auto`/`env`/`dpapi` (the default `auto` is **byte-identical** to the prior
   env-then-DPAPI ladder above) plus the lazy `vault` provider, which **envelope-decrypts** a wrapped
   DEK inside an **isolated security module**, HashiCorp Vault Transit. The four other external names
   ADR 0019 declared, `aws_kms`, `azure_kv`, `gcp_kms` and `pkcs11`, were never built and are no longer
   accepted (vault BACKLOG #2595). The seam
   changes only *how* the key bytes are provisioned, never how they are used — the AES-256-GCM keyring,
   the `mfenc:v1` format, and `rotate-key` are unchanged. Selecting an unknown provider **fails
   closed** (`KeyProviderError`) wherever the key is resolved, never silently to the identity (plaintext) cipher.
   An operator **activates** an external module so the root **KEK** is managed **non-extractable** inside
   it (centralized rotation/revocation/per-call audit; the key bytes no longer sit in an env var or a
   machine-bound file). On the strength of this built seam + an operator-activated external module **ASVS
   13.3.3 is Pass *(conditional, operator-activated)*** — the same operator-activated shape as off-box
   logging (16.4.3) and transport TLS. **Residual:** on-prem `auto` (env/DPAPI) is the **managed residual**
   — in-process software crypto until a provider is activated; and even with a provider the unwrapped DEK
   lives in process heap during bulk AES-256-GCM, the separately-deferred **ASVS 11.7.1 / WP-BL3-28**
   residual (see the in-use limitation below). The Vault provider's client, `hvac`, is an optional
   extra, lazy-imported, so the base install pulls none of it.
4. **Required volume / whole-DB encryption (the PL-5 tier).** App-level AEAD **cannot** encrypt the
   PL-5 substrate or the plaintext `messages.control_id`/`messages.message_type` columns. **Where the
   cover has to live depends on the backend:**
   - **SQLite** — the `-wal`/`-shm`/temp files and the indexes: **BitLocker (Windows) / LUKS (Linux) on
     the engine host's data volume**, optionally SQLCipher for a whole-DB layer.
   - **SQL Server** — the `.ldf` transaction log, the **tempdb version store** (which the engine itself
     makes load-bearing by force-enabling `READ_COMMITTED_SNAPSHOT` / `ALLOW_SNAPSHOT_ISOLATION` at
     open), the indexes and the native backups: **SQL Server TDE at the database, plus FDE on the *SQL
     Server host's* volumes.** BitLocker on the engine host covers **none** of this.
   - **PostgreSQL** — `pg_wal`, the base files and the indexes: cluster/filesystem encryption on the
     **database host**.

   App-level + this layer together close both the "stolen file from a powered-off host" and the
   "live-host file copy" cases. **Honest status: this is a prerequisite in prose only.** There is no
   `[security].volume_encryption_declared` setting at HEAD, so the engine neither verifies nor requires
   a declaration that it is on — unlike the memory-encryption declaration
   (`[security].memory_encryption_operator_declared`), which does exist.

**Accepted residual:** `control_id` and `message_type` (MSH-10/MSH-9, low-sensitivity) stay plaintext
in the DB for dedup/routing/indexing; volume encryption is what protects them at rest. (`summary` and
`metadata` — the direct MRN/patient-name identifiers — are **no longer** in this residual: EF-3 routes
them through the store cipher like `raw`, since nothing SQL-searches `summary`.) If even that residual
is unacceptable, **SQLCipher** (whole-DB, including WAL) is the documented alternative — at the cost of
a native dependency and replacing the connect path.

**SQL Server backend:** `encrypt = true` secures the DB *connection* (TLS in transit),
**not** data at rest — at-rest there means SQL Server TDE, configured at the database, not by
MessageFoundry. TDE plus FDE on the SQL Server host's volumes is what covers the **PL-5** tier there
(the `.ldf` log, the tempdb version store the engine's own `READ_COMMITTED_SNAPSHOT` setting fills,
the indexes, and native `BACKUP DATABASE` output).

### Protection requirements per protection level (ASVS 14.1.2)

Each level from the [§2](#2-where-phi-lives--data-at-rest-inventory) inventory, with its **encryption,
integrity, retention, confidentiality/access and destruction** requirements. Every requirement below is
a statement about *what is built today*; where a control does not exist, it says so.

#### PL-1 · PHI body

**Applies to:** `messages.raw` · `queue.payload` · `shared_body.body` · `attachment_chunk.ciphertext` ·
`response.body` · `[store].uploads_dir` blobs
(`uploaded_file.body` / `uploaded_file.meta`) · `.mfbak` archives · `mefor-backup-*` /
`mefor-verify-*` staging dirs (a SQLite store's data dir, or `.mefor-staging` under the backup
destination, or for a standalone verify a private dir under the OS temp dir) · `mefor-restore-*` staging dirs (the
**destination** volume) · File-connector spill dirs · application log files (`[logging].log_dir`) ·
the off-box forwarder spool (`[logging].forward_spool_dir`) · and, from the
[test harness table](#the-test-harnesss-own-at-rest-data-harness), the `reconcile capture --out`
JSONL · the `reconcile compare --report-json` report · `MEFOR_BENCH_KEEP_NODE_LOGS` node logs · the
`mefor-estate-*` / `mefor-connscale-*` / `mefor-ingress-probe-*`, `--db` and server-DB rig stores ·
the `mefor-e2e-smoke-*` store ·
the `dbo.mf_harness_inbox` / `dbo.mf_harness_outbox` scenario tables · the `harness-sftp-*` share ·
`messagefoundry-harness-fuzz-*` cases · the `drop_atomic` file drops · `pytest-of-<user>` basetemp
dirs.

**The bullets below describe the engine's tiers. The harness tiers in that list get none of them
once a run ends**; a rig store gets the engine's access and retention controls only while its node
is running.
The level's requirement still applies to them: a body is encrypted at rest or kept on an encrypted,
restricted volume, read only by those entitled to it, and bounded in time. The harness table says
per tier which of those its code provides, and an operator carries the rest
([§10](#10-secure-deployment--operations-checklist)).

- **Encryption**, stated per tier rather than as one blanket rule:
  - *Database cells and the `[store].uploads_dir` sidecars* — the store cipher (AES-256-GCM, or
    Transit under `vault_transit`) with the per-cell AAD in §2, keyed by the store DEK — **bound on the
    shipped default (`[store].aad_bind = true` to `mfenc:v4`, `mfenc:v2` before ADR 0196) and unconditionally under
    `cipher_provider = "vault_transit"` (`mfenc:v3`); an operator who sets `aad_bind = false` selects the
    frozen `mfenc:v1` writer, and the AAD is then computed and ignored.**
  - *`.mfbak` archives* — **a separate streaming codec, NOT the store cipher**
    ([store/backup_codec.py](../messagefoundry/store/backup_codec.py), whose own docstring says the
    cipher *mechanism* is net-new): chunked AES-256-GCM keyed from the store DEK resolved directly by
    `resolve_active_key` (when the header carries a salt, under the store data sub-key derived from
    the DEK and that salt, ADR 0196), with a per-chunk AAD of
    `header_sha256 ‖ frame_counter(uint64) ‖ final_flag(uint8)` — **not** a per-cell AAD. It carries no
    per-archive value, so frames splice between archives that share a header; the codec's module
    docstring says which do and what a splice can do. The archive's
    own seal is keyed by `resolve_active_key` and not `build_store_cipher`, so `cipher_provider =
    vault_transit` **never applies to sealing or unsealing a `.mfbak`**. It DOES apply one frame
    further in, and the distinction is the archive versus the cells inside it: `full_restore_verify`
    opens the extracted snapshot's cipher-covered cells through the **store** cipher
    (`build_store_cipher`, ADR 0049 AC-13) — the same cipher that wrote them — so under `vault_transit`
    that read runs in Transit exactly as a live cell read would. Two paths unseal an archive, and only
    one of them crosses that frame: the `restore` subcommand (ADR 0049, BACKLOG #1717) unseals with a
    raw DEK selected by the archive header's `key_id` from `resolve_decrypt_keys` — the active key **plus
    retired ones**, so an archive sealed before a rotation still restores (AC-5) — and then **stops at
    the seal**. It checks the extracted snapshot with
    `PRAGMA integrity_check` and a row count over a plain read-only `sqlite3` connection, decrypts no
    cell, and places the file. So a restore needs no store cipher at all, and under `vault_transit` it
    makes no Transit call; a full restore-verify is the only one of the two that does.
    And `[backup].allow_unencrypted = true`
    writes a **CLEARTEXT `.mfbak.plain`** — a plaintext PHI-body archive on disk.
  - *File-connector spill dirs* — **plaintext on disk**; there is no cipher on that path, only
    volume/share encryption and the directory ACL.
- **Integrity.** The per-value GCM tag is the tamper-evidence. For `attachment_chunk.ciphertext` each
  chunk carries its own tag and the attachment's `id` is the SHA-256 of the **verbatim plaintext**, so a
  re-seal (rotation) never changes the content address. `shared_body.body` is likewise addressed by the
  plaintext hash.
  **A chunk gap or a byte count that disagrees with the header is refused (SQL Server, BACKLOG
  #5728).** Where an attachment's chunks skip a `seq` or do not add up to its header's
  `total_bytes`, the SQL Server store's read raises an error naming the attachment id, rather than
  return a truncated document. That is all this check catches. `total_bytes` is stored in plaintext
  and is not authenticated, so a writer who drops the last chunk and lowers `total_bytes` to match
  gets the short document served with no error. The download route answers a refused read with 404
  `attachment content unavailable`. Its other 404, `no such attachment for message`, is not a damage
  verdict: the route leaves out links a child message inherited from its parent, so it gives that
  answer for a child message even when the copy is healthy. A delivery that needs the document is
  refused permanently: the row dead-letters at once, whatever its attempt cap, and stays there for
  replay, since a retry cannot mend the stored copy.

  What the damage error means: the stored chunks of that attachment skip a `seq` or do not add up
  to its header's byte count, so the read is refused rather than served. A healthy copy can be
  refused too: the read fetches the chunks a page at a time, and a retention collection followed by
  a re-put of the same content between two pages reads as a gap. The delivery row is dead-lettered
  and kept. Do not delete or purge attachment rows by hand, and do not cancel or purge any
  connection, because of this error. Report it as a store integrity event. A manual repair
  procedure is not given here. The SQLite and Postgres stores do not run this check yet.
- **Confidentiality / access.** `messages.raw` is read through the audited
  `GET /messages/{id}/raw` path under `messages:view_raw` + `require_phi_read` (the PHI-read hop guard +
  per-actor pacing) + per-channel scope. That route writes a `record_view` and a `message_body_view`
  audit row naming the `surface` that asked. Opening a message, `GET /messages/{id}`, returns its
  metadata and no body, and writes `message_view` (BACKLOG #2345). The open returns `summary` and
  `metadata` masked, as the list does, unless the caller passes `reveal_summary=true`; the
  `message_view` row lists in `revealed` the properties it returned complete (BACKLOG #2346). The
  error text (`error`, each delivery's `last_error`, each event's `detail`) comes back as a fixed
  `****` mask unless the caller passes `reveal_errors=true`, a separate act (BACKLOG #2436); the
  scrubber that cleans that text is not de-identification. The message list and search mask
  `error`, and `GET /dead-letters` masks `last_error`, the same way, with no reveal of their own. A detached document is the **same PHI**, so
  `GET /messages/{message_id}/attachments/{attachment_id}` rides the *same* `messages:view_raw` gate and
  channel scope, **plus a `message_attachment` linkage check** — a guessed content address that is not
  linked to an in-scope message is a 404 — and writes a `record_view` **and** an `attachment_download`
  audit row **before** any byte leaves. A 422 refusal (an SVG it cannot sanitize, or a stored value
  that will not decode) serves nothing and writes an `attachment_download_refused` row naming the
  reason (BACKLOG #2387). `response.body` is exposed by `GET /messages/{id}/responses`
  only when the caller *also* holds `messages:view_raw` and `messages:view_summary` (vault BACKLOG
  #1187). `shared_body.body` has **no direct read API**
  (reachable only via the delivery deref and the resend source read). Uploaded-log blobs are `files:*`
  gated, step-up + PHI-hop-guarded on browse, and audited (metadata only).
  **Bulk egress is a separate, stronger gate:** `GET /messages/export` streams many raw bodies at
  once and requires a **fresh step-up over BOTH** `messages:export` **and** `messages:view_raw`,
  applies `enforce_phi_read_hop` and per-actor pacing explicitly, re-checks per-channel scope per
  id, and writes **one** `messages_export` audit row (actor, selection mode, filters, needle
  *shape*, body count) **before** streaming — the code calls it the largest PHI surface in the
  cluster. The transformed outbound payload (`queue.payload`, stage `outbound`) is read by its own
  route, `GET /messages/{message_id}/outbound`, under `messages:view_raw` + `messages:view_summary`
  + `require_phi_read` (the second since vault BACKLOG #1187), audited `outbound.read` — not by
  `GET /messages/{id}/raw`.
- **Retention / destruction.** `messages.raw` is blanked in place by `purge_message_bodies`;
  `queue.payload` is blanked for done/cancelled outbound rows in the same transaction, for a dead
  `response` work-row, whose payload is a reference to the reply this pass erases (vault BACKLOG
  #1560), and for dead rows at **every** stage by `purge_dead_letters`; `response.body` is set to
  `NULL` in place by the same pass;
  `shared_body.body` is refcount-decremented and GC'd at 0 when its **last** referrer is purged;
  streaming attachments are decref'd + GC'd at 0 (plus a startup `sweep_orphan_attachments`;
  on a store that engine shards or cluster nodes share, it reclaims only refcount-0 attachments
  older than an hour, so one orphaned within the hour before a restart stays at rest until a later
  restart).
  The legacy SQL Server `outbox.payload` no longer exists to be purged — its rows were folded into
  `queue` and the table DROPped ([§2](#2-where-phi-lives--data-at-rest-inventory)), so they now ride the
  same window as any other outbound row. `[store].uploads_dir` blobs auto-prune
  after `[store].uploads_retention_days` (default **30**) via an age-based sweep — a periodic
  `UploadRetentionRunner` plus an opportunistic pass at save time, a pruned pair audited `upload.prune`
  with the gaps stated in [§2](#2-where-phi-lives--data-at-rest-inventory) (ASVS 5.2.4, #291); an operator `DELETE` is an additional removal path. **`.mfbak` archives** are bounded
  by **keep-N** (`[backup].retention_keep`, `0` = keep all): the `BackupRunner` prunes older archives at
  the destination and nothing else expires them — there is no age window. **One archive is deliberately
  outside that bound:** a backup that fails its restore-verify keeps a `.failed` suffix instead of the
  canonical archive name, which is what stops it spending a retention slot and evicting a good copy — so the
  keep-N glob cannot match it either, **no engine path expires it**, and an operator clears it (ADR 0049,
  BACKLOG #1587). It is sealed under the store DEK exactly like a good archive, so the at-rest protection is
  identical and only the retention bound differs. **File-connector output /
  spill dirs have no engine-managed retention or destruction at all** — the File transport writes
  `.hl7`/`.error` files and an operator or infra job is the only removal path. The File source's
  `.processed` archive is the exception: `[retention].processed_archive_days` ages it out on archive time,
  auto-bounded at the body window (owner ruling A2 of 2026-10-08, BACKLOG #1188; §2's row states its
  limits). Application
  log files are age-deleted by `[retention].app_log_days` (by **mtime**; content is never inspected)
  and, optionally, gzipped in place first by `[retention].app_log_compress_days` — the compressor reads a
  file's bytes to archive and verify them **in-process, never logged or exported**, leaves the archive on
  the same ACL'd volume, and inherits the source's mtime so the delete window still applies. An
  archive a pass finds redundant is first renamed to a claim file, `<archive>.<pid>-<ns>.mfclaim`,
  which holds the whole compressed log. At least a failed removal leaves one in place, and
  `app_log_days` sweeps it only while `app_log_compress_days` is above 0, on the mtime it keeps
  from the archive (vault BACKLOG #6805). The
  off-box forwarder spool is bounded by **size**, `[logging].forward_spool_max_bytes`, and a segment
  is deleted once every entry in it has been sent (BACKLOG #1966, ADR 0200).
  Full per-backend detail: [§8](#8-retention--purge).
- **Logging.** Bodies, detached-document bytes and base64 payloads are **never** logged at INFO or
  above and never appear in an exception line — the `safe_exc()` / `safe_text()` chokepoints and the
  never-log-bodies rule are the enforcement. Application log files are themselves a PL-1 tier (see the
  §2 row): the redaction is best-effort, so a single-token identifier can survive it. Full inventory:
  [§7](#7-logging--phi-redaction).

#### PL-2 · PHI identifier / free-text fragment

**Applies to:** `messages.summary` · `messages.metadata` · `messages.error` · `queue.last_error` ·
`message_events.detail` · `response.detail` · `response.resp_headers` · `state.value` ·
`reference.value` · `search_presets.criteria` · `connection_event.reason` · `alert_instance.reason`.

| Tier | Redaction before the cipher | Who may read it, and how | Retention today |
|---|---|---|---|
| `messages.summary` | none (composed from parsed fields) | `messages:view_summary` via the field-level `redact_unauthorized` gate; summary displays are audited | nulled by `purge_message_bodies` |
| `messages.metadata` | none | `messages:view_summary` (same gate) | **`[retention].messages_days`** — nulled by `purge_message_bodies` in the same statement as the body, on every backend ([§8](#8-retention--purge)) |
| `messages.error`, `queue.last_error` | `safe_exc()` chokepoint | `messages:view_summary`; a holder gets a fixed `****` mask on at least the message open, the message list and search, and the dead-letter list, until the per-message `reveal_errors` act on `GET /messages/{id}` (`messages:view_raw`), which the `message_view` audit row records (BACKLOG #2436) | nulled by `purge_message_bodies` / `purge_dead_letters` |
| `message_events.detail` | `safe_text()` | `GET /messages/{id}` (`messages:view_raw` + `require_phi_read`); the read itself writes a `viewed` event and a `message_view` audit row. `EventInfo.detail` is **additionally** nulled by `redact_unauthorized` for a caller lacking `messages:view_summary`, so a view_raw-without-view_summary role cannot read it; a holder gets it as a fixed `****` mask for every event kind until the `reveal_errors` act (BACKLOG #2436) | set to `NULL` by `purge_message_bodies` (inherits the body window) |
| `response.detail` | `safe_text(detail, limit=200)` (the bound below), on an `ack_sent` row and on an outbound reply row alike, applied to any non-empty value a connector passes (BACKLOG #2984). The scrub redacts only the shapes it knows, such as an HL7 segment fragment, and a lone identifier survives it: at least a single surname such as `Smith`, an identifier such as `MRN7731` and a resource id such as `Patient/12345` are stored unchanged. So the scrub is no reason to treat the column as below PL-2 (BACKLOG #5017) | `GET /messages/{id}/responses` under `messages:read` + `require_phi_read`; nulled by `redact_unauthorized` for a caller lacking `messages:view_summary`; every read writes a `response.read` audit row | set to `NULL` in place by `purge_message_bodies` |
| `response.resp_headers` | none at the store, by Manager decision d20261105T061512503-29d0d5, because a scrub would rewrite values a Handler reads, as this cell says below. On the shipped REST, SOAP and FHIR connectors, the per-connection `capture_response_headers` allow-list decides which header names are captured (ADR 0013, amendment 2026-07-12): at least the names an operator lists, and `content-type` on an outbound that an `Http(reply_from=...)` inbound with `reply_content_type = "passthrough"` names, which `apply_sync_reply_capture_implication` in `config/wiring.py` adds to the list (ADR 0154 D4). It does not bound their values. The store applies no bound to an allow-listed value, such as a `Location` or `Content-Location` naming a patient resource, and stores it as the connector captured it; the owner accepted that as a named residual (record d20261106T102033777-60b0cc). Of the connectors that capture headers, at least these three treat a value as follows. REST keeps a captured header's value as the reply sent it. SOAP does too, except that on a connection with `body_secrets` set it replaces each configured secret of at least 8 characters, in its raw or XML-escaped form, with `***`; a secret echoed in any other form is kept. FHIR keeps a header off the reply itself whole, except on a wrapped update: a delivery on a connection with `conditional = "if-match"`, or with `interaction = "update"` and no `conditional`, sent as a one-entry transaction, which it is when `update_url_form` is `"transaction"`, the default. An `interaction = "update"` with `conditional = "conditional-update"` or `"if-none-exist"`, and any delivery under `update_url_form = "path"`, is not wrapped and keeps the reply's headers whole. On a wrapped update, a reply that repeats a JSON key, whatever its `resourceType`, is read only where its two readings agree; in at least these cases the delivery fails permanently (`reply-repeats-a-key`) and nothing is captured: the readings disagree, a repeat reads a third way, or the reply is too large to judge. Otherwise, if the reply reads as a `Bundle` and its first entry's `response.status` does not fail the delivery (a failing one fails it, and nothing is captured), a non-null `etag`, `location` or `lastModified` field (those exact JSON names) in its first entry's `response` suppresses the reply header `ETag`, `Location` or `Last-Modified` respectively, and the entry's value is offered to the allow-list in its place. FHIR drops that entry value, so neither is captured, in at least these cases (BACKLOG #5017): it is not a JSON string (a number, object, array or boolean), it is longer than 8192 characters (`MAX_OUTBOUND_HEADER_VALUE_LEN`), or it holds a C0 control character or DEL. It never truncates one. At rest the store cipher covers the value only when a store key is configured, and a keyless store writes it in plaintext. `serve` refuses a keyless store unless an audited opt-out is set, at least `[security].encrypt_stored_data = false` or `[security].allow_unencrypted_phi = true`, and neither flag turns the cipher off when a key is set. So list a header only where its value is acceptable at the tier the store actually runs at. A Handler reads the values back, so `safe_text` over the encoded map would rewrite a listed value, and once it cut, the map would read back as `{}` with no error. The store JSON-encodes the map the connector captured (BACKLOG #154), and what each connector captures, and from where, is that connector's own. A third-party outbound connector, registered with `register_destination`, is not bound by the allow-list at all: the delivery worker passes its reply's header map to the store, whose encode only turns each name and value into text. An `ack_sent` row never carries it | **no API surface** — it is not a field of `CapturedResponseInfo` and is never returned by `GET /messages/{id}/responses`; reachable only from a Handler via `response_get(destination)` (ADR 0013/0084) | set to `NULL` in place by `purge_message_bodies` |
| `state.value` | none (Handler-authored JSON) | **no read API** — Handler-only via `state_get` | age purge on `[retention].state_max_age_days` (DELETE) |
| `reference.value` | none | **no read API** — Handler-only via `reference()` | **none** — a snapshot is replaced only by the next sync's build-new-then-flip |
| `search_presets.criteria` | none (the operator's own needle) | **never returned by the API.** `GET /search/presets` returns names + timestamps only; create is `require_step_up(messages:read)` and audits the needle *shape* only; the needle is loaded **server-side** by `GET /search/layered` and never round-trips. Owner-scoped on every read | **`[retention].search_preset_days`** on every backend — whole-row `DELETE` by last-**used** (the later of `updated_at` and `last_used_at`, #306); `0` = keep forever (the default), so an owner `DELETE` remains the only removal until a window is set |
| `connection_event.reason` | `safe_exc()` at the source **and** `safe_text(…, limit=200)` at the store (the bound below) | `GET /events` / `GET /connections/{name}/events` under **`monitoring:read`**, which is **not** a PHI permission. So `ConnectionEventInfo.reason` is gated separately on `messages:view_summary` (BACKLOG #2443, owner ruling R12): a caller without it gets `null`, and a holder gets a fixed `****` mask for every event kind until the per-event `reveal=<id>` act on either route. That act needs `messages:view_summary`, charges the PHI-read budget, and writes a `connection_event_reveal` audit row. The kind, connection, direction, peer and time stay readable under `monitoring:read` | age DELETE on `[retention].connection_event_retention_hours`, else inherits `[retention].messages_days` |
| `alert_instance.reason` | `safe_text(…, limit=200)` (the bound below) | `GET /alerts/active` under **`monitoring:diagnose`**, again not a PHI permission. `AlertInstanceInfo.reason` is gated and masked the same way (BACKLOG #2443), including on the ack, resolve, suspend and resume replies, until the per-alert `reveal=<id>` act on `GET /alerts/active`, audited as `alert_reveal`. The alert's type, state and window stay readable | same window, **RESOLVED instances only** — an open or acknowledged alert is never aged out |

- **Encryption + integrity** for every row above: store cipher + per-value GCM tag, with the cell AAD in
  §2 (bound on the shipped `aad_bind = true` default and under `vault_transit`; unbound only where an
  operator has set `aad_bind = false`).
- **The store's 200-character bound.** This is the one statement of it for three columns, and their
  rows point here: `response.detail` on both its row kinds, `connection_event.reason` and
  `alert_instance.reason`. The store writes each through `safe_text(x, limit=200)`. That keeps at most
  200 characters of scrubbed text, cut back to the end of a whole token. A token that straddles the
  limit is dropped whole, so a one-token identifier the scrubber missed is never kept as its first
  few characters. An identifier written with spaces in it can still keep its leading tokens. When
  the call cuts, it appends a `…(+N chars)` note, where N counts the scrubbed characters that call
  held back. When its own input is longer than its scan window of 65,536 characters (not bytes,
  `_REDACT_WINDOW`), the call scrubs only the text before a cut. The cut starts at the last
  `string.whitespace` character (space, tab, LF, CR, VT or FF) among the input's first 65,536
  characters (indexes 0 to 65,535), so whitespace at index 65,536 or later is never a cut point,
  and where those characters hold no such whitespace nothing is scrubbed. At least two walks in
  `redaction.py` can then move the cut further back: `_drop_trailing_name_tokens` past a trailing
  run of name-shaped tokens, and `_drop_truncated_userinfo` past a credential span the cut broke.
  So the scrubbed text can be far shorter than the window: `ok ` followed by 8,000 repeats of
  `DOE JANE ` is scrubbed as `ok ` alone and stored as
  `ok [redaction bound: dropped 72_000 more chars unscanned]`. Everything from the cut on is
  never scrubbed and never stored, and the call appends that
  `[redaction bound: dropped N more chars unscanned]` marker, its N grouped with `_` (BACKLOG
  #5017). So a stored value can be longer than
  200 characters, by the length of those notes. Each column is `TEXT` on SQLite and Postgres and
  `NVARCHAR(MAX)` on SQL Server, so no declared width can overflow. The count is per call, and
  an earlier note in the text a call is handed counts as plain characters. Text an earlier call
  already bounded, such as an emit site's `safe_exc()`, is cut again here, so on such a value N is
  not how much of the original text the stored value lacks. An earlier note or marker that ends
  before the new cut, with other text after it, is most often kept whole, so a stored value can
  hold two counts. An earlier count note is dropped, at least, when the kept text would end on
  it, or on other text that ends the way a count note does. A note or marker the cut would split,
  or one past the cut, is dropped too. Each dropped one is counted inside N, and neither earlier
  number is carried forward. So a dropped marker takes its unscanned figure with it, and a stored
  value with no marker does not show that every character was scanned. The opening text of a
  count or marker with no closing text before the cut is read as a split note, whoever wrote it.
  So text a peer writes can end a stored value early, at least by quoting such an opening.
  Everything after it is dropped and counted. That drops more text and never keeps more. Only the
  last opening of each kind before the cut is read, so text a peer writes can also leave part of
  a marker in a stored value, measured with a count opening written inside a marker (vault
  BACKLOG #3034). A note the scrubber itself rewrote, the BACKLOG #2079 case
  `safe_text` names, is not recognised and can still be kept in part. Other `safe_text()`
  columns, such as `message_events.detail`, get the same default limit of 200; these three pass it
  explicitly. Until BACKLOG #1797 the store sliced `safe_text(x)[:200]` instead. Once `safe_text`
  began cutting at a token boundary, that slice could cut into the note, and a cut inside its number
  stored a wrong count.
- **Privacy note.** The two `reason` columns are the one place where a *sensitive* free-text field is
  readable under a **monitoring-tier** permission rather than a PHI-tier one. That is why the store
  scrubs both before the cipher and holds them to the 200-character bound above, and
  `connection_event.reason` is scrubbed at its source too. It is also why the tables are documented
  **metadata-only** — a frame, body or HL7 field value must never be written to either.
- **Logging.** Every tier above whose row names a `safe_exc()` / `safe_text()` chokepoint passes it
  **before** it is logged or stored, and the two `reason` columns are held to the 200-character bound above, so what
  reaches the rotating log is the same scrubbed value the store holds — never a body.
  [§7](#7-logging--phi-redaction).

#### PL-3 · Authentication secret

**Applies to:** `users.totp_secret` · and the test harness's TLS private keys in its
`mefor-harness-tls-*` and `mefor-e2e-smoke-*` dirs.

**Everything below this line is about `users.totp_secret` and none of it holds for the harness
keys**, each a plaintext PEM file with no cipher of its own. Their handling, retention included, is in the
[harness table](#the-test-harnesss-own-at-rest-data-harness).

Encrypted with the store cipher (AAD `("users","totp_secret",id)`); integrity from the GCM tag.

**Access.** The staged secret is returned **exactly once, to its own owner**, by `POST /me/mfa/enroll`
(`MfaEnrollResponse.secret`, plus the `otpauth://` QR URI that embeds the same base32 value) — behind a
fresh **password** step-up bound to that action (ADR 0077,
`require_reauth_only_action(STEP_UP_ACTION_MFA_ENROLL)`) and audited `auth.mfa_enroll_started`. That
reply is served `Cache-Control: no-store`. The web console's `POST /ui/account/mfa/enroll` calls the
same handler and renders the seed once into a `/ui` page, which is `no-store` too. It is
**never returned again**: no read route, no admin route, and the server-side TOTP verifier is the only
other consumer. **Logging:** never logged at any level.

No retention window: it lives and dies with the user row. Its siblings `users.password_hash` and
`users.totp_recovery_codes` are **argon2id one-way hashes** and are deliberately *not* ciphered — there
is no plaintext to protect.

#### PL-4 · Operational metadata (non-PHI)

**Applies to:** `audit_log.detail` · `audit_log.client` · `sessions.token_hash` / `client` · `processed_files` ·
`pending_approvals.params` · `delivered_keys` · `resend_log` · `queue.handler_name` / `destination_name` /
`channel_id` · `messages.control_id` / `message_type` · `messages.origin` / `origin_actor` · `webauthn_credentials.public_key` · `state.namespace` /
`state.key` · `reference.name` / `version` / `key` · `connection_event.peer_host` · `connection_flag` · `known_login_addresses` · the `attachment`
header row (`content_type`, `total_bytes`, `refcount`, `created_at`) + the `message_attachment`
linkage · `secret_rotation_meta` (all three backends), including the `secret_rotation_meta.fingerprint`
cell · and,
from the [harness table](#the-test-harnesss-own-at-rest-data-harness), the `MEFOR_COORD_DIR` coord
files · the load, scenario and acceptance run reports (`--report-json` and its siblings, but **not**
the reconcile compare report, which is PL-1) · the `remotefile_known_hosts` pin file · the GUI's
`QSettings` layout.

Deliberately **not** ciphered, so that ids stay indexable and the audit trail stays greppable for
incident response. **One exception:** each non-DEK `secret_rotation_meta.fingerprint` is a store-cipher
cell, AAD-bound to its row (BACKLOG #3472). It is not PHI; it is sealed because the keyed MAC inside
it is the only thing between a store reader and offline guessing of a low-entropy secret. Integrity for `audit_log` comes from the **tamper-evident hash chain** (the `client`
address is folded *inside* it), not from a cipher. Its strength is **key-custody-dependent**: HMAC-SHA256 on a DEK-derived subkey or a Transit MAC when the chain is keyed, keyless SHA-256 when it is not. §3 item 1 says when each applies.

**Access, per tier — several of these ARE returned by an API, under RBAC:**

- `audit_log.detail` / `client` — `GET /audit` under `audit:read`; `GET /audit/export` under the
  separate `audit:export`. The web console serves the same two from its cookie session:
  `/ui/audit` under `audit:read` and `/ui/audit/export` under `audit:export`.
- `messages.control_id` / `message_type` and `queue.channel_id` — returned on every `MessageSummary`
  (`GET /messages`, `/messages/{id}`, `/dead-letters`, `/messages/search`, `/messages/export`) under
  `messages:read` (detail: `messages:view_raw`) **plus per-channel scope**.
- `queue.destination_name` — returned on `OutboxInfo` and `DeadLetterRow`, same tier.
- `sessions.token_hash` (as `SessionInfo.id`) and `sessions.client` — returned to the session's **own
  owner** by `GET /me/sessions`; no cross-user read exists.
- `attachment` header (`content_type`, `total_bytes`) + the `message_attachment` linkage — returned as
  `MessageDetail.attachments` under the detail route's `messages:view_raw` + channel scope; the
  linkage row is what scopes the audited byte download to a message the caller may already read.
  A row a child message inherited is left out of both, so it grants no download (BACKLOG #5099).
- `pending_approvals.params` — only through the approvals routes, under their own permission.
- `messages.origin` / `origin_actor` — no API response model returns them yet; they are read from the
  store, and an edit-resend's audit row repeats the origin under `audit:read`.
- `delivered_keys`, `resend_log`, `processed_files`, `webauthn_credentials.public_key`, `known_login_addresses`,
  `state.namespace`/`key`, `reference.name`/`version`/`key`, `connection_event.peer_host`'s siblings —
  **no API surface** (`connection_event.peer_host` itself is returned by `GET /events` under
  `monitoring:read`).

Confidentiality therefore rests on the **API's RBAC + per-channel scope** for the surfaced tiers, and
on the store-file ACL plus the volume/whole-DB layer for the rest.

**Retention differs per tier — the level does not have one window:**

- `audit_log`, `delivered_keys`, `resend_log` — **keep-forever by design**; `[retention].audit_days` is
  **reserved and not enforced**.
- `sessions` — expired rows are deleted by `purge_expired_sessions`, driven from the auth layer (idle
  30 min / absolute 12 h), not by the RetentionRunner. The same pass deletes `session_lineage` links
  (two token hashes and a time, vault BACKLOG #3028) whose age on the store's clock is past the
  window the sign-in supersession follows them for plus the reaper's step tolerance (600 s). That
  is a minimum age, not a deadline.
- `processed_files` — an age/count prune driven from the wiring runner, also outside the RetentionRunner.
- `state.namespace` / `state.key` — removed with their value on `[retention].state_max_age_days`.
- `reference.*` — **no purge path**; replaced only by the next sync's build-new-then-flip.
- `queue` metadata columns — removed with their row; `messages.control_id` / `message_type` are kept for
  the life of the metadata row, and so are `messages.origin` / `origin_actor`.
- `known_login_addresses` — each address write to an account's record (a finished sign-in, a
  step-up or a factor enrolment) is followed by a prune of that account's rows older than the
  sign-in signal's 90-day lookback, and `delete_user` deletes them all; an account with no write
  keeps its stale rows until its next one or its deletion. An administrator's password or MFA
  reset, or a `provision-admin` takeover, deletes every row too and writes one marker row holding
  no address, in one transaction. No prune deletes the marker, so it stays until the account's
  deletion or its next reset (vault BACKLOG #2946, #3849). **CORRECTED 2026-10-29:** this said the
  marker stayed until the account's next address write.
- `connection_event.peer_host` — removed with its row on
  `[retention].connection_event_retention_hours`.
- `attachment` header + `message_attachment` linkage — the join rows are `DELETE`d and the header's
  `refcount` decremented (GC at 0) inside `purge_message_bodies` / `purge_dead_letters`
  (`_release_message_attachments`), with a startup `sweep_orphan_attachments` reclaiming orphans;
  on a store that engine shards or cluster nodes share, it reclaims only refcount-0 attachments
  older than an hour, so one orphaned within the hour before a restart stays at rest until a later
  restart.
- `secret_rotation_meta`, its `secret_rotation_meta.fingerprint` cell included — **no purge path on any
  backend**; one row per tracked secret, replaced in place by the watcher's upsert (all three backends
  since #1186).
- The test harness's PL-4 files — each row of the
  [harness table](#the-test-harnesss-own-at-rest-data-harness) states its own retention.

**Logging.** Metadata only. Ids, counts, connection/destination names, client addresses and hashes may
appear in the rotating log and in audit rows by design — that is what makes an incident traceable —
and no tier at this level may ever carry a body or an HL7 field value.
[§7](#7-logging--phi-redaction).

#### PL-5 · Engine-unreachable substrate

**Applies to:** SQLite `-wal`/`-shm`/temp; SQL Server `.ldf` + tempdb version store; Postgres `pg_wal`;
every index on every backend; and the plaintext `messages.control_id`/`messages.message_type` columns.

No application control exists or can exist here — see item 4 above for the per-backend cover (SQLCipher
/ TDE / cluster encryption, plus FDE **on the host that owns the files**). Integrity, retention and
destruction for this tier are properties of the database engine and the platform, not of
MessageFoundry. **This level is an unenforced prerequisite**: nothing in the engine checks that the
cover is in place.

**Logging.** The engine writes nothing here and reads nothing back — journal, version-store and index
contents never reach an application log line. Whatever the database engine itself logs about them is
the platform's concern, not covered by the [§7](#7-logging--phi-redaction) inventory.

### Data minimization during processing (in-use posture, ASVS 11.7.2)

The engine limits the window and surface of plaintext PHI at the points below. It does not limit
them inside a Router or Handler, which receives the whole decrypted message by design
([ADR 0202](adr/0202-a-handler-receives-the-whole-decrypted-message-so-asvs-11-7-2-is-recorded-as-partial.md)).
An earlier version of this line said PHI is exposed for the minimum window and surface needed to
route and transform it (BACKLOG #1174).

- **A tolerant parse at ingress; the strict model only on request.** Before the ACK, the listener
  parses an HL7 body with the tolerant `Peek` ([parsing/peek.py](../messagefoundry/parsing/peek.py)),
  which is a whole-message parse. The ingress row records only the control id, the message type
  and a summary, and the summary is PHI: the MRN and name, plus order numbers for ORM/ORU. The ACK
  echoes MSH header fields. The version-aware strict object model (hl7apy) is built only on a
  connection's opt-in strict path. **None of this narrows what a Router or Handler sees:** each
  receives the whole decrypted message, parsed (HL7) or verbatim (`RawMessage`), because routing and
  transformation are the site's own Python ([ADR 0202](adr/0202-a-handler-receives-the-whole-decrypted-message-so-asvs-11-7-2-is-recorded-as-partial.md)).
  An earlier version of this bullet said routing reads only the fields a Router asks for; that was
  not what the code does (BACKLOG #1174).
- **Re-encryption happens on write.** With a key set, the store cipher re-encrypts each column it
  covers the moment it is written back ([store/crypto.py](../messagefoundry/store/crypto.py)), so
  those columns do not linger in plaintext at rest, and the staged queue carries the message
  forward rather than holding it open. Not every column that can hold PHI is covered: the
  [section 2 inventory](#2-where-phi-lives--data-at-rest-inventory) says which columns are, and
  which stay plaintext at rest. `[security].allow_unencrypted_phi` is the audited keyless opt-out.
  The decrypted body in
  process memory is never re-encrypted. It lives at least in the engine's heap, and under
  `[sandbox].mode = "subprocess"` in a per-inbound worker's too. It stays there as immutable Python
  strings, and so does every copy the Router's or Handler's own code makes. It is gone only when that
  code and the garbage collector let it go
  ([ADR 0202](adr/0202-a-handler-receives-the-whole-decrypted-message-so-asvs-11-7-2-is-recorded-as-partial.md)).
  An earlier version of this bullet, titled *Encrypt-after-use at the boundary*, said a decrypted body
  lives in heap only for one pipeline stage. That was not what the code does (BACKLOG #1174).
- **Sealed correlation caches `[BUILT — #1174]`.** The transform-state and reference read-through
  caches, which a Handler reads through `state_get` and `reference(...)`, keep each value as AES-256-GCM
  ciphertext under a per-process key and decrypt it inside the read that asks for it
  ([store/sealed_cache.py](../messagefoundry/store/sealed_cache.py)), on all three backends. Before
  this, every live key's value sat decrypted in heap for the store's lifetime. The keys stay
  plaintext, as the `state.key` and `reference.key` columns do at rest. The cache key lives in the same
  process, so this raises the cost of a heap scrape; it does not protect against an attacker who can
  read process memory, and the value a Handler gets back is an ordinary Python object with no wipe
  hook.
- **`summary`/`metadata` ciphered like the body (EF-3).** The `summary` (MRN/name) and `metadata` are
  routed through the store cipher on write/read — there is no SQL search or index on `summary`, so
  encrypting it costs nothing — and decrypt only at the audited, RBAC-gated read paths.

**Best-effort in-use hygiene `[BUILT — #198]` (ASVS 13.3.3 partial).** Every secret buffer this module
*owns as a mutable `bytearray`* — the unwrapped DEK, each retired decrypt-only key, and the transient
plaintext buffers of `encrypt`/`decrypt` — is best-effort **memory-locked** (`VirtualLock`/`mlock`, so it
is not paged to swap) and **zeroized** (`ctypes.memset`) the instant the AEAD has copied the key/data
into its own buffer ([store/crypto.py](../messagefoundry/store/crypto.py) — `_lock_memory`/`_secure_zero`,
`_install_key`). Both are *best-effort*: they swallow every failure (no privilege, `rlimit` exhaustion,
an exported buffer) and never raise, log, or corrupt — hardening, not correctness. `mfenc:v1` ciphertext
stays byte-identical and the public cipher seam is unchanged. This shortens the window a decrypted secret
sits scrubbable in heap; it is a **documented partial of 13.3.3, not a full close.**

**Honest residual (heap lifetime — the copies we cannot reach):** the wipe reaches only the *mutable*
buffers above. The unavoidable residual is CPython's **immutable** `str`/`bytes`, which have no wipe hook:
the caller's plaintext `str`, the base64 marker `str` we return (ciphertext only — no plaintext PHI), the
`bytes` `cryptography` hands back from `decrypt`, and the transient `bytes(dek)`/`bytes(key)` copies the
`AESGCM`/HKDF constructors consume — plus **`cryptography`'s internal OpenSSL `EVP` key copy**, which we
cannot address. These linger in the interpreter heap until GC/reuse (they may surface in a heap dump or be
paged to swap), so the residual survives even when the KeyProvider seam is pointed at an external
HSM/KMS/Vault — envelope decryption protects the **root KEK**, not the unwrapped DEK the bulk AES-256-GCM
path holds. What we *do* enforce regardless: the DEK is never logged, never put into an exception message,
and never serialized — only its SHA-256 **fingerprint** (`key_id`) is ever surfaced (§3, §6). This is the
standing **ASVS 11.7.1 / CWE-316 / WP-BL3-28** residual: full in-use memory *encryption* is a host/OS
capability (Intel TME / AMD SEV / confidential VMs), not something an application library can provide, so
it is carried as a **stated deployment requirement** (§10) accepted via a signed risk-acceptance
(ASVS-L3-RISK-ACCEPTANCE-REGISTER.md theme 5), not code.
The compensating controls are the documented restricted-service-account + volume-encryption posture (§10)
on a single-tenant host: keep the decrypted-secret window inside an OS-isolated process whose memory and
swap an attacker cannot reach without already owning the host. **CAUTION: both halves are
operator-asserted and engine-unchecked — say so whenever this is offered as compensating.** §2 records it directly: there
is **no** `[security].volume_encryption_declared` setting at HEAD and **nothing in the engine verifies
that FDE is on**. So this mitigates only where the operator actually applied it, and the engine cannot
tell you whether they did. *(Qualified 2026-08-02: the sentence previously read as though the posture
were a control the product supplies. A compensating control must not rest on a false premise —
`CLAUDE.md` §11 — and an unenforced prerequisite offered as a control is that premise.)*

**Since [ADR 0152](adr/0152-in-use-data-protection-for-phi-platform-memory-encryption-attestation-asvs-11-7-1.md)
the residual is *measured and surfaced*, not only asserted `[BUILT]`.** Three changes, none of which
alters the residual above: (a) `serve` suppresses Windows crash dumps of the engine process, closing the
path by which that heap — plaintext bodies, the unwrapped DEK — is written to a file outside this
document's inventory (machine-policy half: `install-service.ps1 -SuppressCrashDumps`, see
[SERVICE.md](SERVICE.md)); (b) `GET /security/posture` carries a **report-only** platform read-out
(`memory_encryption_self_reported_capability` / `_active`), which is a self-report and **satisfies
nothing** — the body carries its own `memory_encryption_note` saying exactly that; (c) an **exposed**
PHI instance that has not declared `[security].memory_encryption_operator_declared` **warns at every
start**, and refuses only if the estate opts in via `[security].require_memory_encryption_declaration`.
That turns the deployment requirement from prose into a declaration of record with a standing warning
where it is absent.

**This document does not pre-empt the scorecard.** 11.7.1 is scored **`na`**: the requirement's verb is
*"full memory encryption is in use"* — a property of the hosting substrate, which
[`ASVS-ASSESSMENT-METHOD.md`](ASVS-ASSESSMENT-METHOD.md) §2 places outside the assessed software, so
rule 1 takes it out of scope. Re-scoring remains an owner decision rather than a side effect of
shipping a build.

**NOTE: the record is the scorecard itself** — `docs/security/asvs-scorecard.toml`, rendered and CI-gated
([ADR 0156](adr/0156-asvs-scorecard-as-data-a-derived-count-verified-evidence-anchors-and-a-fail-closed-drift-gate.md))
— **never a prose assessment.** ADR 0156 replaced the dated-document lineage precisely because prose
asserts facts about code and the code moves; do not cite a dated assessment file as the verdict of
record. *(This paragraph previously did exactly that, naming a dated assessment and reporting a `Fail`
that the record no longer carried.)*

**An out-of-scope verdict buys nothing operationally**, which is the point of §2.1: the CPython-heap
residual above is unchanged either way, and a deployment still needs the host-side control. Rung 3
(SEV-SNP/TDX plus a verified CPU-signed quote) remains unbuilt.

### The restore staging lifecycle

What happens to a `mefor-restore-*` staging directory once `messagefoundry restore` has made it
(ADR 0049, BACKLOG #1717). Where it lives, what it holds and what the engine applies to it are
stated in [§2's `mefor-restore-*` row](#2-where-phi-lives--data-at-rest-inventory); the backup and
verify staging rules this section cites are in §2's `mefor-backup-*` / `mefor-verify-*` row.

**Removal and teardown.** It is removed on success, on a refusal and on any other failure, but
**not** on a crash or `SIGKILL`, which leaves it with its lock released. A teardown that fails, as
on Windows when a scanner or the indexer still holds a staged file open, empties each file it can in
place and re-marks the directory for the sweep, under the rules §2's backup and verify row states
for that staging: a hard-linked file, such as the extracted store once the store is placed by a
link, is reported, never truncated.

**Spare markers (BACKLOG #5617).** Just before the hard link that places the store, the restore
writes a marker beside the extracted store, `<name>.mefor-spared`, reading `restored-store`, so that
no process crash leaves that name a second name for the placed store with no marker. The marker's
bytes are flushed to disk before the link, and on POSIX so is the rename that puts it in place. A
power loss can still keep the link and lose the marker, at least on Windows, which offers no
directory flush through `os.open`; on POSIX where that flush fails, which is logged at WARNING; and
where a flush that succeeds does not force the write to the storage medium, as on macOS without
`F_FULLFSYNC`. Where the marker cannot be written, the restore refuses with kind `destination` while
nothing is placed. A placement that falls back to a copy first removes the marker, or rewrites it to
read `released` where the removal is refused, and where neither lands refuses with kind
`destination` while nothing is placed. A crash between the marker's write and the link leaves a
marker on a staged store that holds the whole decrypted store and is no name for any placed store;
the operator deletes it by hand. Once the store is placed, the restore removes the extracted store's
own name, then the marker. Where that unlink is refused after a link placement, the marker stays. A
file whose marker beside it reads anything but `released` may hold decrypted data until the
operator deletes it by hand; which files a teardown spares by their markers is stated at the end of
this paragraph. Where the name is no longer a name for a placed store, at least where the placement
failed, where it placed a copy, and where the rollback removed the placed store before the teardown,
the marker is removed, or where that is refused rewritten in place to read `released`. The teardown
never empties a marker that reads `released`, or one it cannot read at that moment, which it reports
instead. Where neither the removal nor the rewrite lands, the restore logs it at ERROR, and that
run's teardown still empties the file. Where a failed restore's rollback could not remove the placed
store either, the marker reads `rollback-failed`, the restore logs it at ERROR and exits non-zero,
and that file still holds the whole decrypted store once the operator deletes the placed store.
Where the rollback removes the placed store only after the teardown has spared that file, the
restore removes the file too if it can, and otherwise the marker reads `rolled-back` and the restore
logs it at ERROR. Every teardown that spares a file logs it at ERROR, and a restore's refusal names
its staging directory and each file it spared there, and asks the operator to delete the directory.
Where a relabel to `rollback-failed` or `rolled-back` does not land, the restore tries to remove the
directory's `.lock-held` marker, which a sweep needs before it takes a directory; its `.lock` stays,
so a config walk still prunes the directory. A removal that fails is logged at ERROR. The directory
stays sweepable in at least that case. The code, in `messagefoundry/pipeline/dr_backup.py`, is the
source of record for which files a teardown spares by their markers, the teardown a sweep runs
included. Which directories a sweep takes at all is the lock-and-owner rule under *Sweeps* below.

**Exit codes.** When a restore's own teardown cannot remove its staging directory, and the
teardown's emptying pass could not empty a file in it, `restore` exits non-zero and names the
directory: after a whole restore, `restore cleanup failed (cleanup)`, with what the restore placed
left in place rather than rolled back (BACKLOG #5097); after a refusal, that refusal's own message,
including one an `OSError` met on its way out, and after an `OSError` with no refusal behind it,
`restore failed (restore)` carrying its error, each with the partial restore rolled back as usual.
Any other exception, at least, carries the directory as a note on its traceback.

**Sweeps.** Each restore sweeps the directory it stages in, before its decrypt, of what a dead
restore, backup or verify left there, by the lock-and-owner rule of §2's backup and verify row, and
so does a backup whose staging root is that same directory, but only where the backup's account is
the leftover's owner: a restore an operator ran under their own account leaves one the service
account's backup logs at WARNING on each run and leaves in place. A re-run is not refused for one,
except where it sits inside `--config-to`, which it then makes non-empty, and that refusal names
`--config-to` rather than the leftover. A leftover inside a config directory a later backup bundles
is pruned from that backup's config walk while it holds its `.lock` file, as a `mefor-backup-*` or
`mefor-verify-*` dir is (`_is_staging_dir`).

**Still unbounded, at least:** a staged store a spare marker records, until the operator deletes
it; a leftover when no later restore stages in, and no backup sweeps, the same directory; and each
case §2's backup and verify row lists for its own dirs.

### 3.x The cryptographic-agility seam — what may be swapped, and what may not

**Ruled 2026-08-11 (ASVS 11.2.2).** The requirement asks that cryptography be "reconfigured, upgraded,
or swapped at any time". That sentence has two readings and they cost very different things, so the
project commits to one of them **explicitly** rather than leaving a reader to infer it:

- **What is committed — RELEASE-swappability.** A *release* of MessageFoundry can change an at-rest
  algorithm without a data migration and without leaving unreadable ciphertext behind.
- **What is NOT committed — RUNTIME reconfiguration.** An *operator* cannot select an at-rest
  algorithm on a running instance, and this is a deliberate refusal, not an unbuilt feature. See
  "Why runtime selection is refused" below.

**The three properties that make release-swappability real** — each verified against the shipped code
rather than asserted:

| Property | Where | What it means for a swap |
|---|---|---|
| The stored value is **self-describing** | `mfenc:v2:<alg>:<key_id>:<b64>` (`store/crypto.py`) | A reader knows which algorithm produced a value without being told out of band, so old and new can coexist in one column during a rollover. |
| The reader **fails closed** on anything it does not know | `Cipher._parse` raises `CipherError` on an unknown version *or* an unknown `alg` | An unrecognised algorithm is refused, never silently mis-decrypted or skipped. A downgrade cannot pass as a read. |
| Re-encryption is **driven and resumable** | `messagefoundry rotate-key` | The swap has an executable migration path; an interrupted run accounts for what it already re-encrypted rather than starting over or double-counting. |

`mfenc:v4` is the **shipped default** writer (`[store].aad_bind` defaults `true`), so these properties
describe the format a new deployment actually writes — not an opt-in path. It carries the same `alg`
segment `mfenc:v2` introduced, and adds the store salt (ADR 0196). `mfenc:v2` is decode-only now, and
`mfenc:v1` remains the frozen writer that `aad_bind = false` selects.

**Why runtime selection is refused, stated as a cost rather than a gap.** An algorithm identifier in
this system is read from three places: configuration (the *operator* chooses), the wire (a token
*minter* chooses), and **stored data** — the `alg` segment `mfenc:v2` introduced and `mfenc:v4` keeps, which means *whoever can write a
store row* chooses. Registering a second at-rest algorithm puts a selector in that third and most
exposed class, converting a fail-closed one-way dispatch into a two-way one keyed on attacker-writable
data. The agility the requirement asks for would be bought by creating a downgrade surface, and on
this trade the project takes the refusal.

**THE HONEST LIMIT, and it is the part a reader should take away:** the seam covers the **at-rest
value core**. It does **not** cover the **audit MAC or its KDF**, which have *no version
discriminator in this seam's sense*: no `mfenc`-style marker sits on the audit-chain path. Since
BACKLOG #3420 each genesis and range record of the chain, and each edit-resend body digest, names its
MAC and its HKDF labels. A name other than the one this release compiles is refused (ADR 0193,
amendment 2026-10-20). That is a label, not a swap. The release compiles one audit scheme per key
kind, so the stored name selects nothing, and the downgrade surface above does not open there.
Changing the audit MAC still needs a release that compiles a second scheme, which is undesigned. Any
future claim that this project "has crypto agility" must exclude the audit chain or be false.

---

## 4. Data in transit

**`[MIXED]`**

| Path | Today | Plan |
|---|---|---|
| MLLP inbound/outbound | Plaintext by default; **MLLP-over-TLS (TLS 1.2+, server-cert verify + hostname, opt-in mTLS) when `tls=true`** `[BUILT — WP-13b]`. A non-loopback plaintext MLLP listener is **refused at startup** (exposed-gate, ADR 0002 §0) unless `tls=true` or a per-connection `tls_hop_attested` with its mandatory reason. Under `[security].enforcement = warn`, `serve --allow-insecure-bind` (or `[security].require_encryption_for_remote = false`) also permits it. Under the default `enforce` both are inert. | — |
| File connector | Plaintext `.hl7` on disk/share | Rely on volume/share encryption; SFTP later |
| Engine API ↔ console | **The engine always serves TLS** ([ADR 0172](adr/0172-the-engine-always-serves-tls-minting-a-self-signed-certificate-on-first-run.md)) `[BUILT]`, loopback included. An operator certificate (`[api].tls_cert_file`, WP-13a) wins; with none set, the engine mints a self-signed placeholder on first run. Off loopback, `serve` refuses that placeholder. Only `[security].enforcement = warn` with `--allow-insecure-bind` (or `[security].require_encryption_for_remote = false`) accepts it. So an exposed bind needs an operator certificate, with or without a trusted reverse proxy that terminates TLS upstream (`tls_terminated_upstream` + `trusted_proxies`, WP-15) in front of it. That proxy is the one topology where the engine itself serves plaintext: with no `tls_cert_file`, the proxy-to-engine hop is plaintext, and [SECURITY.md, Plaintext proxy hop](SECURITY.md#plaintext-proxy-hop) says when `serve` accepts it. HSTS engages on `https`; forwarded headers are trusted only from `trusted_proxies`. | — |
| AD / LDAP auth | **LDAPS** with cert verification (`ad_tls_verify`) `[BUILT]`. No LDAP referral is followed, so the bind credentials never leave this hop for a referred host; a referral refuses the sign-in (BACKLOG #2530, 2026-09-30). A multi-domain forest would need a global catalog or a search base in the bound controller's own domain. | — |
| PostgreSQL / SQL Server backend | TLS-to-DB on by default (`[store].encrypt`), server cert **validated** (`trust_server_certificate=false`) `[BUILT]`. Trust a private/internal DB CA without disabling validation via `[store].ssl_root_cert` file-pin (Postgres CA-bundle; on SQL Server it is instead a pin of the server's own certificate, ODBC 18.1+ `ServerCertificate` sent with `Encrypt=strict`, see [`CONFIGURATION.md`](CONFIGURATION.md)) **or** a Windows machine certificate store CA import; which store each CA goes into, and what each store is a trust anchor for, is in [`DEPLOY-SERVER-DB.md`](DEPLOY-SERVER-DB.md) section 5.2. | — |

**Hard rule:** never bind the API to `0.0.0.0` (or any non-loopback interface) without an operator
certificate, whether or not a declared TLS-terminating proxy is in front of it. On the self-signed
placeholder, no client can tell the engine from an on-path attacker unless it pins that exact
certificate. Behind a declared proxy with no operator certificate, the proxy-to-engine hop is
plaintext, and securing it is the site's job (the Engine API row above).

**DB-TLS CA trust + rotation `[BUILT — runbook]` (NIST SP 800-52r2; HIPAA §164.312(e)(1); CWE-295).**
Validating the DB server certificate against a private/internal CA needs that CA trusted, and rotation
needs a make-before-break overlap so no connection fails validation mid-swap. The operator procedure —
machine-store CA import ([`scripts/service/import-db-ca.ps1`](../scripts/service/import-db-ca.ps1)) and
add-new-then-remove-old CA/cert rotation for both backends — is in
[`DEPLOY-SERVER-DB.md` §5](DEPLOY-SERVER-DB.md#5-db-tls-trust-import-the-db-ca--rotate-certificates).
Never remediate a chain-build failure with `TrustServerCertificate=true`.

**Phase 2 transport `[BUILT]`.** In-process API/WebSocket TLS (P2-1), MLLP-over-TLS (P1-4), and a
reverse-proxy / forwarded-header alternative are built under
[ADR 0002](adr/0002-phase2-transport-security-and-strong-auth.md) (*Accepted*). The Engine API row
of the table above states the API hop's posture: the engine always serves TLS
([ADR 0172](adr/0172-the-engine-always-serves-tls-minting-a-self-signed-certificate-on-first-run.md)),
and a declared upstream terminator is the one exception. This paragraph read `[ROADMAP]`, designed
and *Proposed* until 2026-10-10 (BACKLOG #1133).

**Key-exchange parameters `[MIXED — on Python 3.14 X25519MLKEM768 is the one hybrid group negotiated,
where the linked OpenSSL is 3.5 or later and the peer offers it; the group pin is INERT until Python 3.15]` (ASVS
11.6.2; NSA advisory PP-26-4956, action 2).** This paragraph is the one statement of what the engine's
TLS contexts negotiate for key exchange. The code is
[config/tls_policy.py](../messagefoundry/config/tls_policy.py): `APPROVED_KEX_GROUPS`, `harden_kex_groups`
and `kex_groups_report`, which `GET /security/posture` returns as `kex_groups`.

- **At a TLS 1.3 floor, the floor guarantees forward secrecy, unless the host OpenSSL configuration
  sets `AllowNoDHEKEX`; at a TLS 1.2 floor, the suites do.**
  TLS 1.3 key exchange is ephemeral: (EC)DHE, finite-field DHE, or a hybrid group. OpenSSL does not
  accept a PSK-only TLS 1.3 resumption, which has none, unless `SSL_OP_ALLOW_NO_DHE_KEX` is set, and
  the engine sets it nowhere and does not clear it. So at the API's default floor,
  `[api].tls_min_version = "1.3"`, the floor is what guarantees it, where no host OpenSSL
  configuration sets that option (`Options = AllowNoDHEKEX`), which would apply to every context. A TLS 1.2 floor alone does not exclude static-RSA key transport.
  There, what excludes it is the approved suite list each built context narrows to
  (`narrow_to_approved_suites`, whose docstring says which contexts) and the `tls_ciphers`
  validator below.
- **The approved list prefers the hybrid ML-KEM groups (BACKLOG #8724).** `APPROVED_KEX_GROUPS` is two
  tuples in OpenSSL 3.5 syntax: `X25519MLKEM768`, `SecP384r1MLKEM1024` and `SecP256r1MLKEM768`, then
  `X25519`, `secp384r1`, `secp256r1` and `secp521r1`. A client sends key shares for `X25519MLKEM768`
  and `X25519`. NSA advisory PP-26-4956 action 2 asks TLS to use a hybrid key exchange per IETF RFC
  10024, whose groups these three are. The same action asks for TLS 1.3, which
  `[api].tls_min_version` ([CONFIGURATION.md](CONFIGURATION.md)) carries, and for the removal of
  weaker curves and deprecated DH. This list removes the finite-field groups from TLS 1.3 only and
  keeps the weaker curves, for partners that offer nothing else. **`secp521r1` is a deliberate
  widening** over the previous list, kept by decision d20261205T034021874-c81679: at TLS 1.2 the
  `supported_groups` extension also limits which ECDSA certificate curves a peer may present
  (RFC 8422), so once the pin takes effect, a list without `secp521r1` would fail an engine
  client's TLS 1.2 handshake with a server whose certificate is on P-521, as measured below.
  `tests/test_tls_policy.py` reds if either list drops it. It does not govern TLS 1.2 DHE: the
  approved TLS 1.2 suite list still holds `DHE-RSA-AES256-GCM-SHA384`, so on 3.15 an engine client
  at a TLS 1.2 minimum would still negotiate 2048-bit finite-field DH with a server that offers only
  that suite (measured 2026-12-04 with `s_client` carrying the pin). It is not CNSA-compliant and
  does not claim to be: CNSA 1.0 permits only P-384 for ECDH, and the list also accepts `X25519`,
  `secp256r1` and `secp521r1`. **Which group wins inside a tuple, as a server:** OpenSSL 3.5 takes
  a group in the tuple the peer sent a key share for; failing that, the server's own order decides,
  because CPython sets `OP_CIPHER_SERVER_PREFERENCE` on every context. So `SecP384r1MLKEM1024`, the
  CNSA-aligned hybrid, is negotiated with a peer that sends its key share, or that offers it and
  not `X25519MLKEM768`. A peer that lists both and sends no hybrid key share gets `X25519MLKEM768`.
  Measured 2026-12-04 with `s_server -serverpref`, which is how `tests/test_tls_kex_hybrid.py` runs.
- **On Python 3.14 the list is INERT and the groups are inherited.** `SSLContext.set_groups` is a
  Python 3.15 API, so `harden_kex_groups` pins nothing and returns `None`, and every built context
  keeps the linked OpenSSL's default group list. With OpenSSL 3.5 or later, and no host OpenSSL
  configuration that changes that default, a server context negotiates `X25519MLKEM768` with a
  peer that offers it. It refuses a peer that offers only `SecP384r1MLKEM1024` or only `SecP256r1MLKEM768`, which are
  not in OpenSSL 3.5's default list. Measured 2026-12-04, CPython 3.14.7 / OpenSSL 3.5.7, against
  the engine's own API server context, the first by `tests/test_tls_kex_hybrid.py`. OpenSSL added
  the ML-KEM groups in 3.5, so with an older linked OpenSSL no hybrid group is offered or accepted.
  The inherited default is also wider than the approved list: it accepts at least `ffdhe2048` and
  `ffdhe3072`, as `test_which_kex_groups_the_built_context_actually_accepts` in `tests/test_api_tls.py`
  measures at a TLS 1.3 server minimum, and `X448`, measured once with `s_client` the same day. NIST
  SP 800-57 Part 1 rates a 2048-bit finite-field group at 112 bits of security strength. Do not
  describe the groups as pinned while `harden_kex_groups` returns `None`.
- **The pin reaches only contexts built through a site that calls `harden_kex_groups`.** Read
  2026-12-04 by searching for that call: at least the API/WebSocket listener, the MLLP server and
  client contexts, both DICOM contexts, the remote-file FTPS context, the LDAPS and Vault contexts,
  the SMTP context and the `verify` smoke check call it. At least these build a TLS context without
  it, so on Python 3.15 they still carry the linked OpenSSL's default group list, with what the
  bullet above says it accepts: the REST and SOAP connectors, the OIDC HTTP opener, the PostgreSQL
  store, the syslog forwarder, and the HTTPS handlers from `build_asserted_https_handler` and
  `build_anchored_https_handler`. `kex_groups_report` probes one context through
  `harden_kex_groups`, so a `pinned` reading speaks for the first list only.
- **On Python 3.15 the list is pinned on the contexts the bullet above names first.** Measured 2026-12-04 with the `openssl` 3.5.7 `s_server`
  and `s_client` carrying the exact string, since no interpreter here can pin it yet. As a server, it
  negotiates a hybrid group with any peer that offers one, even where the peer's key share is
  classical, at the cost of one HelloRetryRequest; inside a tuple, the bullet above says which group
  wins. A classical-only peer negotiates a group it offers. A peer offering only `secp521r1` connects, which the
  previous list (`X25519:secp384r1:secp256r1`) refused. A peer offering only finite-field groups is
  refused. As a client it offers both key shares, so the server decides: it negotiated
  `X25519MLKEM768` with a server that prefers a hybrid group, and `X25519` with an `X25519` server
  or with a hybrid-capable server that prefers `X25519`, all without a HelloRetryRequest; a server with only `secp256r1` or
  `secp384r1` costs one, as it did under the previous list, and one with only `secp521r1` costs one
  where the previous list failed the handshake. At TLS 1.2 it reaches a server whose ECDSA
  certificate is on P-256, P-384 or P-521. The previous list failed every TLS 1.2 handshake with a
  P-521 ECDSA server, for the reason the approved-list bullet above gives.
  `tests/test_tls_kex_hybrid.py` repeats these handshakes with the `openssl` command, not with
  an engine-built client context, and it skips wherever that command is older than 3.5, so a green
  run there has not repeated them.
- **An OpenSSL older than 3.5 gets the classical groups.** OpenSSL refuses a group list naming a
  group it does not know as a whole (measured on 3.5.7 with an unknown name), and an older OpenSSL
  knows no ML-KEM group. So `harden_kex_groups` then pins the classical tuple alone, logs that once
  per process, and `kex_groups_report` reads `classical only`. Not measured on an older OpenSSL.
- **The ClientHello is larger.** The two key shares make it 1,447 bytes, against 219 under the
  previous list, as measured above. OpenSSL 3.5's default list already sends a ClientHello of the
  same size (1,449 bytes), so on Python 3.14 nothing changes. A legacy middlebox that drops a
  ClientHello of that size would fail the hop; no engine setting removes the hybrid groups, so the fix
  is at the middlebox.
- **`tls_ciphers` is validated, not trusted.** An operator `[api].tls_ciphers` string is rejected at
  config load if it would admit a **non-forward-secret** (static-RSA/DH) suite, so a misconfiguration
  cannot widen the key exchange below policy.

No static-DH parameter files are used, and at-rest key material is a pre-shared secret (§3), not
negotiated — so the only key exchange in the system is inside TLS, with the parameters above. Material
once the API/MLLP binds off-loopback (when the engine terminates TLS).

**Handshake signature schemes `[PARTIAL — the SHA-224 pin acts on Python 3.15 only]` (ASVS 11.4.1,
BACKLOG #1171).** By owner ruling of 2026-09-29, every context the engine narrows drops the three
SHA-224 signature schemes where the interpreter can: `narrow_signature_algorithms` in
[tls_sigalgs.py](../messagefoundry/tls_sigalgs.py), which `config/tls_policy.py` re-exports. On Python 3.14 it changes nothing,
so those contexts still offer and accept SHA-224. On 3.15 they stop, unless the linked OpenSSL is
older than 3.4. The LDAPS hop is reached too, since BACKLOG #2494, and so are the apiclient's and
the tray probe's client contexts, since BACKLOG #3414. That function's docstring is the one
statement of what it does, what else it changes, and what it cannot reach.

**Outbound destination allowlist `[BUILT]` (WP-11c).** The `[egress]` section
([CONFIGURATION.md](CONFIGURATION.md#egress)) is a **fail-closed**, **deny-by-default** allowlist for
where the engine sends, with at least `allowed_mllp` (host / host:port) and `allowed_file_dirs`
(directory prefixes) among its lists. Enforced at config **load/reload + start** against the resolved
(`env()`-substituted) destination — a non-allowed destination is refused (`WiringError` → 422 /
refused reload, logged), so a fat-fingered or hostile destination can't exfiltrate PHI.
[CONFIGURATION.md](CONFIGURATION.md#egress) states what an empty list does, the audited opt-out, and
`serve`'s startup gate. The webhook/SMTP alert sinks keep their own `[alerts]` host
allowlists; the [logging inventory](#logging-inventory-1611--1623) row for the webhook (row 10)
says which values admit every host, and row 11 that the SMTP list reads the same way. They send
no message-body field, but some alerts carry free-text detail; rows 10 and 11 of that inventory
say what.

---

## 5. Access control, authentication & authorization

**`[BUILT]`**

Full model: **[SECURITY.md](SECURITY.md)**. PHI-relevant facts only here:

- **Authentication is required** for the running service; the only no-auth path is the in-process
  embedding factory used by tests, never reachable over `serve`.
- **RBAC, deny-by-default.** Viewing PHI is gated by dedicated permissions: `messages:view_raw`
  (raw body) and `messages:view_summary` (patient summaries). Holding neither means no PHI access.
- **Sessions** are opaque server-side tokens (store keeps only the SHA-256), with idle (30 min) and
  absolute (12 h) timeouts; a password change or a local disable revokes sessions at once. Some
  paths lag a revocation. A running bulk export keeps going. A change made in Active Directory, or
  to the AD group maps, can wait for the reconciler, the next login or the session cap. A user
  dropped from their last scope-mapped AD group would keep the old channel scope in live sessions,
  and any PHI view it carries. That would last until their next login, within the session cap. See
  [SECURITY.md](SECURITY.md#a-revoked-privilege-reaches-the-next-request-with-exceptions-asvs-832).
- **Local passwords** are argon2id; lockout after 5 failed attempts. AD users bind over LDAPS.

### Browser ops dashboard (`/ui`, ADR 0065) — `[M1: read-only; pending owner ASVS sign-off]`

The engine serves a same-origin, **read-only** browser ops dashboard under `/ui`. It is **on by default**
(`[security].serve_web_console`, ADR 0143 — the console is the operator UI, effectively core; disable with
`serve_web_console = false` to shrink to a JSON-only surface). Default-on applies to **local loopback**
binds; on an exposed instance a default-on console auto-degrades to JSON-only unless explicitly enabled
with TLS + a public origin. It is a client of the existing API and reuses every server-side PHI
control unchanged (`messages:view_raw`/`view_summary` RBAC, field-level redaction, the per-access
`message_view` and `message_body_view` audits, the `require_phi_read` throttle). The browser-specific PHI rules:

- **No PHI in browser storage.** The session token lives in an **HttpOnly + SameSite=Strict** cookie
  JS cannot read (`mf_session`). **One** thing is written to `localStorage`, deliberately and
  PHI-free: per-table column widths and visibility, under the `mfcols:v2:` prefix
  (`messagefoundry_webconsole/static/app.js`), keyed by pathname and table ordinal. They are
  operator display preferences, carry no message content, and are the reason
  `Clear-Site-Data` is sent as `"cache"` and not `"storage"` on logout
  (`messagefoundry_webconsole/_auth.py`). Nothing else is written to `localStorage`, and nothing
  at all to `sessionStorage` or `IndexedDB`; `tests/test_browser_storage_doc_drift.py` reds if
  the console writes a prefix this sentence does not name.
  **This bullet asserted the opposite until BACKLOG #1186 corrected it**, saying nothing was
  written to any of the three. The column preferences had shipped since 2026-07-07 and no test
  read this sentence, so the claim was false and nothing could red on it.
- **No operator-typed search term in a URL** (BACKLOG #1184, ASVS 14.2.1). `content` and `field_value` are declared on no GET signature — not `/messages/search`, `/messages/export`, `/uploads/{file_id}/messages`, nor either console twin — and travel in a POST body instead; `tests/test_content_search.py::test_no_get_or_head_route_declares_a_phi_needle_parameter` walks both planes' route tables and reds if either name is declared on a GET or HEAD again. What a `/ui` GET still declares is engine-minted ids, structural locators (`field_path`, an HL7 path such as `PID-3`, never a value), bounded enums, paging integers and the low-sensitivity `control_id`/`message_type` keys of §2. No *message body* is ever placed in a URL, and `Referrer-Policy: no-referrer` is set. **Retracted here, because this bullet asserted the opposite until #1184 landed:** until then the console's search and uploaded-log browse did take the needle as a query parameter, so a search URL could carry a patient identifier into history, bookmarks and `Referer`. What survives that removal is a log residual rather than a URL the product emits — §7 states it.
- **No caching.** Every `/ui` HTML response and every PHI JSON read is served `Cache-Control: no-store`,
  so a browser/proxy never retains a message body on disk. The covered set is the PHI-read route
  families — `/messages*`, `/dead-letters*`, `/search*`, `/logs*`, `/uploads*` (`_NO_STORE_PREFIXES` in
  `api/app.py`) — plus exact route templates in `_NO_STORE_ROUTE_PATHS`. Those are mostly responses
  that carry a rated field under a monitoring permission. At least these: the event log, the alert
  list and its four mutation replies, `GET /connections` and `GET /connections/{name}/metadata`.
  `tests/test_no_store_phi_coverage.py` walks every registered route. It fails when a PHI-gated route,
  or one whose response projects a PL-1/PL-2/PL-3 column, lands outside that set. That is what keeps
  a new PHI surface from shipping header-free, the way `/search/layered`, `/logs/tail` and
  `/uploads/{file_id}/messages` each did. Credential-bearing replies are served `no-store` because
  their response model subclasses `CredentialReply`: a session token, a staged TOTP seed, recovery
  codes, a temporary password. The engine's route class adds the no-store step to every route
  returning one, so no route declares it (BACKLOG #2372). `tests/test_credential_reply_no_store.py`
  drives each of those routes, and fails when a model with a credential field name is unmarked.
  **What the two tests cannot see.** The route test reads a field only when its name is a rated
  column's name. The credential test reads only the credential field names it lists, so an unmarked
  model returning a credential under a new name escapes it. A route outside the prefix families
  with no response model is outside both. Those shapes rest on review.
- **Audited raw view only.** A raw message body is shown only via the same audited body fetch the
  JSON API serves at `GET /messages/{id}/raw` (record_view + a tamper-evident `message_body_view` audit
  row whose `surface` is `console`); there is no second, unaudited PHI render path.
- **The body and the summary appear only on an explicit act (BACKLOG #2346, ASVS 14.2.6).** Opening
  a message at `/ui/messages/{id}` shows its metadata with the summary masked and no body. That is
  where the dead-letter "view" link, the redirect after a replay or an edit-resend, and a typed bare
  URL land. The message list and content search link from the masked summary to
  `/ui/messages/{id}/summary`, which reveals the summary. The detail page's "Show raw message" link
  is `/ui/messages/{id}/body`, which shows the body and the summary. The parse-tree and edit pages
  exist to show the body. What each message route reveals is declared once, in
  `routes.core.UI_MESSAGE_REVEALS`. The console's body helper refuses a route that does not
  declare `body`, and a source test fails if a route handler calls the engine's open or body
  fetch around those helpers. A detached attachment has its own audited download route and no
  row in that table. The error text follows the same rule (BACKLOG #2436, owner ruling R12): the
  message's error, each delivery's last error and each event's detail show as `****` with a
  "Reveal" link to `/ui/messages/{id}/errors`, and the dead-letter list links each masked last
  error to the same route. No other console route in that table declares it, the body reveal
  included. The JSON plane is its own question: it masks the same text on the open and on the
  message and dead-letter lists, and at least `GET /messages/{id}/responses` (the captured
  reply's `detail`) can carry a similar string unmasked, under its own gate.
  **The event and alert reasons follow the same rule (BACKLOG #2443, owner ruling R12).** A
  delivery failure writes its `safe_exc()` text into a `connection_lost` event's reason and a
  `connection_error` alert's reason, and other `safe_exc` reasons (at least the MLLP, raw-TCP and X12
  listeners' `handler_error` and the FILE source's quarantine events) share those columns. `/ui/events`,
  `/ui/connection/{name}` and `/ui/alerts` show each reason as `****` with a "Reveal" link to
  `/ui/events/{id}/reason`, `/ui/connection/{name}/events/{id}/reason` or
  `/ui/alerts/{id}/reason`. Each reveal returns that one reason whole and is audited. The next bare
  load is masked again. A role without `messages:view_summary` sees no reason and no link, but
  still sees each event's kind and each alert's type and state, so an operator can tell that a
  connection went down. For events that is the built-in Viewer, Deployment, Coding and Auditor
  roles, which hold `monitoring:read` and no PHI permission. The alert page and `GET /alerts/active`
  also need `monitoring:diagnose`, which only the built-in Operator and Administrator hold, and
  both hold `messages:view_summary`; so among alerts the mask binds a custom role granted
  `monitoring:diagnose` without it, and those four built-in roles do not reach alerts at all.
  **`CapturedResponseInfo.detail` is outside R12, and that is recorded, not overlooked.** R12
  covers console pages and leaves API-only fields out. No console page renders that field. It
  reaches only a caller of `GET /messages/{id}/responses`, which already requires
  `messages:read` + `require_phi_read`, nulls it without `messages:view_summary`, and audits
  every read as `response.read`. On the JSON plane the request is itself the act.
  A reveal is a request, never a setting, so it does not carry to the next page.
  The reveal addresses are ordinary GETs. Going back to one (history, a restored tab) is usually
  a new request, audited and charged like the first, but a browser may also redisplay the page
  from its back-forward cache without asking the engine, and then nothing is audited.
  The test harness does the same with a Show body button. It has no error-text reveal: it shows
  the mask, and the error text is read in the web console.
- **Attachments are neutralized at serve; the stored document is never rewritten.** A detached document (ADR 0105) is a
  verbatim clinical payload carrying its own attacker-influenced `OBX-5.2` MIME label, and the
  preserve-the-original invariant forbids editing the stored bytes — so the browser-safety control runs
  at *serve* time, not on the stored document. The served `Content-Type` comes from an **allow-list** of
  inert types matched case-folded and exactly (`api/app.py`); a browser-active label such as `text/html`,
  `image/svg+xml` or `application/hta` is simply not on it, so it is declared `application/octet-stream`,
  and the same table gives the download name a `.bin` extension instead of `.svg`/`.html`/`.hta`. The
  response carries `Content-Disposition: attachment`, `X-Content-Type-Options: nosniff` and
  `Content-Security-Policy: default-src 'none'; sandbox; frame-ancestors 'none'; base-uri 'none'` on both the
  JSON route and the `/ui` delegate.
  No served representation can execute in the application origin, and
  none can be framed -- `frame-ancestors` is named in that policy rather than left to the API's
  header floor because it takes no fallback from `default-src` (ASVS 3.4.6). Trade-off: `svg`/`html` attachments no
  longer preview in the browser; the bytes are unchanged and still downloadable, since the allow-list
  governs the declared type and never whether the file is served. An SVG is the exception: the route
  serves a copy rebuilt from a tag and attribute allow-list, or refuses with HTTP 422 one it cannot
  vet, and the stored value stays verbatim either way. A document that is not an SVG but carries
  an SVG element, or an SVG- or HTML-labelled body with an `svg` start tag in the bounded head past leading text, is refused the same way. What counts as an SVG, and what is kept or
  refused, is recorded once, in ADR 0105's 2026-09-28 amendment.
- **XSS-safe rendering.** All HL7/message content is escaped by an autoescape-by-default renderer and a
  strict CSP (`script-src 'self'`, no `unsafe-*`); attacker-influenced HL7 cannot execute in the DOM.
- **Residual (documented, not a claimed control):** a shared clinical workstation, browser devtools, or a
  malicious browser extension can observe on-screen PHI while a session is open — the same physical/endpoint
  exposure any operator screen has. Restrict `/ui` to managed hosts; it never binds off-loopback without an
  operator certificate (refused even under `--allow-insecure-bind`).

> **Scope:** M1 is read-only. Safe operator actions (replay, start/stop) + a CSRF token stack land in M2;
> the `/ws/stats` browser channel and any parse-tree endpoint are also M2. A full ASVS L3 re-assessment of
> the flipped cells (V3 session-mgmt, 14.3.2/14.3.3, 3.4.3) is pending owner sign-off (see ADR 0065).

---

## 6. Audit & accountability

**`[BUILT]`** (one cleanup)

Every PHI access is recorded in the append-only `audit_log` with the **acting user**:
`message_view` (opening one message, with `revealed` listing which of `summary` and `metadata`
that open returned complete), `message_body_view` (its raw body, with a `surface` naming
which client asked: `harness`, `apiclient` or `api` as the HTTP caller declares it, or `console`,
which the engine records itself for the web console), `summary_access` (patient summaries) and
`attachment_download` (a detached document's bytes, with `"served": "sanitized-svg"` when they
are a sanitized copy). A refused download is not an access, since it serves nothing, and writes
`attachment_download_refused` with a `reason` (BACKLOG #2387). These sit beside the auth and admin
events listed in [SECURITY.md](SECURITY.md). Each row carries actor, action, timestamp, channel, the
caller's `client` address, and a JSON `detail` (filters, counts, exposed control IDs — **not** the
bodies). Read the trail via `GET /audit` (`audit:read`).

`summary_access` rows differ from a single-request row like `message_view`:

- It is coalesced: one row per actor, channel scope and hour, carrying the count. Its sources
  include at least the message list, its content search, the layered preset search
  (`GET /search/layered`), the dead-letter list and the message detail view.
- It is written late. The engine keeps the open hour's count in memory. It writes the row when a
  later access rolls into a new hour, or when the engine stops cleanly, so a crash would lose the
  open hour's count.
- It has no `client`. One row stands for many requests, so it records no single caller address.
  A few other writers leave `client` empty too; [ADR 0150](adr/0150-client-address-on-audit-entries.md)
  lists them.

**Credentials, tokens, and PHI bodies are never written to the audit log.**

**An edit-resend can be proved after retention blanks both bodies (vault BACKLOG #2615).** An
operator with `messages:edit` can send any body to a partner, so the record has to show what was
sent, not only that something was. Two pieces of evidence outlive the bodies:

| Evidence | Where | What it holds |
|---|---|---|
| Body digests | the `message_edit_resend` audit row, `detail.body_digest` | `alg` (`hmac-sha256`), `kdf` (the two HKDF labels the key came through, BACKLOG #3420), `key_id`, and an `original` and an `edited` digest. `original` is the origin message's body as the store holds it, so after any document detach or prune; it is `null` when retention had already blanked it. `edited` is the edited body as the engine admitted and stored it, after the inbound's own normalization such as line endings |
| Origin | `messages.origin` and `messages.origin_actor` on the new message, repeated as `detail.origin` | `operator_edit` and the acting user. Anything an inbound connection takes in reads `partner`, a timer's configured body included. Upload injects read `operator_upload`, and the engine's own loopback and pass-through hops read `reingress` |

Both modes write the same row: a re-route names the new message in `new_message_id`, and so does a
direct send. The console's edit-resend reaches the same handler, so it writes the same row. An
upload inject's `upload.resend` row carries the same kind of digest, of the injected body, as
`body_digest.injected`.

**What the `edited` digest covers depends on the mode.** A direct send delivers the edited body
itself, so the digest is of what the partner received. A re-route puts the edited body back on the
origin channel, where a handler transforms it, so the digest is of the body that re-entered, not of
the handler's output.

**The digest is keyed, never a plain hash.** A short PHI body, such as one result value or one
name, can be guessed, and a plain hash kept for good in the audit log would let anyone holding the
log test guesses offline. The key is HKDF-SHA256 over the in-heap audit-chain key under its own
label, `mefor/audit-body-digest/v1`, so it never doubles as the chain MAC. `key_id` names the audit
key it came from, so a digest taken before `rotate-key` still verifies while the retired key is
configured. **Remove a retired key and its digests can no longer be checked.** The audit chain's
keyed ranges depend on the same key, so keep a retired key for as long as its rows must verify.

**To prove a body afterwards,** hold the candidate body and the store key, and call
`verify_audit_body_digest` in `store/crypto.py` with the row's `key_id`, digest, `alg` and `kdf`.
A row written before `kdf` was recorded carries none, and is read as the labels it was taken under.
A row naming any other `alg` or `kdf` does not verify. A match shows
that body is the one the row describes. A reader without the key can neither recover a body nor
test a guess. The digest is deterministic under one key, so that reader can still see that two
digests are equal, for example that an edit changed nothing.

**A store with no in-heap audit key records no digest.** That is a keyless store, and a
`vault_transit` store, whose audit key never enters the engine. The row then holds
`"body_digest": null` and still records the origin. It never falls back to a plain hash.

The digests and the origin are not a second approver. Whether an edit-resend should need one is a
separate question, and this change does not answer it.

**Attribution:** with auth built, the `audit_log.actor` is always populated — a real username, or
`system` for internal actions — so an audit row is never unattributed. (The schema comment was
corrected to say so.) Since [ADR 0150](adr/0150-client-address-on-audit-entries.md) the row also
records **where from**: `audit_log.client` is the caller's network address, stamped at write time
from the request. `NULL` means *no client was in scope* (an engine-internal or background write) —
never "unknown", and never a value inherited from some other caller. Do **not** attribute an action
by joining to `sessions.client` instead: that address was captured at **login**, so on a replayed
token it names the original victim's host — a confident wrong answer.

---

## 7. Logging & PHI redaction

**`[MIXED]`**

**Hard rule (enforced by convention today):** never log full message bodies at INFO or above. Full
payloads go only to the secured store, never the general log. Logging is stdlib today (stdout, NSSM
captures to rotating files); running a **`prod`** environment at `DEBUG` is **refused at startup**
(Gate #1 — DEBUG can surface bodies/raw fields; see below).

**Known leak surfaces — treat these as PHI sinks:**

| Surface | Risk | Guidance / plan |
|---|---|---|
| `messagefoundry dryrun` | At least: bodies (`raw`, every `deliveries[].payload`), the PHI `summary`, every `state_ops[]` key/value, and the `error` text a Router/Handler raised are **redacted/withheld by default** in its JSON output, on the plain and the `--trace` path alike ([__main__.py](../messagefoundry/__main__.py) `_redact_body`, [redaction.py](../messagefoundry/redaction.py) `safe_error` for the error, `_safe_value` for a traced local); `--show-phi` opts in `[BUILT]` (review H-12; the error text, BACKLOG #1668). A `print()` in a config module, Router or Handler goes to **stderr**, so stdout stays one JSON document (vault BACKLOG #1187) | Still: never run against real PHI, and never `--show-phi` into a committed file or CI log. Nothing redacts what an author's own `print()` writes, so stderr is no safer than stdout |
| `messagefoundry check` | Its `dryrun` check quotes the `error` a Router/Handler raised into the failure detail it prints | **`[BUILT]` (BACKLOG #1668):** that text goes through `safe_error` **unconditionally — this surface has no `--show-phi` and must never grow one**, because the gate's stdout lands in a commit hook and a CI log by design, so an opt-in here would put PHI in that log on request. Fixtures stay synthetic regardless (§9): the redaction bounds a mistake, it does not licence real PHI |
| `messagefoundry-toolkit generate` | Prints the offending message to **stderr** only behind an opt-in flag, **off by default** ([generators/adt.py](../messagefoundry_toolkit/generators/adt.py)) `[BUILT]` | Synthetic data, but keep the flag off whenever output is captured |
| Router/Handler exceptions | A user script doing `raise ValueError(f"...{raw}")` would put PHI into the stored `error`/`last_error`/`detail` and any log of it | **`[BUILT]` (WP-6c):** every exception rendered into a stored disposition or a log goes through the **`safe_exc()` chokepoint** ([redaction.py](../messagefoundry/redaction.py)) — it keeps the exception **type** and redacts HL7-shaped content; §3 also encrypts those columns (defense-in-depth) |
| Session mail ([scripts/coord/mail.ps1](../scripts/coord/mail.ps1)) — repo tooling, **not** a product surface: the wheel and sdist are package-only, so `scripts/` never ships | A developer pasting message content into a mail body **would** put PHI under `<git-common-dir>/mefor-coord/mail/`, which no `[retention]` window bounds; delivery **would** copy it again into the recipient session's transcript, which nothing in this repo can delete. The leak gate cannot see it either — `.git` is in `scan_forbidden.py`'s `SKIP_DIRS`, so a green `forbidden-content` run is not evidence about this path | **Never put message content in a mail body — mail the path instead.** The rule, and why it is a write-side content rule rather than a control on the queue, are in [SESSION-MAIL.md](SESSION-MAIL.md), "What may never go in a message body" |

**Exception-path redaction `[BUILT]` (WP-6c).** [`messagefoundry/redaction.py`](../messagefoundry/redaction.py)
provides `redact()` (scrubs HL7 segment/field content from free text, keeping segment IDs) and
`safe_exc()` (the chokepoint used at every exception→`last_error`/`detail`/log site in the
[wiring runner](../messagefoundry/pipeline/wiring_runner.py)). It is conservative redaction, **not**
de-identification (§9). Beyond HL7-shaped spans, `redact()` now also applies a **conservative free-text
heuristic** — date/DOB runs and multi-token name runs (e.g. `DOE JANE`) are scrubbed even without HL7
delimiters — so the prior free-text residual is **narrowed** to, at least, a *single-token* or
non-name-shaped identifier and the shapes the next paragraph lists, some of which a real name hits
with no adversary. The "never put PHI in an exception message" convention binds only some of the
text those residuals reach; *Who the exception-message convention binds*, below, says which.
The HL7 delimiters are **read from the message's MSH header** rather than assumed to be `| ^ ~ &`
(BACKLOG #1572), so a feed declaring its own separators is covered wherever the scan reads that
header; before that fix a custom-delimiter message matched nothing and a deploying site would have
logged its identifiers in full. At least two cases leave the scan no header to read. Both are
residuals, stated below as the second and the third.

Since vault BACKLOG #2784 the heuristic also takes, at least: a full HL7 DTM after an eight-digit
date (`19800505123000-0500`, fraction included), an ISO date-time in either form (`1980-05-05T12:30`,
`19800505T123000`, with `Z` or a numeric offset), a family-comma-given name (`Doe, Jane`,
`DOE, JANE`, up to four tokens a side) and a dashed SSN (`123-45-6789`). It still does NOT take, at
least: a US `MM/DD/YYYY` date with a time glued to it, an undashed or spaced SSN, a name with an
apostrophe or an inner capital (`O'Brien`, `McDoe`), a token of a name mixing the two cases that
has no neighbour in its own case (`Jane DOE` and `DOE, Jane` pass whole, `Mary Ann DOE` keeps
`DOE`), and part of a long name: a run of 5, 9 or any 4j+1 tokens keeps its last token, and a comma
name can keep one token on each side (the `_NAME_RUN` comment in `redaction.py` states the rule as
measured). The mixed-case and long-name residuals are open, not accepted. One engine-owned shape is carved out by name: a
backup archive's stamp followed by `.mfbak`. The price is over-redaction of a 10-, 12- or 14-digit
number opening `19` or `20`, of any ISO time in a message, and of upper-case codes joined with a
comma. Engine text works around that at its source, which is a convention and not a guarantee:
`redaction.log_timestamp` renders an engine time as `06 Oct 2026 12:30:00 +0000`, which no pattern
reads, and code lists are joined with `/` or `:`. `tests/test_engine_text_survives_the_name_run.py`
catches at least a literal `isoformat()` or `*_iso` rendered into an f-string, a logging argument or
an exception message, and a comma run in a message literal; it cannot see a time passed whole to
`%s` or a code list joined at run time, so some engine text can still lose a time or a code.
Reinforcing that convention, `messagefoundry check` ships an **advisory `raise-fstring` lint** that
AST-scans the config-dir Router/Handler modules and flags a `raise` whose message is built from a
variable — at least an f-string `raise ValueError(f"bad {x}")`, a `+` concatenation, a `%` format and
a `.format(...)` call, which carry the same free-text payload past redaction; it prints a heuristic
reminder and never blocks the gate. **It is a nudge, not a boundary, and does not narrow the residual
above.** It reads only the **first positional argument** of the `raise`, so a message assigned to a
local first (`m = f"bad {x}"`; `raise ValueError(m)`), one passed as a keyword or a later positional
(`raise FeedError("E01", f"bad {x}")`), and one wrapped in a call (`raise ValueError(str(x))`) all go
unflagged. The convention is what governs; `_check_raise_fstring` catalogues what the check itself
over- and under-flags. The existing controls — never log full bodies at
INFO+ and the CR/LF log-injection filter — remain in
[logging_setup.py](../messagefoundry/logging_setup.py). The engine used to silence python-hl7's
loggers, which wrote whole field values at ERROR on an unmapped escape. python-hl7 is retired and
the built-in parser logs no field value, so that silencer went with it (ADR 0054 amendment).

**Who the exception-message convention binds.** Wherever this repository names the "never put PHI
in an exception message" convention for a redaction residual (at least this file,
[CONFIGURATION.md](CONFIGURATION.md), [SECURITY.md](SECURITY.md), the redaction code and its
tests), the convention binds
only the engine's own authors: the people who write the engine, a Router or a Handler, and only in
text they write themselves. It does not bind a remote peer. A diagnostic can quote text a peer
wrote, at least a reply field or a negative acknowledgment. Nor does it bind a library or the
runtime, whose own exception text can quote a received value: at least `int()` and
`datetime.strptime()` do, and `safe_exc()` keeps `invalid literal for int() with base 10:
'MRN12345'` whole. For text of either kind, no redaction control covers the residuals this
section names, so on a first deployment such a value would reach a log line unredacted. A stored
error column would hold it unredacted too; what still guards that column is the encryption at
rest §3 describes and the read-side field gate in [SECURITY.md](SECURITY.md), and neither reaches
a log line. For the engine's own authors the convention is a rule, not a check: the
`raise-fstring` lint above is a nudge, and nothing refuses text that breaks it.

**Global log redaction + prod-DEBUG guard `[BUILT]` (Gate #1).** **Five** handler filters run, **on every record emitted by the engine process and by the ADR 0087 sandbox worker child**, in this
order, on **every** emitted record and on **every** handler — stdout *and* the off-box forwarder —
installed by `_install_phi_filters`, reached through `configure_logging` in the engine and
`configure_stderr_logging` in the child
([logging_setup.py](../messagefoundry/logging_setup.py)):

1. **`RedactionFilter`** — `redact()`-scrubs both the rendered **message** and the formatted **exception
   traceback — chained `__cause__`/`__context__` included** (and `stack_info`), then clears `exc_info`
   so no formatter can re-render the raw exception. Every `log.exception()` / `exc_info=` site (the
   delivery/router/transform catches, the `_on_*_worker_done` callbacks, the file/db/remotefile pollers,
   the cluster leader-sweep/heartbeat loops) is therefore redacted *by construction*, not per call site.
2. **`CredentialQueryScrubFilter`** (ADR 0142 AC-10) — redacts the **values** of credential-bearing
   query parameters (`code`, `state`, `id_token`, `access_token`, `token`, `session_state`). This is the
   only reason a live OIDC authorization code does not land in the access log. Until BACKLOG #1478
   it reached the rendered **message** only, so a `code` inside an exception traceback was
   scrubbed by nothing; every filter in this list now shares one record walk covering `message`,
   `exc_text` and `stack_info`.
3. **`CredentialScrubFilter`** (BACKLOG #1478) — redacts credential **values** by LABEL, keeping
   the label so the line stays diagnosable: `password`/`secret`/`credential` pairs including the
   engine's own snake_case spellings (`ad_bind_password`, `tls_key_password`, `client_secret`),
   bearer/session/API tokens and a bare `Bearer <tok>`, key material (`private_key`,
   `encryption_key`, `encryption_keys_retired`, `intake_api_key_next`), a `MEFOR_*` value echo,
   and an inline DSN password. The vocabulary is
   [`secretscrub.py`](../messagefoundry/secretscrub.py), a stdlib-only neutral leaf; the
   **domain** is derived from the engine's own credential registries and every name in it must be
   scrubbed or carry a written reason
   (`tests/test_logging_credential_scrub.py`). **Usernames are deliberately out of scope** — see
   the residual note on stream 4 below.
4. **`BinaryCarriageScrubFilter`** (BACKLOG #5378) — replaces the base64 body of an `mfb64:v1:`
   binary carriage (ADR 0028), keeping the marker. It runs after every label pass above, so a
   label joined to the run by a base64 character (`/`, `+`, `=`) has its value hidden first; the
   forms it reads and its residuals are stated once, on `_BINARY_CARRIAGE` in
   [`redaction.py`](../messagefoundry/redaction.py). The support bundle's redactor does not run
   it; it keeps its own `_MFB64` pass.
5. **`ControlCharScrubFilter`** — escapes CR/LF and the rest of the log alphabet, which includes at
   least the C1 controls, the bidirectional controls and U+2028/U+2029 (log-injection defence, ASVS
   16.4.1). The alphabet is stated once, in `_escapes_in_a_log_line` in
   [`controlchars.py`](../messagefoundry/controlchars.py); read it there.

`redact()` rewrites HL7-shaped spans plus, at least, the free-text and structured shapes described
under *Exception-path redaction* above (among them dates and date-times, dashed SSNs, name runs with
or without a comma, a labelled MRN and labelled JSON/DICOM/XML values), so most ordinary operational
lines are untouched; the over-redaction that section names is the exception. This makes `safe_exc()` (above) the explicit chokepoint and the global
filters the backstop for anything that reaches a handler un-redacted. `configure_logging` used to
silence python-hl7's PHI-prone loggers as well; python-hl7 is retired, and the built-in parser that
replaced it logs no field value.

**A codec error in a log line `[BUILT]` (vault BACKLOG #3185, #3295).** A `UnicodeError` holds the
text or bytes a codec could not handle, and that can be message content. Its `str()` names one
character or byte, and its `repr()` prints the whole input. `prepare_log_record` in
[redaction.py](../messagefoundry/redaction.py) is the first step of the engine's filter chain and
of the tray's. It prints such an error from its class, codec and position:

- in a traceback, for every exception in the chain and every member of an exception group;
- as the log message, or as a `%s` or `%r` argument;
- inside a list, tuple, set, dict or deque, their subclasses, a dict's views and a `UserDict`;
- inside a dataclass, a `SimpleNamespace`, a `ChainMap` or a `UserDict`'s views. These four are
  read from the instance's own attributes, and one that holds an error prints as its class and a
  fixed note.

An exception that holds one prints as its class and a fixed note too, never its other arguments.
That covers at least `RuntimeError(exc)`, `ValueError("bad", exc)`, and an `OSError` whose
`strerror` or `filename` is the error. It also covers an exception that keeps the error on an
attribute, when its class defines `__str__` or `__repr__`; such a class loses its own message
even if it never prints the error. When that method is the class's own code rather than a builtin
exception's, the walk also follows the exception's `__cause__` and `__context__`, link after link
along the whole chain, and reads at least the instance `__dict__`, the slots and the chain links
of each exception it reaches that way, within the budget below (vault BACKLOG #3340). So such a class raised from a codec
error, or while one was being handled, loses its message the same way, raised `from None`
included: that hides the context from the stdlib's traceback, not from the class's own code. An
exception whose
`__str__` and `__repr__` are `BaseException`'s own prints only its arguments, so one that merely
stores an error on an attribute keeps its message, unless it is a dataclass, whose attributes are
read as any dataclass's are, so it prints as the fixed note; and except where the same exception is also reached
beneath one whose own code renders it: the walk then reads it the deep way, and it prints as the
fixed note wherever it appears in that argument. Some builtin exceptions define their own, at
least `OSError` and `KeyError`, and one of those that stores an error on an attribute gets the
fixed note even where its own `__str__` would not print it. The walk counts an exception's
`__str__` and `__repr__` as a builtin exception's only when both have the `id()` of a C method that
an exception class in the `builtins` namespace defined when `redaction.py` was imported
(`_BUILTIN_EXC_RENDERS`; such methods are called trusted below); anything else counts as own code.
So `ssl.SSLError`, whose `__str__` is its own, gets the fixed note when raised from a codec error
or while one was being handled.
The rule applies
in a traceback, as a log argument, in
`safe_exc()`, and in the error text a sandboxed Handler reports across the process boundary.
`codec_safe_str()` returns the note alone, with no class.

In a traceback the stdlib prints an exception's `__notes__` after its line. A holder's notes are
all dropped. A `UnicodeError`'s own notes are dropped too, except the note a codec adds itself,
such as `decoding with 'utf-8' codec failed`, which keeps the codec's name only when that name is
one `safe_exc()` can print, and otherwise reads `decoding with a codec failed`. A note a caller
added is dropped even when it is plain text, since it can be built from the failing input, as
`add_note(f"segment {seg!r}")` (vault BACKLOG #3340); one that reads exactly like a codec's own
note is kept the same way as that note. An exception that neither is nor holds a
codec error keeps its notes as they are, so a codec error placed among them still prints raw.

**The attribute walk has a work limit, and past it an error prints raw.** Reading an object by
attribute, each value read from it, and each element of a list or dict found that way all count
against one budget per argument (`_ATTRIBUTE_BUDGET` in `redaction.py`; read the number there).
The walk reads by attribute in two passes (vault BACKLOG #3340). **The first pass reads what the
walk read before that change, on the same budget per log argument and per traceback link, and it
finishes before the added pass starts,** except on a link whose verdict an earlier link's scan
handed on, as below. The added pass then reads, of an exception whose own `__str__` or
`__repr__` is its own code, at least its dunder-named slots and its `__cause__` and `__context__`
chain links; of one whose methods are a builtin exception's other than `BaseException`'s, such as
an `OSError`'s, its dunder-named slots but not its chain links; and of one whose methods are
`BaseException`'s own, nothing more. Beneath an exception whose own `__str__` or `__repr__` is its
own code, it reads the instance `__dict__`, slots and chain links of each exception it reaches,
whatever that exception's methods are. Where the class of an exception puts something other than a
getset or member descriptor under `__dict__`, such as a property or `__dict__ = None`, the first
pass skips the instance dict, as the walk did before that change, and the added pass reads it
through the builtin `BaseException` descriptor: of an exception whose `__str__` or `__repr__` is
not `BaseException`'s own, an `OSError` subclass's included, and of each exception beneath own
code as above. So such a class loses its message where its instance dict holds a codec error, as
it would if it did not hide that dict. A class that puts another class's getset there is read
through that getset: where the exception is not an instance of that class the read raises, and
the walk fails closed on that exception. It does not read everything such code can
reach: an object the walk does not read by attribute, as listed below, is not read there either.
It runs on what the first pass left and, in a
traceback, also within a budget that the added passes of every link share, approximately; the
`_ScanShare` docstring gives the exact accounting.
**It only adds: it
can turn a "holds no error" verdict into "holds an error", never the other way.** What each read
costs, and when one link's scan hands its verdict on to a later link, is in the `_ScanShare`
docstring in `redaction.py`. At least these stay open. A codec error that only the added reads
reach can still print raw once those budgets are spent, and one large object in one link can
spend most of the shared budget. A slot whose name a subclass uses
for something else is not read. A link whose verdict an earlier link's scan handed on is not
scanned again: a True can make it print the note where its own scan would not, which errs toward
the note, and a False is handed on only when that scan judged that none of its reads was cut
short. An exception class that any code run before `redaction.py` was imported put into
`builtins`, such as a C extension, a site hook or an application module, has its C `__str__` and
`__repr__` trusted, so if either prints something the walk then leaves unread, such as the chain
or an attribute of an exception it holds, a codec error there would print raw. Trust is keyed on
each method's `id()`, an address, so a method object that later takes the address of a freed
trusted one would be trusted too. Some of a class's answers are kept from the first time an
instance of it is scanned, so a `__str__` or `__repr__` assigned to the class later can be judged
as the one it replaced.
When the budget runs out the filter leaves the rest as it is, and which objects those are is not defined.
So a large dataclass, or one beside a large list, can still print an error it holds. A plain
list or dict passed directly as the argument is read whole, with no limit. A `ChainMap` is read
by attribute even when it is the single mapping argument, so a large map in it can use up the
budget before a smaller one is read.

**What stays the caller's job, at least:**

- **Text built before the filter sees it.** `f"bad frame: {exc}"` and `str(exc)` are plain text by
  the time a record exists, and no pattern can tell the character from prose. Render a caught error
  through `safe_exc()` or `codec_safe_str()`. The same holds for a mapping whose own `__getitem__`
  returns text made from a stored error: `"%(key)s"` asks that lookup, and the filter walks only
  what it returns.
- **Objects the filter does not read.** At least a `MappingProxyType`, a `slice`, and an object of
  your own class that is not a dataclass or an exception. An error held in one still prints raw,
  and so does a dataclass or a list that holds such an object. A dataclass or a `SimpleNamespace`
  whose own `__str__` or `__repr__` prints an attribute of a plain exception it holds can print
  an error too: only an exception's own code makes the walk read what it holds that deeply.
- **An argument that renders differently the second time.** The four later filters render the
  message again, so an object whose `__repr__` changes or raises on a later call can still raise
  from the log call, or print what the first step did not see.
- **A file path in an `OSError`.** The path prints whole. A caller that knows the name is
  partner-chosen passes it to `safe_exc(exc, file_name=...)`, which swaps the name for its
  `safe_name()` label and keeps the directory. A caller that wants neither in its text prints the
  label and the error's `strerror` alone, as the dry-run's unreadable-fixture refusal does
  (`read_fixture`, vault BACKLOG #3340). The label is a digest of the name: it identifies the file
  and does not de-identify it. At least these `check` texts still print a fixture's path or name:
  its over-cap refusal prints the path, and each failure it reports for a fixture's run or its
  `.expect` sidecar starts with the fixture's own name.

The source scan in `tests/test_unicode_error_log_paths.py` reads every `except` arm that names a
Unicode error type. It also reads an arm that catches `ValueError`, `Exception` or everything,
when its own `try` body calls `.decode()`, `.encode()`, `.read_text()` or `.write_text()`. It does
not see a codec call made inside a function the `try` body calls, so most broad arms are outside
it.

**A second residual, from the same honesty rule (BACKLOG #1572):** the delimiter sniff reads MSH-1 and
MSH-2, so a **headerless** custom-delimiter fragment declares nothing and passes through — `id
MRN123$$$H$MR here` still survives. So does a message whose MSH-2 is shorter than its conformant width.
Neither is a completeness claim. The convention above binds only the engine's own authors;
*Who the exception-message convention binds* says what that leaves.

**A third residual, accepted and not fixed (BACKLOG #1848):** the bounded scrubbers read at most the
first 64 KiB of a text, where this paragraph's 64 KiB counts characters, not bytes (section 3, *The
store's 200-character bound*, states the window and where `safe_text()` cuts), and the delimiter
sniff reads only what they read. Those are at least
`safe_text()`, `safe_exc()` and `redact_untrusted()`. When that bound drops the MSH that declares a
feed's delimiters, a custom-delimiter run in the kept text is not scrubbed. An unbounded `redact()`
over the same text would scrub it. So on a first deployment, a diagnostic over 64 KiB that quotes
such a feed would keep those field values in the log or the store, whenever the bound drops the
header. A header just inside the 64 KiB mark is dropped as well as one past it, because the cut
falls back to whitespace and can leave room for its own marker.
Text in the default `| ^ ~ &` delimiters is not affected, because the scan matches those with no
header. Reading the header from the whole text would close the gap. It would also undo the scan
bound of BACKLOG #1576, which is why the gap is accepted. *Who the exception-message convention
binds* says what the convention above leaves of this gap.

**Residual, stated honestly:** `redact()` does **not** scrub a *single-token* identifier. An access line
carrying `?content=1234567` or `?field_value=MRN12345` would survive the whole filter chain unredacted:
one `&` is below the HL7 field-run threshold, and neither parameter name is in the credential list.
**What changed is who can produce such a line.** BACKLOG #1184 (ASVS 14.2.1) removed both names from
every GET signature, so no route, console form or shipped client puts them on a URL any more. Uvicorn,
though, builds its access line from the raw ASGI `query_string` rather than from the parameters a route
binds, so a hand-crafted URL still reaches the log intact while the route itself ignores the term.

**There is no control over that residual, and the filter chain is not one** — `redact()` leaves a
single-token identifier alone and neither parameter name is in the credential list, measured by
`tests/test_logging.py::test_an_undeclared_phi_needle_is_not_scrubbed_from_the_access_line`.

**This section is the record for why, and it is a ruling rather than an omission.** #1184 rejected
adding the two names to `_CREDENTIAL_QUERY_KEYS`: whoever hand-crafts such a URL also picks the
parameter name, so `?patient=` or `?q=` would pass an entry for `content` untouched, and the entry
would read as a protection this log does not have — a compensating control resting on a false premise.
The catchment is empty besides: no shipped client, bookmark or stored link can carry those names, since
the parameter was deleted before any first deployment. `tests/test_logging.py::test_the_phi_needle_names_stay_out_of_the_credential_scrub_list`
pins that edit at the tuple. **The ruling is against a name DENYLIST only** — it says nothing about a
different control, such as an allowlist scrubbing every non-allowlisted query value, and whoever builds
one should correct this section rather than work around those tests. That is why the engine still
classifies the general log as a PHI read surface (below).

**Prod-`DEBUG` refusal.** A production instance — derived from `--env prod` or
**`[security].production_instance = true`** — refuses `DEBUG` at **start-up and at run time**, with one
predicate (`logging_setup.level_refused_on_production`). DEBUG can surface full bodies / raw fields into
the general log and any off-box forwarder, so on a first deployment it would put PHI there. `serve`
refuses to start at `DEBUG` (exit code 2), and `PATCH /logging/level` refuses to switch to it (403 naming
the posture, level unchanged, audited as `logging_level_change_denied` with the actor), and
`GET /logging/level` leaves `DEBUG` out of the levels it offers there. A run-time change the posture
allows is audited as `logging_level_change` (old and new level, actor). A `/config/reload` does not
re-level the log or change the posture, so it cannot bring `DEBUG` back. `DEBUG` exists only on an
instance that is non-production from start-up: reproduce a problem on a separate non-production
instance fed synthetic or de-identified messages (the `messagefoundry_toolkit/anon/` framework), never a copy
of the production feed, and do not relabel a production instance to get verbose logs. Either shortcut
would put PHI in a log by another door.

*Corrected 2026-10-06 (vault BACKLOG #2777).* This paragraph used to call the start-up gate the only
one and describe the run-time switch to `DEBUG` on a production instance as a "qualification". That
text cited no owner ruling, and it arrived in an unrelated squash (PR 1878). Adversarial review
under the owner's driver rule found it was a defect, a non-PHI permission bypassing a PHI control, and
the run-time path now applies the start-up rule. An audited break-glass with an expiry would be a
separate, recorded loosening, and none exists.

**Gate #1 acceptance (v0.1)** — each criterion with its proving test:
- the global `RedactionFilter` is installed by `configure_logging` (`tests/test_logging.py`);
- a chained exception carrying an HL7 body yields no body fragment in any rendered traceback, while the
  exception **type** is kept (`tests/test_logging.py`);
- end-to-end across parse→route→transform→deliver, a synthetic ADT with a known patient name + MRN that
  hits a Handler exception **and** a delivery failure leaves **no record at WARNING+** carrying those
  values (`tests/test_wiring_engine.py`);
- `serve` refuses `DEBUG` in a `prod` environment (`tests/test_logging.py`).
- `PATCH /logging/level` refuses `DEBUG` on a production instance, audits the refusal, and a
  `/config/reload` does not bring it back (`tests/test_logging_surfaces.py`).

**Structured logging + off-box forwarding `[BUILT, sec-offbox-log]`.** The general log can emit
**structured JSON** (one object per line, `[logging].format = "json"`; `text` is the stdout default) and
a **copy of every record can be forwarded off-box** to a syslog/SIEM collector. Forwarding is
**default-on-when-configured**: `[logging].forward_enabled` defaults to *unset* and is derived to
`(forward_host is not None)`, so **naming a collector turns forwarding on** and `forward_enabled =
false` is the explicit opt-out. The full knob set is `forward_host`/`_port`/`_protocol`/`_format`,
`forward_tls_ca_file`/`forward_tls_verify`/`forward_tls_client_cert`, and
`forward_hop_attested`/`forward_hop_attested_reason`. The forwarder is wired in
[`logging_setup.configure_logging`](../messagefoundry/logging_setup.py), and the **same handler
filters** above are installed on **every** sink, so the forwarded stream carries the identical
PHI-redaction + log-injection guarantees as stdout. `json.dumps` additionally escapes the C0 controls
so a record can't break the one-line-per-record framing; it leaves the C1 controls and U+2028/U+2029
raw, which is why filter 5 escapes them first. JSON is therefore the recommended (and
default) off-box `forward_format`; the `text` format is best-effort framing (a multi-line traceback
spans lines).

**Transport `[BUILT — ADR 0080]`.** `forward_protocol` is `udp` (RFC 5426, the default, fire-and-forget)
| `tcp` (RFC 6587) | **`tls` — native syslog-over-TLS (RFC 5425)**, an `ssl`-wrapped TCP socket that
needs **no local agent**. TLS verification is on by default (`forward_tls_verify = true`, cert +
hostname); when `forward_tls_ca_file` is given, **only** that anchor is trusted (system roots are not
loaded), and a config-load validator **refuses** `protocol = "tls"` with verification on and no CA file.
`forward_tls_client_cert` adds a mutual-TLS client chain. `forward_tls_verify = false` is the documented
insecure opt-out (no cert or hostname check). The `tcp` and `tls` arms send octet-counted frames
(BACKLOG #5924); [`CONFIGURATION.md`](CONFIGURATION.md) `[logging]`, `forward_protocol`, states the
framing and the collectors it does not fit.

**Hop gate `[BUILT — #1163]`.** Because the forwarded stream gets only best-effort PHI redaction and
still carries usernames, connection names, message ids, client addresses and the tamper-evident audit chain, `serve`
decides the forwarding hop through the **same shared `insecure_hop_disposition` authority every
transport cell consumes** — *before* `configure_logging` installs the handler, so a refused hop never
emits a single record. A hop counts as secure **only** when it is TLS with verification on. Everything
else goes to the gradient: **loopback collector → ALLOW** (the "point `udp`/`tcp` at `127.0.0.1` and let
a local rsyslog/Vector/SIEM agent add TLS" deployment is preserved byte-identically), **`forward_hop_attested`
→ ALLOW** (with a mandatory non-empty `forward_hop_attested_reason` — the `[logging]` sibling of a
connection's `tls_hop_attested`), **clamped global escape → WARN**,
**enforcing instance → REFUSE (`serve` exits 2)**, **non-enforcing → WARN**. The three named
remedies are therefore: native TLS, a loopback agent, or an attested hop.

> **Why this cell has no way to accept the risk, when a connection does.**
> [ADR 0153](adr/0153-collapse-the-posture-gradient-no-data-label-may-allow-a-cleartext-hop.md) removed
> the `synthetic → ALLOW` arm from the shared cleartext-hop authority and kept it here, on its
> *Explicitly out of scope* table, **deliberately**: this forwarder is not a connection, so it has
> nowhere to carry a per-hop `cleartext_accepted` declaration, and refusing it outright would create a
> deviation the loosening registry cannot express.
> [ADR 0186](adr/0186-retire-the-synthetic-data-declaration-every-instance-carries-patient-data.md)
> then removed the data label itself, so that restated arm had no instance left to fire on and is gone
> from `forward_hop_disposition`. 0153's scope reasoning stands, and it now describes a **gap rather
> than an escape**: a `[logging]` sibling of `cleartext_accepted` is the recorded follow-up and the
> only way this cell could ever express an acceptance. Until it exists, the three remedies above are
> the whole list.

**Availability.** The forwarder never blocks the engine *indefinitely* — UDP is fire-and-forget; a `tcp`
**or `tls`** collector that is **unreachable at startup** (or whose certificate fails to verify —
`ssl.SSLError` is an `OSError` subclass) is skipped with a warning and the service starts without it,
and one that **stalls at runtime** is bounded by a 5-second socket timeout pinned on every reconnect —
including the TLS handshake — after which the record is dropped, so a wedged SIEM can't stall the
asyncio event loop. `configure_logging` reports whether the handler was actually installed, so the
"forwarding enabled" line never contradicts a skipped collector. The send is still synchronous, so for a
high-volume feed prefer UDP to a collector on another host, which the forwarding start gate allows only
under `enforcement = "warn"` (BACKLOG #1966).

The tamper-evident **`audit_log`** is **also tee'd off-box** (sec-offbox-log #361/#363): every committed
audit row is emitted as metadata, with best-effort PHI redaction of its `detail` (stream 3
below), through the `messagefoundry.audit` logger to the same
handlers, across all three store backends
([`store/audit_tee.py`](../messagefoundry/store/audit_tee.py)). That logger is **pinned to `INFO`**, so
audit evidence is emitted even when `[logging].level` is `WARNING`. **Not used:** structlog (stdlib
`logging` only).

**A collector should not assume every tee record parses or is whole.** Each record leaves as one
JSON object, but the handler filters can rewrite it as text afterwards. On a first deployment, a
collector could receive a record that fails to parse. It could also receive one that parses with
fields missing, or with one field's text under another key. The `emit_audit_tee`
docstring in [`store/audit_tee.py`](../messagefoundry/store/audit_tee.py) names at least two
residuals that cause these.

Since BACKLOG #3045 the tee scrubs a text field holding a C0 control in the window it scans, such
as a typed sign-in name, with the log filters' text passes before it encodes the field. Text
beside a control can still pass in the cases the `emit_audit_tee` docstring lists.

### Logging inventory (16.1.1 / 16.2.3)

Every log/event stream the product emits, with the facts ASVS 16.1.1 asks for: **what events are
logged, the format, where it is stored, how it is used, how access to it is controlled, and its
retention** — plus, because this system carries PHI, whether the stream can hold sensitive free text and
what redaction applies. Rows 1–4 are the *transient/off-box* streams; rows 5–9 are the *durable*,
store-backed ones; rows 10–13 are the alert fan-out; row 14 is the operator-invoked support bundle —
the one stream whose whole purpose is to leave the box. Rows 15 to 17 are *client-side* sinks:
each is written by a process other than the engine service, in the profile of the user who runs
it. For the tray that is on the engine host. They are the ones found so far, and the note under the table names one that has no row.
Row 18, the stderr of the CLI subcommands other than `serve` and `supervise` in both CLI entry
points, is also written by a process other than the engine service. Row 19 is the on-disk spool
behind stream 4.
Streams 2 and 3 are sub-streams of stream 1
with materially different PHI profiles, so they get their own rows; stream 4 is the shared off-box
**transport** for 1–3.

| Stream | Events logged | Format | Where stored | How used | Access control | Retention | PHI / sensitive free text + redaction |
|---|---|---|---|---|---|---|---|
| **1. General application log** | operational events, worker/connection lifecycle, exception **types**, warnings, every alert that the `LoggingAlertSink` fallback implements when no `[alerts]` transport is configured (see row 13 for the two it does not) | single-line text (`[logging].format = "text"`, the default) or one JSON object per line (`"json"`); UTC `Z` timestamps in both | stdout by default — under NSSM the supervisor captures stdout/stderr to `<DataDir>\logs\service.out.log` / `service.err.log`; **plus** the opt-in engine-owned `[logging].file` when configured (#122, ADR 0162), which carries the identical filter chain and whose write failures roll it aside and, on a second failure, stop this process's connections | day-to-day operations, incident triage, and the source of the support-bundle tail in row 14 | at rest: the NSSM installer creates `<DataDir>\logs` and locks the whole DataDir with `icacls /inheritance:r` to SYSTEM + Administrators + the service account (best-effort — a failure warns, never aborts). Over the API: `GET /logs/tail` requires the dedicated **`logs:view`** permission **and** `require_phi_read`, and every served page writes a `logs_view` audit row (line **count** only, never content) | NSSM rotates by **size** (`AppRotateBytes` 10 MB) and never deletes by age; age deletion is `[retention].app_log_days` over `[logging].log_dir` (`.log`/`.txt`, by mtime, **content never read**), optionally preceded by in-place gzip on `[retention].app_log_compress_days` (integrity-validated before the original is removed; the archive keeps the source's mtime, so the same delete window ages it out). Both default 0 = keep forever, uncompressed | **Can contain PHI.** The engine's own permission catalog classifies this as a PHI read surface (`logs:view`: "best-effort redaction, residual single-token PHI possible"). Defence, at least: never-log-bodies rule, `safe_exc()` at the source, the handler filters, the pyx12 logger mute (`_mute_pyx12_logger` in `messagefoundry/parsing/x12/validate.py`, BACKLOG #1603), and `safe_name()` at the FILE / REMOTEFILE sources, which log a derived label in place of the partner-chosen file name they pass as an argument (BACKLOG #1748 — the filters cannot catch a name, so it is derived where the name is known). **The exception text beside that label can still name the file.** safe_exc replaces the file name and, at least, its repr, ascii, bytes-repr and JSON-escaped forms. A scan hook's message quoting it in another form (row 7 of this table lists the forms) still reaches the WARNING line, and a FILE source's scan-failure ERROR line calls `safe_exc` with no name to swap. **The start window:** `serve` installs these handlers only after its settings, key and egress gates run, and `supervise` installs a stdout handler only after its remote-debug guard and imports, then `[logging].file` and the forwarder only after its own settings gates, so until the first of those a record no handler takes goes to the standard library's `logging.lastResort`, which prints `WARNING` and above to stderr: under NSSM, `service.err.log`. Before it parses the arguments, the `main()` of each command that runs the shared CLI shell `run_cli`, at least `messagefoundry` and `messagefoundry-toolkit`, replaces it, for every subcommand, with one carrying this row's filter chain (`install_filtered_last_resort` in `messagefoundry/logging_setup.py`, BACKLOG #3768, whose docstring states what it keeps). It stays for the life of the process and writes only to stderr. **Residuals, at least these:** a single-token identifier is not scrubbed; a record logged while the modules import, before `main()` runs, meets the standard library's own `lastResort`, which carries no filter, a residual the owner accepted (owner acceptance 2026-11-04, decision d20261104T051919075-e0dcfa); a process whose root logger already has a handler when `main()` starts, such as an embedding host, keeps the standard library's `lastResort`, and one that set `lastResort` itself keeps its own; a record the filtered one prints is in the text format whatever `[logging].format` says; a record that reaches it after the handlers are installed, from a logger that does not propagate and has no handler, still goes to stderr only, never to `[logging].file` or the forwarder; and a `print()` in author code that runs in at least the `serve` or the `supervise` process is no log record: it goes to stdout, under NSSM `service.out.log`, with no filter (`_AUTHOR_PRINTS_KEEP_STDOUT` in `messagefoundry/__main__.py` says why it is not moved). That code includes at least every config module's top level, which both load whatever `[sandbox].mode` says (`supervise` through `discover_shard_specs`), and, under `serve`, a Router's or Handler's body while that mode is `off`, its default |
| **2. `uvicorn` request/access log** (sub-stream of 1) | one line per HTTP request — method, **full request line including the query string**, status, timing | inherits stream 1's format | inherits stream 1's sink | request tracing, latency and error triage | inherits stream 1's | inherits stream 1's | **Can contain PHI.** `configure_logging` clears uvicorn's own handlers and propagates to the root, so the handler filters apply; `serve` passes `log_config=None` and never disables `access_log`, so at the default `INFO` level every request is logged. OIDC `code`/`state` **are** scrubbed. **Not** scrubbed: a `?content=…` / `?field_value=…` that arrives anyway — no route has declared either since BACKLOG #1184, but the access line is built from the raw `query_string` rather than from what a route binds (the single-token residual above) |
| **3. `messagefoundry.audit` off-box tee** (sub-stream of 1) | one JSON object per **committed** `audit_log` row: `event`/`ts`/`action`/`actor`/`channel_id`/`client`/`detail`, plus the `row_id`/`row_hash` anchor pair (BACKLOG #1198) that lets a collector tie the copy back to the row it came from and detect a gap in the chain | JSON | emitted after the row is durably committed and **outside** the store write lock; rides stream 1's handlers | shipping audit evidence to a SIEM so it survives a host compromise | inherits stream 1's | inherits stream 1's | `detail` is passed through the `safe_text` PHI chokepoint **before** it leaves the process. Before that, on an `audit.key_epoch` row, which only the engine writes, the value of a `recovery_wrap` key is replaced by `<withheld>` in the copy. The genesis row of a store minted under `[store].key_provider = "host"` holds one, and the row in `audit_log` keeps it. No other row's `detail` is read for this. `_withhold_detail` in [`store/audit_tee.py`](../messagefoundry/store/audit_tee.py) names at least what it does not match. `client` is forwarded verbatim as a discrete field so a SIEM can index it. The `row_hash` anchor carries no PHI directly, but on a **keyless** store it is a plain SHA-256 whose other preimage members travel in the same record or the one before it, so a reader of the forwarded stream could test offline guesses at a span `safe_text` cut; it is a keyed MAC once the store cipher is active. Best-effort: a logging failure is caught, never raised into the audit write. **Pinned to `INFO`** — it is emitted even at `[logging].level = WARNING` |
| **4. Off-box syslog/SIEM forwarder** — the shared **transport** for 1–3 | a copy of every record from 1–3 | `forward_format`, default **JSON** (independent of the stdout format) | the operator's collector (`forward_host`/`_port`) | off-box evidence retention / SIEM correlation | **default-on when a collector is named.** Transport: `udp` (default) / `tcp` / **`tls`** (RFC 5425, CA-anchored, verified by default). `serve` gates the hop on the shared posture gradient before the handler is installed: verified TLS ungated; otherwise loopback / attested ALLOW, non-enforcing WARN, **enforcing REFUSE (exit 2)** — there is no synthetic arm, and [ADR 0186](adr/0186-retire-the-synthetic-data-declaration-every-instance-carries-patient-data.md) left this cell with no per-hop way to accept the risk at all | the collector's, not the engine's | the identical handler filters are installed on this handler. So the forwarded copy gets the same best-effort PHI redaction and credential scrub as stdout. A single-token identifier can survive it, as it can there. The copy also carries usernames, connection names, message ids, client addresses and the audit chain. That is the engine's own stated reason for gating the hop |
| **5. `audit_log` table** (SQLite, Postgres, SQL Server) | who / what / **where-from** / when of auth + PHI *access* and admin actions — plus, while `[security].audit_all_authorization_decisions` is on (**default `true`** since BACKLOG #1277, 2026-09-02, which reversed the ADR 0118 §5 `false`; the internal field it desugars to is `audit_all_authz`, whose old `[diagnostics]` TOML spelling is **refused at load** — ADR 0118), an `authz` row for **every** authorization decision including successes. That is the shipped volume of this stream, not an opt-in addition to it: one row per authenticated request on each `require()`-gated route, and this row's retention cell records that **nothing prunes the table** — `actor`, `action`, `channel_id`, `client`, `detail`, `row_hash` | JSON `detail`; **tamper-evident hash chain** over `prev_hash` + the row (the `client` address is **inside** the chained payload — ADR 0150) | the store database | HIPAA §164.312(b) audit controls; incident response; `verify_audit_chain` integrity checks | `GET /audit` requires **`audit:read`**; `GET /audit/export` requires the separate **`audit:export`** and streams CSV with formula-injection neutralisation, recording its own `audit.export` row *before* streaming; `GET /me/security-events` is a per-user view of the same table | **`[retention].audit_days` is reserved and NOT enforced — keep-forever by design** (the audit-retention requirement, ~6 years — **not** chain-breakage; [§8](#8-retention--purge) states the position and cites its source of record) | `detail` is stored **in the clear** (it is not a cipher-covered column): its protection is that writers store at least filter shapes, counts, ids, keyed digests, bounded engine-authored text and client addresses, the `audit_log.detail` row above says which — never bodies or credentials — plus the store ACL and the volume layer. *Corrected 2026-10-16 (vault BACKLOG #3145):* this said writers "only ever store filter shapes, counts and ids" |
| **6. `message_events` table** | the per-message disposition timeline — the **complete** vocabulary is `received`, `routed`, `unrouted`, `filtered`, `transformed`, `delivered`, `failed`, `dead`, `error`, `replayed`, `resent`, `reingressed`, `passthrough`, `passthrough_dropped`, `cancelled`, `edit_resend`, `edit_resubmit`, `viewed`, `not_deployed`, the ADR 0154 synchronous-reply pair `reply_returned` / `reply_timeout` (names, counts and `waited_ms` only — **never** a fragment of the partner's reply body), and `reply_dropped`, a delivery whose 2xx reply body was over the byte bound and dropped (the status and the bound only, vault BACKLOG #3040) (CI asserts this list against the engine's own `MESSAGE_EVENT_KINDS`). `[diagnostics].message_events` can thin the set, but never below the compliance floor `viewed` / `dead` / `error` / `failed` / `not_deployed` / `reply_timeout` / `reply_dropped` | rows: `message_id`, `ts`, `event`, `destination`, `detail` | the store database | operator timeline on the message-detail view; the `viewed` row is the HIPAA PHI-access record | `GET /messages/{id}` under **`messages:view_raw`** + `require_phi_read`; the read itself writes a `viewed` event **and** a `message_view` audit row | no dedicated window — `purge_message_bodies` sets `message_events.detail` to `NULL` in the same transaction that blanks the body, so it inherits `[retention].messages_days` | `detail` is `safe_text()`-scrubbed **then** cipher-encrypted (AAD `("message_events","detail",message_id,ts,event)`). Verbosity gate `[diagnostics].message_events` = `all` (default) / `errors` / `off`, with a **compliance floor that can never be thinned**: `viewed`, `dead`, `error`, `failed`, `not_deployed`, `reply_timeout`, `reply_dropped` are retained at every level (`reply_timeout` is the one row that explains a "we called you and got a 504" complaint, so an instance that thinned its logs would lose exactly the record it is later asked for; `reply_dropped` is the one row that answers "you ignored our reply", for the same reason) |
| **7. `connection_event` table — DEFAULT ON** (`[diagnostics].connection_events = true`) | transport/lifecycle events per connection: `established`, `closed` (reason `eof`, `idle_timeout` or `frame_deadline` — a fixed vocabulary chosen by the listener, never free text), `idle_timeout`, `at_capacity`, `peer_not_allowlisted`, `frame_oversize`, `framing_error`, `peer_reset`, the MLLP, raw-TCP, X12 and HTTP listeners' and the DATABASE poll source's `handler_error` (BACKLOG #1619, #5022, #5680 for the HTTP listener, which answers it `503` or `500` by the exception's type, as [CONNECTIONS.md Table B](CONNECTIONS.md#table-b--per-service-resource-strategy-asvs-1313) states -- the inbound handler faulted on a frame the listener read cleanly, such as a failed ingress commit; on the X12 listener also, BACKLOG #5971, the engine's own reply to an interchange already recorded could not be encoded in the inbound's charset, so it was not sent; on the DATABASE source, BACKLOG #4921, on a polled row, which is left unmarked and, when the source has a mark statement, stops that poll; the reason is scrubbed at the source like every other), the MLLP, raw-TCP and X12 listeners' `reply_replaced` (BACKLOG #5799 -- the engine's own reply held characters the inbound's charset cannot encode, and each was replaced before the reply was written to the connection; throttled per listener: the first such reply sends one at once, then at most one a minute, sent by the first such reply past the minute and carrying the count of such replies since the last one, with no trailing report, so replies counted after the last event are not reported if no later one comes; an event is sent whether or not the write then succeeds, while the WARNING log line is written once per connection per process; a frame byte turned into a space writes no event; the reason is a count and fixed text that names neither the charset setting nor any part of the reply), the MLLP and HTTP listeners' `tls_handshake_failed` (vault BACKLOG #2613, #3302 and #3785 -- an inbound TLS handshake failed, on any event loop. **This is the one statement of the failed-handshake throttle, and other pages link here.** The first failure is reported at once, then at most one report per listener per minute, carrying the count since the last report. The reason is a count, an exception class name and OpenSSL's reason mnemonic, never the peer's bytes or certificate. A report names a peer only for a single failure, and only where the listener runs its own handshakes or awaits each one's outcome itself, which the MLLP and HTTP listeners do on every loop (BACKLOG #1606, #2479) and the DICOM C-STORE SCP always does. Such a listener also counts a handshake that runs past its bound. Where only the loop sees them, which is at least the API listener on every loop, the report names no peer, since the loop's hook does not read it (the module docstring of `messagefoundry/tls_handshake_failures.py` says what was measured), and a handshake that only runs past its bound is not counted. A peer that closes or resets the socket mid-handshake is not counted anywhere. That is what a load balancer's TCP health check does. The past-bound and hang-up limits stand by owner ruling 2026-10-26 (vault BACKLOG #3785 items 7 and 8), and that ruling covers only those two. Whether the API's report should name the peer is still an open owner question (vault BACKLOG #3302). The item 8 decline keeps the hang-up counting that came before #3785 and adds none. So a close_notify after the ClientHello is still counted, and the DICOM C-STORE SCP counts it too. A handshake that the listener's own stop ends is not counted. At least every listener also drops a genuine failure that lands once its stop has begun. The DICOM C-STORE SCP drops them for the whole of its server shutdown. On the MLLP and HTTP listeners, a stop that is cancelled before it finishes loses the failures its trailing report still held. The DICOM C-STORE SCP still reports them when its server shutdown raises or is cancelled. The API listener and the DICOM C-STORE SCP write the same report, throttled the same way, as a WARNING log line rather than an event: the API has no connection to carry one, and the SCP emits none (vault BACKLOG #3784). For some causes the API's line also ends with a fixed remedy the engine chooses, never peer text; [SERVICE.md, Verify it's running](SERVICE.md#verify-its-running) lists them (BACKLOG #8725, #8726)), the DATABASE poll source's `row_undecodable` (BACKLOG #1662 — a polled row the source cannot turn into a body; the reason is scrubbed at the source and names the exception type or the operator's own configured column, never a row value), the FILE poll source's quarantine kinds `file_oversize` / `file_decompress_failed` / `file_content_mismatch` / `file_scan_rejected` (BACKLOG #1621 — a drop moved to `.error`; the reason is a size, a content type or a codec or scanner message, and **that message can still name the file**. The name scrub on both the FILE and REMOTEFILE sources is `safe_exc(exc, file_name=...)`. safe_exc replaces the file name and, at least, its repr, ascii, bytes-repr and JSON-escaped forms, each also with uppercase hex digits. A scanner's `ScanRejected` message that quotes the name in at least another case, without its extension, percent-encoded, in another Unicode normalization, or escaped in a spelling those forms do not produce, such as a JSON escape of a decomposed spelling, keeps that text in the reason (`tests/test_file_source_quarantine_events.py` and `tests/test_remotefile_source_quarantine_events.py` pin this on each source's scan-reject arm), so a scan hook should leave the name out of its message. The directory part of a path stays, so a subdirectory a partner made under a recursive FILE source can appear in the reason; the REMOTEFILE poll source records the same kinds except `file_decompress_failed`, since it does not decompress), the inbound-HTTP intake-auth refusals `intake_auth_failed` / `auth_subject_denied` / `auth_rate_limited` (ADR 0154 D6 — peer address and mode only, plus, behind a proxy the connection lists in its trusted_proxies setting, the forwarded client address as a forwarded_for suffix on the reason and the audit detail (BACKLOG #5525); **never** the credential, a prefix of it, or its length. Each of these also writes a tamper-evident audit-log row — the copy that survives an operator turning this diagnostics stream off. The MLLP listener writes `auth_subject_denied` and `auth_rate_limited` too, with the same audit rows, when its expected-sender allowlist refuses a sender, naming the peer address and never a certificate field; BACKLOG #4907), plus the runner's `connection_lost` / `connection_restored` / `config_fault`. That is the whole vocabulary, asserted in CI against the literal emit call sites in `transports/` and the pipeline runner **and** against `CONNECTION_EVENT_KINDS` (`messagefoundry/connection_events.py`), the one set the store enforces on write and the console's filter reads (BACKLOG #1624). The MLLP, raw-TCP, X12 and HTTP listeners emit these; the **DATABASE poll source** emits `row_undecodable` and `handler_error` and nothing else (it dials out, so there is no lifecycle to report and its rows carry a **NULL peer column**); the **FILE poll source** emits only its four quarantine kinds, and the **REMOTEFILE poll source** only three of them, both with a NULL peer column; the **DICOM inbound C-STORE SCP** emits none — the runner injects the sink onto **every** source (`wiring_runner.py`, over the base-class `on_connection_event` field), so that connector *has* the wiring and simply never calls it — so this stream covers those four listeners plus those poll-source events and the runner's outbound-lane transitions — not literally every connection. A DICOM association's connects and refusals are therefore **absent** from this stream. The **`ISA`/`IEA`-framed X12 inbound** was equally absent until BACKLOG #1665 and is not any more: it emits the same kinds as the raw-TCP listener | rows: `ts`, `connection`, `transport`, `direction`, `kind`, `peer_host`, `message_id` (correlation hint), `reason` | the store database, **all three backends** | Corepoint-style transport diagnostics — "did the sender connect, and why did it drop" | `GET /events` and `GET /connections/{name}/events` under **`monitoring:read`** (**not** a PHI permission) with per-channel RBAC — an out-of-scope `connection=` is 403'd *and* audited — server-clamped to ≤1000 rows. `reason` alone is gated on `messages:view_summary` and masked as `****` until the audited per-event `reveal=<id>` act (BACKLOG #2443; the `connection_event.reason` row of §3's PL-2 block says how) | `[retention].connection_event_retention_hours` (its own **hours** window); 0 inherits `[retention].messages_days`; both 0 = keep forever. Plain age `DELETE` | **`reason` is free text that can carry sensitive fragments.** Defended twice — `safe_exc()` at the source, `safe_text(reason, limit=200)` at the store (the bound §3's PL-2 block states) — then cipher-encrypted (AAD `("connection_event","reason",connection,ts,kind)`). Every other column is engine or config metadata except `peer_host`, and `reason` is not metadata-only: the [data-at-rest inventory](#2-where-phi-lives--data-at-rest-inventory) grades `reason` and `peer_host` in rows of their own (BACKLOG #5021). Writes are a pure side observer: a bounded in-memory queue drained by a background task outside any handoff transaction, so a flood can never block a listener or pin a message disposition |
| **8. `alert_instance` table — default on wherever an `[alerts]` notifier exists** | resolvable operator alerts: `connection_stopped`, `queue_buildup`, `lane_stuck`, `message_stall`, `saturation`, `connection_error`, `connection_error.config_fault`, `storage_threshold`, `cert_expiry`, `secret_rotation`, `initial_credential_expiring` (an UNCLAIMED admin-issued temporary password nearing the instant the login gate stops accepting it -- ASVS 6.4.5, BACKLOG #1141; keyed on `user:<the holder's username>`, and the payload is the ISO deadline plus whole hours remaining, repeated in the reason column, never the password), `integrity_drift`, `update_available`, `backup_failed`, `store_privilege_warning` (the store privilege preflight found the store principal over-granted or could not read it -- BACKLOG #305; the payload is the finding, a count and the preflight's summary line, which names the login, the database and role names, never a password or message content), `vault_privilege_warning` (the Vault privilege preflight found a Vault token over-granted or could not read it -- BACKLOG #2903, ADR 0216; keyed on `vault:store` or `vault:secrets`, and the payload is the finding, a count of refusing-class grants and the hop's judgment, which names policy names, paths and capabilities, never a token, an accessor, a digest of either or message content), `leadership_acquired`, `dr_activated`, `dr_restarted_passive` (a DR box last recorded as activated came back up passive after a restart -- BACKLOG #5965; also raised when the start could not read whether the box was activated; keyed on the box's host label, with the engine shard appended on an engine shard, and the payload is that label, never message content), `log_write_failed` (an application-log sink was rolled after a write failure, or is UNWRITABLE and this process's connections were stopped -- BACKLOG #122, ADR 0162; the payload is the sink LABEL, the stage, a `safe_exc` reason and a count of connections stopped, never the record whose write failed), `log_forward_failed` (the off-box log forwarder is absent, losing records or not sending -- BACKLOG #2612; keyed on `forwarder:<kind>`, with `@node:<node_id>` or `@shard:<id>` appended when several engine processes share the store, and the payload is that key, fixed reason words and a count, never a record, the collector's address or an error text; an unpinned cluster node's `node_id` holds this engine's own host name and process id, so the key carries them), `gcm_invocations` (the per-key AES-GCM invocation bound crossing its 2^31 soft warn — ASVS 11.3.4; its payload carries a one-way `key_id` fingerprint plus counters, never key bytes), `approval_stale_requester` (a dual-control release refused because the requester no longer holds the authority the operation needs -- ASVS 8.3.2, BACKLOG #289; keyed on the approval id, and the payload is that id, the operation key and a closed-set reason slug, never the requester's name or the captured params), `approval_too_early` (a dual-control release refused because it arrived before `[approvals].min_dwell_seconds` -- ASVS 2.4.2, BACKLOG #287; keyed on `approval:<approval id>`, and the payload is that key, the operation key and a fixed reason string, never the approver's or requester's name or the captured params), `audit_write_failed` (the approval gate could not write one of its audit rows -- vault BACKLOG #2255; keyed on `approval:<approval id>`, on `approval:<approval id>:resolve` for a resolution's lost provenance row -- vault BACKLOG #3438, on the fixed `approval:listing` for a queue listing's lost `approval.standing_shown` row -- vault BACKLOG #3747, on `approval:<approval id>:seal-check` for a lost `approval.seal_check_unavailable` row -- vault BACKLOG #8202, on `config_reload:inline` when an ungated config reload could not write its `config_reload_attempted` row -- vault BACKLOG #2254, or on `step_up_return:audit_budget:<action>` when the IdP step-up return audit budget's backstop stopped a row -- BACKLOG #3965, its rules stated once as control 11 of [SECURITY.md](SECURITY.md#the-documented-protection-set-asvs-611)'s 6.1.1 protection set, or on `directory-reconciler:<action>` when a directory reconcile pass that completed could not write a row -- BACKLOG #3018 step 2, or on `directory-sign-in:<action>` when a directory sign-in's role-sync row was refused twice, or its role write raised again on its retry without the row, whatever that error was, so that key does not by itself mean a row was refused -- BACKLOG #2221; the payload is that key and the lost row's audit action name, never the row's detail, a username or the captured params; the ERROR log line beside it holds the detail on some paths and only the exception on others), `audit_offbox_copy_missing` (an approval audit row whose write the gate read back as committed, whose off-box copy was never sent -- vault BACKLOG #3193; keyed on `approval:<approval id>`, and the payload is that key and the row's audit action name, never the row's detail, a username or the captured params), `ad_reconcile_aborted` (a directory reconciler pass left signed-in accounts unrevoked and needs an operator: the mass-revoke breaker tripped and nothing was revoked, or one or more probes were answered with an LDAP referral and those accounts were left unjudged while the rest of the pass was applied, BACKLOG #2538, or one or more probes raised a fault the engine could not read and those accounts were left unjudged the same way, BACKLOG #3100, or the directory refused one or more probes with a result code that points at the configuration, such as a deleted search base, and those accounts were left unjudged the same way, vault BACKLOG #3010, or an account's group search was refused for the engine's own deadline or cap, so a role or scope change in the directory does not revoke that account's sessions, though a disable or deletion still does, vault BACKLOG #3696, or every lookup failed to reach the directory for `[auth].ad_reconcile_outage_passes` passes running, BACKLOG #3709; for the breaker, a referral, a probe fault, a configuration refusal, a refused service-account bind and a lasting outage the payload is a fixed source label, `directory-reconciler` for the breaker, `directory-reconciler-referral` for a referral, `directory-reconciler-probe-fault` for a probe fault, `directory-reconciler-misconfigured` for a configuration refusal, `directory-reconciler-service-bind` for a refused service-account bind, raised on every pass that meets one, alone or beside whatever outage, unreached or configuration refusal's instance that pass also raises (BACKLOG #8161), and `directory-reconciler-outage` for a lasting outage so each is its own instance, the closed-set reason slug `mass_revoke_breaker`, `directory_referral`, `probe_fault`, `directory_misconfigured` or `directory_unavailable`, a count (the accounts the breaker judged, or for each of the others the lookups the pass sent, which leaves out an id-less row -- vault BACKLOG #3170) and the latched operator explanation, or for a lasting outage a fixed sentence with the run's length, or for a refused service-account bind a fixed sentence naming the settings to check, never a username; a paging refusal is instead keyed on that operator account's username, as `directory-reconciler-paging:<username>`, so each account is its own instance, raised as the account enters that state and again after a restart while it stands, and the payload is that key, the closed-set reason slug `group_search_deadline` or `group_search_cap`, the same count as the breaker's and a fixed sentence naming the cause, never anything else about the account; an account the directory keeps failing to answer for is keyed the same way, as `directory-reconciler-unreached:<username>`, raised as it enters that state, and its payload is that key, the closed-set reason slug `account_unreachable`, the count of lookups the pass sent and a fixed sentence with two numbers, how many probes failed and the most recent probes its window can hold (faults aside), never anything else about the account -- vault BACKLOG #3100, #3709; on a rolled-up pass, those entering page as one instance under the source `directory-reconciler-unreached-rollup:<key>`, with no username. The key is an unkeyed SHA-256 prefix of the entering accounts' sorted internal user ids, not a pseudonym: anyone who can list user ids can recompute it for a set of accounts and so learn which accounts a rollup covers (vault BACKLOG #3100 item 14), and the `ad_reconcile_outage_passes` row of [CONFIGURATION.md](CONFIGURATION.md) states when), `ad_reconcile_held` (the reconciler is holding accounts whose `userAccountControl` it cannot read, ADR 0195; the payload is the same fixed source label, a closed-set reason slug, the count of undetermined accounts and the latched operator explanation, never a username), `ad_session_revoked` (the reconciler revoked a directory principal's sessions; keyed on that operator account's username, with at least a `directory_absent`, `directory_disabled`, `directory_undetermined`, `directory_object_id_missing`, `roles_changed` or `scope_changed` reason), `approval_approver_provenance` (a dual-control release, or the resolution of an interrupted one, went ahead with an approver or resolver account created, re-passworded or TOTP-enrolled after the request -- BACKLOG #315, #2125; keyed on `approval:<approval id>`, or `approval:<approval id>:resolve` for a resolution, and the payload is the operation key and the closed-set change slugs, never a username or the captured params), `administrator_granted` (the built-in Administrator role was granted by account creation, a role change, a directory group newly mapped to it -- BACKLOG #315 --, a directory sign-in whose role sync newly gave the account the role -- vault BACKLOG #2610 -- or a directory reconcile pass whose role re-diff did -- vault BACKLOG #3141; keyed on `user:<username>` or `ad-group:<group>`, with the grant route and the granting administrator's username, or `<directory>` for a directory sign-in or reconcile pass), `no_enabled_administrator` (a directory sign-in's role sync or the session reconciler took Administrator from its last enabled holder -- vault BACKLOG #3229; keyed on `user:<username>`, and the payload is `via`, `ad-sync` or `ad-reconcile`, and a fixed reason sentence, never message content), `intake_paused` (the engine paused intake because the staged backlog went over `[inbound].max_staged_depth` or the SQLite volume fell below `[retention].min_free_disk_mb` -- BACKLOG #290; keyed on `intake:staged_depth` or `intake:disk_floor`, with `@node:<node_id>` or `@shard:<id>` appended when several engine processes share the store (BACKLOG #2272), and the payload is the reason, a count or a MiB figure, its limit and the store backend's name, never message content), `config_changed` (a start's config differs from the store's baseline: the bytes it loaded, or the directory just after the load -- vault BACKLOG #2597, #3765; keyed on `config:<first 12 hex of the new digest>`, and the payload is the two digests, the node and engine shard labels, the action, actor username, time and node of the row the older digest came from, and the `comparison` outcome, never the config directory, a git commit or message content), `crl_reload_refused` (the CRL reload refused a replaced CRL file, so running TLS contexts keep the copy they hold -- vault BACKLOG #2904; keyed on `crl_reload:<the CRL file's path>`, with `@node:<node_id>` or `@shard:<id>` appended when several engine processes share the store, and the payload is that key, the file's path, a short class token for the remedy, a count of contexts, the engine's own fixed remedy sentence and, when a start would refuse the file too, a `start_refuses` flag, never the refusal's reason, which quotes CRL issuer names and dates; that reason is in the application log, and in the `detail` of the CRL expiry alert once the held copy nears its `nextUpdate`), `remote_debug_refused` (the engine's remote-debugging guard refused scripts that another process injected into the engine process -- vault BACKLOG #2742; keyed on `remote_debug:refused`, with `@node:<node_id>` or `@shard:<id>` appended when several engine processes share the store, and the payload is that key, the count of scripts refused since the alert was last raised, the count since the process started and a fixed sentence built from the two, never a script's file name, which the injecting process chooses; that name is in the application log, in the guard's WARNING line), `sandbox_worker_refused` (a `[sandbox].mode = "subprocess"` worker was refused because the graph it loaded differs from the engine's, most often a config file edited on disk with no reload -- vault BACKLOG #2724; keyed on the inbound's name, raised once per refusal, and the payload is that name and a fixed sentence naming the cause and the remedy, never a message body or the refusal text, which names config names and digests and is in the application log), `cert_monitor_stalled` (a cert-expiry scan pass ran past its stall threshold, most likely on a blocked certificate or CRL read, so no expiry alert is raised until it returns -- vault BACKLOG #5885; keyed on `cert_monitor:scan`, raised once the pass runs past the threshold and again each threshold while it runs, and the payload holds at least that key, the seconds the pass has run and a fixed sentence built from them, never a file's path), `store_restored` (the first `serve` on a store `messagefoundry restore` placed ended every session -- BACKLOG #2614; keyed on `store:restored`, raised once per restore, and the payload is that key; a fixed sentence carrying the archive's age in days, the count of sessions ended, a pointer to `messagefoundry restore --help` and the time of the archive's newest audit row, of which the alert instance's reason column keeps the age, the count and the pointer whole and the time redacted or cut; that time again as `last_audit_at`; and the fixed notice of what a restore rolls back as `rollback_notice` (`messagefoundry/restore_notice.py`, BACKLOG #5094), fixed text the reason column never holds; never an account name or a row's content), and the seven security signals of the audit-stream rule layer -- vault BACKLOG #2613: `signin_failure_burst` (keyed on `signin:<client address>`, never the typed username), `access_denied_burst`, `body_view_burst` and `bulk_export` (each keyed on `account:<username>`), `peer_refused_burst` (keyed on `inbound:<inbound name>`, never the refused peer's address), `log_level_debug` (keyed on `logging:debug`) and `posture_loosened` (keyed on `posture:start`, with `@node:<node_id>` or `@shard:<id>` appended when several engine processes share the store); the payload is a count and a fixed sentence holding a level name, switch names or a username, never a message body, a message id or an audit row's detail. The reachable **inverse** signals — `connection_restored`, `leadership_lost`, `dr_released`, `dr_restart_cleared` (raised by each `dr_activated` and `dr_released`, so an activation, or a release that leaves a restarted box passive, resolves the open `dr_restarted_passive` for the same box label -- BACKLOG #5965), `store_privilege_clean`, `vault_privilege_clean`, `intake_resumed`, `posture_restored` (it resolves `posture_loosened` under the same key, so for the same engine process, when a start records no security loosening in a row marked neither `superseded` nor `baseline_unchecked` and a live posture read then names none -- vault BACKLOG #2613; an unpinned cluster node's key changes on every start, so that node raises the inverse for its own instance as it shuts down; when that instance can still stay open is in [SECURITY.md](SECURITY.md)), `crl_reload_applied` (it resolves `crl_reload_refused` under the same key, so for the same file and the same engine identity, at least once the reload's record no longer holds the refusal, once no hop holds any CRL, and when the reload stops -- vault BACKLOG #2904; it is also raised once per held file outside a CA bundle, at the first pass that judges it with no refusal standing, whether or not an alert is open, so it can resolve nothing, and it then clears one an earlier run under that identity left open -- vault BACKLOG #3543. An alert for a file no hop holds now stays open, and so does one an unpinned cluster node raised, because that node's identity changes on every start; [CONFIGURATION.md](CONFIGURATION.md), *The alert resolves itself*, is the source of record), `ad_reconcile_breaker_cleared`, `ad_reconcile_hold_released` (the last two resolve `ad_reconcile_held` and `ad_reconcile_aborted`, the latter under at least the breaker's, the referral's, the lasting outage's and the refused service bind's source: at least the probe fault's, the configuration refusal's, a paging refusal's and an unreached account's instances have no inverse; when they do, and where they never do, is stated once in [CONFIGURATION.md](CONFIGURATION.md#when-the-reconcilers-alerts-resolve-themselves) -- BACKLOG #2136) — are never rows here: `_record_state` routes an inverse through `_AUTO_RESOLVE` to `resolve_alert_instances_fenced` (BACKLOG #4916), or `resolve_alert_instances_for` on a store without the fence methods, never to `upsert_alert_instance`. So is `connection_started`, which resolves `connection_stopped` under the bare connection name: the runner raises it only when an operator's start or restart finds an inbound up and no cause it can see still holds the name down in either direction (BACKLOG #1741). Every other start raises nothing, at least an engine start, a committed reload, the scheduler and every alert rule's restart, so an open stop keeps its instance, ack and suspend across them. `AlertSink.connection_started` states the full contract, including the operator starts that still raise nothing. An instance raised under a prefixed stand-in such as `reference:<set>` is never resolved by it. | rows: `event_type`, `connection`, `severity`, `status`, `first_seen`, `last_seen`, `count`, `reason`, `acked_by`, `acked_at`, `resolved_at`, `suspended_until`, `escalation_tier`, `raised_by` (a random per-process id naming the newest raise's writer, BACKLOG #4916; never a host, user or message value) | the store database, **all three backends** | the operator alert list — acknowledge / resolve / suspend. Durable state is recorded **before** any suppression or throttle return, so a muted alert still leaves a record | `GET /alerts/active` under **`monitoring:diagnose`** (**not** a PHI permission) with the same per-channel scope, and `reason` alone gated on `messages:view_summary` and masked as `****` until the audited per-alert `reveal=<id>` act (BACKLOG #2443; the `alert_instance.reason` row of §3's PL-2 block says how); ack/resolve/suspend/**resume** are POSTs on the same tier, and the separate read-only `GET /alerts/rules` view sits on its own gate | shares the connection-event window; **only RESOLVED instances are DELETEd**, by `resolved_at` — retention never ages out an open or acknowledged condition from under an operator; a row can still close with no inverse and no operator, at least through the `intake_paused` staleness sweep (BACKLOG #3269), which resolves another engine process's open or acknowledged pause under the expiry rule in [CONFIGURATION.md](CONFIGURATION.md#alerts), after which retention treats it as any resolved row | **`reason` is free text** taken from the event's internal `_detail` (the `connection_error` reason kept off the wire, BACKLOG #5021), `detail` or `reason`: `safe_text(reason, limit=200)` (the bound §3's PL-2 block states) then cipher-encrypted (AAD `("alert_instance","reason",event_type,connection)` — the de-dup grain, so one AAD covers both the INSERT and the re-fire UPDATE). |
| **9. `response` rows with `kind='ack_sent'` — DEFAULT ON** (`[diagnostics].response_sent = true`) | the ACK/NAK the engine returned to an inbound sender, under a sentinel destination `\x1fack:<inbound>` | rows: `ack_code` (`AA`/`AE`/`AR`/`CA`/`CE`/`CR`), `ack_phase` (`decode`/`parse`/`strict`/`ingest`), `outcome`, `body`, `detail` | the store database | "what did we actually reply, and why" — the operator's answer to a sender disputing an ACK | `GET /messages/{id}/responses` under `messages:read` + `require_phi_read`; the `body` only for a caller who also holds `messages:view_raw` and `messages:view_summary`; every read writes a `response.read` audit row | `body`, `detail` and `resp_headers` are set to `NULL` in place by `purge_message_bodies` on the message-body window, on all three backends | **PHI fail-safe:** the ACK **body** is stored **only when the store cipher is active** — on a keyless store it is `NULL` rather than plaintext — and every NAK passes no body at all, so the offending field value is never persisted. The disposition metadata (`ack_code`/`ack_phase`/`outcome`) is non-PHI and always captured; `detail` is `safe_text`-scrubbed, held to the 200-character bound §3's PL-2 block states, and encrypted |
| **10. `[alerts]` webhook transport** (off by default — `webhook_url` unset) | one HTTPS POST per alert, carrying every non-underscore event key as JSON | JSON | the operator's webhook endpoint (Slack/Teams/PagerDuty/custom) | operator notification | **`https` only** — a plaintext `http://` webhook URL is refused at construction. Redirects are refused; an optional `webhook_allowed_hosts` egress allowlist gates the host. A verifying `https` hop off this box also takes the revocation guard at build, on a host the `webhook_allowed_hosts` allowlist admits. An unset or empty allowlist admits every host, an explicit `[]` included, and so does an environment value that splits to no host, such as `""` or `","`. A host off a non-empty allowlist is refused at build, before this guard (BACKLOG #5088). A TOML list keeps its entries as written, so `[""]` or `[","]` is not empty and names no real host, and the build refuses every real host. Under an enforcing or unknown posture the guarded hop is refused unless the `[alerts].webhook_tls_revocation_attested` pair is set ([ADR 0173](adr/0173-tls-peer-revocation-checking-and-ocsp-stapling-across-terminating-and-originating-surfaces.md) states the guard and its levers) | the endpoint's | **carries the alert's `detail`/`reason` free text** for at least `connection_stopped`, `log_write_failed` and `backup_failed` (`safe_exc()`-scrubbed at the emit sites, but **not** re-run through `safe_text` on this path, and a scrubbed reason can still echo a partner's reply text). `connection_error` no longer carries its detail: in its place it sends the exception class (or the fixed token `unnamed error` for a class name that is not 1 to 64 ASCII letters, BACKLOG #8194), beside at least the connection and the kind, and keeps the detail under the internal `_detail` key, which the notifier pops before any transport is handed the event and which the alert instance's stored `reason` (row 8) still keeps (`NotifierAlertSink.connection_error`, BACKLOG #5021). That rule covers only the `connection_error` event's class, in every transport and in the fallback log line (row 13), so a name with a digit or an underscore, such as a dynamically built `Err_MRN12345`, is replaced there, while a name of letters alone, a dynamically built one included, is still sent. It does not cover at least the `connection_stopped` `detail`, which carries the class name unfiltered, whatever its shape or length: at least the delivery worker's single-row and batch STOP, the router and transform workers' STOP and a dispatcher-drained serializer's death (`wiring_runner.py`) and a reference set's failed source sync or cache convergence (`reference_sync.py`) put it there raw, and a start failure's `safe_exc()` reason keeps the raw class name too. On that path such a name would leave the box on a first deployment. Internal `_`-prefixed keys, at least `_detail`, `_transports`, the per-rule recipients, the rule id and the cooldown, are stripped before send, so recipient addresses never cross the wire |
| **11. `[alerts]` SMTP transport — operator alert list** (off unless `email_smtp_host` + `email_from` + ≥1 `email_to`) | one email per alert; default subject `[MessageFoundry] <SEVERITY> <type> — <connection>`, default body every non-underscore event key as `k: v` | plain text (always kept — never HTML-only); optional HTML alternative | the operators' mailboxes | operator notification | `smtp_allowed_hosts` egress allowlist; the SMTP password comes from `MEFOR_ALERTS_EMAIL_PASSWORD` or a `[secrets]` provider, never the config file; per-send timeout `email_timeout` | the mail system's | carries the same `detail`/`reason` free text as the webhook, and like it leaves out `connection_error`'s detail (row 10, BACKLOG #5021). #138 operator templates are constrained to a **closed non-PHI variable allowlist** validated fail-closed at config load. **Transport posture:** `send_plain_email` builds an explicit **verifying** context (chain + hostname + strict RFC 5280, TLS 1.2 floor) via `tls_policy.build_smtp_tls_context()` and passes it to `starttls()`, anchored to the OS roots, `[alerts].email_tls_ca_file`, or `[tls].internal_ca_file` — the same factory the EMAIL and DIRECT *message destinations* use, so all three SMTP cells now share one policy ([#323](BACKLOG.md), closed 2026-08-02). Before that this call passed **no** context and Python's stdlib default applied (`ssl._create_stdlib_context` **is** `ssl._create_unverified_context` — `CERT_NONE`, `check_hostname = False`), leaving the hop encrypted but unauthenticated. There is still **no hop gradient or attestation for this path's TLS deviations** — unlike the connectors, this cell is constructed outside the `active_hop_posture` scope, so those deviations (`email_use_tls = false`, or `email_tls_verify = false`) are gated by a `[security].allow_unverified_alert_smtp_tls` **acknowledgment switch at the serve gate** rather than by the clamped escape: on an enforcing PHI instance `serve` refuses to start without it, and permits + `AUDIT`-logs the start with it. That switch covers a hop with no login: beside `email_username` either deviation is refused at settings load, with no escape (vault BACKLOG #3533). Both deviations are named by `security_loosenings()` and reported by `messagefoundry check`'s `alert-smtp-tls` advisory. Revocation is a separate gate: a hop off this box that carries a login takes the revocation guard at build, on a host the `smtp_allowed_hosts` allowlist admits; that allowlist reads as row 10 says the webhook's does, a TOML `[""]` included. A host off a non-empty allowlist is refused at build, before this guard (BACKLOG #5088). Under an enforcing or unknown posture the guarded hop is refused unless one of its levers holds ([ADR 0173](adr/0173-tls-peer-revocation-checking-and-ocsp-stapling-across-terminating-and-originating-surfaces.md) states the guard, its levers, and why a hop with no login takes none) |
| **12. Per-user security-event SMTP notifier** — **posture-mandatory on a PHI instance** | `account_locked`, `login_after_failures`, `password_changed`, `password_reset`, `email_changed`, `roles_changed`, `username_changed` (the directory renamed the account -- BACKLOG #2017), `temporary_credential_expiring` and `temporary_credential_expiring_issuer` (an unreplaced temporary password nears its deadline; the first goes to the holder, the second to the administrator who issued it -- BACKLOG #2007), `account_disabled`, `directory_sessions_ended` (the directory session reconciler ended the sessions for a reason other than a read disabled bit; the reasons are listed in [SECURITY.md](SECURITY.md#security-event-notifications-wp-l3-05-asvs-635--637) -- vault BACKLOG #2140, #3171), `mfa_enabled`, `mfa_disabled`, `mfa_credential_removed`, `notify_email_set`, `new_address_reverify_required`, `login_new_ip` (a sign-in from a first-seen client address -- BACKLOG #288), `federated_identity_bound`, `federated_identity_unbound`, `first_administrator_takeover` (`provision-admin` took over an existing roleless account; sent to the address it held before -- BACKLOG #2019), `recovery_code_used`, `account_created` (an administrator created the account; sent to the address it was created with, carrying its role ids -- BACKLOG #315), `enrolment_code_issued` (an Administrator issued an enrolment code for the directory account; the notice names no code -- ADR 0207), `enrolment_code_spent` (an enrolment code was spent; sent to the administrator who issued it, naming the account that spent it -- ADR 0207 Amendment A) | plain-text email | the **affected user's own** mailbox, except `temporary_credential_expiring_issuer` and `enrolment_code_spent`, which go to the mailbox of the administrator who issued the password or the code | ASVS 6.3.5 / 6.3.7 out-of-band notification of security-relevant account changes, and ASVS 6.4.5 reminders before a temporary password lapses | shares stream 11's SMTP transport and therefore its verifying context and its `[alerts].email_tls_*` knobs — note this is a **separate call site** (`pipeline/security_notify.py`), plumbed in its own right rather than inheriting by accident. On a PHI instance with auth enabled `serve` **refuses to start (exit 2) under `[security].enforcement = enforce`** when no effective channel exists; the explicit, **audited** opt-out is `[alerts].security_notifications_required = false` | the mail system's | the body carries the account username, a fixed description, optionally the failed-attempt count, the new email on file (or the new notification address, when an administrator or `provision-admin` moved it), the old and new username on a rename, a temporary password's deadline (and, in the issuer's copy, the holder's username), the username of the account that spent an enrolment code (in the issuer's notice), the role ids an administrator's role change set or an account was created with, the identity provider's issuer URL on a federated link or unlink (BACKLOG #6034), whether the change came from the directory, or the remaining recovery-code count, and the source IP — **no message data, no secrets**. Dispatch is a bounded background queue; a failed send is logged, never raised (the event is usually still in `audit_log`; since vault BACKLOG #3018 a refused directory-reconciler audit write can leave a notice with no row behind it, at least for an `auth.ad_session_revoked` row, while a refused `auth.ad_username_refreshed` row rolls its rename back, so no notice goes for that rename) |
| **13. `LoggingAlertSink` fallback** (when no `[alerts]` transport is configured) | every alert **this state-less sink implements**, at `WARNING` by default. It logs at every level from `DEBUG` to `CRITICAL`, with at least these exceptions to `WARNING`: `dr_restarted_passive` at `CRITICAL`; at `ERROR`, a `secret_rotation_due` raised as enforced (only the engine-start paths raise it as enforced; the running reminder monitor never does, so while it runs, which needs `warn_days` above 0, it logs a tracked past-grace secret at `WARNING`, as it does a due or within-grace one), and a `crl_expiry` whose CRL has already expired (that `crl_expiry` also logs its held-copy or shared-file note at `ERROR`, which is at `WARNING` before expiry); `leadership_lost` / `dr_released` at `INFO`; `store_privilege_clean`, `vault_privilege_clean`, `posture_restored`, `crl_reload_applied`, `ad_reconcile_breaker_cleared` and `ad_reconcile_hold_released` at `DEBUG` (the preflight has already logged the clean read at `INFO`, and the CRL reload its resolved alert at `INFO`; the two reconcile inverses repeat on every clear pass, and the auth service logs at `WARNING` a hold it releases while its message is set). `connection_restored` and `connection_started` are **deliberate no-ops** (a recovery or an operator start needs no page and there is no instance to auto-resolve), so a lane recovery or start produces no record from this sink at all. `intake_paused` / `intake_resumed` are implemented here but never raised without a notifier: the intake monitor's own `intake PAUSED` WARNING and `intake RESUMED` INFO lines are the record on this stream (BACKLOG #290), so no `ALERT intake_*` line appears | — | folds into stream 1 | so alerts are never silent | inherits stream 1's | inherits stream 1's | includes the `detail`/`reason` free text an alert passes, and therefore inherits stream 1's filters, ACL, forwarder and retention. At least `connection_error` logs the exception class the runner passes, or a fixed token, and never its detail (`LoggingAlertSink.connection_error`, BACKLOG #3210) |
| **14. `messagefoundry support-bundle` archive** (operator-invoked CLI, never automatic) | `app-log.txt`, when written — a redacted app-log tail of at most `--log-tail-lines` lines, **500** by default (`DEFAULT_LOG_TAIL_LINES`), from at most the last 4 MiB of the file, or an `MF-BUNDLE-LOG-*` code in its place — plus `version.txt` (the engine version), `manifest.json` (at least a list of the other members, the engine version, a generation time and the `phi_contract`), a `config-summary.json` that is counts/names only and holds no secret, and a `status.json` from the metadata-only status models | text members inside a `.zip` | the operator-supplied `--out` path — **outside** the store and outside the NSSM DataDir ACL | hand-off to support: this stream exists precisely to leave the box | **none once written.** Filesystem permissions on wherever `--out` points are the only control; the CLI carries no RBAC and writes no audit row | **none** — never swept by `[retention].app_log_days` or anything else; the operator owns the file | Inherits stream 1's residual and passes a **fourth** redactor, `support/redact.py::redact_log_line` — **not** the handler filter chain. Before that, the bundle masks PRIVATE KEY body lines across lines (BACKLOG #5550; the `_log_tail` comment says over what span), and `redact_log_text` reaches `redact_log_line` through `redact_log_record`, whose docstring says how. The secret stage of `redact_log_line` runs at least these passes, in this order. The first, on a line that holds "-----", is `secretscrub`'s PRIVATE KEY block pattern, which masks a block held inside the line in the tailed reading; `redact_log_line` keeps that reading only where its masked-tails comparison allows, and otherwise keeps a reading in which this pattern does not run, as its comment says. The second is `support/redact.py`'s own `_MFB64` marker, which hides an ADR 0028 base64 body carriage. The third is `support/redact.py`'s own copy of the credential patterns, with `secretscrub`'s narrow DSN pattern. The fourth, since BACKLOG #2694 and after the PHI pass, is the same `secretscrub.scrub_credentials` pass `CredentialScrubFilter` runs at write time, so a word added to that vocabulary reaches the bundle with no second edit. The fifth, sixth and seventh are `secretscrub`'s own patterns run once more over the whole line: its connection-string member mask and its first-member mask (BACKLOG #5030), then its widened DSN reading (BACKLOG #5386), which stops wherever a word of the write-time query filter or the label vocabulary, followed by ":" or "=", starts, even inside a longer word, so it leaves such a label's value to the pass that reads it. So a password-only DSN whose password holds such a word, and the part after an "@" of a password whose later segment holds one, print as they did before BACKLOG #5386. The last is `support/redact.py`'s own `_LONG_B64` sweep, which hides any base64 run of 24 or more characters still left. The write-time query filter itself does not run in the bundle. The own copy stays because the shared pass alone printed values the copy hid; the measurement is on `redact_log_line`. A word added only to the own copy still does not reach the write-time filter. Treat a bundle as a copy of stream 1, at stream 1's PHI class. **That residual includes an operator USERNAME**, which this engine's own settings classifier (`config/wiring.py::_SECRET_SETTING_KEYS`) calls a credential — so a bundle is not "secret-free", and the CLI help states the residual rather than claiming it away (BACKLOG #1475; why the username class is deliberately not scrubbed is recorded in `tests/test_log_redaction_secret_domain.py`) |
| **15. Windows tray log, `tray.log`** (`messagefoundry.tray`, ADR 0113: a separate client process, shipped inside the wheel as the `messagefoundry-tray` gui-script) | at least: two start lines (the tray module's version, then the resolved `engine_url`, service name and `monitor_only`); a second tray exiting; a refused Open Console or View Log; an autostart refusal; engine-certificate load and change lines; status-check and icon-update faults, with tracebacks that a backoff thins; a menu action that raised; and a crash. It holds no state transition and no result of a service Start, Stop or Restart. [TRAY.md, *Logs*](TRAY.md#logs) owns both lists: what the file holds and what it does not. `_setup_logging` sets the **root** logger to `INFO` and holds `httpx` and `httpcore` at `WARNING`, so no per-request URL line is written | text, `%(asctime)s %(levelname)s %(name)s: %(message)s`. A record is one line, except that a traceback follows its record on further lines, each indented. The stamp is **UTC** in the engine log's form, such as `2026-01-02T03:04:05Z` (BACKLOG #2349) | `%LOCALAPPDATA%\MessageFoundry\tray.log`, written by a `RotatingFileHandler` in the profile of the user who runs the tray. It is **outside** the store and outside the NSSM DataDir | diagnosing the tray itself: why a status check failed, and why a menu action was refused | the interactive user's own profile ACL, and nothing else. The NSSM DataDir `icacls` lockdown does not reach it, no RBAC permission gates it, and reading it writes no audit row | **size rotation only**: 1,000,000 bytes per file and 2 backups (`maxBytes`, `backupCount`), so at most three files. **No `[retention]` window touches it**, and nothing ages it out by time | **None by design.** The tray makes tokenless `/health` and `/ui` probes, so it holds no workload data, no PHI and no credentials ([TRAY.md](TRAY.md)). A traceback can still quote engine reply text or a credential, so the handler carries `TrayLogScrubFilter` (`tray/logscrub.py`, BACKLOG #2092): the engine's PHI redaction, then its credential scrub, then its control-character scrub, over the message and the traceback. It leaves out the OIDC query-string filter, because the tray holds no OIDC credential and the `httpx` request-URL lines are held back. **Residual:** the second start line writes the resolved `engine_url`. Run here on 2026-10-08, the scrub masked a password in the URL's user-info part and a `token=` query value, and kept the user name. Other shapes were not tried, so keep credentials out of `engine_url` |
| **16. IDE `MessageFoundry Engine` output channel** (the VS Code extension under `ide/`; `ide/src/engineLog.ts`) | at least: one line per engine probe (URL, route, HTTP status or transport error code, duration, and the extension's own verdict); one line per change of link state; one line per user action (sign in, sign out, open web console, start and stop engine, set up environment, copy start command, provision administrator); and the certificate-trust lines from `ide/src/engineTrust.ts` | plain text, on a plain VS Code output channel. Its writers are `info`, `warn` and `error` on the object `engineLog()` returns, and each puts an ISO 8601 **UTC** instant with milliseconds, then the level word `INFO`, `WARNING` or `ERROR`, in front of every line, such as `2026-01-02T03:04:05.678Z WARNING ...` (BACKLOG #2349). One record is one line: a line break inside a message is written as an escape such as `\n`, so text the extension did not write, such as an error's message, cannot start a logical line that reads as a record of its own. Until #2349 it was a `LogOutputChannel`, which the editor stamped in a format and zone the extension did not set | the editor's Output panel, on the developer's workstation. The extension opens no file of its own. Whether the editor keeps one is the editor's choice. On one Windows VS Code install read on 2026-10-08, while this was still a `LogOutputChannel`, the channel was a file named `MessageFoundry Engine.log`, in a per-session folder under `%APPDATA%\Code\logs`, and other extensions' plain channels had files in the same folder. A file for the plain channel was not looked for. Treat its text as possibly on disk. That is one reading of the editor's behaviour, and no test in this repository pins it | seeing the editor's connection to the engine: what was asked, what came back, and why the status bar says what it says. The source file expects users to paste it into bug reports | the workstation user's own profile. No RBAC permission gates it and reading it writes no audit row | **the editor's, not the product's.** The extension sets none and no `[retention]` window reaches it. The install read above held ten session folders | **None by rule, and no filter enforces the rule.** The header of `engineLog.ts` allows URLs, routes, status codes, transport error codes, durations and the extension's own verdict, and forbids a response body, a bearer token, an `Authorization` header and a user name or password. The engine's filter chain does not run in the extension, so the rule holds only through what each call site passes. `logProbe` does refuse a route outside the `PROBE_ENDPOINTS` allowlist, and `logState` logs the extension's own state words in place of the server's reason text. **Residuals:** the engine URL is written as configured; the start, set-up and copy lines write the interpreter path and command line; the trust lines write a certificate file path; and the provision-administrator line writes the new account's user name, which the header's own rule excludes |
| **17. IDE `MessageFoundry Checks` output channel** (`ide/src/checksChannel.ts`, written from `ide/src/sourceControl.ts`) | at least: the *Set Up Version Control & Checks* notes (the result for `.gitignore`, `.gitattributes`, the commit hook and `core.hooksPath`); the stdout and stderr of the pre-flight `messagefoundry check`, which includes any `WARNING` or higher log record the command writes to stderr through the engine's own filtered handler (`configure_stderr_logging`); the stdout and stderr of the baseline `git commit`; and, on *Commit baseline anyway*, one line written before `git` runs that says the commit hooks were skipped by the user's choice and gives the code the pre-flight returned | plain text. The channel object is private to `checksChannel.ts`, and its one writer, `logChecks`, puts an ISO 8601 **UTC** instant with milliseconds in front of every line, such as `2026-01-02T03:04:05.678Z` (BACKLOG #2349, #2353). One instant covers a whole block: it is when the block was written, so the lines of one subprocess result share it. There is no level | the editor's Output panel, on the developer's workstation. The extension opens no file of its own. Whether the editor keeps one is the editor's choice: on the install read for row 16, other extensions' plain channels had files in the same per-session logs folder, and a file for this channel was not looked for. Treat its text as possibly on disk | reading why a check failed before the first commit | the workstation user's own profile. No RBAC permission gates it and reading it writes no audit row | **the editor's, not the product's**, as for row 16 | **No redaction of its own.** The extension appends the subprocess output as it came, trimmed. What that output holds is the `check` command's to decide. `check` is built to print into a commit hook and a CI log: it prints one status line per check, it has no option to show PHI, and it passes a Router's or Handler's error text through `safe_error` first (`messagefoundry/checks.py`, BACKLOG #1668). **Residuals, at least these:** the dry-run leg runs Router and Handler code in the `check` process, and a print there goes to its stderr (vault BACKLOG #3474), which this channel shows as it shows stdout, so a Handler that prints a message would still put that text on this channel (the advisory `phi-to-log` lint exists to catch such a Handler); a lint line quotes up to 300 characters of `ruff` or `mypy` output, which is config source text; some other details, such as a config load error, are printed as raised; and `git` output names files. So run this flow over synthetic fixtures only |
| **18. CLI subcommand stderr** (every subcommand the CLI shell `run_cli` dispatches except `serve` and `supervise` in the `messagefoundry` entry point, and every subcommand of the `messagefoundry-toolkit` entry point, which exempts none) | log records: `WARNING` and above from any logger that propagates to the root, with tracebacks, plus the records of a logger given its own lower level. At least one such logger ships: the `messagefoundry.audit` tee is pinned at `INFO`, so a subcommand that commits an audit row, such as `admin-unlock`, writes a text line carrying row 3's JSON object here. Not log records, and at least these: the text-mode `error: ...` line `_emit_error` prints, the direct `print(..., file=sys.stderr)` lines of these subcommands in both entry points, and a `print()` in a config module, Router or Handler that one of these subcommands runs through the config loader or `dry_run`, which `author_code_stdout` (`messagefoundry/author_output.py`) sends here under the mark `run_cli` sets for every subcommand but the ones its caller names, `_AUTHOR_PRINTS_KEEP_STDOUT` in `messagefoundry/__main__.py` (vault BACKLOG #3474). That module names what it does not move, at least a write to `sys.__stdout__` or file descriptor 1 | log records: text, from the shared text formatter. `configure_stderr_logging` reads no settings, so `[logging].format` and `[logging].level` do not apply; the root is held at `WARNING`. The rest: as each call site writes it | the process's stderr, wherever the caller sends it: a terminal, a commit hook, a CI log, or row 17's IDE channel. These processes install no file sink, no write guard and no forwarder, so nothing here reaches the engine log files, row 19 or a collector. **So an audit row a CLI subcommand commits gets no off-box copy:** row 3's tee reaches a collector only from `serve` and `supervise`, and a collector would see that row as a gap in row 3's anchor chain. That gap is BACKLOG #3767, and `tests/test_audit_offbox_tee.py` pins it as a strict xfail | reading why a subcommand warned or failed | the caller's, not the engine's. No RBAC permission gates it and reading it writes no audit row | the caller's. No `[retention]` window reaches it | **Can contain PHI, and part of it carries no filter.** *Log records:* before dispatch, `run_cli` (`messagefoundry/cli_common.py`) calls `configure_stderr_logging` (`messagefoundry/logging_setup.py`) when the subcommand is not in the caller's `configures_own_logging` set (`_CONFIGURES_OWN_LOGGING` in `messagefoundry/__main__.py`) and the root has no handler yet, and always under `--json` (BACKLOG #1441, #1489). Its handler comes from `build_stderr_handler`, which installs stream 1's filter chain through `_install_phi_filters`, so a record is redacted and scrubbed as there and keeps stream 1's residuals. *Not log records:* **no filter runs.** An author's `print()` can put a whole message body here, which is why the `messagefoundry dryrun` row of the *Known leak surfaces* table at the head of this section says stderr is no safer than stdout; and an `error:` line can quote exception text as raised. **Residuals, at least these:** a host that configured logging before calling `main()`, such as an embedding host or pytest, keeps its own handlers, and filtering them is the host's job, except under `--json`, which replaces them. `serve`'s own stderr before its handlers are installed is row 1's, which says how that window is filtered |
| **19. Off-box forwarder spool** (BACKLOG #1966, ADR 0200; `messagefoundry/log_spool.py`) | the records stream 4 has not handed to the collector: while it is down or backing off, and some of those still queued at shutdown. Not all, and at least these are never spooled: a record dropped because its lane of the hand-off queue was full, and the tail of a listener that outlives its join. (Until vault BACKLOG #2612 a full queue also discarded records to make room for the stop sentinel; the two-lane queue always takes it.) Over UDP, the default, a datagram to a down collector raises nothing, so a down collector spools nothing (BACKLOG #5923). At least these are kept there: records behind older entries, records queued at shutdown, and, after a send that raises a network error on this host, such as `ENETUNREACH`, that record and every record forwarded during the backoff that follows, up to the cap. While anything is spooled, new forwarded records are appended behind it, so the order the listener took them in holds; that is not always log order, because audit tee lines are served ahead of general lines (vault BACKLOG #2612). It holds except at least while a spool read faults or a segment has vanished: newer records are then sent live ahead of the spooled ones. Already-sent entries also stay on disk until their whole segment drains, and a sent segment whose delete failed stays until it is reclaimed, and is replayed whole by the next start | segment files `spool-<12-digit sequence>.jsonl`, one JSON object per line, `{"v": 1, "level": ..., "line": ...}`, where `line` is the text stream 4's formatter rendered (`forward_format`) | `[logging].forward_spool_dir`, or `log-spool` beside `[store].path`, with one subdirectory per process: `engine`, `shard-<id>`, or `supervisor` for the `supervise` process, whose default root sits beside its store base instead, `--db` or else `[store].path` (`_forward_spool_dir`, `_supervisor_forward_spool_dir` in `messagefoundry/__main__.py`). A per-directory lock refuses a second process. Only `serve` and `supervise` open one; row 18's processes never do | replayed to the collector, oldest first, when it answers again, including after a restart. `GET /status` reports loss and fault counters (`spool_dropped`, `spool_skipped`, `spool_read_errors`, `spool_read_faulted`), not how much the spool holds, and the `supervise` process has no API | §2's spool row states the directory and segment modes and the Windows ACL. No API route serves its contents and reading it writes no audit row | bounded by **size**, `[logging].forward_spool_max_bytes`, as §2's row states. The cap is per process directory, so a `supervise` deployment holds up to one cap per engine shard plus one. No age window applies: the `[retention].app_log_days` sweep reads one level deep under `[logging].log_dir`, and only `.log` and `.txt` files there, plus, while `app_log_compress_days` is above 0, their `.log.gz` and `.txt.gz` archives and those archives' `.mfclaim` claim files (`_is_app_log_name`, `messagefoundry/pipeline/retention.py`). A segment is none of them. A start that turns the spool off or cannot open it, for a reason other than another process holding the lock, warns about segments an earlier run left and **does not** delete them (`_warn_leftover_segments`). A directory no later start opens, at least because forwarding was turned off, an engine shard was removed, or `[store].path` or `forward_spool_dir` moved, gets no warning at all. Either way the segments rest until a later spool sends them or an operator removes them | **Can contain PHI**, on stream 1's terms. The spool sits on the far side of the forwarder's hand-off queue. `_build_queued_forwarder` installs stream 1's filter chain on the near-side `_ForwardQueueHandler`, so the spool only ever holds text the chain already processed, and keeps stream 1's residuals. It is **plaintext**, with no app-level cipher; §2 carries its at-rest row and its FDE advice |

**Not in this inventory, and why.** The Windows tray's log file was scoped out here until BACKLOG
#2351. It is row 15 now, and what this paragraph said about it lives in that row. The VS Code extension also calls `console.warn` at four sites at least, in `ide/src/testBench.ts`, `testBenchWebview.ts` and `webviewMessaging.ts`. The ones read for this row write fixed sentences, some with a panel name or an error type added. The webview discard warning prints one fixed phrase per panel and names nothing the message chose, not even its kind (BACKLOG #1123). That output has no row, and where the editor keeps it was not checked. `GET /metrics` (Prometheus gauges/counters) and the `/ws/stats`
WebSocket are **live telemetry, not log records** — neither retains a per-event record. The standalone
**`tee` MLLP relay** is a separate application shipped in this repo with its own SQLite store and its own
logging (`relay_log` — direction/leg/control id/type/size/outcome/ack code + a detail, never a
body; and `relay_capture`, whose `raw` column holds the **full message** and is written only when
`--capture-bodies` is passed). Its process logging is a bare `logging.basicConfig` to stderr with **none**
of the filters above. It is **out of scope for this section** — but treat **every** tee DB,
capture on or off, as a PHI-at-rest location on the terms of
[§2](#2-where-phi-lives--data-at-rest-inventory), because of that detail. It can carry at least the partner's MSA-3 ACK text or a
transport error string, and either can name a patient. The store escapes every character of the
engine's log alphabet with a copy of `messagefoundry/controlchars.py`'s `scrub_control_chars`
(`tee/controlchars.py`, kept byte-identical by a test), so at least C0, DEL, C1 and bidirectional
controls are stored as backslash escapes; tab is kept. It then cuts the escaped text to at most 500
characters, never inside an escape. `tee naks` escapes the control id, message type and ACK code the
same way when it prints them, and writes any character its console encoding cannot hold as a
backslash escape. `tee export` writes the values as stored, and its JSON writer escapes every
control and non-ASCII character. The relay's own process log writes the same detail unescaped
(open item). Its `purge` scrubs deleted bodies from the DB and `-wal`
files, at file level only; [TEE-RELAY.md, Purge](TEE-RELAY.md#purge) states what the scrub
does and does not reach, and where `VACUUM`'s temp copy may go. On POSIX the `-wal` and `-shm`
files take the DB file's mode. That mode is `0600` only when the store's `0600` pre-create of a
new DB, or its best-effort `chmod` on open, succeeds; a failed `chmod` is logged as a warning,
and a failed pre-create is not reported. On Windows each open gives the DB, `-wal` and `-shm` a
protected access list granting full control to the opening account alone, logged when it fails.
A `-wal` or `-shm` that SQLite deletes and re-creates takes its folder's list again until the next
open, and the DB is then usable only by the account that opened it last. Place every tee DB on a
protected volume regardless.

The **opt-in ADR 0087 sandbox worker** (`[sandbox].mode = "subprocess"`, default `"off"`) is **not** an
exclusion, and this paragraph is the single statement of how its output reaches stream 1 — the code
docstrings link here rather than restate it. Two independent mechanisms cover it:

- **Inside the child.** It calls `configure_stderr_logging`, which installs the same handler filters on
  its own stderr handler (BACKLOG #1054), so a `WARNING`+ record emitted there by admin-authored
  Router/Handler code, or by a library it pulls, is redacted and CR/LF-scrubbed at the source.
  Redaction is a property of the **handler**, so this is a second installation of the chain rather
  than something the child inherits along with a file descriptor.
- **In the engine parent (ADR 0176, BACKLOG #343).** The child is spawned with
  `stderr=subprocess.PIPE` — it no longer *inherits* stream 1's sink — and a per-worker drain thread
  turns those bytes into engine log records attributed to the inbound, the child pid and the worker
  generation. **Content is relayed at `DEBUG` and only at `DEBUG`.** At `INFO` and above the engine
  emits an attributed, rate-limited `WARNING` notice carrying the identity and a line **count** and no
  content, so the never-log-bodies rule holds **by construction**: a Handler that `print()`s a message
  body cannot put that body on a default-level log, because no call site above `DEBUG` carries child
  stderr content at all. Suppressed lines are counted and reported by the next notice, never dropped
  silently. Relayed records ride stream 1's own handlers, so they are redacted and scrubbed on
  stream 1's terms; the relay additionally scrubs control characters itself, because "one child write
  is one log record" is the drain's own framing contract and cannot depend on the host process's
  logging configuration. **Residuals, stated rather than implied — at least these:** raising the service to `DEBUG`
  to read that content puts full Handler output on stream 1, at stream 1's PHI class — the same
  posture as any `DEBUG` run; and the child's own root logger is pinned at `WARNING` when the worker
  starts, so `DEBUG` shows every `print`/raw write plus the child's `WARNING`+ records, and never the
  child's own `DEBUG`/`INFO` records, which the child never emitted. **A byte-cap truncation was
  rejected, not overlooked:** truncating an HL7 v2 message to its first N bytes keeps MSH and PID and
  discards the clinically bulky remainder, so it preserves precisely the most identifying part of the
  record (ADR 0176).

**Off-box (vault BACKLOG #2356 subject 3).** Neither mechanism is a forwarder: the child has **no
off-box forwarder of its own**, so whatever of its stderr leaves the host does so as the parent's
records. The `WARNING` count notice above is an ordinary engine log record on stream 1, so where
the parent's off-box forwarder is installed (stream 4, `[logging].forward_*`, ADR 0200) the notice is forwarded off-box like any
other record, through the same filter chain. **The owner ruled on 2026-11-05 that this count notice
is the off-box path for the child's stderr** (*"Count notice is enough"*). ADR 0176's rule is
unchanged: no call site turns child stderr content into a record above `DEBUG`, so the content
reaches the forwarder only in a `DEBUG` run, which is the first residual above.

---

## 8. Retention & purge

**`[BUILT]`** (except `audit_days`, reserved by design)

Enforced by the engine's async retention task
([pipeline/retention.py](../messagefoundry/pipeline/retention.py), `RetentionRunner`). It runs once per
process, independent of the message graph (so it survives config reloads), and never blocks the event
loop. **Every purge in the runner is backend-agnostic** — it is constructed with the `Store`
protocol and started by the Engine whenever `[retention]` settings are passed; it runs a pass only
while `[retention]` or a connection's own window (`messages_days`, `dead_letter_days`,
`prune_documents_after`) gives it something to do. A config reload that gives an idle runner
something to do wakes it, so the first pass runs as soon as that reload applies, not after an
interval or a restart (BACKLOG #6804). Its one backend branch purges
nothing: the low-disk floor `[retention].min_free_disk_mb` (BACKLOG #290, default-on at 1024 MiB)
measures free space on a **SQLite** store's volume only, and is skipped on SQL Server and Postgres.
Because that floor ships on, a SQLite store gives the runner a pass to run on stock settings. The
`[retention].audit_log_warn_rows` growth warning (BACKLOG #1421) also ships on and is
backend-agnostic, so stock settings give the runner a pass to run on every backend; it reads the size of
`audit_log` and deletes nothing. Config:
[CONFIGURATION.md](CONFIGURATION.md#retention).

**"Off by default" is no longer the whole truth on a PHI instance.** The raw `[retention]` fields do
still default to `0`, but `serve` applies a posture gate on top of them:

- On **any** PHI instance, under **both** `[security].enforcement` dials, each **unset** window that
  carries an auto-bound is **defaulted to 30 days** at startup, and the defaulted settings are named
  on stderr. The three are `[security].delete_message_bodies_after_days`,
  `[retention].dead_letter_days` and `[retention].reference_snapshot_days`, generated from
  [config/retention_classification.py](../messagefoundry/config/retention_classification.py)
  (`auto_bounded_windows`) rather than listed at the gate.
- These bullets used to say the auto-bound applied only to a *non-enforcing* PHI instance, and that a
  PHI instance under `enforcement = enforce` with a PHI-body window unbounded **refused to start (exit
  code 2)**. Both halves were wrong about the shipped code: the auto-bound in
  `evaluate_retention_gate`
  ([`retention_classification.py`](../messagefoundry/config/retention_classification.py)) is keyed
  on the retention opt-out alone (`if not settings.retention.allow_unbounded_phi:`), not on the
  enforcement dial. A site that read
  the old text and deliberately left a window unset — expecting the refusal to hold the boot until
  someone chose a number — would instead get a started instance that begins purging PHI bodies at 30
  days.
- What survives is the fail-closed path for an **explicit** `0`. An explicitly-zeroed window is not
  auto-bounded, and `serve` then **refuses to start (exit code 2)** under `enforcement = enforce`, or
  warns and continues under `warn`. So "unbounded by accident" is still prevented; "unbounded by
  inattention" becomes "30 days by inattention".
- The classified windows that carry **no** auto-bound are never silently defaulted.
  `[retention].state_max_age_days` is the clearest case: it keys on a timestamp that only moves on a
  **write**, so a silent default would delete data a Handler is still reading.
  `[retention].search_preset_days` sits under the same 2026-07-30 ruling, though it has keyed on last
  use since #306. The others are excluded for their own per-window reasons, recorded alongside the
  classification.
- They are not optional either (owner ruling R4 (b), 2026-09-24; BACKLOG #1967). Each such tier that
  is unbounded needs a window or its **own** audited acknowledgement, a `[security]` switch named
  per tier in [CONFIGURATION.md](CONFIGURATION.md#retention). Under `enforcement = enforce` a tier with
  neither **refuses to start (exit code 2)**. Under `warn` it warns. A start under an acknowledgement
  writes a WARNING-level `AUDIT:` line naming the tier. For transform state the acknowledgement is the
  safe answer, not a window, until state has an eviction key that a read moves (#1188).
- The explicit opt-out is `[security].allow_keeping_phi_indefinitely = true`, which suppresses the
  auto-bound **and**, under `enforce`, downgrades the refusal to a loud audited warning. Under `warn`
  the gate writes no `AUDIT:` line for an auto-bounded window at `0`, with the switch or without it.
  [SECURITY-LOOSENING.md](SECURITY-LOOSENING.md#delete_message_bodies_after_days--0--allow_keeping_phi_indefinitely--true--unbounded-phi-retention)
  says what each record shows then.
- A connection's own override of `0` (`messages_days` on an inbound, `dead_letter_days` on an
  outbound) meets its own gate when `serve` loads the graph. That gate is described under
  *Per-connection overrides* in [CONFIGURATION.md](CONFIGURATION.md#retention).
- The canonical operator-facing home of the message-body window is now
  **`[security].delete_message_bodies_after_days`**; its *model* default is 30, but the desugar
  is **presence-gated** — only an EXPLICITLY-set switch is written through — so an **unset**
  switch leaves `[retention].messages_days` at **0**, and the posture gate above (auto-bound /
  refusal) is what actually bounds a PHI instance. An explicitly-set value writes through onto
  `[retention].messages_days`. `[retention].dead_letter_days` stays at its own home.

So a PHI instance cannot run with PHI-body retention "off" **by accident** — an unset window is
bounded for you. It can still be run that way deliberately: an explicit `0` plus the audited opt-out
under `enforce`, or an explicit `0` alone under `warn`, which warns and starts.

**Thirty days is the engine's floor against an accidentally unbounded window, not a retention
policy.** The engine picks that number; a deploying site with a retention obligation of its own must
set each window explicitly, because an auto-bounded window is a number nobody decided.

**The pass itself.** It is **leader-gated** at entry, and leadership is read again before every
shared-store phase, so a node demoted mid-pass skips the store phases left for the new leader. The read
is the coordinator's cached flag, not a fence: it is only as current as the coordinator's last lease
check. A
standby purges nothing in the store (BACKLOG #6526). *Corrected 2026-11-26:* this said the pass was "leader-gated
twice — at entry and again immediately before the purges, so a node demoted mid-pass never nulls PHI
as a stale ex-leader"; the second read had no await before it, so it could not see a demotion. An
optional between-phase wall-clock cap (`[retention].max_pass_seconds`, default 0 = off) bounds one pass: once hit, the remaining phases are
**skipped and left due** (their last-run markers are not advanced), so work is deferred, never dropped;
a running `VACUUM` is never interrupted. The `retention_purge` `audit_log` entry a pass writes holds the
cutoffs, counts and per-connection overrides — no message content, no PHI. Each purge phase commits on
its own, so the entry of a pass that raises or is stopped partway covers the phases that finished, marked
`interrupted`, and names the phase it
ended in as `interrupted_phase`. The entry may not count what that phase changed; the comment on
`RetentionPass.interrupted_phase` in [pipeline/retention.py](../messagefoundry/pipeline/retention.py)
says which counts the pass's entry keeps. An entry
can still be missing at least when the audit write itself fails, for example under the store fault
that ended the pass (logged at ERROR), when the write is still unfinished 5 seconds after the pass ends,
or when the engine's stop gives up waiting for it, after at most 5 seconds and less under the service's
stop budget (both logged at ERROR), when the process dies first, or by design when a purge that runs in
one transaction raises, from its COMMIT say, with nothing else done, which is taken to have rolled
back and writes no entry. **A stop the budget cuts can lose
the entry.** The owner ruled on 2026-11-22 that the stop budget wins over the work it cuts
([SERVICE.md](SERVICE.md)), so when the engine's stop runs out of budget before the retention loop has
ended, the stop returns with the pass possibly still running when the store closes, and the interrupted
entry for the phases it finished can be lost. An ERROR says so. *Corrected 2026-11-26:* this paragraph
said, in bold, that each pass that does real work writes exactly one `retention_purge` entry; a pass
whose entry is lost as above writes none.

### What each pass does, per backend

Every cell is one of **enforced** (the engine performs it on this backend), **no-op (DBA-owned)** (the
method exists for `Store`-protocol completeness and deliberately does nothing), or **DBA-delegated**
(the engine refuses and hands the operation to the DBA).

| Operation | Window setting | Mechanism | SQLite | SQL Server | Postgres |
|---|---|---|---|---|---|
| `purge_message_bodies` | `[security].delete_message_bodies_after_days` → `[retention].messages_days` (+ per-connection overrides) | NULL/blank **in place**, keeping the message **row** (counts/disposition/audit) while blanking its PHI columns — `metadata` included | enforced | **enforced** | **enforced** |
| `purge_dead_letters` | `[retention].dead_letter_days` (+ per-connection overrides, which key on `destination_name` and so apply to outbound rows only — an ingress/routed/response row takes the global window) | NULL/blank in place on DEAD rows at **every** stage, not only outbound: a dead `ingress`/`routed` row holds the full raw body and `replay` re-queues it from that payload, so it is replayable-until-purged in the same sense a dead outbound row is. The stage predicate is dropped rather than widened to a list, so a stage added later is covered by construction | enforced | **enforced** | **enforced** |
| `purge_state` (`state.value`) | `[retention].state_max_age_days` | `DELETE` by `set_at` | enforced | **enforced** | **enforced** |
| `purge_connection_events` (incl. `connection_event.reason`) | `[retention].connection_event_retention_hours`; 0 inherits `messages_days` | `DELETE` by `ts` (metadata-only) | enforced | **enforced** | **enforced** |
| `purge_search_presets` (`search_presets.criteria`) | `[retention].search_preset_days`; `0` = keep forever | `DELETE` by the null-safe greater of `updated_at` / `last_used_at` — whole row (the criteria *is* the payload). Keys on last-**used** (#306); a row predating `last_used_at` (NULL) ages out on `updated_at` alone | enforced | **enforced** | **enforced** |
| `purge_reference_snapshots` (`reference.value` + its key columns) | `[retention].reference_snapshot_days`; `0` = keep forever | `DELETE` of whole rows for a set config **no longer declares** whose `reference_version.synced_at` predates the cutoff — eligibility is re-asserted **inside** the delete (a config reload can commit a fresh snapshot between the decision and the statement). The `reference_version` pointer **survives** with its version bumped to `purged:<v>` and `row_count = 0`, which is what makes a cluster follower converge — `converge_reference_cache` only reloads a set whose version CHANGED, so leaving it would let a follower serve purged PHI from RAM until restart, and deleting the pointer is worse (converge only adds names present in a fresh read). **Orphan-only** — a declared set is never purged | enforced | **enforced** | **enforced** |
| `purge_alert_instances` (incl. `alert_instance.reason`) | same window as connection events | `DELETE` by `resolved_at`, **RESOLVED instances only** | enforced | **enforced** | **enforced** |
| `strip_embedded_documents` | per-inbound `prune_documents_after` + `prune_documents_min_bytes` (**no global default** — nothing is stripped without an override) | in-place strip of bulky base64 documents; sets `messages.documents_pruned`. A compare-and-swap guard keeps a body purge or re-seal that lands between the strip's read and its write from being overwritten; the guard, and its limit on PostgreSQL and SQL Server, are stated in the `messagefoundry/store/document_strip.py` module docstring (BACKLOG #5651) | enforced | **enforced** | **enforced** |
| Streaming-attachment release (`release_message_attachments`) | rides the two body windows | refcount decref + GC at 0, plus a startup `sweep_orphan_attachments`; on a store that engine shards or cluster nodes share, that sweep reclaims only refcount-0 attachments older than an hour, so one orphaned within the hour before a restart stays at rest until a later restart | enforced | **enforced** | **enforced** |
| Application **log-file** sweep + compression (`app_log_days`, `app_log_compress_days`) | `[retention].app_log_days` / `[retention].app_log_compress_days` over `[logging].log_dir` | `DELETE` of `.log`/`.txt` files by **mtime** (content never read), plus optional in-place **gzip** of aged files — free-space prechecked, and the archive is decompressed off disk and compared byte-for-byte **before** the original is removed (a failure keeps the original). Bytes are read to compress/verify but never logged or exported; the archive inherits the source mtime, so the delete window still ages it out | enforced | enforced | enforced |
| File-source **.processed** sweep (`processed_archive_days`) | `[retention].processed_archive_days` (auto-bounded at 30 on a PHI instance) over each bound File inbound's `processed_subdir` | `DELETE` of regular files one level deep by archive time: **mtime**, which the File source sets as it archives, and on POSIX the later of that and ctime, which a later change to the copy's metadata also moves; content never read, no file name logged, never through a link; refused for an archive directory that is or holds any configured inbound's watch or `.error` directory or any File outbound's target directory, or one of the engine's own directories; the refusals are listed under `processed_archive_days` in [CONFIGURATION.md](CONFIGURATION.md). Filesystem, so the store backend does not matter | enforced | enforced | enforced |
| `wal_checkpoint` | `[retention].wal_checkpoint_seconds` (default `3600`, on) | `PRAGMA wal_checkpoint(TRUNCATE)`, after the pass's purges; PASSIVE, which does not truncate, while a DR snapshot copy runs (BACKLOG #1937) | enforced | **no-op (DBA-owned)** — log management is `.ldf` backup / recovery model | **no-op (DBA-owned)** — checkpointer/autovacuum |
| `vacuum` | `[retention].vacuum_at` (a daily clock time, **not** a cron) | `VACUUM` — locks the whole DB, so off-peak; off by default | enforced | **no-op (DBA-owned)** — space reclamation is a DBA operation | **no-op (DBA-owned)** — autovacuum |
| Size threshold (advisory) (`db_status`) | `[retention].max_db_mb` | `storage_threshold` alert + `WARNING`; **never** auto-deletes | enforced | **enforced** — `db_status().size_bytes` is implemented (`SUM(size)` over `sys.database_files`) | **enforced** — `pg_database_size()` |
| DB-tier DR snapshot (`snapshot_to`) | `[backup].*` | `.mfbak` chunked-AEAD archive | enforced | **DBA-delegated** — `snapshot_to` raises `DbaDelegatedError`; the BackupRunner falls back to a **config-only** archive, or skips when `[backup].config_only_on_server_db = false` | **DBA-delegated** — same |

Three further prunes run **outside** the retention runner: `processed_files` (age/count prune, driven
from the wiring runner), expired sessions (`purge_expired_sessions`, driven from the auth layer), and
**uploaded files** (`uploaded_file.body` / `uploaded_file.meta`) — auto-pruned after
`[store].uploads_retention_days` (default **30**, `ge=1`; defaults-ON whenever `[store].uploads_dir` is
set) by a periodic `UploadRetentionRunner` plus an opportunistic save-time sweep, a pruned pair
`upload.prune`-audited with the gaps stated in [§2](#2-where-phi-lives--data-at-rest-inventory) (ASVS 5.2.4, #291).

**The only genuinely DBA-delegated half.** On the server backends, **WAL-checkpointing, space
reclamation (`VACUUM`) and the DB-tier backup** are DBA operations — the engine's methods are documented
no-ops or raise `DbaDelegatedError`. Setting `wal_checkpoint_seconds` / `vacuum_at` on SQL Server or
Postgres therefore does nothing. **Everything else above — every PHI purge the requirement cares about —
is enforced by the engine on all three backends.**

### What `purge_message_bodies` actually blanks

More than the historical "raw/summary/error". Eligibility is `received_at < ` the per-connection-or-global
cutoff **and** no `queue` row still `pending`/`inflight`, so at-least-once is preserved — a dead row
stays replayable (re-queueing its *own* stored payload) until `purge_dead_letters` takes it, which is why
the two windows are independent. A dead `response` work-row is the exception, because its payload is a
reference to the reply this pass erases, not a body of its own. In **one transaction** the pass:

- sets `messages.raw` to `''` and `messages.summary`, `messages.error` and `messages.metadata` to
  `NULL` — all four in **one** statement, so operator-attached metadata can never outlive the body it
  describes (ASVS 14.2.7). Its guard is `raw <> '' OR metadata IS NOT NULL`, so a message purged by a
  **pre-upgrade** engine — blank `raw`, metadata intact — is swept on the first pass after upgrade and
  **counted**, so that historical sweep lands in the `retention_purge` audit row like any other;
- blanks `queue.payload` and `queue.last_error` for **done/cancelled** outbound rows;
- blanks `queue.payload` for a **dead** `response` work-row (vault BACKLOG #1560), and leaves its
  `last_error` for `purge_dead_letters`;
- sets `message_events.detail` to `NULL`;
- sets `response.body`, `response.detail` and `response.resp_headers` to `NULL`;
- releases `shared_body.body` refs (SQLite — decref, GC at 0) and decrefs the message's streaming
  `attachment_chunk.ciphertext` blobs (all three backends), so whichever purge blanks the **last**
  replayable row frees the shared body / attachment.

**On SQLite the old bytes are overwritten too, by default (vault BACKLOG #2619).** A blank or `NULL`
alone leaves the purged body in the file's free space. `[store].secure_delete` (default `true`) sets
`PRAGMA secure_delete`, so SQLite zeroes what a delete or a purge frees, and that includes a consumed
queue row. `[retention].wal_checkpoint_seconds` (default `3600`) tries to truncate the `-wal` file
after the pass's purges, because SQLite's own checkpoint reuses that file without shrinking it. A
reader or a DR snapshot copy that holds the WAL leaves it untruncated until a later pass, and the pass
logs a WARNING when that happens. At least these are still outside the two settings: pages freed before `secure_delete` was on, which keep their bytes
until a `VACUUM`; blocks the filesystem or an SSD keeps after SQLite overwrites or truncates; and any
backup or copy taken before the purge. On SQL Server and Postgres the engine sets neither, and how freed
space is reused is the DBA's.

#### What nulling `messages.metadata` costs — three accepted consequences

`messages.metadata` carries at least the operator-attached `SetMeta` bag, the intake context (vault BACKLOG #2607), **and** the engine's correlation-lineage
keys, so blanking it degrades three paths that read it *after* the window. All three are **accepted, not
prevented**, and each is pinned by a regression test. The alternative — retaining PHI past its retention
window purely so a replay can be richer — is precisely the defect ASVS 14.2.7 exists to close.

1. **Lineage re-bases.** An edit-and-resend or passthrough re-ingress whose *origin* has been purged
   reads `parent_meta = {}`: `correlation_depth` restarts at 1 and `correlation_root_id` falls back to
   the origin id. `correlation_id` and `edited_from` still point at the origin, so the link is not lost —
   only the depth/root derivation re-bases. The depth cap still bounds any single live chain; it is not
   a lifetime bound *across* a purge.
2. **`dynamic_headers` vanish on a late replay.** A `dead` row replayed after its message was purged
   delivers with **no** `dynamic_headers` (#68) rather than the headers of its first attempt — `dead`
   rows stay replayable until `purge_dead_letters` takes them, which is a *later* window than the body.
3. **`response_view` empties on a late replay** — the sharper edge. A replayed `dead` **routed** row of a
   re-ingressed loopback message transforms with no captured partner replies, so the Handler can emit
   **different content**, not merely different headers. Operators replaying long-dead rows across a
   retention boundary should expect a re-derived, not a reproduced, message.

### Tiers with **no** retention today — the honest gaps

| Tier | Status |
|---|---|
| `reference.value` (a **declared** set), and the `reference.name` / `reference.version` / `reference.key` columns that key it | **orphan-only** coverage. `purge_reference_snapshots` bounds a set config has DROPPED; a set still declared is never purged whatever its age, because its snapshot is live data. The wired-set case remains unbounded — the honest gap. The key columns are named here because they ride the same delete and therefore inherit the same residual: §2 rates them **PL-4** and rates `value` **PL-2**, but a snapshot row may be patient-keyed, so the key column is where that identifier would sit |
| `queue.payload` (stage=`ingress`/`routed`/`response`, **permanently PENDING**) | **no purge reaches it, but the tier is now narrow.** The **DEAD** half was already closed: a dead ingress/routed row rides `[retention].dead_letter_days` on all three backends, because `replay` re-queues such a row from its own payload exactly as it does a dead outbound row. What is left is the row that never becomes dead and never drains. `purge_message_bodies` holds any message with a `pending`/`inflight` queue row ineligible — correctly, since at-least-once must not lose an undelivered body — so such a row pins **both** its own payload and its message's `messages.raw`, with no window. **The removed-inbound case is closed at bring-up (BACKLOG #1612).** `Engine._start_graph` now runs a third sweep, `dead_letter_missing_inbounds`, beside `dead_letter_missing_destinations` and `dead_letter_missing_handlers`: it dead-letters every pending/in-flight `channel_id`-keyed row whose inbound is absent from the whole deployment's config, which puts those bodies on the `dead_letter_days` window and leaves them replayable in the meantime. **What remains unbounded is the RELOAD window, deliberately.** A `reload()` that drops an inbound does not run `_start_graph`, and the runner's three missing-inbound arms (`_process_ingress_item`, `_process_routed_item`, `_process_response_item` in `pipeline/wiring_runner.py`) still re-pend with `RetryPolicy(max_attempts=None)` — retry forever — so an ACKed-but-never-attempted message is never dropped for outliving a reload that may restore its inbound. Those rows stay pending, and unpurgeable, until the next restart sweeps them. Distinguishing "the operator is mid-reload" from "this lane is never coming back" *without* a restart is the decision this row still does not pre-empt |
| `[backup].destination/*.failed` and `*.part` non-canonical archives | no window, and that is the price of the keep-N fix rather than an oversight. A backup is written to `<canonical>.part` and only renamed onto the canonical name once it has passed every configured check (ADR 0049, BACKLOG #1587), because the canonical name IS the keep-N candidate set — an archive that failed its restore-verify holding that name spent a retention slot and evicted an older **good** copy. So a `.failed` archive (kept deliberately, for diagnosis) and a `.part` (left by any abort between the write and the rename — a dropped UNC share, a verify cancelled when the engine stops mid-backup, a failed rename) are both invisible to the prune, which means **no engine path expires either**. On a box that restarts during its backup window the `.part` files accumulate at one full-size archive per incident. Each is sealed under the store DEK exactly like a good archive, so the at-rest protection is identical and only the retention bound differs; clearing them is the operator's. The predecessor was worse, not better: those same aborts used to leave a **truncated** file wearing the canonical name, which keep-N then counted as a good backup |
| `mefor-backup-*` / `mefor-verify-*` staging dirs | no window. Where these dirs live, what the engine applies to them, and how the next backup's lock-proven sweep removes what a crash leaves are stated once, in §2's row (BACKLOG #1174). That sweep runs only when a backup runs, so it is not a window, and §2's row lists what it leaves unbounded, at least. `verify_after_backup` (default `true`) still decrypts a full archive back out on **every** run. On a server-DB store each run's dir in `.mefor-staging` must be owner-only or the run refuses, but the blocks a removed file freed are still covered only by the operator's volume encryption: restrict the destination to the service account and encrypt its volume ([§10](#10-secure-deployment--operations-checklist)). A standalone verify stages in the OS temp dir instead, so there the cover is FDE on the temp volume ([§10](#10-secure-deployment--operations-checklist)) |
| `mefor-restore-*` staging dirs | no window. Where these dirs live and what the engine applies to them are stated once, in [§2's row](#2-where-phi-lives--data-at-rest-inventory) (ADR 0049, BACKLOG #1717). What a clean exit removes, and what a crash, a `SIGKILL` or a failed teardown leaves behind, are stated once, in [§3's restore staging lifecycle](#the-restore-staging-lifecycle); the code is the source of record for which files a teardown spares by their markers (BACKLOG #5617) |
| File-connector output / spill dirs (`.hl7` destination output, `.error`) | no window, and no engine sweep of either. The File source's `.processed` archive is NOT in this row any more: since owner ruling A2 of 2026-10-08 (BACKLOG #1188) `[retention].processed_archive_days` bounds it, and §2's row for it states the limits. `.error` deletion was not ruled on (#3335). These are operator-configured output paths, so the engine deleting from them would be deleting data an operator or a downstream system owns. On a first deployment they would accumulate plaintext **PL-1** bodies indefinitely; the cover is the operator's: volume or share encryption plus an ACL ([§10](#10-secure-deployment--operations-checklist)) |
| Test-harness stores (the [harness table](#the-test-harnesss-own-at-rest-data-harness) in §2) | no engine sweep removes them after a run, and that table states each one's retention. The stores an operator can feed real messages, and which would then accumulate them, are named there: at least the reconcile capture, its compare report and the Compose-fed file drop |
| `users.totp_secret` | no window by design — it lives and dies with the user row |
| `secret_rotation_meta.fingerprint` | no window by design — one row per tracked secret, replaced in place by the rotation watcher; not PHI (BACKLOG #3472) |
| `audit_log`, `delivered_keys`, `resend_log` | keep-forever by design (see below) |
| `messages.control_id`, `messages.message_type` | kept for the life of the message row by design (dedup/routing keys) |
| `messages.origin`, `messages.origin_actor` | kept for the life of the message row by design. Retention blanks the body and `metadata`, whose `edited_from` goes with it, and leaves these, so an operator-made message stays identifiable (vault BACKLOG #2615) |
| PL-5 substrate (SQLite `-wal`/`-shm`; SQL Server `.ldf` + tempdb; Postgres `pg_wal`) | not application-managed — database/platform lifecycle |

**`audit_days` is reserved / keep-forever by design.** The reason is the **audit-retention
requirement** — 45 CFR 164.316(b)(2)(i) expects ~6-year retention — so audit pruning is deliberately
**not** enforced. The value is accepted (not rejected) so a forward-looking config file still loads.

**This paragraph used to give chain-breakage as the reason, and that was half a fact.** Whether
deleting an `audit_log` row breaks `verify_audit_chain` (§6) depends on *which* rows go. Measured
2026-09-03 under [BACKLOG #1421](BACKLOG.md): an oldest-first delete — the shape an age window would
use — breaks the walk, while a newest-first truncation leaves a prefix that still verifies, which is
the blind spot the anchor exists to cover. So an in-place age window is closed on its own terms, and
archive-first pruning (export → delete → re-anchor the chain) is the path that stays open; it is a
tracked follow-up, and an archive has a contract it must meet.

**The full reasoning is stated ONCE and is not restated here**: the `audit_days` row in
[CONFIGURATION.md](CONFIGURATION.md#retention) is its source of record, and it carries the threat
model, the anchor's semantics, and the archive contract. This section carries the retention-window
inventory; read the reasoning there.

---

## 9. De-identification

**`[BUILT]`** (HL7 v2 first; ADR 0030, PR #440)

The de-identification framework is **built** and **centralized** — do **not** inline ad-hoc de-id
logic; route it through the framework. It lives in [`messagefoundry_toolkit/anon/`](../messagefoundry_toolkit/anon/),
in the `messagefoundry-toolkit` distribution rather than the engine wheel (ADR 0201 slice 6), and is vendored to `tee/anon/` for the standalone tee relay. The rule, keying and surrogate files
are byte-identical there; the other files are parallel copies, and `tests/test_anon_parity.py`
checks that the two give the same output on a golden and an adversarial corpus. It exists to build **test datasets from real traffic**. It adds
no new dependency.

Properties of the anonymizer:

- **Deterministic, salted keying.** A real value maps to a surrogate under a **secret, per-dataset
  salt**: the same real value yields the same surrogate **within a dataset** (referential integrity
  preserved), **different datasets use different salts** (no cross-dataset linkage), and the salt is
  secret (re-identification-resistant). Generate the salt with `secrets.token_urlsafe(24)`. The
  keyer refuses a salt that looks degenerate, and that screen also refuses a small share of
  genuinely random salts drawn from a narrow alphabet, such as decimal digits. That is an accepted
  cost. If one is refused, replace it with a salt from that tool, not another draw from the same
  alphabet. The rates and the stated bound are in the docstring of `_estimated_entropy_bits` in
  [`keying.py`](../messagefoundry_toolkit/anon/keying.py) (vault BACKLOG #3359).
- **Width/shape-preserving surrogates** — a surrogate keeps the original's width/shape so the
  scrubbed dataset stays structurally realistic. An identifier surrogate (`mrn`, `id`) writes a
  fabricated ASCII letter or digit for every letter, digit, non-ASCII character and escape
  character of the id, and keeps none of them; the docstring of `_fake_like` in
  [`surrogates.py`](../messagefoundry_toolkit/anon/surrogates.py) says what it keeps.
  `ssn` writes fabricated digits. Each keeps only the
  CX components that describe the id rather than hold it: CX.3 to CX.6, CX.9 and CX.10. They are
  the check-digit scheme, the identifier type and the issuer's names. It blanks CX.2, the check digit, the CX.7 and
  CX.8 dates, and anything past CX.10. `PID-20`, a driver's licence, takes the `dln` kind: the
  number is fabricated, the issuing state kept and the expiry blanked (BACKLOG #5534). The
  leak-check still scans a kept component, as written and decoded. A dashed SSN, a punctuated
  phone number or a routable IPv6 address there refuses, as it would in a field no rule maps. Any other text a sender puts
  in one, such as a name, passes. The kept positions are
  CX positions whatever the field's type, so an overlay that points an EI field such as `OBR-3` at `id` blanks EI.2, the namespace id.
- **Field-anchored site-code scrub** — the site-code scrub is anchored to the field, not matched by
  loose string search. Each component and subcomponent is read in several ways, among them as
  written, decoded from its escape sequences, and with its invisible characters removed, and each
  reading that is not ASCII is also folded to Unicode compatibility form (NFKC), and some of those
  readings are also split into pieces. An invisible character, here and wherever this section
  removes one, is one in Unicode category Cc or Cf or a default-ignorable code point outside
  them, as `_is_invisible` in `surrogates.py` defines it (BACKLOG #5654). A reading
  or piece that is a site code whole counts. A part that holds no escape character is never split
  at whitespace or punctuation, so `Call 971234 today`, as a component with no escape character,
  is not found by this check and is left by the scrub. A part that holds one is split in its
  decoded reading at least at whitespace and punctuation, so `Call 971234 today\.br\` is found. The test tables in `tests/test_anon_b224_5632.py` are the specification of
  which forms are found and which are left; this paragraph does not restate them (BACKLOG
  #5632). A part that reads as a site code is replaced, escapes and all, by digits of the same
  width, and a component with subcomponents that reads as one whole is replaced whole, its
  separators included, so free text in a part that holds an escape character can be lost to
  digits, as `Call 971234 today\.br\` is. The surrogate is keyed on the part as written, so one
  code written two ways gets two unrelated surrogates. With no site prefix loaded it matches
  nothing, and `python -m tee anonymize-captures` prints a warning saying so (vault BACKLOG
  #3516).
- **Fail-closed contract.** A message with **no parseable MSH / malformed** is **REFUSED** (raises
  `AnonError`) — it never emits an un-scrubbed body. So is a message holding a line no rule can
  reach. Plain `anonymize` and `anonymize_checked` both refuse it, in the toolkit and on the tee.

Surfaces: the **`python -m tee anonymize-captures`** subcommand and the test-harness
`CaptureSink`/corpus hooks. [`scripts/security/scan_forbidden.py`](../scripts/security/scan_forbidden.py)
is now the **single leak-token source-of-truth** (a fail-closed leak gate). HL7 v2 is supported first;
X12/FHIR seams come later.

### What the leak-check refuses, and what it lets through

**A clean result from `anonymize_checked` does not prove the output is PHI-free.** The rule map
rewrites the fields it names. The leak-check then looks at the output, and it refuses in only
these cases. A refused rule set and the `require_full_coverage` switch are apart from these, and
both are described below:

| The leak-check refuses when | Where it looks |
| --- | --- |
| The message has no parseable MSH, or its structure cannot be parsed (`AnonError`) | The whole message |
| A known partner, vendor or site token, or a routable IPv4 address, survives | The whole message |
| A routable IPv6 address appears. An IPv6 address the check can read counts unless it is unspecified, loopback, link-local, unique-local, multicast without the P flag, or in a documentation range (`2001:db8::/32`, `3fff::/20`). A multicast address with the P flag set is refused, whether or not it embeds a prefix: that includes the RFC 3306 and RFC 3956 forms and source-specific `ff3x::/32`. An IPv4-mapped or IPv4-compatible one counts when its IPv4 part is routable. An allowed address is not routable on the internet, but it can still name a site or a device: a unique-local address carries its site's random Global ID, and a link-local one built from a MAC carries that MAC. The forms it cannot read are below (BACKLOG #5654) | Fields no rule maps, what a retarget of a default field leaves past its first component, and the components an `id`, `mrn`, `ssn` or `dln` rule keeps past its first, as for the SSN and phone rows. In the MSH header, MSH-2 past its four encoding characters and every field from MSH-3 on that no rule rewrites, a field under a `keep` included, as written and decoded, and the part past component 1 of a header field an `id`, `mrn`, `ssn` or `dln` rule rewrites. Not checked, at least: MSH-1, the encoding characters, and component 1 of a field a rule rewrites, which holds the surrogate |
| The header's `MSH-12` version is made of digits and dots, and one run of digits is longer than 32 (`AnonError`, raised by the anonymizer before the leak-check runs) | The header |
| A rule's surrogate would hold the message's own field separator, CR, LF, an MLLP frame byte, NUL or another C0 control character, TAB included, or what a surrogate writes itself could hold a component, repetition or subcomponent separator or the escape character the message's `MSH-2` declares (`AnonError`, raised by the anonymizer before the leak-check runs; BACKLOG #5540). A field a surrogate rule writes, sender text it copies included, is refused for a C0 control character written as one, unless it is an `MSH-2` separator the message declares, and for an escape sequence the engine's reader decodes to one, at least a hex escape such as `\X09\`, a line-break command such as `\.br\`, and such a sequence spanning a subcomponent separator, on both adapters, with at least the exception at the end of the message listed below (BACKLOG #5533 item 14, #5540). A C0 byte the message declares as its escape character is refused too. An OBX-5 value the free-text rule would keep is redacted instead when it holds any C0 byte this sentence's refusal would refuse, written or decoded. A sequence spanning a component or repetition separator is not judged, as the engine's reader never pairs across one. Not checked, at least: a field no rule writes, such as one a keep leaves, and what the site-code scrub writes after this check: with a site prefix configured, replacing a subcomponent that holds an unclosed escape character can re-pair later escapes, so a rule-written field or kept OBX-5 value can leave holding a sequence that decodes to a C0 byte. Not refused, at least: DEL and a C1 control. What it could write is judged, not the one value the salt picked: the whole pool a `name`, `address` or `provider` rule draws from, so a space component separator refuses every address; any digit, for a `phone` or `dob` rule; and the fill and offset placeholder of a date. A field separator a surrogate could write is judged the same way. Text a surrogate copies from the sender is not checked for the `MSH-2` delimiters, at least a kept CX component, an SSN's dashes and a date's year, except at least the date of birth's fraction dot, which is checked; a phone number's dashes are written at fixed places and are checked. A keep on that field would emit the captured value; an overlay that points the field at `drop` clears it | The fields a rule rewrites |
| A dashed SSN (`NNN-NN-NNNN`) appears inside one field, or across fields the message's own field separator cut it into | Fields no rule maps, what a retarget of a default field leaves past its first component, and the components an `id`, `mrn`, `ssn` or `dln` rule keeps past its first. A cut shape counts when at least one of its fields is one no rule maps |
| A punctuated US phone number (`NNN-NNN-NNNN` or `(NNN) NNN-NNNN`) appears inside one field, or across fields the message's own field separator cut it into | Fields no rule maps, what a retarget of a default field leaves past its first component, and the components an `id`, `mrn`, `ssn` or `dln` rule keeps past its first. A cut shape counts when at least one of its fields is one no rule maps |
| A repetition with a non-empty first component and an `MR` or `MRN` id type: any component that is `MR` or `MRN` whole or as its first subcomponent, such as `12345^MR` or `12345^MR&L`, or components 5, 7 and 13, where CX.5, XON.7 and XCN.13 carry an id type, in any of their subcomponents too, such as `ID^^^AUTH^MR&local`. Those components are read so in every field whatever its type, so `70553^MRI^C4^^PET&MR` in `OBR-4`, a coded field and not a CX, is refused. An `MR` subcomponent past the first in any other component, such as the modality in `70553^PET&MR^C4`, does not count (BACKLOG #5654) | Fields no rule maps, except the header line, which this check skips whole |
| A line no rule can reach (`AnonError`, raised by the anonymizer before the leak-check runs). Its first field is not a segment id (a lowercase second `msh` line included). Or it has no field separator and is not a segment id that the message's HL7 version defines or that a rule rewriting a field of that segment names. A wrapped `LEE` or `ZOE` is such a line, and with no readable version in MSH-12 the version defines no id. Or it is an `MSH`, `BHS` or `FHS` line with fewer than three split fields, the header included. Or it is an `MSH` line ahead of the header. | Every line but a header of three or more split fields whose first field is `MSH`, in capitals or not. The header is the one line the separators are read from. It is the first line that starts `MSH`, in capitals or not, and holds at least four encoding characters |
| The denylist tables did not load or failed the floor check, or the site-code check's prefixes differ from the two-digit entries of the publish guard's `[site_prefix]` table (BACKLOG #5541), and the caller passed `require_live_denylist=True` | The token source |

The rows describe both anonymizers, the toolkit's `messagefoundry_toolkit/anon/` and the tee's
`tee/anon/`. The inputs on which the two are known to differ are listed in one place, the list
that starts **The two anonymizers still differ on some inputs**, below. It names at least those
known; it does not prove there are no others.

**Everything else in a field no rule maps passes.** That includes a name, a date, an undashed SSN,
a bare ten-digit phone number, an account number and a free-text note. A Z-segment is the common
case, since no default rule names one. A value in a standard field no rule maps, such as `NK1-11`,
the next of kin's job code and class, passes the same way. The detectors stay narrow on purpose: a broad digit search flags almost every HL7 body.

**An escaped value is read decoded too (BACKLOG #5532).** HL7 lets a sender write any character
as an escape sequence, so `123\X2D\45\X2D\6789` is a dashed SSN and `M\X52\` is the id type
`MR`. The engine's readers decode a part in two ways: `Message` decodes a whole component on a
component read and one subcomponent on a subcomponent read, and `Peek` decodes a subcomponent,
reading the first one where a component has several. An escape can pair across the subcomponent
separator in the first reading and not in the second, so the check takes both. The shape
detectors read each unmapped value as written and with invisible characters removed, then each
of its components decoded whole and each of its subcomponents decoded on its own, also with
`\H\` and `\N\` dropped and with invisible characters removed. The MRN-typed check reads every
component, its first subcomponent and each subcomponent of components 5, 7 and 13, as written,
decoded, and with invisible characters removed, each trimmed, also folded to Unicode
compatibility form, and never split; `tests/test_anon_b224_5654.py` is the specification
of which forms count (BACKLOG #5654). The check for a shape cut
across fields reads each line as written and with each field decoded a subcomponent and a
component at a time, and counts a cut only where two fields meet (BACKLOG #5533 item 8). The
token scan reads the whole message as written, then decoded a subcomponent at a time, then
decoded a component at a time. Both also take each decoding with `\H\` and `\N\` dropped, and
every reading with invisible characters removed, the token scan line by line (BACKLOG #5654).
The token scan, the cut-shape check and the shape detectors' reading of a value as written keep
the field, component, repetition and subcomponent separators the message declares when they
remove invisible characters, so a TAB field separator does not join two fields there. A shape
detector's reading of a decoded part does not keep them. Every one of those readings keeps a
TAB, line feed, vertical tab, form feed, carriage return or NEL, which a consumer shows as white
space, so `1<TAB>23-45-6789` is not read as a dashed SSN. The escape
character is the one the message's own `MSH-2` declares. Each sequence decodes as the engine's
own parser reads it: `\F\`, `\S\`, `\T\`, `\R\` and `\E\` become that message's own
delimiters, `\H\` and `\N\` become `_`, and a hex escape `\Xhh\` becomes the character with
each pair's code. A sequence the parser cannot map, an empty one included, decodes to nothing, so
`123\Q\-45-6789` reads as the SSN a receiver would see. One difference: a formatting command
that writes a line break or spaces, such as `\.br\`, decodes to one space, so two runs of digits
never join. An escape character that no second one closes is kept as written. Decoding only adds
hits: a value the check refuses as written is still refused, so an MRN-typed identifier whose id
is an unmappable sequence such as `\Z98765\`, which decodes to nothing, is refused. At least these
still pass:

- No part wider than a component is decoded, as neither engine reader decodes one, so a shape
  whose parts sit in different components is not joined, and an escape character with no closing
  one in a component never pairs with a sequence in the next.
- The site-code check and the scrub miss some forms. At least these pass:
  `971234<U+001F>X`, a code an ASCII unit separator follows with no escape in the part, and
  `97<U+00AD>1234\X2D\`, a code a soft hyphen interrupts beside a hex escape (BACKLOG #5632),
  and a code written as the argument of a well-formed hex or multi-byte character-set escape,
  such as `\X971234\` or `\M971234\`, which a raw viewer shows as digits. That argument is
  not read as a site code, so a name such as `\M242844\Yamada` keeps its text (BACKLOG #5654).
  So does a code that some invisible characters interrupt inside an escape body, such as
  `\Z97<U+034F>1234\` or `X\97<U+200B>1234\Y`; the miss comes from the escape body, not from
  the character alone. A code a vertical tab or file separator interrupts there is found, and a
  carriage return or line feed there ends the line, so the message is refused as holding a line
  no rule can reach.
- The IPv6 check misses some routable addresses. At least these pass: some addresses after
  dotted groups with no colon before them in the run, such as `1.2.4000::5`, and an IPv4-mapped or
  IPv4-compatible one whose IPv4 part sits inside more than four dotted groups after the
  last colon, neither first nor last, such as `::ffff:10.0.0.1.8.8.8.8.10.0.0.1`
  (BACKLOG #5654). A fullwidth colon written as an escape is not read as a colon, so the
  address passes, though the same address written in fullwidth colons is refused (the folded
  reading, below). At least two forms pass: hex escapes, whose pairs decode to a character each
  (next item), so its UTF-8 bytes never make the fullwidth character, as in
  `4000\XEFBC9A\a1\XEFBC9A\\XEFBC9A\5`; and a multi-byte character-set escape, which decodes to
  nothing, as in `4000\MFF1A\a1\MFF1A\\MFF1A\5`.
- A hex escape decodes one byte to one character. A non-ASCII character a UTF-8 sender wrote as
  several hex pairs reads as several characters, so a token holding it is not found in that form.
  An invisible character written that way still hides a dashed SSN, a punctuated phone number or
  an `MR` type, such as `123-45-67\XC2AD\89` or `12345^M\XE2808B\R`.

The IPv6 check also refuses some text that holds no routable address. It reads runs of hex
characters (0-9 and A-F), colons and dots, so a word that ends in hex characters can read as an
address when a `::` or more colons follow it. At least these refuse: `Note::` and a
colon-written EUI-64 device id such as `00:1A:2B:FF:FE:3C:4D:5E`. At least these pass:
`Decade::`, whose hex run is too long to be an address group, and `Xfe80::`, which reads as an
allowed link-local address.

The IPv6 check reads each value as written and also folded to compatibility form (NFKC), and
refuses when either reading holds an address it counts as routable. So at least a routable
address the check reads, written with fullwidth digits or colons or with a circled digit, is
refused, such as `4000<U+FF1A>a1<U+FF1A><U+FF1A>5`. Some fullwidth forms of a miss listed
above still pass, such as `1.2.4000<U+FF1A><U+FF1A>5`. A fullwidth full stop is not a character
the check reads a run from, so as written it ends the run: `1.2<U+FF0E>4000::5` is refused,
because as written it holds `4000::5`; written with fullwidth colons too, as
`1.2<U+FF0E>4000<U+FF1A><U+FF1A>5`, it passes. A folded reading that is an allowed address adds
no hit, so `fe80<U+FF1A><U+FF1A>1` and `::<U+2460>` pass: they fold to `fe80::1` and `::1`, and
neither holds a routable address as written. The written reading still counts on its own:
`<U+FF46>e80::1` folds to the allowed `fe80::1` and is refused, because as written it holds
`e80::1`, which the check counts as routable (BACKLOG #5654).

The IPv6 check also cuts a run at each dot that has a colon before it in the run and a colon
after it, before the next dot or the end of the run, and reads each piece as a run of its own. A
hit on a piece is named like any other IPv6 hit. At least these refuse that way: `a:b.c.d::1`
for the piece `d::1`, `fe80::1.2::3` for `2::3`, and `fe80::1.bead::` for `bead::`. Each of
those three pieces parses as an IPv6 address outside the ranges the check allows. Some are written as addresses, such as
`2::3`; others are a hex word before `::`, the kind `Note::` is, such as `bead::`.
The check cannot tell the two apart, and neither can the hit, so read the field's value in the
source message before you dismiss such a hit, and treat text written as an address as one
(BACKLOG #5654).

In a message whose field separator is `:`, every IPv6 address is cut into separate fields, none
of which holds it, and there is no cut-across-fields check for IPv6 as there is for the SSN and
phone shapes, so every IPv6 address whose colons are literal field separators there passes, and `1::1234`
refuses nothing (BACKLOG #5654).

**A shape cut across fields by the message's own field separator is refused, but not in every
form.** Under a field separator of `-`, the line `ZZZ-1-123-45-6789` holds the number as three
fields, and none of them holds the shape. The check also reads each line as written, so both
anonymizers refuse it, naming the fields: `unmapped SSN-shaped value across ZZZ-2 to ZZZ-4, cut
by the field separator` (vault BACKLOG #3465). A match whose every field a rule rewrites is not
a hit. The cost: under `-`, numeric fields side by side that read as such a shape are refused
whatever they hold, so `OBR-1-123-45-6789` is refused as an SSN in `OBR-2` to `OBR-4`. At least
these still get through, on both anonymizers:

- The rest of a shape whose first or last part a rule scrubbed, which is no shape. Under `OBX-5`
  typed `ST`, `OBX-1-ST-8480^S^LN--123-45-6789` leaves as `...--[REDACTED]-45-6789`, and
  `OBX-1-ST-123-45-6789` as `OBX-1-ST-123-45-[REDACTED]`. `NTE-3` and `OBX-5` typed `TX` leave
  such a rest too.
- A shape cut by a digit field separator, such as `4`, when a separator sits right before or after
  it. The detectors read that digit as part of a longer number.
- A cut shape in the header line, which this check skips whole. The IPv6 row of the table above
  says which parts of the header the IPv6 check reads. The SSN and phone checks read in the
  header only the part past component 1 of a field an `id`, `mrn`, `ssn` or `dln` rule
  rewrites, which on the anonymizer's output holds the components the rule keeps.

With `require_full_coverage` on, such a message is refused for as long as nobody decides the
fields that carry the rest of the shape. A `keep` on each of them would let it through. That
switch skips the header line too, so it does not refuse a shape there.

**A wrapped line can still look like a segment, but its id is never printed.** A line such as
`KIM|F` is read as a segment. Its fields are checked like any other. The report names a segment id
only when the message's HL7 version (MSH-12) defines it, when it starts with `Z`, or when a rule
names it. Any other id is shown as `(unknown segment)`, so `KIM|F` appears as
`(unknown segment)-1`. What still gets through:

- The wrapped text itself passes into the dataset, unless a detector refuses it.
- A fragment that is a real segment id for the message's version, such as `ROL` or `CON`, or that
  starts with `Z`, such as `ZOE`, is still printed.
- With no readable version in MSH-12, any id that some HL7 version defines is printed.
- `LEE|` with only empty fields passes and is not reported at all.
- A bare fragment that is a real segment id for the message's version, such as `ROL` or `CON`,
  passes as an empty segment. With no readable version in MSH-12, only an id named by a rule
  that rewrites a field passes, and any other bare line is refused, as described below. MSH-12
  has no readable version at least when it is empty, when it is not digits joined by single dots
  (such as `x`, `2.`, `2..5` or a superscript digit), or when it is older than 2.1, whatever the
  header's field count. Each message's coverage report records each such line by its
  segment id and its position, as in `ROL at line 4 (line with no fields)`. The position counts
  only lines that hold something, so a blank or whitespace-only line, which the anonymizer drops,
  does not move it. The run summary counts such lines by segment id alone, once per message, as
  `ROL (line with no fields)`. Neither entry is an overlay key. Without the
  `require_full_coverage` switch described below, every such line passes, and the report is the
  only record of it (vault BACKLOG #3001).

A bare Z-segment id, such as `ZPD` with no field separator, is refused unless a rule that
rewrites a field names that segment. Nothing else tells it apart from a wrapped `ZOE`. A `keep`
does not count, because it rewrites nothing. To get such a line through, map a field of the
segment in an `anon.toml` overlay, or add the trailing separator (`ZPD|`), then run again. The
anonymizer and the leak-check apply this to the same rules, so they accept and refuse the same
lines.

A bare id from a later HL7 version than MSH-12 names is refused too: `SFT` came in with 2.5, so a
bare `SFT` in a 2.3 message is not an empty segment. That holds for a line ahead of the header
too. Every line is judged against the version in the header's own MSH-12.

With no readable version in the header's own MSH-12, no version says which ids are empty
segments, so every bare line is refused unless a rule that rewrites a field names its segment.
That holds at any field count of the header, so a three-field `MSH|^~\&|` header with a real 2.3
header behind it does not let a bare `SFT` through. A `keep` does not count. To get such a line
through, give the header its real version (the one the sender used), or map a field of the segment with a rule that rewrites. A
rule on `MSH-12` does not help, because the anonymizer and `anonymize_checked` judge the version
of the input (vault BACKLOG #3001, #3004). The report still prints any id that some HL7 version
defines in a field's address. Only the header's MSH-12 is read: the MSH-12 of a later `MSH`
line in the same text does not change which bare line passes.

`anonymize_checked` judges a bare line by the HL7 version of its input, so a rule on `MSH-12`
does not change which bare line passes. A caller that runs `anonymize` and then `leak_check` or
`leak_report` itself must pass `version=message_version(raw)` to get the same answer. Without
it, the check reads the surrogate version the rule wrote, and can refuse a line that passed on
the way in (vault BACKLOG #3004).

A line holding only whitespace or control characters is dropped before anything else runs.

**An `MSH`, `FHS` or `BHS` line with fewer than three split fields is refused,** wherever it sits,
the header included. Such a line has no separator after its encoding characters. That includes a
bare `FHS` and a minimal `BHS|^~\&` line; add a trailing separator to pass the second. A header
that is only `MSH|^~\&` is refused in the same way. A header of three or more split fields whose first
field is `MSH`, in capitals or not, is not walked; when its MSH-12 has no readable version, a bare line behind it is refused unless a rule
that rewrites names its segment, as the paragraph on a missing version above says. Any other
`MSH` line ahead of the header is refused, whatever it holds. That includes a leading bare `MSH`
or `msh` (vault BACKLOG #3001).

The refusal stands because such a line holds its text in field 2, which no rule may rewrite. The
engine's HL7 parser once also wrote such a line back out of shape (`BHS|TEXT` as
`BHS|TEX|BHS|TEXT`); it now reads and writes it in shape (vault BACKLOG #2589, #2998).

A second MSH line in capitals is checked. Its fields, and the fields of every `BHS` and `FHS`
line, are numbered the header way: field 1 is the field separator. So the leak-check and the
coverage report name the encoding characters of a `BHS` line `BHS-2`.

**A rule for an MSH field is applied to every MSH line, the header included.** The engine and
the tee both do this (BACKLOG #2265). Before, the tee skipped the rule while the leak-check
counted its field as scrubbed. No default rule names an MSH field, so the header is kept unless
an overlay maps one. A rule for a `BHS` or `FHS` field lands on the same field on the engine and
the tee, and the leak-check counts that field (vault BACKLOG #2998).

A rule that would rewrite field 1 or 2 of `MSH`, `BHS` or `FHS` is refused, because those
fields hold delimiters. An overlay with such a rule is refused when it loads, with one error
that names the file and the field (vault BACKLOG #2997). A rule set built in code is refused at
each message. A `keep` on any of them is allowed, because it rewrites nothing. A rule
for field 0 of any segment, which is the segment id, is refused whatever its kind: `PID-0` is not
a whole-field address, so the rule is refused when it is built or loaded (BACKLOG #2330). A later
MSH line that carries data where `MSH-2` belongs cannot be scrubbed by a rule. Repair or remove
that line.

**The two anonymizers still differ on some inputs, at least these:**

- A header not in capitals, such as `Msh`. The engine refuses the message. The tee emits it.
- A line ahead of the header that the check does not refuse: a line with fields, or a bare id
  the header's version defines. The tee emits the line, and its leak-check walks it against the
  header's version. The engine's parser refuses at least a message that leads with a `PID` line.
  A leading `BHS` or `FHS` line with its separator is emitted by both when it names the same
  delimiters as the MSH. When it names others, the engine refuses the message, because its
  `Message` reads every line under the first line's delimiters (BACKLOG #5972), and the tee
  emits it.
- Whitespace after the last field of the last line. The engine's parser trims it before a rule
  reads the value, and the tee does not. So a date in that field is filled by the engine and
  emptied by the tee. A control byte there that the parser's trim removes, at least TAB, FF,
  GS, RS and US, is trimmed by the engine the same way. Unless `MSH-1` or `MSH-2` declares it as
  a separator, the tee refuses it where the surrogate copies it into the field it writes, at least in the
  first component under an `id`, `mrn` or `dln` rule and in a component an identifier rule
  keeps. It does not where the surrogate replaces or blanks that text, for example an `ssn`
  rule's first component or a component an identifier rule blanks, and there the two adapters
  can emit different surrogates: each keys its surrogate on the value it read, and the shape can
  differ too, as for a dashed SSN the tee writes undashed. Where the message declares the byte as
  a separator, neither adapter refuses it, and the two can emit different surrogates the same
  way; a byte it declares as its escape character is refused as an undeclared one is. An OBX-5
  value the free-text rule would keep is kept by the engine without the byte and redacted by the
  tee, which reads the byte. In a field no rule maps, the tee emits the byte (BACKLOG #5533 item
  14, #5540).

**The coverage report is the record of those fields.** It lists the address of every present
field that no rule mapped, never its value. A caller gets it through `on_report` on the clean path
and on a leak-check refusal, and inside the `LeakError`. A message the anonymizer refuses with
`AnonError` gets no report and is not in the coverage count. The `anonymize-captures` summary
gives the number of such messages apart from that count (vault BACKLOG #3004). It cannot say
which cause applies to each, and the `error:` line that ends the run repeats the number.

`python -m tee anonymize-captures` logs the summary at INFO once per run, after it has checked
the captures, with a count per address. A quieter `--log-level` does not hide it: the line is
then printed plain to stderr. It says the denylist tables were live only when they loaded,
passed the floor check and their two-digit site prefixes matched the site-code check's on every message. Read that list before you share a dataset. Map any
field that carries PHI in an `anon.toml` overlay, then run again.

### A captured record's id follows the rules, and its time is the real capture time

Both capture writers put two values beside each anonymized body: `control_id` and `received_at`.
The writers are the harness `CaptureSink` and `python -m tee anonymize-captures` (BACKLOG #2994).

- **`control_id` is read from the anonymized body**, not from the message as received. The
  default rules keep `MSH-10`, so the id is the sender's own and a record still matches its
  source. An overlay that maps `MSH-10` changes the id with it. A record then never pairs the
  real id with a surrogate body. Each writer reads the id with the reader it already used, so
  the two can differ on an id that is not ASCII:
  - The sink parses the body as its ACK does. That reads bytes as UTF-8 and replaces a byte it
    cannot decode, so two ids that differ only there get the same id. It writes `null` when
    the body does not parse, or holds a character latin-1 cannot encode.
  - The tee reads only the first line, as its relay does, as latin-1. It writes `null` when that
    line holds no `MSH-10`, or the body holds a character latin-1 cannot encode.
- **`received_at` is the real time the message was captured.** No rule touches it, and an `MSH-7`
  rule does not shift it. The sink writes its own clock at capture, and the tee writes the
  relay's receive time. It is a full date and time, one more reason the output is not Safe Harbor
  de-identified (next section).
- **A message the `CaptureSink` anonymizer refuses is dropped and counted in `anon_failed`.** The
  sink logs one WARNING per drop that names the exception class. It never logs the exception's
  text or a traceback, because an anonymizer's error can quote the body it refused.

With no anonymizer, the sink writes the body as received, and the id its ACK echoed.

### Dates and locations: mapped, and still NOT Safe Harbor de-identified

**The default rules map these Safe Harbor date and location fields. The output is NOT Safe Harbor
de-identified.** HIPAA Safe Harbor asks for every date element except the year to be removed. It
also asks for geographic units smaller than a state to be removed. The `date` rule kind keeps the year
and fills the rest of the value at the same width. BACKLOG #2248 added it.

| Field | What it holds | Rule |
| --- | --- | --- |
| `EVN-2`, `EVN-6` | Event recorded and event occurred times | `date` |
| `PID-29` | Death date and time | `date` |
| `PV1-44`, `PV1-45` | Admit and discharge times | `date` |
| `ORC-9` | Order transaction time | `date` |
| `OBR-7`, `OBX-14` | Observation times | `date` |
| `AIS-4`, `RXA-3`, `RXA-4`, `PR1-5`, `FT1-4` | Appointment, administration, procedure and transaction times | `date` |
| `GT1-8`, `IN1-18`, `NK1-16` | Dates of birth of the guarantor, the insured and a contact | `dob`, a fabricated date, like `PID-7`. A time after the eight date digits keeps its width as zeros, and an offset becomes `+0000` (vault BACKLOG #2767). Anything else after them is dropped |
| `PID-12` | County code | `freetext`, the whole field becomes `[REDACTED]` |
| `PV1-3` | Assigned patient location | `freetext`, the whole field becomes `[REDACTED]` |
| `PV1-6`, `PV1-11`, `PV1-42`, `PV1-43` | Prior, temporary, pending and prior temporary patient locations (BACKLOG #5533) | `freetext`, the whole field becomes `[REDACTED]` |
| `PID-23` | Birth place (BACKLOG #5533) | `freetext`, the whole field becomes `[REDACTED]` |
| `GT1-24` | Guarantor's death date and time (BACKLOG #5533) | `date` |
| `PID-33`, `NK1-8`, `NK1-9`, `GT1-13`, `GT1-14`, `GT1-31`, `GT1-32`, `PV1-25`, `PV1-30`, `PV1-35` | Last update time; contact start and end; guarantor begin and end, hire and employment stop; contract effective, bad debt transfer and account delete dates (BACKLOG #5533) | `date` |
| `GT1-56`, `NK1-38` | Birth places of the guarantor and the next of kin (BACKLOG #5533) | `freetext`, the whole field becomes `[REDACTED]` |
| `PV1-37` | Discharged-to location and its effective date (BACKLOG #5533) | `freetext`, the whole field becomes `[REDACTED]`, its location code too |

What the `date` kind does to a value:

- It keeps the four-digit year. Month and day become `01`, and the time and any fraction become
  zeros. An offset becomes `+0000`. So `20260315142233.12-0500` becomes `20260101000000.00+0000`.
- It does not convert the time to UTC. The `+0000` is a placeholder, and the kept year is the
  sender's local year. A real offset would show whether daylight saving time was in effect, and a
  `-0700` from Texas names a region smaller than the state.
- It fills month and day with `01`, not `00`, because strict hl7apy refuses a `00` month. A
  fixture must still replay through a connection that validates strictly.
- It uses no salt. Two sides anonymized apart still carry the same value, so they still match.
- It keeps a TS precision code such as `^S` in the second component.
- It scrubs a value that is not a valid HL7 timestamp to empty. Every group must be in range and
  in ASCII digits, and the year must fall in 1850 to 2199. So a US `03152026` is scrubbed rather
  than kept as the year `0315`. A date field that carries text is never passed through.
- It records each field it emptied that way, by address and never by value. `anonymize_checked`
  puts the addresses in the coverage report as `blanked_fields`, and
  `python -m tee anonymize-captures` adds a count per address to its run summary. It is a record
  and not a refusal. A caller of plain `anonymize` gets the list only by passing `blanked`.
- It scrubs a six-digit value to empty when the value reads two ways. `201107` is July 2011 as
  `YYYYMM`, and 7 November 2020 as `YYMMDD`. Kept as a year and a month, it would show the real
  month of the second reading. The cost: a true `YYYYMM` whose year ends in `01` to `12`, such as
  `200803`, is emptied as well. Both are recorded as emptied.
- It keeps the HL7 null `""` as it is.

**These gaps keep the output short of Safe Harbor, at least:**

- `MSH-7` keeps the full message time. ADR 0030 keeps it on purpose, because the tee uses it to
  match the two sides of a capture. An event time is usually close to it, so a filled `EVN-2` does
  not hide the day.
- The order and accession numbers `ORC-2`, `ORC-3`, `OBR-2` and `OBR-3` are not mapped. Safe
  Harbor counts an accession number as an identifier.
- A date field outside the table above has no rule. BACKLOG #2330 mapped the eight that were
  known to come through whole. Nobody has checked every HL7 date field, so read the coverage
  report for others.
- A `FT1-4` that holds a date range with an end date is scrubbed to empty. The `date` kind reads
  one timestamp, and a second one after the component separator is not a precision code.
- An `OBX-5` result whose `OBX-2` type is `DT` or `TS`, such as a last menstrual period, takes the
  `date` kind too: the year stays, and a value that is not a valid timestamp is scrubbed to
  empty. A date under any other type gets that type's treatment. So a date sent as `NM` is kept
  whole whenever it fits the `NM` grammar below. At least these fit: digits alone, such as
  `20110715`, even after a sign or a comparator; one decimal point, such as `2011.07`; and a date
  split across repetitions. A dash or a slash inside the date, as in `2011-07-15`, does not fit,
  so that one is redacted whole, as is one sent as `DTM` or `ST`.
- An `OBX-5` result whose `OBX-2` type is `NM`, `SN` or `TM` is kept whole only when it fits the
  grammar of that type (vault BACKLOG #2961). `NM` is an optional comparator, an optional sign,
  digits and at most one decimal point. `SN` is a comparator, a number, a separator and a second
  number, each optional. `TM` is a time of day with every part in range and no offset, since the
  `date` kind never keeps an offset either. A value that does not fit becomes `[REDACTED]`. So
  `123-45-6789` or `555-555-0100` under a numeric label would no longer leave whole, and neither
  would an eight-digit date, a date written `YYYY-MMDD` or a phone number written `NNNNNN-NNNN`
  under `TM`. **The grammar cannot tell a number from an identifier written as a number.** At
  least these would still leave whole under `NM`, and in a number part of an `SN`. An undashed
  nine-digit number has the shape of an SSN. An undashed ten-digit number, or eleven digits after
  a `+`, has the shape of a phone number. An eight-digit number can read as a date. And an
  identifier can be split across repetitions. In an `SN`, a date or a phone number written as two
  numbers and a separator, such as `^1945^-^0612`, would still leave whole too. Under `TM`, at
  least a four-digit month and day, such as `0612`, and a six-digit date whose parts are in range
  for a time, such as `150312`, would still leave whole. The leak-check's shape detectors do not
  scan `OBX-5`, because a rule maps it, so nothing refuses these. A message that declares a digit
  or one of `+ - . : / < > =` as its component, repetition or subcomponent separator keeps no
  numeric `OBX-5` value, and one that declares a whitespace character there keeps no numeric or
  coded `OBX-5` value. A `DT` or `TS` value takes the `date` kind there as anywhere, and that kind
  splits on the repetition separator, so under a space it would keep at least every year-shaped
  run of four digits. The guard does not read the field separator. Under a field separator of
  `-`, a value such as `000-12-3456` is split by the message itself across `OBX-5`, `OBX-6` and
  `OBX-7`. The first part is a valid number, so the guard keeps it, and the leak-check refuses the
  cut shape, as *What the leak-check refuses, and what it lets through* says. Under the coded types
  `ID`, `IS`, `CE` and `CWE`, at least a bare token, such as a surname, and a name split across
  components, such as `DOE^JOHN`, would still leave whole, and so would `000-12-3456` under any
  field separator but `-`.
- When a site-code prefix of `19` or `20` is configured, a six-digit `YYYYMM` has the shape of a
  site code. The site-code pass and the leak-check's site-code test skip a field that the `date`
  kind filled, so the filled date stays a date. Two things follow. A site code that reads as a
  year and a month, sitting in a date field, leaves as its first four digits and `01`. And a
  `dob` field is not skipped, so a fabricated `YYYYMM` date of birth is still rewritten into a
  number that is not a date. A site code that is itself a year followed by `01` leaves whole.
  The skip needs the rules: `leak_check` called with no rules, and the publish gate's own scan
  of a committed file, still flag a kept `YYYYMM` date under such a prefix. The skip never
  reaches an `MSH`, `BHS` or `FHS` line. A `date` rule on a field of such a line is applied, and
  a `YYYYMM` it leaves there is still treated as a site code.

Do not shift the dates to fix the `MSH-7` gap. The kept `MSH-7` minus a shifted `EVN-2` gives back
the shift.

### `require_full_coverage`: refuse a field nobody decided

**The switch asks whether every field was decided. It does not ask whether a value is safe.** It is
off by default. Turn it on with `anonymize_checked(..., require_full_coverage=True)` or
`python -m tee anonymize-captures --require-full-coverage`. When it is on, the leak-check refuses a
message that has a present field that meets all three of these:

1. No rule scrubs it.
2. No `anon.toml` `keep` names it.
3. It is not excused by the fixed list. The list holds every set id, `PID-8` (sex) and `PV1-2`
   (patient class). A set id is field 1 of a segment where HL7 2.5.1 types it `SI`, or where
   the newest version does for a segment 2.5.1 lacks. A set id is excused only when it holds
   one to four digits. `PID-8` and `PV1-2` are excused only when the whole value is a code of
   one or two characters, so a coded value with text components is not excused.

**The switch also refuses a bare line that passed,** such as an empty `PV2`, unless a rule or a
`keep` names any field of that segment. A wrapped line of free text that is exactly a segment id
looks the same as an empty segment, so someone has to decide it. A default rule counts: a bare
`PV1` or `NTE` passes the switch, because the default rules name a field of each.

A `keep` is how you record a decision to leave a field as it is:

```toml
[hl7]
keep = ["EVN-1", "OBX-2"]
```

A kept field is still scanned for the shapes in the table above, so a dashed SSN in it still
refuses.

**A keep on a field the default rules scrub turns that scrub off.** A keep on `PID-5` leaves the
patient name in the output as captured, whatever the keep was added for. A default-scrubbed field
already counts as decided, so a keep on one never clears a refusal. `load_rules` logs one WARNING
line for each such field, on every load. The anonymizer takes no overlay path, so a caller loads
the overlay once and passes the rules to every message. The line names the field and the kind of
scrub it lost, never a value. A keep on a
field with no default rule logs nothing. `python -m tee anonymize-captures` also prints one
`warning:` line that lists those fields, and `--log-level` cannot hide it.

**An overlay can also point a default field at a different kind, and that can leave part of the
field as captured.** The kinds do not rewrite the same parts of a field. `id`, `mrn` and `ssn`
rewrite the first component and keep CX components 3 to 6, 9 and 10, so `PID-5` pointed at `id`
leaves the middle name. `dln` keeps the second component, so it would leave the given name. `date` keeps
the year, so `PID-7` pointed at `date` keeps the birth year. The leak-check scans what such a
field has left past its first component for a dashed SSN, a punctuated phone number and a
routable IPv6 address, as the table above says, and refuses any of them. A name, a city or a year left there passes, and so does a
year left in the first component, so a clean return does not clear it.

**`load_rules` refuses such a retarget unless the overlay lists the field under
`retarget_acknowledged`** (vault BACKLOG #3000):

```toml
[hl7]
retarget_acknowledged = ["PID-5"]

[hl7.fields]
"PID-5" = "id"
```

A retarget to the same kind needs no entry, because it changes nothing. Nor does one to `drop` or
`freetext`, which write a constant in place of the field; on `OBX-5`, where `freetext` keeps some
values, it is already the default kind. An entry that names no retarget needing it, such as a misspelt field,
is refused too. A listed retarget loads, and `load_rules` logs one WARNING line for each, as it
does for a keep. The line names the field, the default kind and the new kind, never a value.
`python -m tee anonymize-captures` prints one `warning:` line that lists them.

**The tee checks the salt and reads the overlay once, before it reads the store.** A salt the
keyer refuses, an overlay it cannot read or parse, or one that breaks the schema, refuses the
whole run with one `error:` line and writes no dataset. That holds even when the store has no
captured bodies (vault BACKLOG #3003). The keep and retarget `warning:` lines are printed only
after the store read, so a run on an empty store prints neither.

**Expect it to refuse conformant traffic until the rule map is finished.** The measured corpus
came from `messagefoundry-toolkit generate --count 2 --seed 1710`, run for every type: 186 messages. With
the switch on, all 186 refused. Mapping the dates and locations above did not change that count.
It removed 6 of the 72 undecided field addresses, and 553 of the 2,115 undecided fields across the
corpus. These counts predate the rules BACKLOG #2330, #2645 and #5533 added, and nobody has
measured them again. Every message still carries at least one coded field that needs a rule or a `keep`:

| Undecided field | Messages |
| --- | --- |
| `EVN-1` | 132 |
| `PV1-10` | 129 |
| `EVN-4` | 103 |
| `OBX-2`, `OBX-3`, `OBX-6`, `OBX-11` | 82 each |
| `PV2-3` | 77 |

Before the date rules, `EVN-2` and `EVN-6` (132 each) and `PV1-3` and `PV1-44` (129 each) topped
this list. Another seed gives other counts. An earlier design picked the benign set by HL7 datatype
instead. It also refused all 186, and it would have passed `PID-12`. That is the county code,
which HIPAA Safe Harbor counts as an identifier; a default rule now scrubs it.

**What the switch does not cover, at least:**

- It never looks at the header, the one line the separators are read from. A kept `MSH-7` date
  there is never checked. A later MSH line is checked like any other segment.
- A blanket `keep` passes whatever it names. It at least leaves a record of that choice in
  `anon.toml`, where a reviewer can see it.
- A short value in a fixed-list field passes. A two-letter code in `PID-8` could still be
  initials.

Note: encryption-at-rest (§3) and log redaction (§7) are **not** de-identification — do not conflate
"we encrypt" or "we redact logs" with "we de-identify."

### AI coding assistance

**`[BUILT]`** (code-only) / **`[ROADMAP]`** (anything beyond)

The IDE AI assistant attaches no message body **on its own** in the MVP; it builds prompts at the
`code_only` data scope. **That is the IDE's behaviour, not an engine guarantee**, and nothing stops a
person from putting a message body into a prompt. What the IDE sends, and what the engine checks,
are stated once, in
[AI.md](AI.md#the-ide-decides-what-the-assistant-sends-and-the-engine-checks-only-a-label).

The `phi` scope is **future** and only reachable over the planned **engine broker** with a **BAA +
zero-data-retention** provider connection; the `deidentified` scope builds on the de-id framework
above (§9). The assistant is RBAC-gated (`ai:assist`) and governed by a central,
environment-clamped policy — full model in [AI.md](AI.md), permission in [SECURITY.md](SECURITY.md).

---

## 10. Secure deployment & operations checklist

**`[MIXED]`**

For operators standing up the engine (see also [SERVICE.md](SERVICE.md)):

- [ ] **Run under a least-privileged service account**; the engine needs no admin rights.
- [ ] **Lock down the data directory** — **SQLite store only:** the engine sets owner-only perms on the DB + `-wal`/`-shm`
      on create (§2); on a **server-DB store this item is the DBA's** (the engine creates no database
      file). Either way, restrict the **directory**, the `[store].uploads_dir`, the `[backup]`
      destination (a server-DB store stages plaintext in its `.mefor-staging` subdirectory) and
      the File-connector dirs to the service account (the file ACL is best-effort,
      and the spill dirs aren't covered).
- [ ] **Enable volume encryption** (BitLocker / LUKS) on the data volume — the required at-rest layer
      under §3.
- [ ] **In-use memory protection is a host requirement (ASVS 11.7.1).** The engine best-effort
      locks + zeroizes the mutable key/plaintext buffers it owns (#198, §3), but full in-use memory
      *encryption* is host/hypervisor territory. **Disable or encrypt swap** on the engine host, and
      **restrict local administrator / debugger access** so no other principal can scrape process memory.
      Where a memory-forensics threat is in scope, deploy on a **confidential-compute / memory-encrypted
      host** (Intel TME/SGX/TDX, AMD SEV) — the stated deployment requirement accepted via
      ASVS-L3-RISK-ACCEPTANCE-REGISTER.md theme 5.
- [ ] **Keep the API on `127.0.0.1`.** Never `0.0.0.0` without TLS + auth in front.
- [ ] **FastAPI docs are off by default** — `/docs`, `/redoc`, `/openapi.json` are disabled unless
      `[api] expose_docs = true` (they leak the schema, not data); leave them off for any non-localhost
      exposure.
- [ ] **Never run at `DEBUG`** in production.
- [ ] **Treat backups as PHI** — encrypt and access-control them; never copy `*.db` or File-connector
      output to source control, tickets, or shared drives.
- [ ] **Provision the first administrator at the host** with `messagefoundry provision-admin --email`; the engine creates no
      account on its own (see [SECURITY.md](SECURITY.md#provisioning-the-first-administrator-asvs-632)).
- [ ] **Supply secrets via env**, never the TOML (`MEFOR_STORE_PASSWORD`,
      `MEFOR_AUTH_AD_BIND_PASSWORD`, future `MEFOR_STORE_ENCRYPTION_KEY`). Under the Windows
      service, not through its NSSM list. `serve` and `supervise` refuse them there where the
      engine could read that list. Where it found its service but could not read the list, they
      refuse a store key or another engine secret found in their own environment. Where it could
      read the list, under `enforce` they also refuse an engine secret setting other than a store
      key or a retired store key that is in their own environment, not in the list, and set in the
      machine-wide environment's registry key, where the engine could read that key: see
      [SERVICE.md](SERVICE.md#protect-the-store-encryption-key-at-rest-wp-11d).
- [ ] **Never feed real PHI to `dryrun`/`generate`** or redirect their output to shared locations (§7).
- [ ] **Treat the harness's real-feed files as PHI.** Before running `python -m harness.reconcile`
      against a real feed, put the capture (`--out`), the Corepoint export (`--corepoint`) and the
      compare report (`--report-json`) in a directory restricted to the account that runs it, on an
      encrypted volume, outside any source checkout, and delete all three once the connection is
      signed off. Do not redirect `compare`'s stdout to a file, ticket or CI log: it prints field
      values. Do not paste a real message into the harness GUI's Compose tab. The harness does none
      of this itself ([§2 harness table](#the-test-harnesss-own-at-rest-data-harness),
      [§12](#12-known-limitations-current-honest)).

---

## 11. Hardening roadmap

Phased by exposure and effort (S ≈ ≤1 day, M ≈ 2–4 days, L ≈ 1–2 weeks). Mappings are to HIPAA
§164.312 safeguards; the direction is aligned with the 2025 HIPAA
Security Rule NPRM, which moves encryption (at rest **and** in transit) and MFA from "addressable" to
mandatory.

> **Forward-alignment only — not a compliance claim.** The **2025 HIPAA Security Rule NPRM** (90 FR
> 898, published Jan 6 2025) is a **proposed** rule and, as of this writing (2026-06), is **not final**;
> its text and effective dates may change. We track it as *forward-alignment* — building toward the
> direction it signals (encryption at rest and in transit, MFA, network segmentation moving from
> *addressable* to *required*) **so we are not caught flat-footed if/when it finalizes** — **not** as a
> statement that MessageFoundry is, or makes its adopter, compliant with the NPRM, the current HIPAA
> Security Rule, or any other regulation. **Compliance is a property of a covered entity's whole
> deployment and program**, assessed by that entity and its counsel — this document is engineering
> guidance, **not** a certification or legal advice.

### Shipped (formerly P0 + P1-1)

Landed in the security-remediation pass and now reflected as built above — listed here only for
traceability:

- **DB + `-wal`/`-shm` owner-only permissions on create** (`_secure_file`, §2) — **SQLite store only**; on SQL Server / Postgres the engine creates no database file and calls `_secure_file` never. Was P0-1.
- **`dryrun`/`generate` redact bodies by default; `--show-phi` to opt in** (§7) — was P0-2.
- **`/docs` `/redoc` `/openapi.json` off by default (`[api] expose_docs`); non-loopback bind refused without an operator certificate (`[api].tls_cert_file`)** (§10, [SECURITY.md](SECURITY.md)) — was P0-3. Sign-in has no off switch. [SECURITY.md, Enforcement model](SECURITY.md#enforcement-model) states the bind rule and its one dev escape, and §4's Engine API row says what the engine then serves. This item read "unconditionally without auth; otherwise unless `serve --allow-insecure-bind` accepts the Phase-1 no-TLS cleartext risk" until 2026-10-10 (BACKLOG #1133).
- **At-rest body encryption (AES-256-GCM) + required volume encryption** (§3) — was P1-1.
- **Pluggable at-rest key sourcing — the KeyProvider seam** (`[store].key_provider`,
  [store/keyprovider.py](../messagefoundry/store/keyprovider.py); §3) — built-in `auto`/`env`/`dpapi`
  (default `auto` byte-identical to before) + the lazy `vault` provider, which envelope-decrypts a
  wrapped DEK inside HashiCorp Vault Transit; fails closed on an unknown provider. Flips **ASVS 13.3.3
  Fail → Pass *(conditional, operator-activated)*** on the built seam + an operator-activated external
  module (ADR 0019 amended 2026-06-18, PR #377). Residuals: on-prem `auto` is the managed residual, and
  the in-use DEK-in-heap is the separately-deferred ASVS 11.7.1 / WP-BL3-28. The Vault client, `hvac`,
  is an optional extra (none of it in the base install).
- **Retention/purge enforcement — `[retention]` body-null (keep metadata) + dead-letter window + WAL/VACUUM, audited; `audit_days` reserved/keep-forever by design** (§8) — was P1-2.
- **Exception-path PHI redaction — the `safe_exc()` chokepoint (`redaction.py`) at every exception→`last_error`/`detail`/log site** (§7) — the security half of P1-3 (WP-6c). Structured-JSON logging + off-box (syslog/SIEM) forwarding + the cross-backend `audit_log` off-box tee are now **built** (sec-offbox-log #357/#361/#363), and **native RFC 5425 TLS-syslog shipped with ADR 0080** — the forwarding hop is gated on the shared posture gradient (§7).
- **Outbound/egress allowlist — fail-closed `[egress]` (MLLP host:port + File dirs) enforced at config load/reload/start; webhook/SMTP host allowlists in `[alerts]`** (§4) — the data-plane half of P1-4 (WP-11c). MLLP-over-TLS (P1-4 in §4; the P1 table below carried it as P1-4′) is **built** (WP-13b, §4) — a non-loopback plaintext MLLP listener is refused at startup, except where §4's MLLP row says it is permitted. The P1 table below listed it as remaining until 2026-10-20 (BACKLOG #3393).
- **TLS on the engine API, always on** (§4, the Engine API row; ADR 0172) — was P2-1. The P2 table
  below listed it as remaining until 2026-10-10 (BACKLOG #1133).

P0-4 (doc corrections) is this reconciliation; remaining stale claims in ARCHITECTURE/README are a
separate follow-up.

### P1 — core safeguards (remaining)
| Item | Closes | Maps to | Effort |
|---|---|---|---|
| **P1-3′** Structured (JSON) logging + off-box (syslog/SIEM) forwarding (§7) — ✅ **Built (sec-offbox-log #357/#361/#363)**, incl. **native RFC 5425 TLS-syslog** (ADR 0080) and the #1163 hop gate; residual: off unless a collector is named | Off-box log shipping / tamper-resistance | §164.312(b) · AU-9/AU-4 | M |

### P2 — remote / Phase-2 (deferrable while strictly localhost; each flips to mandatory on remote exposure)
| Item | Closes | Maps to | Effort |
|---|---|---|---|
| **P2-2** MFA for console/API auth — ✅ **Built (WP-14 TOTP and WP-14b passkeys, local and directory accounts)** | Single-factor auth (mitigated: `[security].require_mfa` is an **access gate on every authorized route**, and its shipped `require_mfa_scope` is `every_local_account`, not the Administrator role alone. Directory accounts are not exempt; [SECURITY.md](SECURITY.md#multi-factor-authentication-totp-wp-14) states which sessions owe a factor) | §164.312(d) · IA-2(1) (NPRM-mandated) | M–L |
| **P2-3** Network-segmentation guidance + periodic integrity checks | Lateral movement; tamper detection | §164.312(c) · SC-7/SI-7 | S–M |
| **P2-4** Strict-parse CPU/time budget on the hl7apy path | Malformed input pinning a worker — message size/segment caps are built, but the opt-in strict parse itself has no time bound | NIST SC-5 (DoS; not a §164.312 safeguard) | S |

**Program controls (administrative/contingency, on the NPRM timeline).** Beyond the engineering items
above, the 2025 NPRM expects recurring **vulnerability scans** (≤6-month cadence — extends the advisory
`pip-audit`/`bandit` CI into a scheduled program), an **annual penetration test**, and a **tested 72-hour
disaster-recovery / backup-restore drill**. These are §164.308/§164.310 program controls (CA-8 / RA-5 /
CP-10), not §164.312 code changes — tracked here so the deployment bar stays visible; the engineering
prerequisite (encrypted, access-controlled backups) is the checklist item in
[§10](#10-secure-deployment--operations-checklist).

---

## 12. Known limitations (current, honest)

Retention is enforced (`[retention]`, §8) but `audit_days` audit-log pruning is **reserved/keep-forever
by design** (archive-first pruning is a follow-up) · the
searchable `summary` column stays outside the encryption seam by design (volume encryption covers it;
`error`/`last_error`/`detail` are now ciphered — WP-5) · no
strict-parse time budget · de-identification covers HL7 v2 only (the anonymizer, §9, ADR 0030),
with X12/FHIR seams still to come. Each is tracked in
[§11](#11-hardening-roadmap).

For at least the main security controls, the
[security controls table](EARLY-ADOPTER-GUIDE.md#security-controls-built-on-by-default-and-not-built)
of the early-adopter guide says which are in the engine and which are on by default. §4 documents
transport TLS, and §7 documents logging and redaction.

**The test harness's at-rest data falls short of its protection levels.** The harness is in the
ASVS assessed scope (owner ruling 2026-10-02); its stores, and how far each falls short, are in the
[harness table](#the-test-harnesss-own-at-rest-data-harness) of §2. The gap that matters is the
reconcile capture and its compare report: unencrypted, unrestricted and unbounded copies of
message bodies, with no command-line way to anonymize the capture. The shadow-phase procedure runs
them against a migrating site's real outbound stream, so a deploying site that follows it would
hold a second plaintext copy of its PHI bodies wherever the operator pointed them. Nothing is
deployed, so nothing holds such a copy today. Until the code changes, the operator's controls in
[§10](#10-secure-deployment--operations-checklist) are the only ones.

---

## 13. HIPAA §164.312 mapping (data safeguards)

Complements the access/audit mapping in [SECURITY.md](SECURITY.md#hipaa-164312-alignment).

| Safeguard | Status | Where |
|---|---|---|
| Access control (a) | Built (RBAC + owner-only DB/`-wal`/`-shm` ACL — **SQLite store only**; on SQL Server / Postgres the file permissions on `.mdf`/`.ldf`/tempdb/native backups are **DBA-owned**, see §2) | [SECURITY.md](SECURITY.md), §2 |
| Audit controls (b) | Built (PHI-access audit, tamper-evident chain, off-box tee) + global log redaction (the handler filters) | §6, §7 |
| Integrity (c) | Built (GCM AEAD tag on bodies; audit hash-chain) + periodic integrity checks planned | §3, §6 |
| Authentication (d) | Built (argon2id / AD); native TOTP and passkey MFA built for local and directory accounts (WP-14, WP-14b) | [SECURITY.md](SECURITY.md), §11 |
| Transmission security (e) | Built: LDAPS, MLLP-over-TLS, API/WebSocket TLS, DB TLS, TLS-syslog | §4, §7 |

---

## Responsible disclosure

Found a PHI-handling or security issue? Do **not** open a public issue with details or any real
message content. Report it privately to the maintainers (contact channel: TBD — to be added before
any external/remote deployment). Include reproduction steps with **synthetic** data only.

---

## Standards & references

The roadmap is aligned to these; they are the basis for the safeguard mappings above.

- **HIPAA Security Rule — Technical Safeguards**, 45 CFR §164.312 (access control, audit controls,
  integrity, person/entity authentication, transmission security).
- **2025 HIPAA Security Rule NPRM** (proposed; 90 FR 898, Jan 6 2025) — moves encryption (at rest
  **and** in transit) and MFA from *addressable* to *required*, and adds network-segmentation
  expectations. We design to it as **forward-alignment only** even though it is not yet final — this is
  **not** a compliance claim (see the §11 note).
  <https://www.federalregister.gov/documents/2025/01/06/2024-30983/>
- **OWASP ASVS v5 §11.7 / CWE-316** (cleartext storage of sensitive information in memory) — the basis
  for the honest in-use heap-lifetime limitation in [§3](#3-encryption-at-rest): neither decrypted PHI
  nor the unwrapped DEK can be reliably zeroized on CPython; full in-use memory encryption is a host/OS
  capability.
- **NIST SP 800-66 Rev. 2** — implementing the HIPAA Security Rule (maps standards → NIST controls).
- **NIST SP 800-52 Rev. 2** — TLS configuration (TLS 1.2+; basis for MLLP-over-TLS, and for an API
  `tls_min_version` lowered to 1.2).
- **NSA advisory PP-26-4956** — basis for the API's TLS 1.3 default floor and the hybrid key-exchange
  groups (section 4).
- **SQLCipher** — the documented whole-DB at-rest alternative if the plaintext `summary`/index
  residual (§3) is unacceptable. <https://www.zetetic.net/sqlcipher/>
- **Peer parity** — Mirth Connect's *Data Pruner* (retention with metadata retention + archive) and
  per-channel content/encryption storage settings inform [§8](#8-retention--purge) and [§3](#3-encryption-at-rest).
