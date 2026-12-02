# 0105 — Streaming very-large HL7 attachments: detach the opaque document from the transformable skeleton

- **Status:** Accepted  <!-- Phase 0 (substrate) + Phase 1a (ingress detach) + Phase 1b (delivery re-attach) + Phase 3a (message->attachment linkage + retention decref) + Phase 4 (SQL Server + Postgres substrate parity, go-live) + Phase 3b (operator read/download surface) built 2026-07-13 — #149 COMPLETE (all three backends, operator read surface) -->
- **Date:** 2026-07-12
- **Related:** BACKLOG #149 · [ADR 0001](0001-staged-pipeline-architecture.md) (staged pipeline) · [ADR 0028](0028-base64-binary-carriage-codec.md) (base64 carriage) · [ADR 0042](#) (pruned-document tombstone, #47) · BACKLOG #94 (BLOB offload) · CLAUDE.md §2 (reliability + count-and-log invariants), §8 (HL7), §9 (PHI)

---

## Context

An adopter must stream a **single very-large HL7 message** into Epic — a base64-encoded PDF sitting
in `OBX-5.5` that pushes the MLLP frame past the store's **16 MiB** cap. Today every body is
materialized **whole** in memory and bounded by that cap, so the message cannot be received at all.
BACKLOG #149 (decline overturned 2026-07-09) tracks lifting that ceiling for monolithic bodies that
neither #94's embedded-document BLOB offload nor `parsing/split.py` batch-splitting can decompose (a
monolithic body is not a batch).

The forcing constraints are the CLAUDE.md invariants this path must **not** break:

- **Count-and-log invariant (§2):** *"every received message is persisted before the ACK … nothing
  is accepted-and-dropped."* A very-large body must be **durably committed to the store before the
  inbound is ACKed**.
- **Reliability / at-least-once (§2):** *"At-least-once now relies on a re-run re-deriving identical
  output, so **routers and transforms must be pure** (message in → message out, no external side
  effects)."* Every stage handoff (ingress→routed→outbound) must re-derive **identical** output on a
  crash re-run, so the stored body is the canonical re-run input.
- **PHI at rest (§9):** the body is PHI — *"Never log full message bodies at INFO or above"* — and a
  streamed document persisted in pieces must be **encrypted at rest** exactly like `queue.payload`,
  with **no orphaned PHI** left behind on a crash.

Six places in the engine materialize a whole body today (the "whole-body materialization points"):
the MLLP **FrameDecoder** (buffers the frame to the 16 MiB cap), the **listener** decode/parse/
strict-validate, `enqueue_ingress` (the raw → ingress row), each **stage handoff** (raw carried
routed→outbound), the **transform** (`Message.parse`/`encode`), and the **delivery** encode back to
the wire. Streaming must relieve the memory pressure of the *opaque document* at these points while
keeping the small transformable HL7 **skeleton** on the existing fast path.

## Decision

**Detach the large opaque document from the small transformable HL7 skeleton.** At ingress, lift the
oversized `OBX-5.5` value out of the message into a **content-addressed, chunked, in-store
attachment** (each chunk AES-GCM-sealed with the existing `mfenc` cipher), leaving a small
`mfdoc:v1:ref:<sha256>:<content_type>` **live handle** in its place. The skeleton — now well under the
cap — rides the existing ingress→routed→outbound stages unchanged; at delivery the handle is
**re-attached** (the exact verbatim attachment bytes are spliced back into `OBX-5.5` — never a
decode/re-encode) and the full frame is streamed to Epic over inline MLLP.

Four **owner rulings** (2026-07-12) fix the shape:

1. **Delivery is inline MLLP MDM.** Epic's MLLP receiver does **not** cap frame size, so the document
   is **re-attached** (the verbatim value spliced back) into `OBX-5.5` and the whole frame is streamed
   as an MDM message. **No FHIR-Binary / DocumentReference path** is needed.
2. **These feeds are pure pass-through.** No transform re-encodes the PDF. **Doc-mutating transforms
   are an explicit non-goal** of the fast path and are **disallowed on streaming feeds** — the
   detached document is opaque to routing and transform.
3. **Approach B — store the `OBX-5.5` value VERBATIM.** The attachment holds the **exact** base64
   string the partner sent, byte-for-byte; re-attach splices the exact string back. There is **no
   decode-then-re-encode**, so the delivered bytes are trivially byte-identical to the wire and a
   crash re-run re-derives identical output (pure) with no codec round-trip to diverge.
4. **3-backend parity before go-live.** Phase 0 ships **SQLite**; SQL Server + Postgres are Phase 4.

The handle is **unified with #94's opaque-pointer contract**: one pointer format
(`mfdoc:v1:ref:<sha256>:<content_type>`) and one deref seam serve both **in-store chunked**
attachments (this ADR) and #94's **external-BLOB** offload. `mfdoc:v1:ref:` is the *live* sibling of
the existing `mfdoc:v1:pruned:` tombstone (#47/ADR 0042): a tombstone is a dead placeholder for an
evicted document; a ref is a live handle that dereferences to real bytes.

**Invariants preserved (and the new hazards they create):**

- **ACK after skeleton commit.** The attachment chunks are committed, then the skeleton (carrying the
  ref) is committed to the ingress stage, and only then is the inbound ACKed — so the whole document
  is durably persisted before the ACK (count-and-log holds). This widens the **ACK latency window**
  by the stream-and-seal time; the deferred-ACK receive-timeout re-tuning is a Phase-1 knob.
- **At-least-once + FIFO.** The stored attachment + skeleton are the canonical re-run inputs; because
  the stored bytes are **verbatim** (Approach B), every stage re-derives identically. FIFO is
  untouched (the skeleton rides the same per-lane ordering).
- **Crash-safety + orphan sweep (NEW).** Chunks are content-addressed and **refcounted** (generalizing
  the `shared_body` store-once model): an attachment is GC'd the moment its refcount hits 0. A crash
  *between* committing chunks and committing/increffing the skeleton would strand refcount-0 (or, for
  a future incremental writer, half-written) chunks. A new **startup orphan/incomplete-attachment
  sweep** — wired where `reset_stale_inflight` runs — reclaims refcount-0 **and** incomplete-write
  attachments so **no orphaned PHI chunk accumulates at rest**.
- **Refcount PHI hazard.** The refcount is the *only* thing keeping a live document's chunks from
  being GC'd; an under-count would delete PHI a delivery still needs, and an over-count would keep PHI
  past its last referrer. Incref/decref are therefore performed **inside the same transaction** as the
  referencing row (Phase 1), exactly as `shared_body` does — never as a detached best-effort step.
- **Key rotation covers attachments.** The `rotate-key` re-encrypt sweep is extended to **re-seal
  every attachment chunk** under the new DEK (chunk-at-a-time, so the whole document is never
  materialized to re-seal it), so a rotation covers attachment PHI like every other cipher column.

## Acceptance Criteria

- **AC-1** — WHEN a document is streamed to `put_attachment` in chunks, THE SYSTEM SHALL store each
  chunk AES-GCM-sealed, content-address the attachment by the sha256 of the **verbatim concatenated
  plaintext**, and `read_attachment` SHALL yield back the **exact** original bytes chunk-by-chunk.
  → `tests/test_attachment_substrate.py::test_put_read_roundtrip_verbatim_chunked`
- **AC-2** — WHEN the identical content is put twice, THE SYSTEM SHALL **dedup** to the same ref and
  store one physical copy. → `tests/test_attachment_substrate.py::test_put_dedups_identical_content`
- **AC-3** — WHILE an attachment's refcount is above 0 it SHALL be retained; WHEN its refcount reaches
  0 THE SYSTEM SHALL GC the attachment **and all its chunks**.
  → `tests/test_attachment_substrate.py::test_incref_decref_gc_at_zero`
- **AC-4** — WHEN the store starts, THE SYSTEM SHALL reclaim **refcount-0** and **incomplete-write**
  (orphaned-chunk) attachments so no PHI chunk is left at rest.
  → `tests/test_attachment_substrate.py::test_startup_sweep_reclaims_orphans_and_incomplete`
- **AC-5** — WHEN the store encryption key is rotated, THE SYSTEM SHALL re-seal every attachment chunk
  under the active key and `read_attachment` SHALL still return the exact bytes.
  → `tests/test_attachment_substrate.py::test_key_rotation_reseals_chunks`
- **AC-6** — THE SYSTEM SHALL round-trip a `mfdoc:v1:ref:<sha256>:<content_type>` handle and
  `is_doc_ref` SHALL distinguish a ref from a `mfdoc:v1:pruned:` tombstone and from a plain value.
  → `tests/test_doc_ref_handle.py::test_doc_ref_roundtrip_and_discrimination`
- **AC-7** — IF a streaming attachment method is called on a backend whose
  `supports_streaming_attachments` is `False`, THEN THE SYSTEM SHALL raise a clear not-supported error
  rather than silently degrade. → `tests/test_attachment_substrate.py::test_capability_flag_gate`

## Options considered

1. **Content-addressed chunked in-store attachment + `mfdoc:v1:ref:` live handle, detach-at-ingress,
   verbatim (Approach B)** — **CHOSEN.** Bounds memory for the pass-through case, reuses the
   `shared_body` refcount/GC and the `mfenc` cipher (no parallel mechanism), unifies with #94's
   pointer contract, and keeps re-run purity trivial (verbatim bytes, no codec round-trip).
2. **Raise the frame cap only** — Rejected: the cap doubles as an **OOM guard**; lifting it without
   detaching the document just moves the whole body through all six materialization points in memory,
   trading a hard cap for an unbounded-memory failure. (The cap becomes a `max_message_bytes` OOM
   guard in Phase 1, not a frame limit.)
3. **External message broker (Kafka/etc.) for large bodies** — Rejected: breaks the core reliability
   invariant (*"at-least-once … **without** a separate broker"*, §2) and adds an operational
   dependency an on-prem healthcare deployment does not want.
4. **Ship C's streaming decoder up-front** — Rejected for Phase 0: a true streaming FrameDecoder
   (never buffering the frame) is a large ingress rework; the substrate + detach must land and be
   proven first. Deferred to Phase 1.
5. **Chunk the body without detaching it** — Rejected: chunking the *whole* message still drags the
   opaque document through route/transform/`Message.parse`, and doc-mutating transforms are a non-goal
   anyway. Detaching the document keeps the skeleton on the existing fast path untouched.

## Consequences

**Positive** — Bounded memory for the pass-through large-document case; the small skeleton rides the
existing staged pipeline with **zero behaviour change for existing messages** (the substrate is
dormant until Phase 1 wires it); attachment PHI is encrypted at rest and covered by key rotation;
one pointer format + one deref seam for both in-store chunks and #94 external BLOBs.

**Negative / risks** — A **transient ingress buffer remains** in Phase 0/1 until the streaming decoder
(C) lands, so peak memory is still bounded by a single document until then. The **refcount is a PHI
hazard** (an under-count deletes live PHI; an over-count retains it) — mitigated by same-transaction
incref/decref and the startup sweep. The **deferred-ACK window** widens ACK latency by the
stream-and-seal time. **Strict hl7apy validation stays whole-body**, so on a streaming inbound it is
**header-only** (the detached document is opaque and not re-validated). The **read surface** (raw view,
content search, retention strip) is not attachment-aware yet — deferred to Phase 3.

**Out of scope** — All **pipeline/ingress/delivery wiring** (the OBX-5 detach at ingress and the
delivery re-attach, the FrameDecoder change) is **Phase 1**, not Phase 0. Phase 0 is the substrate + the
marker + the round-trip helpers only, testable in isolation, with default behaviour byte-identical to
today. **Doc-mutating transforms on streaming feeds** are a permanent non-goal (owner ruling 2).

### Phased plan

- **Phase 0 (this ADR, built 2026-07-12):** the attachment substrate (`attachment` +
  `attachment_chunk` tables, `put_attachment`/`read_attachment`/`attachment_incref`/`attachment_decref`,
  the startup orphan/incomplete sweep, the key-rotation re-seal, the `supports_streaming_attachments`
  capability flag) + the `mfdoc:v1:ref:` marker helpers in `parsing/binary.py`. **SQLite only.**
- **Phase 1a (built 2026-07-12):** the **ingress** wiring — see the dedicated section below. Detach the
  oversized `OBX-5.5` at ingress (via the parsed model), commit chunks then the skeleton, ACK after the
  skeleton+incref commit. The per-inbound `stream_threshold_bytes` / `max_message_bytes` knobs and the
  aggregate in-flight budget land here. **SQLite only.**
- **Phase 1b (built 2026-07-13):** the **delivery** wiring — see the dedicated section below. Re-attach
  the verbatim value at the terminal egress and stream the full frame inline; the outbound MLLP frame is
  uncapped so the large hydrated MDM (and a Handler-built large MDM) send inline.
- **Phase 3a (built 2026-07-13):** the **message→attachment linkage + retention decref** — see the
  dedicated section below. Persist a `message_attachment` join row per detached attachment (atomic with the
  ingress incref) and make `purge_message_bodies` decref + delete those rows in the body-purge transaction,
  **closing the Phase-1b over-retention gap**. **SQLite only.**
- **Phase 4 (built 2026-07-13):** 3-backend parity — the whole substrate on SQL Server + Postgres, flag
  flipped `True`. See the dedicated section below. **Go-live parity met (the production store is SQL
  Server).**
- **Phase 3b (built 2026-07-13):** the **operator read/download surface** — `attachments_for` (all three
  backends), the additive `MessageDetail.attachments` metadata list, the audited, `view_raw`-gated
  `GET /messages/{id}/attachments/{id}` download (channel-scope 404 + linkage check + base64 round-trip),
  and the web-console Attachments panel. See the dedicated section below. **#149 COMPLETE.**

### Phase 1a — ingress detach (built 2026-07-12, BACKLOG #149)

The ingress side of the pipeline wiring. An over-threshold streaming inbound now detaches its oversized
OBX-5 documents into the Phase-0 substrate **before** the ingress commit, so the pipeline carries only
the small skeleton + a `mfdoc:v1:ref:` handle. Delivery re-attach is **Phase 1b** (a detached message is
stored but not yet re-attachable — opt-in, no real feed enabled until 1b).

- **Config / opt-in (per-inbound, HL7v2 only; code-first AND `connections.toml`):**
  `stream_threshold_bytes` (`None` = OFF, byte-identical to today; set = a received body at/above this
  size detaches its OBX-5 ED base64 documents), `max_message_bytes` (`None` = inherit the engine 16 MiB
  ceiling; set = the per-connection **total-body OOM guard** that replaces the frame-cap-as-only-guard — a
  body over it is NAK'd/`ERROR`'d **before** detach), and the service-level
  `[inbound].stream_inflight_budget_bytes` (the **aggregate in-flight DoS guard** — total bytes of
  over-threshold bodies concurrently mid-detach across all inbounds; a detach that would exceed it is
  refused with backpressure). Since the frame cap was the OOM guard, correctness now rests on these caps
  + backpressure.
- **Ingress detach path (over-threshold):** buffer the frame once → PEEK/parse MSH **synchronously**
  (header decode + optional strict-**header** validate + a malformed-header **NAK** still run BEFORE any
  commit, exactly as today) → detach each OBX-5.5 ED value through the parsed `Message` model
  (`iter_obx_documents` + the same replace-in-OBX mechanism as `strip_documents_in_hl7`, but **VERBATIM**:
  the exact base64 string is chunked into `put_attachment`, no decode/encode) → replace OBX-5.5 with the
  `mfdoc:v1:ref:<sha256>:<content_type>` handle → `enqueue_ingress` persists the **skeleton** and increfs
  each attachment ref **in the same transaction** (the **two-object commit**: chunks committed first at
  refcount 0, then the referencing skeleton row + increfs commit together). The ACK fires only after the
  skeleton commits.
- **Deferred-ACK re-tune:** the ACK is deferred until the skeleton (and thus the whole sealed document)
  is durable. The MLLP `receive_timeout` is an **idle-between-reads** guard and the detach+seal runs
  **outside** its `wait_for` window (in the handler, between reads), so it does not clip the seal; a
  streaming inbound's `Mllp()` source should nonetheless raise `receive_timeout` **and** `max_frame_bytes`
  so a slow multi-hundred-MB upload is neither idle-timed-out nor frame-capped. Both are already
  per-source knobs — no new global default is introduced (raising `DEFAULT_RECEIVE_TIMEOUT` would perturb
  every non-streaming feed).
- **Strict-validation policy:** whole-body hl7apy strict validation cannot complete over threshold (it
  would materialize the opaque document), so it is **downgraded to header-only** on a streaming inbound
  over threshold — the MSH structure `Peek.parse` already validated. Not a regression: ED-document feeds
  are not whole-body strict-validated today. Below threshold, full strict validation still runs
  (byte-identical).
- **Compose with copy-on-Send (ADR 0104):** the detach acts on the ingress `Message`; the skeleton is a
  normal `Message` whose OBX-5.5 leaf is the opaque handle, so `Message.copy()` / Send-snapshot semantics
  carry it verbatim, unchanged.
- **Invariants preserved:** *ACK-on-receipt* (deferred until the skeleton commits; a header NAK still
  fires synchronously before any commit). *At-least-once / re-run* (the skeleton is the canonical re-run
  input; the attachment is immutable + content-addressed, so a re-run re-derives identically and does
  **not** double-write — dedup on sha256). *FIFO + count-and-log* (one message = ONE skeleton ingress row
  = one lane position; `RECEIVED` written before the ACK regardless of size; the attachment is a
  finalizer-invisible side table). *Crash-safety* (a crash before the skeleton commit leaves orphan
  chunks at refcount 0 → no ACK → the sender resends → the Phase-0 startup sweep reclaims the orphans).
  **Below-threshold and no-threshold ingress is BYTE-IDENTICAL to today.**
- **Scope:** ingress only, SQLite only. A streaming inbound on SQL Server / Postgres raises the
  `StreamingAttachmentsUnsupported` error at detach (turned into an `ERROR`/NAK) until Phase 4 parity.

### Phase 1b — delivery re-attach (built 2026-07-13, BACKLOG #149)

The delivery side of the pipeline wiring, completing the round-trip. A stored skeleton carrying a
`mfdoc:v1:ref:` handle is now **deliverable**: at the terminal egress the handle is re-materialized into
the full inline document just before it hits the wire, so a partner (Epic's inline MLLP MDM receiver, which
does not cap the frame — owner ruling 1) receives the exact document the sender sent. This validates the
owner's two end-to-end shapes: (A) a doc detached at ingress round-trips **byte-identically** to delivery,
and (B) a Handler that picks up a PDF, base64-encodes it, and builds a large MDM delivers it inline.

- **The pure splice-back helper** `parsing/binary.reattach_documents_in_hl7(text, reader, *, bound)` — the
  delivery-side inverse of `strip_documents_in_hl7`. It scans each `OBX-5.5`, and for every live
  `mfdoc:v1:ref:` handle it parses the content address, `await`s the injected `reader(sha256)` for the
  stored VERBATIM base64, and splices it back into `OBX-5.5` **byte-for-byte** (Approach B — no
  decode/re-encode). `reader` is an injected async callable so the helper stays **pure** and
  unit-testable; `pipeline/` supplies the async store read. **Fail-loud:** a value that looks like a
  handle but whose `reader` returns `None` / raises (attachment missing or GC'd) raises `DocRefError` — it
  **never** emits the raw `mfdoc:v1:ref:` text. A body with no handle is returned unchanged unless
  refused (the delimiter-class rule below).
- **The delivery seam** `RegistryRunner._hydrate_payload` runs **before** `connector.send` on both the
  single-item (`_process_delivery_item`) and batch (`_process_delivery_batch`, per member) paths. A cheap
  gate (`may_hold_doc_ref`: the `DOC_REF_MARKER` substring, or a header line whose fields 1 and 2 name a
  character of the marker and so escape it, BACKLOG #5099, #5972) short-circuits the common no-handle case to a
  **byte-identical** passthrough with **no store read**. A payload the gate opens on is judged by
  the re-attach, and can be refused even when it holds no handle (below). When a handle is present it hydrates via `reattach_documents_in_hl7` with an
  async reader over `store.read_attachment` (off the event loop, chunk-by-chunk). **Fail-loud:** a missing
  attachment the message holds whose read then fails (a `KeyError` other than the
  `AttachmentIntegrityError` below, or `StreamingAttachmentsUnsupported` at read time) is turned into
  a retryable `DeliveryError` — exactly like the
  pre-send `encoding_characters` / `hl7_raw_separators` failures — so the row takes the normal
  ERROR/retry/dead-letter path and **the connector never receives an un-hydrated handle** (which would
  deliver `mfdoc:v1:ref:…` into the partner's `OBX-5.5` = silent corruption).
- **Which re-attach failures are permanent (vault BACKLOG #2809, added 2026-11-01).** At least
  these are refused permanently: the payload does not parse as HL7; it holds a handle and its
  short `MSH-2` fills a delimiter with one it already uses, so no write to it can be read back
  (BACKLOG #5972); or a header line after the first names delimiters under which it holds the
  marker escaped, and it holds a handle or a document, or that marker names a content address
  (a bare one in a payload that holds nothing is carried as text, as under the first line's
  delimiters). The ingress detach refuses a body with a document to detach and such a marker,
  so delivery does not meet one it accepted. Each of these raises `UnreattachableDocumentError`, which `_hydrate_payload`
  turns into a
  permanent `NegativeAckError` (code `reattach`), so that row dead-letters alone, under either
  `internal_error` policy. On a batched outbound that member is dead-lettered alone and the rest of the
  batch goes out, provided every other member hydrates. A stored
  document that holds a CR or LF is **not** the payload's: the ingress detach refuses an escaped
  `OBX-5.5` (`EscapedDocumentError`) and a raw LF ends the segment,
  so no payload can leave one, and one there points at the store or the engine. The re-attach raises
  it as a plain `ValueError`. A read whose stored chunks decrypt but do not make up their document
  raises `AttachmentIntegrityError` (BACKLOG #5728), which is store corruption too; the remedy is
  to restore the store from a backup taken before the damage, as for the download refusal below.
  The outbound's
  [`internal_error`](../CONFIGURATION.md#delivery) policy judges both, as it judges a parser fault: `continue` dead-letters, and `stop` stops the
  connection with a `connection_stopped` alert. A read a collection overtook, its header gone or put again since the read began, raises the plain `KeyError` instead, and takes the retry path above. On a batched outbound that policy applies to the
  whole batch, so under `continue` every member of the batch still open is dead-lettered with it
  (decided again 2026-11-09, vault BACKLOG #5100: a corrupt store is not a fault one member can be
  trusted to own; since ADR 0157 Amendment D a member already delivered, dead-lettered or
  cancelled keeps its state). Each member's stored error, the log line and a `stop` alert name the member whose
  re-attach failed by its outbox id, never its content. A member's re-attach refusal that is not
  permanent, or that must stop the connection, is the whole batch's, as the frame check treats one,
  and the members refused alone are logged in the order they were claimed.
  A held attachment whose read fails otherwise stays the retryable `DeliveryError` above; on a batched
  outbound the whole batch re-pends, and its stored error names the member whose re-attach was
  running. A stored error names the member first, so the store's 200-character bound, which keeps
  the head, keeps the id. One GC'd with its
  header, or on a backend without the substrate, is linked to no message, so its handle is refused
  permanently by the binding below.
- **A handle resolves only to its own message's attachment (BACKLOG #5099, added 2026-11-03).** The
  delivery seam reads the content addresses the row's message holds (`attachments_for` with
  `include_inherited`, the `message_attachment` linkage; replay and an unedited resend keep the
  message id) and passes them to the re-attach as `bound`. A handle in an `OBX-5.5` that is
  malformed or names any other address raises `UnreattachableDocumentError` before any read. A
  copy of the handle marker, raw or as the payload's delimiters escape it, where the splice does
  not reach (`NTE-3`, a second `OBX-5.5` repetition) raises it too: before the splice where the
  message holds a document, the copy names a content address in either case (as `parse_doc_ref`
  reads one), or a delimiter is a base64 character (the delimiter-class rule below), and after
  the splice wherever the message also carries a bound handle. Either way the row dead-letters
  alone rather than re-pending on a strict-FIFO lane. A handle the payload hides behind any other
  escape does not open the gate by itself, so on its own it is carried as the sender's text and
  resolves nothing.
  Where the gate opens for another reason, the re-attach reads it as it reads any handle, so it
  still resolves only to an attachment the message holds.
  The ingress detach refuses a received body whose `OBX-5.5` already holds a handle instead of
  skipping it as already detached. Where a document would be detached, it also refuses a body
  holding the marker anywhere else, raw or escaped, a document's value past its start included:
  delivery would refuse that marker after the splice, so the body would be ACKed and then
  dead-letter on every outbound. No base64 value holds the marker, since base64 has no `:`. Each
  refusal is an `InboundDocRefError`: an `ERROR` row, an `AR` on MLLP and a permanent refusal on
  HTTP, before the ACK.
  **One delimiter-class rule (BACKLOG #5099, added 2026-11-04).** `Message.set` escapes a
  delimiter wherever it occurs in a value. So when a message's delimiters, read as
  `Message._encoding_chars` reads them (the ones the parser read from the first line, an `MSH`,
  `BHS` or `FHS` header, a short `MSH-2` filled as the parser fills it, BACKLOG #5972; a fifth,
  truncation character does not count), include a character of the base64
  alphabet `A-Za-z0-9+/=`: a subcomponent separator in it is escaped inside a document set back
  into `OBX-5.5`, a field, component or repetition separator in it splits the document so the
  detach would store a fragment, and the content address after a copied marker may not read as
  one. The rule is applied in at least these places, all through `_delimits_with_base64`:
  1. *Ingress detach refusal.* Where a document would be detached, the detach refuses the body
     before anything is stored (`Base64DelimiterError`, an `InboundDocRefError`).
  2. *Ingress marker refusal.* Both listeners refuse a body of any size that holds the handle
     marker, raw or as its delimiters escape it (`marker_under_base64_delimiters`, through
     `ingress_guards.doc_ref_marker_refusal`, which the dry-run runs too). A body with no `MSH` never
     reaches this check: `Peek.parse` refuses it first. The cost is a header read, plus up to two
     substring scans under such delimiters.
  3. *Egress splice refusal.* The re-attach refuses a handle it would splice before any read, so
     a Handler that changed `MSH-1` or `MSH-2` after the detach cannot corrupt the document.
  4. *Egress copy refusal.* The re-attach refuses any marker it finds with no handle to splice.
     This is the backstop for a copy a Handler made and for an operator edit-and-resubmit or
     resend.

  Each ingress refusal is an `ERROR` row before any ingress row, an `AR` on MLLP and a permanent
  refusal on HTTP. Ordinary delimiters, `|^~\&` and variants such as a `#` or `!`, hold no base64
  character and are unaffected by this rule. A row ingested before this rule under such delimiters, with a
  handle to splice or a marker, now dead-letters at delivery: under a subcomponent separator in
  the alphabet it would have reached the partner with its document escaped, and under a field,
  component or repetition separator it may have been delivered as it came.
  **Beside that rule, under any delimiters, ordinary ones included:** a document is detached only
  if splicing it back under the delimiters it arrived with reproduces it exactly, so the detach
  also refuses an ED Base64 document whose own value `Message._escape_leaf` would change under
  them, such as a non-base64 value holding `&` or a control character under `|^~\&`
  (`NonVerbatimDocumentError`), the same way. A body whose `MSH-2` is shorter than four
  characters is read, detached and re-attached under the delimiters the parser filled for it
  (BACKLOG #5972), unless a default filled in is already another of its delimiters, as in
  `MSH|^~&|`: `Message` refuses every write to such a body, so the detach refuses it wherever
  an `OBX` has `OBX-2` `ED`, whether or not a document reads there, since under `MSH|~|` no
  `OBX-5` component reads as written (`CollidingDelimitersError`, a `NonVerbatimDocumentError`).
  A body under such a header that holds the handle marker anywhere, raw or as a header's
  delimiters escape it, is refused at any size by both listeners
  (`marker_under_colliding_delimiters`, through `ingress_guards.doc_ref_marker_refusal`, which
  the dry-run and the loopback re-ingress run too), and by the detach before it judges the claim
  (`InboundDocRefError`), since a handle in an `OBX-5.5` the header hides is not read as one.
  Each such check looks for the marker in as many distinct forms as later headers' delimiters
  give, up to a fixed limit, whatever the body's size
  (`binary._LATER_HEADER_FORMS_LIMIT`). A body whose later headers give more, and whose first
  line's forms are not found, is refused without those scans, so the check stays linear in the
  body: at least by both listeners, the dry-run and the loopback re-ingress under such a
  header (`HEADER_FORMS_REFUSED_REASON`), and by the streaming detach, under such a
  header before it reads any `OBX` and under any other where it would detach a document
  (`HeaderFormsLimitError`, an `InboundDocRefError`). Both listeners, the dry-run and the
  loopback re-ingress refuse a body past that limit under any other header too, whatever it
  holds (`binary.later_header_forms_over_limit`, the same reason), because the delivery
  re-attach looks for each later header's form with a scan of the payload on every attempt. The
  re-attach bounds its own scans at the same limit and refuses a payload past it
  (`UnreattachableDocumentError`). The count is read from the header lines alone, which the
  detach does not change, so a skeleton the detach grew is not refused for a count the
  listeners admitted; a payload a Handler built can be. The upload resend and both edit-resend
  paths run the same listener check (`admit_resubmitted_body`). The direct path runs it on a
  body `Peek.parse` accepts, and on one within that parse's segment cap that only the
  re-attach's own parse accepts, such as an FHS- or BHS-led batch; on another it runs fewer
  checks, and `admit_resubmitted_body` says which. So a direct body the listeners would refuse for another
  marker rule can still be committed and then refused at the re-attach. A
  body with no `MSH` never reaches the detach, since `Peek.parse` refuses it first. The re-attach refuses a stored value holding a
  delimiter the payload's `MSH-1` or `MSH-2` names after its read and before the splice, so a Handler that
  moved `MSH-1` or `MSH-2` after the detach dead-letters the row rather than send an altered document; a
  stored control character is an engine fault for the internal-error policy, as a CR or LF is.
  *Out of scope:* an outbound `encoding_characters` override, which the transport applies after
  hydration, is operator configuration. An uppercased marker `MFDOC:V1:REF:` is not a handle, since
  `is_doc_ref` is case-sensitive. A marker hidden behind `\Xhh\` escapes is not something the
  engine writes, so the listeners do not look for one: it is the sender's text, carried as text
  unless delivery's gate opens for another reason, as the paragraph above says, and where it does
  open delivery refuses such a handle under these delimiters after the ACK. Reserving the
  marker at every listener under ordinary delimiters is a policy change left to the owner. The
  operator resend's admission (`admit_resubmission`) is unchanged, and delivery's copy refusal is
  its backstop.
  A pass-through child, an edit-and-resubmit child and an edit-and-resend child each carry a body
  under a new message id, so the store links each child to the parent's documents a handle in its
  `OBX-5.5` names, read as delivery reads one (behind its gate), with one reference of its own, in
  the commit that makes it (`_inherit_attachments`). An address the body carries anywhere else,
  bare or as a copied handle, is not linked, nor is any handle under a header whose filled
  default collides with another of its delimiters, which the re-attach refuses (BACKLOG #5972). A document whose header a purge collected first is
  not linked either, so `refcount` still equals the live linkage rows. Purging either message then
  releases only its own reference. A handle naming a document the parent does not hold is not
  linked, and is refused at delivery. A transform with several pass-through Sends makes several
  children in one transaction, so the store links them all in one pass once they exist
  (`inheritance_plan`): each named document is increfed once, by the number of children naming
  it, in content-address order. On Postgres and SQL Server each incref holds the document's header
  row lock until commit, and the ingress increfs and the retention decrefs now take those locks in
  the same order, so an inheritance, an ingress and a purge take the documents' header locks in one
  order. SQLite needs no such order, since a write transaction there holds the database-wide write
  lock; it shares the one-pass shape so the three backends stay twins, and its group commit can put
  several handoffs, so several passes, in one transaction, which that lock makes harmless. A
  child whose body delivery's gate would not open on is skipped before the parent's documents are
  read, so a pass-through of a body with no handle costs no extra round trip.
  **An inherited link grants no download.** It is written with `inherited` set, and
  `attachments_for` leaves it out unless the caller asks for it, which only delivery does. So the
  download route and the message detail's attachment list read through the child exactly as
  before the child held the link: a user scoped only to the pass-through inbound's channel reads
  nothing the parent's channel stored, while a user scoped to the parent's channel still downloads
  it through the parent. An operator upload and a loopback reply are new bodies, not a parent's,
  and inherit nothing. A `mfdoc:v1:pruned:` tombstone resolves nothing and is carried as text.
- **Delivery is a pure READ — never a decref.** A message fans out to multiple outbounds and is
  replayable, so each send **reads** the immutable, content-addressed attachment per-send and leaves the
  refcount untouched; the refcount is released **only** at retention/purge (below). This makes retry
  idempotent (a re-hydrate re-derives the identical frame off the immutable attachment) and fan-out safe
  (two outbounds each deliver the full verbatim doc, refcount unchanged).
- **Outbound large frame — no new cap.** The outbound MLLP **send is deliberately uncapped**: `frame()`
  never truncates, so the large hydrated MDM (shape A) and a Handler-built large MDM (shape B) already
  stream inline. `MLLPDestination.max_frame_bytes` (already per-outbound) bounds **only the ACK-read
  decoder** (the reply we read back), never the outgoing frame — so no new knob is introduced and none is
  needed. (The frame cap that mattered for streaming was the **inbound** one, handled in Phase 1a.)
- **Compose with copy-on-Send (ADR 0104):** hydration happens **only at the terminal egress, after
  transform**. Through routing and transform the handle is an opaque `OBX-5.5` leaf carried verbatim by
  `Message.copy()` / the Send snapshot — unaffected.
- **Invariants preserved:** *count-and-log* (the finalizer sees the small skeleton rows; hydration is
  invisible to it — a delivered handle-bearing row finalizes exactly as any other). *At-least-once /
  retry* (hydration is a pure read; a failed send re-hydrates the identical frame). *FIFO* (hydration is
  per-row, in the existing send position). *Below-threshold / no-handle delivery is BYTE-IDENTICAL to
  today* (single substring check, no store read).
- **Scope:** delivery + the two end-to-end worked samples/tests (`samples/config/IB_STREAM_MDM.py` shape A;
  `samples/config/IB_PDF_TO_MDM.py` + `_pdf_mdm_transforms.py` shape B). SQLite only.

#### Known gap carried to Phase 3 — retention/purge does NOT yet decref an attachment — **CLOSED by Phase 3a (2026-07-13)**

**This section describes the gap as it stood BEFORE Phase 3a, and is kept for the record. Every
sentence below is past tense deliberately: the heading above and the line below both state that
Phase 3a closed it, and a present-tense body under a closed heading reads as a live defect.**

`purge_message_bodies` (and `strip_embedded_documents`) nulled a message's `raw` body — which holds the
skeleton + its `mfdoc:v1:ref:` handle — but did **not** decref the referenced attachment, and the
`messages` table did **not** persist a message's `attachment_refs` (the ingress incref happened in
`enqueue_ingress` but no column recorded which refs a message held for a later release). **Consequence
at the time:** when a detached message's body was purged, its attachment's refcount was never
decremented, so the attachment + its chunks were **retained past their last referrer** (a PHI-at-rest
over-retention, not a loss — the ADR "refcount over-count keeps PHI past its last referrer" hazard).
That was **not** a Phase-1b delivery concern (delivery must never decref — see above); it belonged to
**Phase 3** (the read-surface + retention migration), which had to persist per-message attachment refs
and decref them in the same transaction as the body purge (mirroring `_release_outbound_body_refs` for
`shared_body`). Flagged at the time rather than left as a silent leak. Until Phase 3a landed, an
operator reclaiming a streaming feed's storage relied on the startup `sweep_orphan_attachments`
(refcount-0 only) — a purged-but-still-referenced attachment was **not** reclaimed.

**→ This gap is CLOSED by Phase 3a (below):** retention now persists the linkage and decrefs on purge.

### Phase 3a — message→attachment linkage + retention decref (built 2026-07-13, BACKLOG #149)

Closes the Phase-1b over-retention gap above. A detached message now durably records **which** attachments
it holds, and retention releases them — so a purged-but-referenced document is reclaimed at its last
referrer instead of over-retaining PHI at rest forever. **The store linkage + SQLite retention decref
only** — the read surfaces (raw view / content search / retention document-strip made attachment-aware)
are **Phase 3b**, and SQL Server / Postgres parity is **Phase 4**.

- **The linkage table** `message_attachment(message_id, attachment_id)` — `PRIMARY KEY(message_id,
  attachment_id)`, one row per (message, DISTINCT attachment) the ingress detach lifted out. It is the
  durable record retention needs to know which attachments a purged message references (the `messages` table
  has no column to release from, and the `mfdoc:v1:ref:` handle lives only in the body being nulled).
  Logical refs (no FK — mirrors `attachment_chunk.attachment_id` / `queue.body_ref`). **SQLite schema only;**
  SS/PG never populate it (they raise `StreamingAttachmentsUnsupported` at ingress), and they don't yet
  carry the `attachment`/`attachment_chunk` tables either, so Phase 4 adds all three together — no orphaned
  DDL lands on the server backends now.
- **Ingress populate (atomic with the incref).** `enqueue_ingress` inserts one `message_attachment` row per
  distinct ref **in the same `_run_grouped` transaction** as the incref + skeleton row — so a crash leaves
  neither or both (invariant a). `refs` is already de-duplicated, so the PK never conflicts and
  `attachment.refcount` stays `== count of live message_attachment rows` referencing it (invariant c).
  Below-/no-threshold ingress writes **no** join rows and is byte-identical.
- **Retention decref (`purge_message_bodies`).** For every eligible purged message, in the **single**
  body-purge transaction, the new `_release_message_attachments` seam (the attachment sibling of
  `_release_outbound_body_refs` for `shared_body`): tallies each distinct attachment the eligible set holds
  via the linkage, **decrefs each by its live-reference count (GC at 0 reclaims chunks + header)**, then
  **DELETEs those join rows** — atomically with nulling the body (invariant b). A public
  `release_message_attachments(message_id)` runs the same seam for one message.
- **The DEAD/replay split (the correction — get it wrong and it is silent DATA LOSS).** A message is
  body-eligible when it has no `pending`/`inflight` row, but that set **includes** a message whose outbound
  rows are all `dead`. A `dead` row stays **replayable** — its `payload` is deliberately kept (`purge_message_-
  bodies` blanks only `done`/`cancelled` payloads; `dead` bodies are deferred to `purge_dead_letters`) and a
  later replay **hydrates** the `mfdoc:v1:ref:` handle from the attachment. Since the linkage is held **once
  per message** (not per row, unlike `shared_body`'s per-row `body_ref`), the attachment must be released only
  when the message's **last replayable row** is blanked — so `_release_message_attachments` is gated on the
  negated **live-holder** predicate (`_attachment_still_referenced_sql`): a message keeps its attachment while
  any row is `pending`/`inflight` **or** is a `dead` row still carrying a `payload` or a live `body_ref`.
  `purge_message_bodies` therefore releases only the all-`done`/`cancelled` case; **`purge_dead_letters`
  releases the attachment when it blanks a message's last replayable `dead` row** — the per-MESSAGE analogue
  of the `shared_body` done/cancelled-vs-dead split, and correct under **either purge order** (a re-run / the
  other purge finds the join rows gone and decrefs nothing). Proven by dead-row regression tests
  (body-purge-keeps, dead-purge-releases, run-dead-purge-first, done+dead fan-out, double-dead-purge
  idempotency).
- **The refcount-underflow hazard (the crux — get it wrong and it is silent DATA LOSS).** A
  content-addressed attachment is **shared** across messages (two messages, same PDF → one attachment,
  refcount 2, two join rows). Purge is **crash-re-runnable**: if a decref committed but its join-row DELETE
  did not, a re-run would **double-decref → refcount underflow → GC an attachment a SIBLING message still
  references**. The decref and the join-row DELETE are therefore **one atomic transaction, ordered so a
  re-run is a no-op** — a re-run finds the join row already gone and decrefs nothing. Proven by a
  double-purge test that asserts a shared sibling's attachment **survives** with the correct refcount.
- **Fan-out (invariant d).** Delivery to N outbounds is a **pure read** (Phase 1b — never an incref/decref),
  so a fanned-out message decrefs its attachment **once** at purge, never per-delivery. Proven by a
  delivered-to-two-outbounds-then-purged test (refcount unchanged through both deliveries, single decref at
  purge).
- **No new age-based delete.** Retention keeps the `messages` row (Mirth Data-Pruner) — there is **no**
  age-based row-DELETE of a message anywhere in the engine, so `purge_message_bodies` (which nulls `raw`,
  removing the handle) is the **sole** path that drops a message's attachment reference. `strip_embedded_-
  documents` replaces `mfb64:`/OBX-5 ED embeds with tombstones but does **not** remove a `mfdoc:v1:ref:`
  handle, so it keeps the reference live and correctly does **not** decref.
- **Scope:** store + retention decref, SQLite only. No read-surface (Phase 3b), no SS/PG (Phase 4). The
  Phase-0 `sweep_orphan_attachments` (refcount-0 reclaim) still runs as the belt-and-suspenders startup net;
  no reconciliation sweep was added (the atomic decref + join-DELETE keeps refcount == linkage-count, so
  there is nothing for one to reconcile).

### Phase 4 — SQL Server + Postgres substrate parity (built 2026-07-13, BACKLOG #149)

3-backend parity, the **go-live gate** (owner ruling 4): the production store is **SQL Server**, so
streaming must work identically there and on Postgres before the feature ships. The whole Phase-0→3a
substrate is now implemented on both server backends **at byte-for-byte behavioral parity** with the
SQLite reference (`store/store.py`), adapting only the SQL dialect and each backend's transaction model —
`supports_streaming_attachments` is flipped `True` on both, so the startup `sweep_orphan_attachments`
(guarded by that flag in `engine.py`) and the ingress detach now run on all three.

- **Schema.** `attachment` / `attachment_chunk` / `message_attachment` are added to each backend's
  `_SCHEMA` in one migration (all three together — no orphaned DDL), matching how each stores its existing
  ciphertext body columns: **SQL Server** `NVARCHAR(MAX)` ciphertext + `NVARCHAR(64)` content-address ids +
  `BIGINT total_bytes` + `INT refcount`; **Postgres** `TEXT` ciphertext + `TEXT` ids + `BIGINT` +
  `INTEGER`. Composite PKs `(attachment_id, seq)` / `(message_id, attachment_id)`. Logical refs (no FK —
  mirrors `queue.body_ref`). The schema-content-hash marker (ADR 0064) picks up the new DDL automatically
  (`test_store_schema_hash.py` is content-derived, not a pinned constant), forcing one full DDL run on the
  next open.
- **Methods.** `put_attachment` (content-addressed sha256 of the verbatim concatenated plaintext, per-chunk
  `mfenc` seal via the store cipher, **dedup** — a re-put of existing content returns the ref and writes
  nothing), `read_attachment` (async chunk iterator, decrypt in `seq` order, `KeyError` on a missing/GC'd
  ref — the connection is released **before** yielding, so partial consumption never pins it),
  `attachment_incref` (`KeyError` on a missing ref), `attachment_decref` + the transaction-participant
  `_decref_attachment` (GC header+chunks at 0 — SQL Server has no scalar `MAX(a,b)`, so a `CASE` clamps to
  0; Postgres uses `GREATEST(0, …)`), `_release_message_attachments` (tally-by-linkage → decref-by-count →
  DELETE join rows, in the caller's transaction), `_attachment_still_referenced_sql` (the dead-row
  live-holder predicate — SQL Server keeps SQLite's `?`/`IN (?, ?)` form, Postgres uses
  `= ANY($n::text[])` numbered placeholders), `release_message_attachments`, and `sweep_orphan_attachments`
  (refcount-0 headers + header-less incomplete-write chunk groups).
- **Ingress two-object commit.** Each backend's existing `enqueue_ingress` now increfs each **distinct**
  ref AND inserts its `message_attachment` join row **in the same transaction** as the skeleton message +
  ingress queue row (SQL Server's `_acquire`/`_cursor`/`_commit`; Postgres's `conn.transaction()`). A
  missing ref fails loud → the whole ingress rolls back → **no ACK** for a body we couldn't reference. The
  earlier "reject any non-empty `attachment_refs`" stub is removed; empty/None is byte-identical to today.
- **Retention decref + the DEAD/replay split.** The linkage release is wired into **both**
  `purge_message_bodies` (all-`done`/`cancelled` case) and `purge_dead_letters` (releases when a message's
  **last replayable `dead` row** is blanked), gated on the negated live-holder predicate — identical to
  SQLite and **correct under either purge order**. On Postgres `purge_dead_letters` was promoted from a bare
  pooled `execute` to a `conn.transaction()` so the payload blank + decref + join-DELETE commit atomically.
  The decref + join-row DELETE are **one transaction, re-run-idempotent** (a re-run finds the join rows gone
  and decrefs nothing) — no double-decref, no refcount underflow, no premature GC of a **shared** attachment
  a sibling message still references (the killer invariant).
- **Key rotation.** Each backend's `reencrypt_to_active` sweep is extended to re-seal `attachment_chunk`
  ciphertext under the active key (SQL Server: a dedicated composite-PK pass mirroring its `state` pass;
  Postgres: the existing `_reencrypt_composite` helper with `value_col="ciphertext"`), one chunk at a time —
  the content-address id is over plaintext, so a re-seal is rotation-stable.
- **Tests.** SS + PG parity suites (`tests/test_sqlserver_store.py`, `tests/test_postgres_store.py`) mirror
  every SQLite attachment/retention/dead-row assertion (round-trip verbatim, dedup, incref/decref/GC,
  ingress two-object commit + rollback on a missing ref, purge decref + join-DELETE, double-purge
  idempotence on a shared attachment, the dead-row keeps/releases split in both purge orders, fan-out single
  decref, below-threshold byte-identical, per-chunk seal at rest + key-rotation re-seal). They follow the
  existing real-backend fixture/skip gate, so they run on the SS/PG CI legs and skip locally without a live
  backend. `test_messagestore_satisfies_store_protocol` and the schema-hash tests stay green; the SQLite
  suites are unchanged (the SQLite implementation was only mirrored, never edited).
- **Scope:** substrate + retention + parity tests. **Not** Phase 3b (operator read/download surfaces —
  backend-agnostic, the only remainder). The SQLite implementation is untouched.

### Phase 3b — operator read/download surface (built 2026-07-13, BACKLOG #149) — **#149 COMPLETE**

The last phase: an operator can now **see that a message carries a detached document and pull the real
bytes**, where before the raw view showed only the opaque `mfdoc:v1:ref:<sha256>:<content-type>` handle
in OBX-5.5. Backend-agnostic, PHI-gated, audited. Owner rulings (2026-07-13): **reuse
`Permission.MESSAGES_VIEW_RAW`** (a detached document is the same PHI as the raw body — no new
permission), and **API + web console only** (the PySide6 desktop console is deprecated — no new surface).

- **Store read method.** `attachments_for(message_id) -> [{attachment_id, content_type, total_bytes}]`
  on the `Store` protocol + all three backends (SQLite/SS/PG) — a `message_attachment` JOIN `attachment`
  read, **metadata only** (never a chunk-ciphertext read/decrypt), so it stays cheap on the message-detail
  path. Returns `[]` for a message with no detached document. SS/PG parity tests on the CI legs.
- **`MessageDetail.attachments`.** An additive `list[AttachmentInfo]` (`id`/`content_type`/`total_bytes`),
  populated by `get_message` via `attachments_for`. Metadata only — it stays on the existing `view_raw`
  gate (no extra PHI exposure), and defaults to `[]` so an older client / a normal message is unchanged.
- **Download endpoint** `GET /messages/{message_id}/attachments/{attachment_id}`
  (`require_phi_read(MESSAGES_VIEW_RAW)`, no step-up — matches the raw view, not the content-search
  step-up). **Security crux — three gates:** the same channel-scope **404-not-403** guard as `get_message`
  (don't reveal a message in another tenant's channel), **plus** a `(message_id, attachment_id)` **linkage
  existence** check (content-addressing shares one physical blob across messages/tenants, so the linkage is
  what scopes access — a guessed content address unlinked to an in-scope message is a 404). Then
  `read_attachment` reconstructs the **verbatim base64** (Approach B — buffer-once, mirroring the delivery
  buffer-once posture) and **base64-decodes once** to the original document bytes (round-trips byte-for-byte
  to what the sender sent; *amended 2026-09-28: an SVG is served as a sanitized copy, see the
  amendment at the end*). Returns a `Response` with a **validated** `Content-Type` (the stored
  `content_type` only when it is a clean `type/subtype` MIME, else `application/octet-stream` — an
  attacker-influenced OBX-5.2 label can never inject/split the header; *amended 2026-09-28: the type
  now comes from the inert-type allow-list, see the amendment at the end*) + a header-safe
  `Content-Disposition: attachment; filename="attachment-<sha16><ext>"`. Every download is **audited before
  the bytes leave**: `record_view` (the per-message PHI timeline) + a tamper-evident `attachment_download`
  audit row (actor + the id pair, docs/PHI.md §6). **The bytes/base64 are never logged at any level.**
- **Web console.** The message-detail view renders an **Attachments panel** (content type + human size +
  a Download link) only when `MessageDetail.attachments` is non-empty. The link targets a
  `/ui/messages/{id}/attachments/{attachment_id}` route that reuses the engine's audited download handler
  **in-process** (a top-level browser GET carries the session cookie, not the bearer, so the JSON API route
  isn't directly reachable — the `/ui` gate re-asserts `view_raw`, and the engine handler does the same PHI
  audit). No PySide6 surface (deprecated). The seam handshake bumps to **v4** (the additive
  `MessageDetail.attachments` + a `download_attachment` `CoreHandlers` field); `SUPPORTED_ENGINE_SEAMS`
  gains `4` and the seam snapshot + `/ui` route-table goldens are refreshed.
- **Scope:** store read method + API endpoint + web console panel. **No** change to the
  ingest/deliver/retention machinery (Phases 0/1a/1b/3a/4). This closes #149.

## To resolve on acceptance

- [x] Delivery transport for the large frame — **inline MLLP MDM** (owner ruling 1).
- [x] Whether transforms may mutate the detached document — **no, non-goal** (owner ruling 2).
- [x] Store the value verbatim vs decode/re-encode — **verbatim, Approach B** (owner ruling 3).
- [x] Backend parity gate — **SQLite Phase 0; SS+PG Phase 4** (owner ruling 4).
- [x] Phase-1a: `stream_threshold_bytes` / `max_message_bytes` are **per-inbound opt-in** (no built-in
      default — `None` = OFF/inherit), plus the aggregate `[inbound].stream_inflight_budget_bytes` DoS
      guard; the OOM guard is now the per-connection `max_message_bytes` + the budget, not the frame cap.
- [x] Phase-1a: deferred-ACK receive-timeout — the detach+seal runs outside the MLLP idle-timeout window;
      a streaming inbound raises its `Mllp()` `receive_timeout` + `max_frame_bytes` (both existing
      per-source knobs), so no global default change is needed.
- [x] Phase-1b: re-attach is a **pure splice-back** (`reattach_documents_in_hl7`, injected async reader,
      VERBATIM) hydrated at the terminal egress on both the single-item and batch delivery paths; a missing
      attachment / handle is **fail-loud** (never a handle on the wire: a retryable `DeliveryError` for
      an attachment the message holds, a permanent refusal for any other handle, BACKLOG #5099).
- [x] Phase-1b: the outbound MLLP **send is uncapped** (the large hydrated / Handler-built MDM streams
      inline); `max_frame_bytes` bounds only the ACK read — no new knob.
- [x] Phase-3a (built 2026-07-13): retention/purge now **decrefs** a purged message's attachment refs — a
      `message_attachment` join table persists the linkage (populated atomically with the ingress incref) and
      `purge_message_bodies` decrefs + deletes those rows in the body-purge transaction, ordered so a
      crash-re-run is a no-op (no double-decref / underflow / premature GC of a shared attachment). Closes the
      Phase-1b "Known gap" above. **SQLite only** (SS/PG parity is Phase 4; read surfaces are Phase 3b).
- [x] Phase-3a correction (2026-07-13): the attachment release is gated on **no remaining replayable row**
      (the live-holder predicate), not merely on body-eligibility — a message held only by `dead` rows keeps
      its attachment until `purge_dead_letters` blanks its last replayable `dead` row. Fixes a premature GC
      that would have lost a dead-lettered message's document on replay (fail-loud `DeliveryError`); correct
      under either purge order and store-once `dead` rows.
- [x] Phase-4 (built 2026-07-13): **SQL Server + Postgres substrate parity** — the whole substrate
      (schema, `put`/`read`/`incref`/`decref`/`sweep`, ingress two-object commit, retention decref + the
      dead-row split, key-rotation re-seal) is implemented on both server backends at byte-for-byte
      behavioral parity with the SQLite reference (dialect + txn-model adapted only), `supports_streaming_-
      attachments` flipped `True`, with SS/PG parity tests on the CI legs. **Go-live parity met** (the
      production store is SQL Server). Only Phase 3b (operator read/download surfaces) remains.
- [x] Phase-3b (built 2026-07-13): the **operator read/download surface** — `attachments_for` (all three
      backends), the additive `MessageDetail.attachments` metadata list, and the audited, `view_raw`-gated
      `GET /messages/{id}/attachments/{id}` download (channel-scope 404 + linkage check + base64 round-trip
      to the original bytes) + the web-console Attachments panel. Reuses `MESSAGES_VIEW_RAW` (no new
      permission); API + web console only (no PySide6). **This closes #149** (streaming very-large HL7
      attachments — all three backends + operator read surface).
- [ ] Forward-compat coupling (no action today): the `_attachment_still_referenced_sql` live-holder
      predicate's `body_ref IS NOT NULL` clause is **dead on SS/PG** because store-once (`queue.body_ref`)
      is schema-only there — `body_ref` is always `NULL`, so the predicate reduces to `payload <> ''`,
      matching SQLite behavior. **If store-once is later implemented on SS/PG**, `purge_dead_letters` must
      null `body_ref` (as SQLite's `_release_outbound_body_refs` does) **before** the attachment release,
      or a dead-row-only attachment would over-retain — keep this coupling with the dead-row split.
- [x] Security re-score (WP245, ASVS L3 **5.4.1 / 5.4.2**; 2026-07-17): the download endpoint's
      response-header controls are **EFFECTIVE independent of the streaming-detach threshold**. The
      server-derived `Content-Disposition: attachment; filename="attachment-<sha256[:16]><ext>"`
      (`_attachment_filename`, api/app.py:460-465 — no user/attacker text) and the `_SAFE_MIME_RE`
      allowlist that serves an attacker-influenced OBX-5.2 `content_type` as `application/octet-stream`
      (`_safe_attachment_content_type`, api/app.py:453-457) are a property of the download **response
      construction**, evaluated per-download over the stored content-address + `content_type` — **not**
      gated on the ingress `stream_threshold_bytes`. The 2026-07-16 assessment scored these Partial as
      "built-but-dormant" (streaming detach is OFF by default, so no attachment exists to serve in the
      assessed posture); the re-score records them **effective** on the evidence that
      `tests/test_attachment_download_api.py` seeds an attachment **straight through the store**
      (`put_attachment` + `enqueue_ingress(attachment_refs=…)`, no inbound `stream_threshold_bytes`) and
      pins the **full** served `Content-Disposition` (`test_download_round_trips_to_original_bytes`) plus
      the `application/octet-stream` default **and its octet extension** on a CRLF-injection `content_type`
      (`test_download_content_type_defaults_when_not_clean_mime`). **DOC/test re-score only — no
      product-code change, and streaming detach is NOT enabled: `stream_threshold_bytes` stays `None` =
      OFF by default** (flipping it on merely to "produce a filename" would change ingress and is out of
      scope).
- [x] Security re-score reconcile (ASVS L3 **5.4.1 / 5.4.2**; 2026-07-20): a second adversarial pass
      (`docs/security/ASVS-L3-ASSESSMENT-2026-07-20.md` §2.B) **refuted the 07-17 Pass-B** for both
      cells — not on the code (the served-filename / MIME controls are still safe-by-construction and
      threshold-independent) but on the *deployment*: because `stream_threshold_bytes` is `None` = OFF by
      default **and the off-loopback runbook did not instruct the detach path**, no attachment exists to
      serve in the documented posture, so both were held **Partial in both postures** (dormant +
      runbook-silent). **Disposition (unchanged in substance):** the `_attachment_filename` /
      `_safe_attachment_content_type` controls remain **EFFECTIVE independent of the detach threshold** —
      evaluated per-download over the stored content-address + `content_type`. The runbook gap is now
      closed: `OFF-LOOPBACK-DEPLOYMENT.md` §"Served-attachment
      filename + Content-Type safety on the streaming-detach path" instructs `stream_threshold_bytes` on
      the HL7 inbound, so a Posture-B operator who streams very-large documents exercises the download
      surface → **5.4.1 / 5.4.2 Pass-B**. **Posture A stays Partial (dormant)**: the threshold is **not**
      flipped on by default (byte-identical ingress). DOC + runbook reconcile only — **no product-code
      change**.

## Amendment 2026-09-28: the download serves a sanitized copy of an SVG (ASVS 1.3.4, BACKLOG #2299)

**The download route may now serve a changed copy of one kind of document: an SVG.** The stored bytes
do not change. Owner ruling 3 (Approach B) still keeps the stored `OBX-5.5` value verbatim, byte for
byte, and delivery still splices that verbatim value back into the outbound frame. This amendment
changes only what `download_attachment` hands to a browser.

**Why.** ASVS 1.3.4 asks that user-supplied SVG be validated or sanitized to safe tags and attributes,
with no scripts and no `foreignObject`. An HL7 sender can label an `OBX-5` attachment
`image/svg+xml`, so the requirement applies. The serve-time controls already stop an SVG from running
in the application origin. They do not perform the tag and attribute check the requirement names, and
the Phase 3b spec above forbade a changed served copy, so there was no place to put one. Owner ruling
R10 of 2026-09-23 graded the cell `partial` on exactly that gap.

**What the Phase 3b download spec says now.** Two clauses of the Phase 3b bullet are replaced:

1. *"base64-decodes once to the original document bytes (round-trips byte-for-byte to what the sender
   sent)"* now reads: base64-decodes once to the original document bytes. Every document except an
   SVG is served as those bytes. An SVG is served as its allow-listed copy, and one the parser cannot
   vet is refused with HTTP 422 and served in no form.
2. *"a validated `Content-Type` (the stored `content_type` only when it is a clean `type/subtype`
   MIME, else `application/octet-stream`)"* now reads: a `Content-Type` taken from the inert-type
   allow-list `_INERT_ATTACHMENT_TYPES`, else `application/octet-stream`. Engine PR 948 made that change
   in code without amending this ADR; this sentence records it. An SVG label is not on the list, so a
   sanitized SVG is still declared `application/octet-stream` with a `.bin` download name.
   *Added 2026-10-12 (vault BACKLOG #2802):* one label is declared as a type it does not name. A `text/csv`
   label is declared `text/plain` with a `.txt` download name, through `_ATTACHMENT_SERVED_AS`. The
   decision and its limits are recorded beside the table in `api/app.py`.

**How an SVG is recognised.** Only markup can be an SVG. Markup here means bytes whose first byte,
after any whitespace, NUL or byte-order mark, is `<`. Bytes that are not markup, under a label a
browser renders as SVG or HTML, are refused when the first 64 KiB past that noise hold an `svg`
start tag, under any prefix and in any case. Otherwise they are served as before, so a PDF or an
image under an SVG label, or any body under a data label, is unchanged. That covers SVGZ
too: ingress already relabels gzip bytes under a `+xml` label as `application/octet-stream`.
*Corrected 2026-10-07 (BACKLOG #2391):* the relabel changes only the label, so that sentence was
wrong. See the correction below.

*Amended 2026-10-16 (BACKLOG #3257):* the first rule read *"No SVG reader renders anything else"*,
and bytes that were not markup were served with no scan at all. So leading text before
`<svg onload=...>` passed, under an SVG label too, and a browser reading such a body as HTML would
run it. The refusal applies only under a stored label a browser renders as SVG or HTML: a media
type that names `svg` in any case, and at least `text/html`, `application/xhtml+xml`,
`text/x-html` and `application/hta`. Under any other label, such as `text/plain`,
`application/json`, an HL7 type, a PDF, an image, DICOM or `application/octet-stream`, a quoted
`<svg>` is data, and the body is served as stored (the Lander's send-back of PR 2346, as the
batch Manager dispatched it). Refusing it under every label would have refused valid traffic. The
scan reads only that 64 KiB head, the same span a gzip body's scan reads (step 3 of the correction
below), so a large body is never copied whole. The download's pre-check has no label, so it reads
the same head and sends a body with a tag there to the sanitizer, which decides by label; a body
with no tag there stays off the thread pool unless its leading noise runs past a head. The scan
looks for the tag only, never the SVG namespace name. It also reads the tag spelled through an
ISO-2022-JP escape sequence, which decodes to
nothing; unlike markup, such a body is not refused for the escape byte alone, since most binaries
hold it. What the scan does not reach, past the head included, rests on the inert-type allow-list:
every type it declares is served as an attachment with `nosniff`, and none is SVG or HTML.

Markup is an SVG when either of two things holds:

1. Its stored label contains `svg`, in any case.
2. Its root element is `svg`.

The label is sender-influenced, so the root check is what stops an SVG labelled `text/xml` from
passing untouched. The parser reads only as far as the root's start tag. Sometimes it cannot get
there: an unsupported or false encoding declaration, an entity in the prolog, or a syntax error.
Then a byte scan finds the root instead. The scan skips comments, processing instructions and
declarations, and compares the name without regard to case or prefix. A browser may still read such
a document as SVG, which is why the scan exists. An HTML page that only embeds an `<svg>` has an
`html` root, so it is served as before. *Amended 2026-10-07 (BACKLOG #2391):* it is now refused;
see the correction below.

**What the sanitizer keeps.** `messagefoundry/api/svg_sanitize.py` parses through `defusedxml` and
rebuilds the document from an allow-list:

- Drawing, text, gradient, pattern, clip, mask, marker and filter-primitive elements in the SVG
  namespace. Any other element is dropped with its whole subtree, including at least `script`,
  `foreignObject`, `style`, `a`, `image`, `feImage`, the animation elements and every foreign
  namespace.
- Geometry and presentation attributes. No `on*` attribute is on the list. `href` and `xlink:href`
  survive only on the elements that point at another part of the drawing, and only as a `#fragment`.
- A value may call only colour, transform and `calc` functions, and `url()` only with a `#fragment`.
  So `image-set()`, `src()` and any later CSS function are dropped by default. A value holding a
  backslash, `javascript:`, `vbscript:`, `data:` or `@import` is dropped too.
- A `style` attribute is never copied. Each declaration whose property is an allow-listed
  presentation attribute, and whose value passes the check above, is written out as that attribute.
  `transform` and `transform-origin` are left out, because their CSS grammar is not the attribute's.
  Copying CSS through would need a CSS parser to vet it, and dropping it whole would lose the colours
  most editors store there.

Comments, processing instructions and any `<!DOCTYPE>` do not reach the output.

**Fail closed, by refusal.** The route refuses an SVG with HTTP 422 when any of these holds:

- it is not well-formed XML;
- it declares an entity, or references an external one;
- it has no `svg` root in the SVG namespace or in none;
- it nests more than 256 elements deep;
- it is larger than 32 MiB.

The refusal writes no `attachment_download` row, because no byte leaves. *Amended 2026-10-07
(BACKLOG #2387):* it writes an `attachment_download_refused` row instead, described under
"What this leaves open" below. Serving the original bytes
instead would hand an unvetted SVG to exactly the case the parser could not check. A browser honours
an internal DTD that `defusedxml` refuses. A `<!DOCTYPE>` with no entity declaration is accepted,
since common editors still write the SVG 1.1 one. Illustrator files that declare entities are
refused. The size bound caps the memory one download can take, and at most two downloads sanitize at
once, because the work runs on the thread pool the pipeline's workers share. These are the only
cases where the route refuses a linked attachment it can decode. *Amended 2026-10-16 (BACKLOG
#3257):* that sentence no longer holds. The 2026-10-07 correction below added refusals, and a body
that is not markup, under an SVG or HTML label, is now refused when the head past its leading
noise holds an `svg` start tag; "What this leaves open" under that correction lists at least the
documents with no SVG in them that these refuse.
`_safe_attachment_content_type` still decides only the declared type.

**Audited.** When the served bytes are a sanitized copy, the `attachment_download` audit row carries
`"served": "sanitized-svg"`, so the row is never read as a download of the stored document's bytes.

**Unchanged.** The stored value, delivery, the inert-type allow-list, `Content-Disposition:
attachment`, `nosniff` and the sandbox CSP. The sanitizer sits beside those controls, not in place of
them.

**What this leaves open.**

- The declared type stays `application/octet-stream`, so a browser still downloads rather than
  previews an SVG. Whether a sanitized SVG may be declared `image/svg+xml` is a separate decision, and
  nothing here makes it.
- SVG content inside a document whose root is not `svg`, such as XHTML or another XML document that
  embeds an `<svg>` element, is not sanitized. It is served as before, under the inert-type downgrade
  and the sandbox CSP. That is the same exposure any other active XML or HTML attachment has, and it
  sits outside 1.3.4's SVG scope. *Closed 2026-10-07 (BACKLOG #2391):* such a document is refused.
- *Closed 2026-10-07 (BACKLOG #2387).* This bullet read: a refused download writes a WARNING log
  line and no audit row, as the route's other 422 does for an undecodable stored value, and whether
  a refusal belongs in the tamper-evident chain is open. That bullet was wrong in one respect: the
  undecodable 422 wrote no log line either. Both 422s now log a content-free WARNING and write one
  `attachment_download_refused` row. It names the acting user, the channel, the id pair and a
  `reason` of `svg_unsanitizable` or `undecodable`, and never a byte of the document.
  *Amended 2026-11-29 (BACKLOG #5728):* stored chunks that decrypt but do not make up the
  document, a missing chunk or a length or content hash that does not match
  (`AttachmentIntegrityError`), are refused the same way, with a `reason` of `damaged`, and the
  answer names the remedy: restore the store from a backup taken before the damage. A resend of
  the same document does not repair it, since a put of content already stored keeps the stored
  chunks. A chunk that does not decrypt, at least one altered on a store with an encryption key, or one moved under the default
  cell-bound encryption (`[store].aad_bind`), is not this refusal: the route answers 500, logs an
  ERROR and writes no audit row. An attachment gone since the linkage read is still a 404 and
  writes neither. A refusal is its own
  action, so a reader filtering on `attachment_download` never counts a refusal as a document that
  left. A refusal writes no `record_view`, since nothing was viewed.
- No real browser has been run against the download.

### Correction 2026-10-07: SVGZ, and SVG below another root (BACKLOG #2391)

**The SVGZ sentence above was wrong.** Ingress does relabel gzip bytes under a `+xml` label: the
detach in `pipeline/wiring_runner.py` stores `application/octet-stream` when
`attachment_mime_agrees` finds no leading `<`. But the stored bytes are still gzip. The download's
pre-check looked only for `<`, so it never called the sanitizer, and it served the gzip bytes as
stored. They went out unsanitized, under `application/octet-stream`, a `.bin` name and the sandbox
CSP. A label such as `image/svg+xml-compressed` or `application/gzip` is not relabelled at all.
`test_svgz_through_ingress_is_served_sanitized_and_gzipped` drives all three labels through the
real detach and the download, and fails against the sanitizer this correction replaces.

**What the download does now.**

1. A body that starts with the gzip magic is inflated, under the same 32 MiB bound. The bound is
   applied while inflating, so a small bomb costs no more than the bound. A body may hold at most
   16 gzip members.
2. Where the inflate reaches damage, the body is refused, whatever it holds. Step 3 says when it
   stops early. Damage covers at least a corrupt header or
   block, a failed CRC or length check, a member cut short, more than 16 members, and any bytes
   after the last member other than NUL padding, which includes NUL bytes between two members.
   zlib keeps none of a call's output when the call raises, so there is nothing to judge, and a
   reader that skips the trailer check may still show the document. *Corrected later on
   2026-10-07:* the first version of this correction served such a body as stored, unsanitized.
   The Lander found it on PR 2158.
3. The first 64 KiB is inflated first. If its first byte past leading whitespace, NUL and
   byte-order-mark bytes is not `<`, the body is not markup. Under any label but an SVG or HTML one
   it is served as stored without reading the rest. Under an SVG or HTML label it is refused when
   the 64 KiB from that byte on hold an `svg` start tag, and otherwise served as stored. Under such
   a label, where the leading noise took part of the first 64 KiB, the head is read on to exactly
   64 KiB past the noise, so a full 64 KiB past it is scanned, and damage that read reaches is
   refused as in step 2. The scan also reads the tag spelled through an ISO-2022-JP escape sequence.
   Damage past the bytes read is not seen, and nor is a tag past the head. That rests on the
   inert-type allow-list, as it does for
   plain bytes, whose scan reads the same 64 KiB past the noise and needs no second read, since all
   their bytes are at hand. It does not rest on how a browser reads the document. *Amended
   2026-10-16 (BACKLOG #3257):* this step read that the trade could not hide an SVG, *"since no
   browser renders a document as SVG when its first byte past that noise is not `<`"*, and a head
   that was not markup was served with no scan. Inflating the rest of every large
   PDF or image would undo BACKLOG #1129, so the scan stops at the head. A reader that autodetects
   EBCDIC could still find an SVG; plain bytes rest on the same assumption. Bytes that are only that
   noise for the whole head do not clear the body: it is inflated up to the bound, and the same rule
   then applies from the first byte past the noise. If that byte lies so near the bound that no
   full 64 KiB fits past it, a body under an SVG or HTML label is refused.
4. Markup that passes the bound is refused, since it cannot be vetted.
5. Otherwise the inflated document is judged like plain bytes. A sanitized SVG is gzipped again, so
   the served copy keeps the stored representation. The audit row says `sanitized-svg`.

**Markup whose root is not `svg` but which carries an SVG element is refused.** This covers XHTML,
an XML document such as a CDA, and an HTML page with an inline `<svg>`. An SVG element means one in
the SVG namespace, or one named `svg` in any namespace or none. Rewriting such a document would
change the parts that are not SVG, which are verbatim clinical content, so it is refused instead.
The refusing parser reads the whole document where it can. Where it stops, on an entity declaration,
an encoding it does not support or a syntax error, a byte scan decides. The scan looks for an `svg`
start tag under any prefix and in any case, for the SVG namespace name, and for a namespace name
spelled with a reference. Where the parse stops, the document is also refused when any of these
holds:

- It holds the ISO-2022-JP escape byte. `ESC ( B` decodes to nothing, so `<s ESC ( B vg` reads as
  `<svg` to a browser while no byte scan sees it. It is the one stateful encoding a browser decodes.
  Every other one keeps ASCII as ASCII, or is UTF-16 or UTF-32, which the scans read after removing
  NUL bytes. The root scan treats such a document as SVG, so an SVG root hidden this way is refused
  too.
- It has an attribute-list declaration. Its defaults can put an element in the SVG namespace with no
  `xmlns=` on the element, and with the namespace spelled through references.
- It declares an entity that could expand to markup: a value holding `<`, a reference that yields
  `<` or `&`, or a parameter entity. Any byte of a name can be a reference, so no scan of spellings
  can rule such an entity out. A text-only entity such as `&#160;` is accepted.

No entity is expanded. The scan errs toward refusal, so a document it cannot parse that mentions the
SVG namespace name in text, or holds `<svg` in a comment, is refused too. The root scan skips a
declaration with the regex engine between its quotes, brackets and comments. It stops after 100,000
of those steps and then treats the document as SVG, so it is refused rather than served unread.

The trace scan also runs on a document the parser read cleanly. An HTML parser takes `<!-->` as an
empty comment and reads no CDATA section or processing instruction, so an `<svg` that XML holds as
text in one of those is a live element to it. So a well-formed document that writes `<svg` anywhere,
even in a comment, is refused too. Only that tag counts on this path: a well-formed document that
declares or names the SVG namespace without using it is served.

**What this leaves open.**

- A gzip inside a gzip is served as stored, since no SVG reader inflates twice.
- A gzip body whose markup inflates past 32 MiB is refused even when it holds no SVG. So is one that
  inflates to only NUL or byte-order-mark bytes up to the bound, since those count as leading noise.
- Every download of markup now reads the whole document rather than stopping at its root.
- The byte scan reads ASCII-compatible encodings, and UTF-16 and UTF-32 after removing NUL bytes.
- These refusals catch documents with no SVG in them, by design:
  - every ISO-2022-JP document, since pyexpat cannot read it and its Japanese text always holds the
    escape byte;
  - any document the parser cannot read that has an attribute-list declaration, even one that sets
    no `xmlns`;
  - any document whose root scan runs out of steps;
  - any gzip whose damage the inflate reaches before its head clears it, such as a small damaged
    PDF, whatever it holds;
  - *added 2026-10-16, narrowed 2026-10-17 (BACKLOG #3257):* a body under an SVG or HTML label
    that is not markup and whose head quotes an `svg` start tag as text, or whose head ends on
    `<svg`, which is refused as if the tag went on, or whose head spells an `svg` start tag by
    chance, such as a compressed PDF stream under such a label. Under any other label such a body
    is served.
- *Added 2026-10-17 (BACKLOG #3257):* the label is the stored one, and at least two paths keep the
  refusal from reaching an HTML or SVG body. Detach, the only writer of attachments, stores a body
  under a `+xml` label, such as `image/svg+xml` or `application/xhtml+xml`, as
  `application/octet-stream` when its first byte is not `<`, gzip included
  (`attachment_mime_agrees`). So under those labels the refusal never fires for a stored body; it
  fires under `text/html`, the other HTML types and SVG labels without `+xml`, such as
  `image/svg`. And an HL7 ED value stores only OBX-5.2, so an HTML document sent as type `TEXT`
  with subtype `HTML` is stored as `TEXT` and treated as data. The label is the sender's, so a
  sender can choose a data label to opt out, and the first writer's label governs every later
  linkage of the same content-addressed bytes. All of these rest on the inert-type allow-list,
  like every body the scan does not refuse.
- *Added 2026-10-16 (BACKLOG #3257):* the download's pre-check, which runs on the event loop, now
  reads the first 64 KiB past leading noise of every plain body that is not markup, a copy of at
  most 64 KiB, scanned only when it holds a `<`. A body whose head holds an `svg` start tag, or
  whose leading noise runs past 64 KiB, goes to the thread pool besides markup and gzip, whatever
  its label, since the pre-check has none; the sanitizer then serves it under a data label.
