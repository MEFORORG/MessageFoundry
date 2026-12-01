# Input surfaces: what each one expects

**This page maps the product's input surfaces to the rules that say what each input must look
like.** It covers surfaces outside the operator API. The operator API has its own page,
[API-INPUT-VALIDATION.md](API-INPUT-VALIDATION.md).

For each surface the page says four things:

1. what structure the engine expects;
2. where the rule lives in code, by module and symbol;
3. what happens to input that breaks the rule;
4. which document owns the detail.

**This page is a map, not a second copy of the rules.** Where another document already defines a
structure, this page names it and links to it. Follow the link for settings, defaults and numbers.
Where no structure is defined anywhere, this page says so.

Every list here is "at least", and so is the page. A new connector or command can add a surface
before this page is edited. The code named in each section is the source of record. Where this page
and the code disagree, the code is right.

| Surface | Where its structure is defined |
|---|---|
| [Inbound listeners and sources](#most-inbound-bodies-pass-the-same-ingress-checks) | This page for the shared checks; [CONNECTIONS.md](CONNECTIONS.md) for each connector |
| [HL7 v2 messages and field content](#hl7-v2) | [HL7-VALIDATION.md](HL7-VALIDATION.md), and this page for a field's own structure |
| [Non-HL7 payloads](#non-hl7-payloads-are-checked-for-type-then-parsed-on-demand) | This page, with one owner document per type |
| [Rules over two or more items in a payload](#rules-over-two-or-more-items-in-a-payload) | This page |
| [`connections.toml`](#connectionstoml-is-held-to-the-connector-factories) | [CONNECTIONS.md](CONNECTIONS.md) |
| [Configuration-directory modules](#configuration-directory-modules-are-held-to-the-loader) | This page; [CONNECTIONS.md](CONNECTIONS.md) for authoring |
| [Results of Handler lookups](#a-handler-lookup-result-has-a-fixed-shape) | This page; [ADR 0010](adr/0010-handler-callable-db-lookup.md), [ADR 0043](adr/0043-fhir-read-lookup.md) |
| [Service settings](#service-settings-are-defined-in-configurationmd) | [CONFIGURATION.md](CONFIGURATION.md) |
| [The command line](#the-command-line-is-defined-by-its-parser-and-its-help) | The parser and its `--help`; this page names the options whose help does not state a form |
| [The toolkit, harness, tray, tee relay and network helper](#the-toolkit-harness-tray-tee-relay-and-network-helper-take-input-of-their-own) | Their parsers and help; [TRAY.md](TRAY.md); [`harness/README.md`](../harness/README.md); [TEE-RELAY.md](TEE-RELAY.md); [`net-helper/README.md`](../net-helper/README.md) |
| [Operator scripts](#the-operator-scripts-check-their-parameters-in-powershell) | This page |
| [The VS Code extension](#the-vs-code-extension-is-a-client-and-the-engine-rule-is-the-control) | The engine rules it calls into |
| [Web console rows marked `-`](#some-web-console-parameters-carry-no-named-rule) | A generated table; no document defines a structure for each |

---

## Most inbound bodies pass the same ingress checks

Most inbound connections receive a body in one of two ways. A listener takes it from a socket. A
polling source reads it from a directory, a remote directory or a database table. Either way, the
connector hands the raw bytes to one of two shared handlers in
[`pipeline/wiring_runner.py`](../messagefoundry/pipeline/wiring_runner.py):

- `RegistryRunner._handle_inbound` serves most connectors. Its return value is the reply to send.
- `RegistryRunner._handle_inbound_http` serves every connector that declares `wants_receipt`. Today
  that is at least the HTTP listener and the DICOM C-STORE receiver. It returns an `IngressReceipt`:
  the engine `message_id`, or, when the body was refused, the refusal's kind and the `ERROR` row's id.

Both handlers run the same checks, in the same order. The checks themselves live in
[`pipeline/ingress_guards.py`](../messagefoundry/pipeline/ingress_guards.py). The inbound's
`content_type` picks the path. The values are the members of `ContentType` in
[`content_type.py`](../messagefoundry/content_type.py), and the default is `hl7v2`.

### What a text body must pass

A text body is any `content_type` that is not binary. Today the binary types are `binary` and
`dicom`.

| Order | Check | Symbol | Applies to |
|---|---|---|---|
| 1 | The bytes decode in the connection's declared `encoding`, with no replacement characters | `decode_body` | every text type |
| 2 | The decoded text holds no NUL character | `check_decoded`, `IngressNulRejected` | every text type |
| 3 | The body holds no MLLP frame byte (`0x0B` or `0x1C`) inside the message | `check_decoded`, `IngressFrameByteRejected` | `hl7v2` only |
| 4 | The body holds one `MSH` segment, not two or more | `check_decoded`, `IngressMultipleMessagesRejected` | `hl7v2` only |
| 5 | The decoded text is no longer than `INGRESS_MAX_BYTES` | `check_decoded` | every text type except `hl7v2` |
| 6 | The first bytes match the declared type | `check_declared_type` | every text type except `hl7v2`. It sniffs `json`, `fhir`, `xml` and `x12`; a `text` body passes it unchecked |
| 7 | The body parses as an HL7 v2 message, inside its size limits | `Peek.parse` | `hl7v2` only |
| 8 | The message passes strict structural validation | `validate` in `parsing/validate.py` | `hl7v2`, and only when the inbound turns it on |

A body that passes is committed to the ingress stage. Only then does the sender get a positive
answer.

**A streaming inbound differs in at least three ways.** First, an inbound that sets its own
`max_message_bytes` uses that number as the size ceiling in check 7, in place of the engine default
(`peek_max_bytes`). Second, when a body is at or over the inbound's streaming threshold, check 8
does not run, even if the inbound turns strict validation on. Only check 7 reads the header.
Third, the handler then detaches large embedded documents before the commit. That step can refuse
the body too, with an `ERROR` row and a negative answer.
[ADR 0105](adr/0105-streaming-very-large-hl7-attachments-detach-the-opaque-document-from-the-transformable-skeleton.md)
defines it.

The reasons for two of the checks are recorded. [ADR 0205](adr/0205-an-outbound-frame-holds-exactly-one-message.md) covers
check 3, and
[ADR 0206](adr/0206-an-hl7-write-or-re-encode-never-lets-data-become-structure.md) for check 4.

### What a binary body must pass

A binary body is never decoded as text. It must be no larger than `INGRESS_MAX_BYTES`
(`check_binary_size`), and `check_declared_type` holds its first bytes to the declared type. Of the
binary types it sniffs only `dicom`; a `binary` body passes it unchecked, because opaque bytes have
no reliable signature. It is then carried as base64 by `carry_binary_ingress`.
[ADR 0028](adr/0028-base64-binary-carriage-codec.md) defines that carriage form.

### What happens to a body that fails a check

**A body that a check refuses is recorded.** The handler writes a message row with status `ERROR`
and a reason. Nothing is accepted and then dropped.

**Do not treat a stored reason as free of message content.** Most reasons are fixed text that names
the check. The strict-validation reason is scrubbed, but a bare value from the message can survive
the scrub.

**One case can leave no message row.** If the handler itself faults, for example when the store
is down, no check refused the body. Usually no row is written. A fault after the commit leaves the
committed row, so check the message log before you resend by hand. On MLLP, a sender that
expects replies gets a negative acknowledgment, `MLLPSource._answer_handler_failure` records a
`handler_error` connection event, and the connection closes. A raw-TCP inbound that replies in
HL7 records `handler_error` and closes with no reply, so its sender resends. The HTTP listener
records `handler_error` and answers `503` or `500` by the exception's type, as
[CONNECTIONS.md Table B](CONNECTIONS.md#table-b--per-service-resource-strategy-asvs-1313) states
(BACKLOG #5680). For a sender that
waits for no reply, the MLLP, raw-TCP and X12 listeners hold the frame and retry the handler, and
record `handler_error` only once the fault outlasts several retries or a stop ends them, so a fault
after the commit can leave more than one committed row for the frame (BACKLOG #5022). A stop that
ends the hold without the frame records it as an `ERROR` row, its head only when it is larger
than `[inbound].refused_body_head_bytes`, unless that write fails too (BACKLOG #1619). The
`SourceConnector` docstring in [`transports/base.py`](../messagefoundry/transports/base.py) states
what each listener does with the frame, and names the MLLP case it does not retry, a refused sender.

What the sender is told depends on the connector and the content type:

| Sender path | Answer for a refused body |
|---|---|
| An `hl7v2` inbound with an acknowledgment mode other than `none`, on a connector that writes the handler's reply back. MLLP does, and so does raw TCP. | A negative HL7 acknowledgment. `_handle_inbound` picks the reject or the error code for each check. `build_ack` in [`mllpcodec.py`](../messagefoundry/mllpcodec.py) builds it, and the inbound's `AckMode` picks the code family. |
| A non-HL7 inbound on MLLP, raw TCP or X12 | No reply. These connectors send nothing for a non-HL7 body, accepted or refused. |
| The HTTP listener, for any content type | `503` with `Retry-After`, `503` with no `Retry-After`, `413` or `422` by the refusal's kind. The JSON body names that refusal's own `ERROR` row as `refused_message_id`, so it differs per refusal; only an accepted body's answer carries `message_id`. [CONNECTIONS.md](CONNECTIONS.md) says which refusal gets which code. It never sends an HL7 acknowledgment. |
| The DICOM C-STORE receiver | A DIMSE failure status. [DICOM.md](DICOM.md) section 3 states which status answers which refusal. |
| A polling source (file, remote file, database), for any content type | Nothing. There is no sender on the line. The `ERROR` row is the record. |

**A failure after the commit is not reported to the sender, with one exception.** Routing,
transform and delivery run after the positive answer. A failure there becomes the message's `ERROR`
or dead-letter disposition. [ADR 0001](adr/0001-staged-pipeline-architecture.md) explains why.

The exception is an HTTP inbound that sets `reply_from`. It holds the HTTP turn until the named
outbound's reply is captured, so the caller can see a delivery failure or a timeout. The HTTP
listener section of CONNECTIONS.md states each answer.

### Each connector adds its own rules in front of the shared checks

A connector frames the bytes, bounds them, and decides who may connect. Those rules run before the
shared handler sees a body. A body a connector refuses at this stage never became a received
message, so it has no message row. The connector logs it and, on most connectors, records a
connection event.

[CONNECTIONS.md](CONNECTIONS.md) owns every setting and default below. The source connectors
registered today are at least these. Read the `register_source(...)` calls in
[`messagefoundry/transports/`](../messagefoundry/transports/) for the current set.

| Connector | Expected framing | Rule lives in | Input that breaks the framing |
|---|---|---|---|
| MLLP | Each message in a block: `0x0B`, the message, `0x1C 0x0D` | `MLLPSource` in `transports/mllp.py`; `MLLPDecoder` in `mllpcodec.py`; `FrameDecoder` in `framing.py` | Bytes outside a block are discarded. A block over `max_frame_bytes` closes the connection with a `frame_oversize` event. |
| Raw TCP | A start byte and an end byte, from a preset or set explicitly | `TcpSource` and `_codec_from_settings` in `transports/tcp.py`; `FrameDecoder` | The same as MLLP. |
| X12 over TCP | One `ISA` to `IEA` interchange, with no transport delimiter | `X12Source` in `transports/x12.py`; `X12FrameReader` in `parsing/x12/interchange.py` | Bytes between a completed interchange and the next `ISA` are discarded, including the whitespace before a segment-start `ISA` that cuts off an interchange with no `IEA`. An `ISA` that fails the structural check is not discarded as noise: it is framed through its own `IEA` or up to the next `ISA` that passes, whichever comes first. Such a suspect may be held until that next `ISA` arrives, and one still held at the frame deadline or the end of the connection is dropped with no message row. A body segment, or binary data, that starts with a literal `ISA` that fails the check, such as `ISA~`, is data in the interchange and does not cut it, though from there the frame is bounded by the next `ISA` that passes, with the whitespace before that `ISA` kept in the frame. An `ISA` that passes can still cut a frame or end it early, at least at a segment start, anywhere after such a bound, or where binary data holds a whole interchange. While the bytes that decide a segment-start `ISA` are still arriving, or with no `ISA` that passes after a bound, the reader holds the open frame, and a connection that ends then drops it with no message row. How each case is framed is in the [ADR 0012 amendment of 2026-11-13](adr/0012-x12-edi-codec.md). The reader refuses no frame for its content; at least the shared ingress guards (the charset decode, the NUL check and the size bound) and a Router or Handler that peeks or parses it may refuse it later. An interchange over `max_interchange_bytes` closes the connection with a `frame_oversize` event. |
| HTTP listener | One HTTP/1.x request per connection, with a `Content-Length` body on `POST`, `PUT` or `PATCH` | `HttpSource` in `transports/http_listener.py` | A synchronous `4xx` or `503`, and the body never reaches the engine. The HTTP listener section of CONNECTIONS.md lists each status and its cause. |
| File | A file in the watched directory that matches `pattern`. An `hl7v2` file may hold several messages; `split_batch` in `parsing/split.py` splits it on `MSH`. | `FileSource` in `transports/file.py` | A file that is over `max_file_bytes`, fails to decompress, does not match its declared type, or is refused by the scan hook moves to the error directory. It gets no message row. |
| Remote file (SFTP, FTP, FTPS) | The same shape as File, on a remote directory | `RemoteFileSource` in `transports/remotefile.py` | At least a file over `max_file_bytes`, or one that does not match its declared type, moves to the remote error directory. It gets no message row. |
| Database poll | Rows returned by the operator's `poll_statement`. The body is one column's value when `body_column` is set, and otherwise the whole row as a JSON object. | `DatabaseSource` in `transports/database.py` | A poll error is logged and the poller keeps running. |
| DICOM C-STORE receiver | A DIMSE association, then one stored object per C-STORE | `DicomScpSource` in `transports/dicom.py` | A DIMSE failure status. See [DICOM.md](DICOM.md) section 3. |
| Timer | No external input. The body is the `body` setting the operator wrote. | `TimerSource` in `transports/timer.py` | A bad schedule or a missing `body` is refused when the connection is built. |
| Loopback | No socket and no poll. The body is a reply the engine captured from a downstream partner. | `LoopbackSource` in `transports/loopback.py`; `RegistryRunner._process_response_item` | See the note below the table. |
| Pass-through | No socket and no poll. The body is what a Handler sent to it. | `PassThroughSource` in `transports/passthrough.py` | Not applicable. |

**A Loopback body does not pass the shared handlers.** A captured reply comes from outside the
engine, so treat it as untrusted. `_process_response_item` holds it to the size ceiling
(`reingress_size_error`), then to at least checks 2 to 4 and 6 in the table above
(`reingress_body_error`, BACKLOG #5616): check 2 on any text type, checks 3 and 4 on `hl7v2`, and
check 6 on any type but `hl7v2`. Among the binary types check 6 sniffs at least `dicom`; a
`binary` or `text` reply passes it unchecked, because `_content_matches_declared` accepts both
without a signature. Check 6 skips a reply that is empty or all white
space. An `hl7v2` reply over the engine's default ceiling skips checks 2 to 4 and is left to check
7, `Peek.parse`, which refuses it. An `hl7v2` reply that passes those checks meets check 7. A
reply check 7 admits meets the document handle marker check the HL7 v2 row further down names only
when `_read_ingress_fields` then reads its fields; a fault there of a type `PEEK_READ_FAULTS` names
refuses the reply first, with `REINGRESS_PEEK_FAILED`. Check 1 does not run, because the reply is
already text, and check 8 does not run. A reply a check refuses is recorded with status `ERROR`,
with at least these exceptions. A reply whose read fails because a key service gave no verdict is
not dead-lettered: the token is re-pended with a backoff and holds its FIFO lane, and a pooled lane
under `infra_fault_policy = stop` can go `STOPPED` with the token left pending. A reply that fails
to decrypt for any other reason, or that holds a lone surrogate (`_unstorable_reply`), is
dead-lettered by `dead_letter_now` before the size ceiling, and no `ERROR` child is stored for it.
A CipherError on the step's read that is an engine fault, such as an AADComponentError, is
dead-lettered with its reference kept. Any other exception in the step re-pends and holds the lane.
The handoff's own decrypt failures dead-letter the token through
`_consume_dead`, except at least a key service with no verdict, which re-pends it the same way.
A refused reply on a token the handoff stores no child for, such as
a depth-capped token, gets no `ERROR` child either.
[ADR 0013](adr/0013-query-response-orchestration.md) describes the path.

The two file sources run the type check themselves, before the shared handler. They call the same
function the listeners use, `_content_matches_declared` in
[`parsing/sniff.py`](../messagefoundry/parsing/sniff.py). That is why a mismatched file goes to the
error directory, and a mismatched socket body gets an `ERROR` row.

The file handling and quarantine policy in CONNECTIONS.md covers the file sources in more depth. So
does its section on resource limits, for the connection and rate caps on every listener.

---

## HL7 v2

[HL7-VALIDATION.md](HL7-VALIDATION.md) owns this subject. It defines three tiers. The first two run
at ingress. The third runs in a Router or Handler. The HL7 conventions for engine code are in
[`messagefoundry/CLAUDE.md`](../messagefoundry/CLAUDE.md), and
[ADR 0054](adr/0054-low-allocation-builtins-hl7-parser.md) describes the parser.

**Tier 1 always runs.** `Peek.parse` in [`parsing/peek.py`](../messagefoundry/parsing/peek.py)
expects:

- a body that opens with an `MSH` segment, after any leading whitespace;
- a first line of at least 5 characters;
- a size and a segment count inside the caps `enforce_size_limits` applies;
- escape sequences that cannot expand past the budget `enforce_expansion_budget` applies.

A body that fails gets an `ERROR` row and, on a replying inbound, a negative acknowledgment.

**Tier 2 is opt-in per inbound.** It checks the message structure against the HL7 version.
HL7-VALIDATION.md lists what that covers.

Tools for checking a field's value in your Router or Handler:

- the consistency primitives in
  [`parsing/consistency.py`](../messagefoundry/parsing/consistency.py), described under Tier 3 in
  HL7-VALIDATION.md;
- code sets, described in [CODESETS.md](CODESETS.md).

A Handler that finds bad content chooses the outcome: it filters the message, or it raises and the
message takes the `ERROR` or dead-letter disposition.

One field-level grammar is defined: the path a Router or Handler uses to name a field, such as
`PID-3` or `PID-5.1`. `parse_path` in `parsing/peek.py` owns it.

---

## Non-HL7 payloads are checked for type, then parsed on demand

A non-HL7 body reaches your Router or Handler as a `RawMessage`
([`parsing/message.py`](../messagefoundry/parsing/message.py)).
[ADR 0004](adr/0004-payload-agnostic-ingress.md) defines that path.

**At ingress the engine checks the type, not the structure.** It applies the shared checks above.
The type check looks only at the first bytes of the body. Leading whitespace and a byte order mark
are skipped for the text types.

**The structure is checked when your code asks.** Each type has a codec. A Router or Handler calls
it against the `RawMessage`. If the codec refuses the body and your code lets the error raise, the
message takes the `ERROR` or dead-letter disposition. By then the sender has its receipt, except on
the `reply_from` path described above.

| `content_type` | First bytes the type check expects | Codec, called on demand | Owner document |
|---|---|---|---|
| `json` | `{` or `[` | `RawMessage.json()` | [ADR 0004](adr/0004-payload-agnostic-ingress.md). The engine defines no JSON schema. |
| `fhir` | `{` or `[` | `FhirPeek` and `FhirResource` in [`parsing/fhir/`](../messagefoundry/parsing/fhir/) | [ADR 0022](adr/0022-fhir-resource-codec-rest-client.md) |
| `xml` | `<` | `RawMessage.xml()`, and the hardened parser and opt-in schema validation in [`parsing/xml/`](../messagefoundry/parsing/xml/) | This page, below. No XML schema is defined unless you supply one. |
| `x12` | `ISA` | `X12Peek`, `X12Message` and the opt-in implementation-guide validation in [`parsing/x12/`](../messagefoundry/parsing/x12/) | [ADR 0012](adr/0012-x12-edi-codec.md) |
| `dicom` | A 128-byte preamble, then `DICM` | `DicomPeek` and `DicomDataset` in [`parsing/dicom/`](../messagefoundry/parsing/dicom/) | [DICOM.md](DICOM.md), [ADR 0025](adr/0025-dicom-codec-store-connectors.md) |
| `binary` | None. Opaque bytes have no reliable signature. | `RawMessage.raw_bytes` | [ADR 0028](adr/0028-base64-binary-carriage-codec.md) |
| `text` | None. Arbitrary text has no reliable signature. | None | No structure is defined. |

`_content_matches_declared` in [`parsing/sniff.py`](../messagefoundry/parsing/sniff.py) is the source
of record for the middle-left column.

**A FHIR body is held to the JSON type check and no more at ingress.** Whether it is a valid FHIR
resource is decided only when a Handler builds a `FhirResource`.

### What a codec holds a body to

These are the structures the engine itself applies when your code parses a body. A schema, guide or
model you supply adds its own.

| `content_type` | Structure | Symbol |
|---|---|---|
| `json` | Any JSON text Python's `json.loads` accepts. A repeated key is not refused: the last value wins. `NaN` and `Infinity` are accepted. No depth or size limit applies beyond the ingress size limit; a body nested too deeply raises a `JSONDecodeError`. | `RawMessage.json` in `parsing/message.py` |
| `fhir` | A JSON object, never a scalar or an array. `FhirPeek` refuses an XML body and a key repeated anywhere in the body. `FhirResource` needs a known `resourceType` and checks the resource against its model. | `FhirPeek.parse` and `FhirResource.parse` in `parsing/fhir/` |
| `xml` | Well-formed XML with no `DOCTYPE`. `RawMessage.xml()` also refuses entity declarations and external references. The hardened parser resolves no entity, loads no DTD and fetches nothing over the network. A schema you pass to `validate_against` as text opens no file of its own. One you pass as a path is read as named, and opens what it includes or imports only under its own directory, or under the `schema_root` directory you name. A relative path or `schema_root` resolves against the engine's working directory; on Windows a drive-relative one, such as `C:` or `C:foo`, is refused, since it resolves against that drive's own current directory. The file you name is refused if it declares a `DOCTYPE` or is not well-formed. What it includes or imports is refused in at least these cases: a file that declares a `DOCTYPE` or is not well-formed; one outside that directory, or reached through a link out of it, to a UNC or device path, or through more than 32 links; a location that cannot be read as a file, such as a directory or a file the engine may not read, there or among the copies of well-known namespaces that `xmlschema` bundles; and a location `xmlschema` would parse as XML text rather than open. A link whose target is not a UNC or device path, such as one to a mapped network drive or, on Windows, one written `\\?\C:\`, is judged like a local path, so a link whose target is inside that directory is followed. Either kind may read the copies of well-known namespaces that `xmlschema` bundles, unless `xmlschema` is installed on a UNC or device path, where the schema opener reads none of them; a mapped network drive, or on Windows a `\\?\C:\` long path on a drive letter, is read like a local one. `xmlschema` itself reads its meta-schema files from that bundled directory, `XMLSchema.xsd`, `xml.xsd` and `XMLSchema-instance.xsd` among them, when it is imported, through Python's stock URL opener rather than the schema opener, so it reads those wherever it is installed, a UNC path included. A refused file fails the schema load, with one exception: where the refused file is the one an import names, and `xmlschema` bundles a copy of that namespace, such as XML-DSig, the import loads that copy instead. A missing file under that directory or the bundled copies, named by an include or an import, or a remote import location, which `xmlschema` refuses before opening it, is skipped with a warning; an import skipped that way with no location left leaves its namespace undeclared, and a `lax` or `skip` wildcard then admits that namespace's elements unchecked. | `RawMessage.xml`; `hardened_parser` and `parse_bytes` in `parsing/xml/harden.py`; `validate_against` in `parsing/xml/schema.py` |
| `x12` | A body that opens with `ISA`, with a full 106-character `ISA` header. The element separator must sit at every position the header fixes, and the delimiters must all differ. No `ISA` element's data may hold the element separator or the segment terminator, either character of a `CR+LF` one included. | `find_isa_start` and `discover_delimiters` in `parsing/x12/delimiters.py` |
| `dicom` | A DICOM Part 10 object: the preamble, `DICM`, then a dataset `pydicom` can read. A deflated object is held to an inflate limit. | `DicomPeek.parse` and `DicomDataset.parse` in `parsing/dicom/` |
| `binary` | Any bytes. The engine carries them as `mfb64:v1:` followed by standard base64. `RawMessage.raw_bytes` refuses a value without that prefix, or with base64 that does not decode strictly. | `carry_binary_ingress` in `pipeline/ingress_guards.py`; `encode` and `decode` in `parsing/binary.py` |
| `text` | Text that decodes in the connection's declared encoding, holds no NUL and fits the ingress size limit. Nothing else. `RawMessage.text` is the decoded text as received. | `decode_body` and `check_decoded` in `pipeline/ingress_guards.py` |

---

## Rules over two or more items in a payload

**A rule over two or more items checks that values in one payload fit each other.** Each value can
pass its own rule and the payload can still be refused. This section lists what the engine itself
checks for each payload type, from a search of the parsing and connector code. Where the search
found nothing, the row says so. A rule worded unusually, or held in code the search did not open,
would not be listed, so read the rows as "at least".

Every rule here runs only when your Handler calls it, except where a row says otherwise. A rule you
need and the engine does not enforce is written in your Handler, as
[USER-GUIDE.md](USER-GUIDE.md) describes for non-HL7 payloads.

| Payload | Rules the engine checks over two or more items | Where |
|---|---|---|
| HL7 v2 | At least these. At ingress, both shared handlers and the Loopback re-ingress refuse a body that holds the document handle marker where a delimiter is a base64 character, or where the first header line names too few encoding characters and fills a missing one with a delimiter it already uses. At ingress too, where check 8 runs, strict validation refuses at least an MSH-2 that repeats an encoding character, which the `hl7apy` parse it runs refuses. What else strict validation holds the segments to, and what it lets through, segment order and Z-segments among them, is stated in [HL7-VALIDATION.md](HL7-VALIDATION.md). On a streaming inbound, the document detach can refuse a body as well; [ADR 0105](adr/0105-streaming-very-large-hl7-attachments-detach-the-opaque-document-from-the-transformable-skeleton.md) defines it. The Tier 3 primitives, such as `same_across` and `dates_in_order`, compare fields with each other only when your Router or Handler calls them, and refuse nothing themselves: they return the violations, and your code decides. | `doc_ref_marker_refusal` in `pipeline/ingress_guards.py`, called by at least both handlers, the dry-run, `admit_resubmitted_body` in the same module, and `_peek_for_loopback`, a module-level function in `pipeline/wiring_runner.py`; `validate` in `parsing/validate.py`; `RegistryRunner._detach_documents` in `pipeline/wiring_runner.py`; `parsing/consistency.py` |
| `json` | None. | |
| `text` | None. | |
| `binary` | None. | |
| `xml` | None of its own. An XML Schema you supply may define some. | `validate_against` in `parsing/xml/schema.py` |
| `x12` | `check_integrity` compares the envelope with itself: `ISA13` with `IEA02`, `IEA01` with the number of groups, `GS06` with `GE02`, `GE01` with the number of sets in the group, `ST02` with `SE02`, and `SE01` with the number of segments in the set. It also reports at least an `ST`, `GS` or `ISA` with no `SE`, `GE` or `IEA`, an `SE` or `GE` with no open `ST` or `GS`, and an `ST` outside any `GS`. The engine applies no rule of its own inside a transaction set. The implementation-guide check in `validate` applies the guide's rules. | `parsing/x12/interchange.py`; `parsing/x12/validate.py` |
| `fhir`, inbound | `FhirPeek` refuses a JSON object that repeats a key. | `parsing/fhir/peek.py` |
| `fhir`, outbound `transaction` or `batch` Bundle | At least these, enforced before the engine sends the Bundle: no JSON object repeats a key; each entry's `request.url` has the form its `request.method` needs; and a `POST` or `PUT` entry's resource has the resource type its URL names. The screen also compares the Bundle with the connection's own settings. [CONNECTIONS.md](CONNECTIONS.md), section "A Bundle connection screens every entry", lists the screen's rules. | `_bundle_refusal` and `_entry_refusal` in `transports/fhir.py` |
| `dicom` | None. In particular, the C-STORE receiver does not compare the request's SOP class or instance with the dataset's own `SOPClassUID` or `SOPInstanceUID`, and does not refuse an object where they differ. | `DicomScpSource._on_c_store` in `transports/dicom.py` |

---

## `connections.toml` is held to the connector factories

[CONNECTIONS.md](CONNECTIONS.md), section "Connections as data", owns this file's structure.
[ADR 0007](adr/0007-gui-manageable-connections-toml.md) records the decision.

The file has no schema of its own. Each entry is passed to the same factory a code-first
`inbound()` or `outbound()` call uses, so the factory's parameters and their types are the schema.
The rules live in [`config/connections_file.py`](../messagefoundry/config/connections_file.py):

- `load_connections_file` reads the file;
- `_reject_unknown` refuses a key the table does not define;
- `_check_setting_types` holds each `[settings]` value to the factory's parameter type.

A machine-readable form of the same schema comes from `messagefoundry connection schema --json`,
built by `build_schema` in
[`config/connection_schema.py`](../messagefoundry/config/connection_schema.py).

**A file that breaks a rule does not load.** The loader raises a `WiringError`.

**Do not assume a refusal is free of the values in the file.** The type check on `[settings]`
never repeats a value, because a setting can be a credential. Other refusals can. At least a bad
`ack_mode` or `transport` value is echoed in the message.

A connection's name is held to one more rule, shared with the operator API.
[API-INPUT-VALIDATION.md](API-INPUT-VALIDATION.md) states it.

The per-environment value files that `env()` references read are a related input.
[CONFIGURATION.md](CONFIGURATION.md) describes them under `[environments]`.

---

## Configuration-directory modules are held to the loader

The Python modules in a configuration directory are code, so the engine cannot check what they do.
It does hold them to a structure when it loads them. The rules live in
[`config/wiring.py`](../messagefoundry/config/wiring.py), at least these:

- The loader runs each top-level `.py` file whose name does not start with `_`. A `_` file is a
  helper, loaded only when a sibling imports it. When a sibling's `import` statement names a helper
  that has the name of a module already there, the import is refused: a standard-library module,
  an installed module, or one the process has already imported (`_refuse_shadowing_helper`, called
  by `_HelperImporter._load`). The name of a helper no sibling imports is not checked.
- Before any module runs, `_assert_safe_config_source` refuses at least a path that
  `config_source_trust_paths` lists and that it reads as writable by another account, a path it
  cannot read (as [SERVICE.md](SERVICE.md)'s POSIX loader bullet says), and a folder above a link
  on that list that another rule refuses. That list is the configuration directory,
  the top-level `*.py` files the loader may run or import (`config_py_files`, which skips a
  dot-named file), helpers included, and, where they exist, its `__pycache__` folder and the
  entries in it, `connections.toml`, and the `codesets` folder and the code-set tables the loader
  reads from it, and, for each of those that is a link, what it resolves to and, for a file, that
  file's folder, and what the link walk names, any of which can lie outside the directory. The
  folders above a link's paths are not on that list: `_config_source_trust_lists` returns them
  apart, and which it leaves off, and the rule that judges them, are stated once in
  [SERVICE.md](SERVICE.md)'s POSIX loader bullet, with what the check leaves unchecked (vault
  BACKLOG #2596). Any other path is not on either. A dev and test escape
  turns at least those refusals into a warning. It does not cover the check's refusal of a link on that
  list that cannot be resolved or leads to nothing at check time. The escape's conditions are
  under *Dev/test escape* in [SERVICE.md](SERVICE.md#lock-down-the-config-directory-config-2), which also states what the
  check reads and what it leaves out.
- A module declares nothing by being loaded. It registers objects by calling `inbound()`,
  `outbound()`, `@router` and `@handler`, at least. Those calls outside a load are refused.
- Two objects of one kind may not share a name, and that covers a name declared both in a module
  and in `connections.toml`. A connection name must match the rule
  [API-INPUT-VALIDATION.md](API-INPUT-VALIDATION.md) states.
- An inbound that names a router no module declares is refused. So is a graph that declares no
  connection.

**A module that breaks a rule does not load.** The loader raises a `WiringError`. Two references are
checked only when a message runs: a router that returns a handler name nobody declared, and a
handler that sends to an unknown outbound. Each takes the message to the `ERROR` disposition.
[CONNECTIONS.md](CONNECTIONS.md) describes how to author the modules, and
[CODESETS.md](CODESETS.md) defines the code-set files.

---

## A Handler lookup result has a fixed shape

The two read-only lookups return data from outside the engine, so treat the result as untrusted.

| Lookup | Result | Checks on the result |
|---|---|---|
| `db_lookup` | A list of rows, each a `{column: value}` dict, with the driver's own value types. An empty list when nothing matched. | More rows than the connection's `max_rows` (default 500) are refused, never truncated. The engine does not check the columns or the values. Two columns with one name keep the last value. |
| `fhir_lookup` | A dict: one resource for a read by id, or a search Bundle. | The body must be a JSON object that repeats no key, as `FhirPeek` requires, and fit the response size limit. The engine does not check that the resource type matches the query. |

A result that fails a check raises `DbLookupError` or `FhirLookupError`. The code is `db_lookup` in
[`config/db_lookup.py`](../messagefoundry/config/db_lookup.py) and `fhir_lookup` in
[`config/fhir_lookup.py`](../messagefoundry/config/fhir_lookup.py).
[ADR 0010](adr/0010-handler-callable-db-lookup.md) and [ADR 0043](adr/0043-fhir-read-lookup.md)
record the decisions.

---

## Service settings are defined in CONFIGURATION.md

[CONFIGURATION.md](CONFIGURATION.md) is the structure of the service settings. It catalogs the
sections and keys of `messagefoundry.toml`, the `MEFOR_*` environment variables, and the order in
which a flag, a variable, the file and a default win.

The rules live in [`config/settings.py`](../messagefoundry/config/settings.py): the `ServiceSettings`
model defines the fields, `load_settings` builds it, and `_reject_unknown_file_keys` refuses a key or
section the model does not define.

**The file is checked more strictly than the environment.** An unknown key or section in the file
fails the start. A misspelled `MEFOR_*` variable is refused only in part: at least a typo in its
section part is still dropped without a warning. The opening notes of CONFIGURATION.md state the
exact scope; read them there.

---

## The command line is defined by its parser and its help

**No single document defines the structure of every command.** The parser is the definition.
`_build_parser` in [`messagefoundry/__main__.py`](../messagefoundry/__main__.py) declares each
subcommand of the `messagefoundry` command, with its flags, their types and their allowed choices.
`messagefoundry --help` and `messagefoundry <command> --help` print it.

**Most options' help states the form of the value.** Every option has a help string except the
`action` positional of `connection`, `codeset`, `alert`, `security` and `service`, and argparse
prints those choices in the usage line. At least these options' help names the item but not its
form:

| Command | Options |
|---|---|
| `serve` | `--host`, `--shard` |
| `supervise` | `--env`, `--project-root` |
| `dryrun`, `verify` | `--inbound` |
| `connection` | `--name`, `--data` |
| `codeset` | `--to`, `--data` |
| `alert`, `security` | `--data` |
| `admin-unlock`, `provision-admin`, `admin-set-notify-email`, `admin-reset-totp` | `--username` |
| `provision-admin` | `--display-name` |
| `store provision-schema` | `--username` |
| `store attest-transit-bound`, `store withdraw-transit-bound` | `--reason` |
| `cipher-audit` | `--table` |
| `verify` | `--engine-host`, `--fed-nonce`, `--report-md`, `--report-json` |
| `service` | `--name`, `--env` |

A `--data` value is JSON. `_load_operator_json` in [`cli_common.py`](../messagefoundry/cli_common.py)
checks only that it parses; the command then checks its fields. Only some subcommands set a
`description`, so `<command> --help` prints the command's own summary for at least `dryrun`,
`check`, `provision-admin` and the store attestation commands, and only usage and options for most
others.

`CLI_TIERS` in [`cli_surface.py`](../messagefoundry/cli_surface.py) names subcommands across two
commands: this one and the separate `messagefoundry-toolkit` command. The next section covers the
toolkit, the test harness, the tray manager, the tee relay and the network helper.

Individual commands are described where they are used, for example in
[USER-GUIDE.md](USER-GUIDE.md), [SERVICE.md](SERVICE.md) and [CONFIGURATION.md](CONFIGURATION.md).

What happens to input the command line will not take:

| Input | Result |
|---|---|
| An unknown subcommand, an unknown flag, or a value outside a flag's type or choices | The parser prints a usage error to stderr and exits `2`. A subcommand's flags still match by unambiguous prefix, so a shortened flag can be read as a real one. The opening notes of [CONFIGURATION.md](CONFIGURATION.md) state that rule. |
| An authoring command the engine does not carry | One line naming the toolkit command, and exit `2`. |
| Malformed JSON given to `--data` or on stdin, on the commands that read operator JSON | An error that names which input was at fault, and a non-zero exit. `_load_operator_json` in [`cli_common.py`](../messagefoundry/cli_common.py) owns the rule. |
| Anything a command did not expect, raised as an uncaught error | One redacted line on the log stream and exit `1`. Under `--json`, an `{"error": ...}` object on stdout as well. `run_cli` in `cli_common.py` owns this floor. |

Several commands take a path to a configuration directory. The engine loads Python from that
directory, so the path is a trust decision, not only a format question. `connections.toml` and the
modules are mapped above, and [CODESETS.md](CODESETS.md) defines the code-set files.

Some commands read message files, at least `dryrun` and `check`. Those bodies go through the same
decode and guard functions as live ingress. The module docstring of
[`pipeline/ingress_guards.py`](../messagefoundry/pipeline/ingress_guards.py) states where the dry run
differs.

---

## The toolkit, harness, tray, tee relay and network helper take input of their own

**`messagefoundry-toolkit`** holds the authoring commands. `_build_parser` in
`messagefoundry_toolkit/__main__.py` defines them, and `--help` prints them as the engine command's
help does. At least these options' help names the item but not its form: `--repo-root` on
`adr-analyze`, `name` and `--rename-to` on `impact`, `--seed` on `generate`, and `--contract` on
`lens rewrite`. A refused input exits non-zero with a one-line error.

**The test harness** (`messagefoundry-harness`, or `python -m harness`) parses its options in
`harness/__main__.py`, and `--help` prints them. [`harness/README.md`](../harness/README.md)
describes its modes. It also reads at least the `MEFOR_STORE_*` variables and
`MEFOR_VALUE_HARNESS_<KEY>` endpoint overrides; `Endpoints.validate` in `harness/endpoints/` holds an
endpoint to a non-empty value, and a port endpoint to a port number.

**The tray manager** (`messagefoundry-tray`) takes no command-line arguments. It reads `tray.toml`,
which [TRAY.md](TRAY.md), section "Configuration", defines, and the engine service's registry
parameters and settings file. `load_config` in
[`tray/config.py`](../messagefoundry/tray/config.py) holds each `tray.toml` key to a type, and a
key that fails falls back to its default without a message. It sends the engine no input but two
unauthenticated reads, `GET /health` and `GET /ui`.

**The tee relay** (`python -m tee`) is a standalone application, not part of the engine.
`_build_parser` in [`tee/__main__.py`](../tee/__main__.py) defines its subcommands, and `--help`
prints them. The parser holds at least two kinds of option to a form of the relay's own.
`_parse_endpoint` needs a colon in each `host:port` option and a port from 1 to 65535 after the
last one; it does not check the host. `_parse_age` holds each age option to a count of days, hours
or minutes, such as `7d`, or to a date. Other options are held to a type or a list of choices by
the parser, or to no form at all: at least `run --log-level` takes any text.
[TEE-RELAY.md](TEE-RELAY.md) describes the relay.

**The network helper** (`mefor-net-helper.exe`, Windows only) takes one request per connection on
its named pipe, a single line of JSON, and reads `mefor-net-helper.conf` at start.
[`net-helper/README.md`](../net-helper/README.md) defines both: each request's form, each
configuration key's rule, and how the helper holds a request to the address, interface and mask
in that file.

---

## The operator scripts check their parameters in PowerShell

The scripts under [`scripts/service/`](../scripts/service/) take parameters from an operator.
[SERVICE.md](SERVICE.md) shows how to run them. **`Get-Help` prints only a script's syntax line,
not its parameter descriptions,** so this table is where their structure is written down. The cause
is where the help sits: each script opens with its `<#` help block directly under its two licence
comment lines, with no blank line between them, and PowerShell then does not read the block as
help. Each rule is in the script's `param()` block or its body.

| Script | Parameter | Rule |
|---|---|---|
| `install-service.ps1` | `-ServiceName` | A letter or digit, then letters, digits, spaces, `.`, `_` and `-` |
| | `-Environment` | Required. Letters, digits, `.`, `_` and `-` |
| | `-Config` | Required. An existing directory |
| | `-ListenHost` | An IP address, or a host name whose last label is not all digits |
| | `-LogLevel` | One of `DEBUG`, `INFO`, `WARNING`, `ERROR`, `CRITICAL`, in upper case. The script's own check ignores case, so it accepts `debug`, but it passes the value as written to `serve --log-level`, which refuses any but the upper-case form, so such a service fails at every start |
| | `-EngineWheelSha256`, `-RequirementsLockSha256` | 64 hex characters |
| `install-net-helper.ps1` | `-HelperSource` | Required |
| | `-HelperSha256` | Required. 64 hex characters |
| | `-ServiceName`, `-EngineServiceName` | The `-ServiceName` rule above |
| `uninstall-net-helper.ps1` | `-ServiceName` | The `-ServiceName` rule above |
| `measure-store-access.ps1` | `-Order` | Required. One of `ProvisionFirst`, `StartFirst`, `StartFirstEndToEnd` |
| | `-DataDir` | Required. Refused at least when it is a volume root, when it already exists (read at the start and again by creating it just before the install), and when a folder beside it named after it with `-settings` or `-secrets` already exists. The run creates `-DataDir` and those folders and never deletes them, so a second run with the same `-DataDir` is refused until they are removed by hand. The config folder the run writes under the temp directory, `w0-store-access-config-<Order>`, is refused the same way |
| | `-ServiceName` | The `-ServiceName` rule above. Refused at least when a service of that name is registered, is marked for deletion and not yet removed, or has a registry key whose values cannot be read, at the start of the run and again just before the install |
| `import-db-ca.ps1` | `-CaPath` | Required. A certificate file. The shapes it reads and what it refuses are stated once, in the help block at the top of the script, which `Get-Help` does not print, as the paragraph above says |

`install-service.ps1` also relates parameters to each other. `-EngineWheel` refuses `-AppExe` and
`-PythonExe`. `-EngineWheelSha256`, `-RequirementsLock`, `-RequirementsLockSha256` and
`-BasePython` are refused without `-EngineWheel`. An `-NssmDir` inside the install root
`-EngineWheel` builds is refused. A rule in the `param()` block refuses the run before any line of
the script runs.

---

## The VS Code extension is a client, and the engine rule is the control

The extension in [`ide/`](../ide/) does not hold rules of its own that the engine depends on. It
sends input to the engine in at least these ways:

- it runs `messagefoundry` subcommands ([`ide/src/cli.ts`](../ide/src/cli.ts)), so the command-line
  and `connections.toml` rules above apply;
- it calls the operator API ([`ide/src/engineClient.ts`](../ide/src/engineClient.ts)), so
  [API-INPUT-VALIDATION.md](API-INPUT-VALIDATION.md) applies;
- it writes and edits files in the configuration directory, at least Python modules (`ide/src/newRoute.ts`). The engine loads those files later, like any other file there.

[`ide/README.md`](../ide/README.md) describes the extension. No document defines an input structure
for it apart from the engine rules it reaches.

The extension does check some input before it sends it. These checks help the author; they are not
the control. They include at least:

| Input | Check | Symbol |
|---|---|---|
| A connection name typed into the wizard | A letter, then letters, digits and underscores | `validateName` in `ide/src/connectionWizardModel.ts` |
| A port typed into the wizard | A whole number from 1 to 65535 | `validatePort`, same file |
| The connection editor form | Built from the engine's own `connection schema --json` output | `connectionSchema` in `ide/src/connectionSchema.ts` |
| A sample file picked for the Steps view | A size cap, checked when the file is picked | `MAX_SAMPLE_FILE_BYTES` in `ide/src/sampleFile.ts` |

The wizard's name rule is narrower than the engine's. API-INPUT-VALIDATION.md explains the
difference. The file pickers are covered by the file handling and quarantine policy in
[CONNECTIONS.md](CONNECTIONS.md).

---

## Some web console parameters carry no named rule

The web console at `/ui` applies the operator API's rules on some routes.
[API-INPUT-VALIDATION.md](API-INPUT-VALIDATION.md) says which, and what a refusal looks like.

**For the remaining parameters, no document says what each one must look like.** A generated
table lists the console's path and query parameters that are text, and the named rule each one
carries:
[`packaging/messagefoundry-webconsole/tests/golden/ui_input_rules.txt`](../packaging/messagefoundry-webconsole/tests/golden/ui_input_rules.txt).
Read that table for the current set, not this page.

**A `-` in that table does not mean the input is unchecked.** It means the parameter matches none of
the rules in the table's own index. That index holds the console's named rules. A `-` parameter can
still be held to a rule somewhere else. At least these cases exist:

| Where the rule is applied | Example |
|---|---|
| An engine type on the route itself | `approval_id` on the approval routes is declared as the API's resource id |
| An engine request model the handler builds | `to` and `source` on the message resend route; `channel_id` and `destination_name` on the dead-letter replay routes |
| The store the handler calls | `file_id` is held to its exact shape by `UploadStore` in [`uploads.py`](../messagefoundry/uploads.py) |
| A parser further in | `field_path` reaches `make_spec` in `store/content_search.py`, which applies the `parse_path` grammar |
| The console, after parsing | `received_from` and `received_to`, as API-INPUT-VALIDATION.md describes |
| A bound on the route declaration | `m` on the account page has a length bound; `target` on the search page has a fixed pattern |

**So the table cannot tell you which `-` parameters are open.** To learn what one parameter accepts,
read its route in
[`messagefoundry_webconsole/routes/`](../messagefoundry_webconsole/routes/) and follow the value to
the handler it reaches. No document lists that for each parameter.

**The table has other limits too.** It leaves out at least a form field sent in a request body and a
parameter that is not text. The docstrings in
`packaging/messagefoundry-webconsole/tests/test_golden_surface.py` state what it covers.

API-INPUT-VALIDATION.md records the two parameters that carry no rule on purpose, and why.
