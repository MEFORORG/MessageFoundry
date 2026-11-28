# HL7 validation: the three tiers

MessageFoundry validates HL7 v2.x at three distinct tiers. Each catches a different class of problem;
together they let a feed be both *tolerant* (real-world HL7 is frequently non-conformant) and *safe*
(a safety-critical feed can reject anything off-spec). Pick the tiers a given feed needs — they
compose.

| Tier | Engine | When | Checks | On failure |
|---|---|---|---|---|
| 1. Tolerant peek | The built-in parser ([parsing/peek.py](../messagefoundry/parsing/peek.py), ADR 0054) | Always (hot path) | Parse + fast field access; size/segment caps; MSH present | Unparseable / oversized → `ERROR` (NAK), never crashes the connection |
| 2. Strict structural | `hl7apy` ([parsing/validate.py](../messagefoundry/parsing/validate.py)) | Opt-in per inbound (`strict=True`) | Version-aware **structure**: segment cardinality, required segments and fields, MSH-12 version, no line it cannot place (Z-segments are listed, not refused). Not field content: it parses at hl7apy's TOLERANT level, so datatypes, lengths and table values pass | Non-conformant → synchronous NAK at the listener, `AR` (Tier 2 below has the codes) |
| 3. Business consistency | `parsing/consistency.py` (this WP) | In a Router/Handler | **Cross-field** coherence the schema can't express | Handler decides: `FILTERED` or `ERROR`/dead-letter |

## Tier 1 — tolerant peek (always on)

The hot path uses the built-in tolerant parser for fast, forgiving field access (`msg["PID-3"]`), so routing never pays
for full structural validation. It enforces only hard safety limits (max message bytes, max segments,
MSH presence). A message that can't be parsed, or that exceeds a limit, is routed to the error/dead-
letter path and logged `ERROR` — it never crashes the connection. This is the right default for most
feeds: you accept what arrives, preserve the raw, and route bad messages to where an operator sees them.

## Tier 2 — strict structural validation (opt-in)

For a feed where an off-spec message must be *rejected at the door*, enable `hl7apy` strict validation
on the **inbound** connection. It is version-aware (checks the message against the official HL7
structure for its version) and is the slow path, so it is kept off routing and is **opt-in per
connection**:

```python
from messagefoundry import MLLP, inbound

inbound("IB_ACME_ADT", MLLP(port=2575), router="adt_router", strict=True, hl7_version="2.5")
```

A non-conformant message is **NAK'd synchronously** at the listener, before it is ever routed —
the sender is told immediately. Be **explicit about `hl7_version`** for a strict feed; don't rely on
silent autodetection. Enable strict when: the downstream system is intolerant of malformed structure,
the feed is contractually conformant, or correctness outweighs throughput. Leave it off for a tolerant
archival/forwarding feed.

What the sender hears (BACKLOG #5078, owner ruling of 2026-11-03, decision log
d20261104T032854299-7235a9, stamped in UTC):

| Strict outcome | MLLP / TCP | `Http()` |
|---|---|---|
| the body fails validation, an MSH-12 version mismatch included | `AR`: final, the same body fails the same way on a re-send | `422` |
| the body is over strict validation's own size cap | `AR` | `413` |
| the validate began and ran past `validation.strict_timeout_s` | `AR` | `422` |
| the timeout fired before any worker thread began the validate | `AE` | `503` with `Retry-After` |

The engine's own MLLP outbound dead-letters an `AR` at once and retries an `AE`. A third-party sender
that reads MSA-1 by the HL7 v2 letter, where `AE` marks a content error, would read these two codes
the other way round, so set such a sender up to give up on `AR` and re-send on `AE`
([`messagefoundry/CLAUDE.md`](../messagefoundry/CLAUDE.md), *ACK/NAK*, states the convention). Why a timeout splits
on whether the validate began is in the
[ADR 0154 amendment of 2026-11-03](adr/0154-synchronous-captured-downstream-reply-and-intake-authentication-for-the-inbound-http-listener-adr-0023-deferred-tail.md#amendment-2026-11-03-a-strict-validation-timeout-that-never-began-is-temporary).

**Strict validation's size cap does NOT follow `max_message_bytes`.** It is the engine default, 16 MiB,
whatever the inbound sets. An inbound that raises `max_message_bytes` above 16 MiB admits a larger body
to the tolerant parse, and strict validation then refuses a body between 16 MiB and that limit as
over-size (`AR` above, `413` on `Http()`). This is deliberate: `hl7apy` parses the whole body into an
object tree on a worker thread the timeout cannot stop, and the 16 MiB cap, checked before that parse,
is what bounds it. A streaming inbound (`stream_threshold_bytes`) validates only the header of a body at or over its
threshold, so a large-document feed keeps working; set the threshold at or below 16 MiB on a strict
streaming inbound.

**A line strict validation cannot place is refused** (BACKLOG #5920). `hl7apy` drops, while grouping,
any line it cannot fit into the message structure, and validates only what it kept, while the
tolerant parser forwards that line. So strict validation refuses an unknown segment, a known segment
the structure has no place for (`ORC` in `ADT^A01`), a line that is not a segment at all, and a
message type `hl7apy` has no structure for. So a Z message type (`ZZZ^Z01`) needs
`validation.strict = false`, unless its MSH-9.3 names a structure `hl7apy` knows, which is then
what it is validated against. This refusal never quotes the line. A parse error `hl7apy` raises
itself can quote message text: at least a line's first three characters (`Invalid name for
Segment: XXX`) and a whole unsupported MSH-12 value. Segment order is not checked as such, so an
out-of-order message may pass. The exact rule and wording are in the module docstring of
[parsing/validate.py](../messagefoundry/parsing/validate.py).

**A defined segment in a message whose structure has an "any HL7 segment" slot is not refused by
the comparison.** `hl7apy`'s table for the message's version marks that slot (in 2.5.1 at least
`MFN_M01` and `QVR_Q17`; which structures carry it varies by version) but its grouping never fills
it. So in such a message the comparison does not refuse a segment that version defines, followed
by a field separator, in any number and wherever it sits, and lists it in `unvalidated_segments`
with its position, as it lists a Z-segment, though only when the comparison runs: a message
`hl7apy` parsed but an earlier check refused lists its Z-segments alone, and a size, segment-cap
or parse refusal lists nothing. A dropped segment ID the version does not define is still
refused, and so is a dropped bare defined ID with no field separator (a lone `ORC` line in
`MFN_M01`); a bare line `hl7apy` placed is not. A dropped `MSH`, `DSC`, `MSA`, `ERR`, `QAK` or
`MFA` line is refused too, and so is a batch or file envelope line (`BHS`, `BTS`, `FHS`, `FTS`)
with a later Z line, or a later defined line that is not bare, after it; a later bare,
unrecognised or undefined line does not count. The run of envelope lines that ends a message is exempted like
any other defined segment, because some intake paths still hand a message over with its batch's
trailers, or the next batch's header, on it (`_ENVELOPE` in `validate.py` names at least three). Every dropped segment is refused where MSH-9.3
borrows a slot-bearing structure under another message code (`ADT^A01^MFN_M01`). Under the same
code, MSH-9.2 decides: a dropped segment in `MFN^M02^MFN_M01` is refused, because `MFN_M02` is a
structure of its own, while some same-code borrows keep the exemption, at least `PGL^PC7^PGL_PC6`
in 2.5, a site-defined Z event (`Z` and two capital letters or digits, trailing spaces
allowed), such as `QBP^Z44^QBP_Q15` in 2.5 or `QBP^Z74^QBP_Q15`, whether or not table 0003 lists
it, and a table 0003 event code of the borrowed structure's family, which this check takes to
mean the same first letter as the structure's own event and, in both directions, a digit second
where that event has one and a letter second where it has a letter (`MFR^M02^MFR_M01`). That
test is only a proxy for the event's family, so at least `MFN^M14^MFN_M01` and
`QBP^Q01^QBP_Q15` keep the exemption too. A Z-led value that is no such code
(`MFN^Zebra^MFN_M01`), table 0003's `Varies` placeholder, and a table 0003 event of another
family by that test (`MFN^A01^MFN_M01`, `PGL^P01^PGL_PC6`) get none. Which non-Z events count
follows that message version's table 0003 as `hl7apy` ships it. The exact
rule is in `_exempts_defined_segments` in [`validate.py`](../messagefoundry/parsing/validate.py).
Where the slot is required and its group is present, `hl7apy`'s own check
refuses at least some such messages, since the slot is never filled (`Missing required child ...
ANYHL7SEGMENT`; `MFN_M03` for one), but not where the slot is one alternative of a choice: a
`PRR_PC5` order with its `OBR` passes. Where the slot sits inside a nested group (at least the
care-plan structures `PRR_PC5` and `PPV_PCA`), a segment placed there can still break `hl7apy`'s
grouping of what follows, so such a message is not certain to pass unvalidated: `hl7apy` may
refuse it for a segment it misplaced.

**Z-segments are tolerated, unvalidated, and listed.** A Z-segment is left out of what strict
validation checks, is forwarded without any check, and is listed in
`ValidationResult.unvalidated_segments` for a caller of `validate()`; no engine surface (log, API,
web console) shows that list yet.

Strict validation surfaces a single conformance error (not a full report) — a full report of a PHI
message would be a data leak. See [parsing/validate.py](../messagefoundry/parsing/validate.py).

## Tier 3 — cross-field business consistency (Router/Handler)

Strict validation checks the message's **structure** only. It does **not** check field content: a
malformed date, an over-long value and a code outside its HL7 table all pass it, so a content check
such as `valid_date` belongs here. Nor does it check that *combinations of related items are
reasonable*: that an identifier the feed requires is present, that a value is echoed consistently
across segments, or that admit ≤ discharge. Per **ASVS 2.2.3 / 2.1.2**, that
combined-item consistency is the **application's** job — in a code-first engine, the **Router/Handler**.

[`messagefoundry/parsing/consistency.py`](../messagefoundry/parsing/consistency.py) provides small,
**generic, composable** primitives. Each takes the parsed `Message` plus field *paths* and returns a
list of **PHI-safe** `Violation`s (rule + path, **never the field value**):

| Primitive | Checks |
|---|---|
| `required(msg, *paths)` | each path is present (non-empty) |
| `same_across(msg, *paths)` | the paths all hold the same value (catches differing values *and* present-vs-absent) |
| `valid_date(msg, path)` | the value is a well-formed HL7 date/time (when present) |
| `dates_in_order(msg, earlier, later)` | `earlier ≤ later` (when both present & valid) |
| `matches(msg, path, pattern)` | the value fully matches a regex (a field-format allow-list) |
| `check(*groups)` | flattens several results into one list for a single decision |

The library **detects; the Handler decides.** Keeping it pure preserves the at-least-once *re-run*
invariant (a Handler must be a pure function of the message — CLAUDE.md §2). Compose the generic
primitives into your feed's message-type-specific rules:

```python
from messagefoundry import Send, handler
from messagefoundry.parsing.consistency import (
    ConsistencyError, check, dates_in_order, required, same_across, valid_date,
)

@handler("validate_and_archive")
def validate_and_archive(msg):
    violations = check(
        required(msg, "PID-3", "PID-5", "MSH-10"),   # patient id, name, control id present
        same_across(msg, "MSH-9.2", "EVN-1"),         # trigger event echoed in EVN-1
        valid_date(msg, "PID-7"),                     # date of birth well-formed
        dates_in_order(msg, "PV1-44", "PV1-45"),      # admit ≤ discharge
    )
    if violations:
        raise ConsistencyError(violations)            # → ERROR / dead-letter (operator sees it)
        # ...or `return None` to drop it silently (logged FILTERED)
    return Send("FILE-OUT_ACME_ADT", msg)
```

Acting on a non-empty result is a deliberate choice:

- **`raise ConsistencyError(violations)`** → the message goes to the error/dead-letter path (logged
  `ERROR`, surfaced via the AlertSink). Use this when a downstream system can't safely consume it. The
  exception's string is built from rule + paths only, so it is **safe to log and store** (no PHI).
- **`return None`** → the message is dropped and logged `FILTERED`. Use this for a benign coherence
  issue you'd rather not forward.

A full worked example — wired inbound → router → handler → file — is in
[`samples/consistency/validated_adt.py`](../samples/consistency/validated_adt.py):

```
python -P -X disable-remote-debug -m messagefoundry serve --config samples/consistency --db ./mf.db --env dev
```

### PHI-safety

A `Violation` records the **rule and the field path(s)**, never the field *value*. So violations can be
logged, aggregated, or ridden into a stored disposition (via the `safe_exc()` chokepoint — see
[PHI.md](PHI.md) §7) without leaking PHI: a date violation reads *"PID-7 is not a valid HL7 date/time"*,
never the offending value.

## Choosing tiers

- **Most feeds:** Tier 1 only — tolerant, route bad messages to `ERROR`.
- **Add Tier 2** (`strict=True`) when off-spec *structure* must be rejected at the door.
- **Add Tier 3** when *business rules across fields* matter (required identifiers, sane/ordered dates,
  cross-segment coherence) — independent of whether Tier 2 is on.
