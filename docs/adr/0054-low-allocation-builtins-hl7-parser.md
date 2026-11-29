# 0054 — Low-allocation built-ins HL7 parser (free-threading keystone)

- **Status:** **Accepted** (2026-06-29) — build started on `feat/builtins-hl7-parser` (BACKLOG #88);
  **amended 2026-09-30:** Phase 2 done, python-hl7 retired (see the amendment at the end)
- **Date:** 2026-06-29
- **Related:** [0053](0053-free-threaded-multicore-engine.md) (free-threaded engine — this parser is its
  gating keystone) · [0040](0040-free-threaded-engine-support.md) (the deferral 0053 superseded) ·
  [0052](0052-enterprise-scale-target.md) (the scale target) · BACKLOG #88 ·
  [CLAUDE.md](../../CLAUDE.md) §8 (HL7 conventions — two-tier parsing) · the surface this replaces:
  [`parsing/peek.py`](../../messagefoundry/parsing/peek.py),
  [`parsing/message.py`](../../messagefoundry/parsing/message.py),
  [`parsing/validate.py`](../../messagefoundry/parsing/validate.py),
  [`parsing/tree.py`](../../messagefoundry/parsing/tree.py)

---

## Context

The tolerant hot-path parser is **python-hl7**, which represents a message as a tree of small **class
instances** (`Message[Segment[Field[Repetition[Component]]]]`). ADR 0053's Phase-1 spike (WS3) measured that
representation as the **multi-core-scaling bottleneck** under free-threading (cp314t): per-instance reference
counting + shared type-object access serialize across threads. It is **not** allocation in general (pure
dict/list/str allocation scales 5.7–7.6×) and **not** GC.

**WS3 measured evidence** (synthetic HL7 corpus, 265KF, 8 P-cores, cp314t):

| representation | single-thread | multi-core S(8) |
|---|---|---|
| **built-ins (dict/list/str)** | **~158k msg/s (~14×)** | **6.44×** |
| python-hl7 (today) | ~11k msg/s (1× baseline) | **2.02×** (free-threading ceiling) |
| hl7apy (strict path) | ~46× *slower* | 2.04× (worse on both axes) |

So ADR 0053's free-threaded scale path — and the ADR 0052 enterprise target it serves — **cannot pay off
until the tolerant hot-path parser stops contending.** This parser is that keystone (BACKLOG #88). It is
*also* the single highest-leverage perf item regardless of free-threading: the ~14× single-thread win lifts
the single-process and [ADR 0037](0037-multi-process-sharding-l3.md) sharded paths too.

This change owns the **tolerant peek tier only** (the "python-hl7 half" of two-tier parsing); the opt-in
hl7apy strict tier is untouched. [CLAUDE.md](../../CLAUDE.md) §8 invariants in play, **verbatim**:

> **Two-tier parsing, by design:** **python-hl7** does fast, tolerant field *peek* on the hot path
> (routing/filtering); **hl7apy** does version-aware validation, **opt-in per inbound connection**
> (`validation.strict`) — it's the slow path, kept off routing. Don't route everything through the hl7apy
> object model.

> **Read encoding characters from MSH** (field/component/repetition/escape/subcomponent); don't hardcode
> `|^~\&`.

> **Parse defensively** — real-world HL7 is frequently non-conformant. Route parse/validation failures to
> the error/dead-letter path (logged as `ERROR`); never crash the connection.

> **Never mutate raw HL7 with string slicing.** Work via the parsed model and re-encode.

These bound the design: the new parser must read all five separators from **MSH-1/MSH-2**; keep
`Peek.parse` raising `HL7PeekError` only on no-MSH/empty/unparseable (→ ERROR/dead-letter, the count-and-log
invariant); and back every mutation with model-edit-then-re-encode, never string slicing. The §2 reliability
invariant (pure routers/transforms) is what makes free-threading the prize; this parser is the enabler, not
a change to that invariant.

## Decision

**Replace python-hl7 as the tolerant-tier backing of the *existing* `Peek` and `Message` API with a
low-allocation parser over native `dict`/`list`/`str`, as a behaviour-identical drop-in** — public API and
semantics unchanged; only the in-memory representation changes.

**Data model.** A parsed message is a plain built-in structure with **no per-node custom classes**:

```
ParsedMessage = {
  "segments": [ {"id": str, "fields": list[str | dict]}, ... ],
  "raw": str,
  "seps": (field, component, repetition, subcomponent, escape),
}
```

A field entry is the **raw repetition text (`str`)** until first componentized access; on first
component/subcomponent read it is split on the message's own separators and the breakdown cached in the
entry (`dict`). Component-less fields stay bare strings (branch on "rep is `str`" vs "rep is `dict`" — the
same branch python-hl7 makes today). Writes rebuild the field text at string level (split → edit leaf →
escape → join), update the entry, and mark the message dirty for a lazy `encode()`. **No node shares a
class/type object with another message** — exactly what removes the cross-thread contention WS3 measured.

**Eager vs lazy.** **MSH is parsed eagerly** (MSH-1/MSH-2 are needed to split any other segment and to
route); **all other segments are stored as raw text and split lazily on first field-path touch, then
cached.** A 1k-OBX batch routed on MSH-9 never pays to split OBX-5. Reads unescape only the leaf being read.
`encode()` rebuilds raw by joining on the actual separators **only when dirty**, else returns cached raw.
MSH offset stays hidden as today (`MSH.field(1)='|'`, `MSH.field(2)='^~\&'` returned raw/unescaped,
`MSH.field(3)` is the first real field).

**Drop-in backing.** `Peek.parse()` returns `Peek(message=<dict>, raw=<str>)` — same construction surface;
the `.message` attribute type changes from `hl7.Message` to the dict, but no consumer reaches into
`.message.*` (they call `.field()` and the routing properties, which resolve over the dict). `Message` wraps
the same dict and keeps every read/write/encode method and exact semantics. `parse_path`, `normalize`,
`enforce_size_limits`, the DoS caps, `HL7PeekError`, `TreeNode`/`parse_tree`, and `SegmentGroup` all stay;
group ops delegate to `Message` primitives unchanged. **Strict tier untouched:** `validate()` keeps building
an hl7apy tree; the two trees stay disjoint, sharing only `normalize()` + MSH separator extraction.
`RawMessage` (ADR 0004) is a separate type and is not involved.

## Preserved contract (must not change)

- `Peek.parse(raw, *, max_bytes, max_segments) -> Peek`: normalize → enforce size limits → require MSH →
  `HL7PeekError` on empty/no-MSH/unparseable. `HL7PeekError` subclasses `ValueError`; `parse_path` raises
  `HL7PeekError` (not bare `ValueError`) on a malformed path; caps `DEFAULT_MAX_MESSAGE_BYTES=16 MiB`,
  `DEFAULT_MAX_SEGMENTS=10000` (segments = `\r` count + 1, pre-parse).
- `Peek.field(path)`: first segment occurrence, first repetition; a **whole-field** read returns structural
  text *with* repetition delimiters; a component/subcomponent read returns the **unescaped** leaf; `''` → `None`.
- **The whole-value rule:** a field with no component separator returns the whole value, not its first
  character (`ORC-2.1` of `PLACER123` → `PLACER123`, not `P`).
- **Out-of-range asymmetry:** a valid-structure over-index returns `''`→`None`; an invalid-depth index
  (`.C2` on a non-composite, `.S2` with no Component level) raises `IndexError`, surfaced as `None` at the
  Peek layer.
- **MSH-1 / MSH-2 returned raw and unescaped** — never unescape them.
- All `Peek` routing properties + `routing()` dict keys + `segments()`; `normalize(...)` (`\r\n`/`\n`→`\r`,
  tolerant default, engine inbound passes `errors='strict'`).
- `Message`: `parse` / `field(occurrence, repetition)` / `__getitem__` / `set` / `__setitem__` /
  `repetitions` (returns a **list**) / `add_repetition` / `add_segment` (1-based, `1`=after MSH) /
  `delete_segments` / `count_segments` / `segments` / `groups(boundary='OBR')` / `encode` / `__str__`;
  `content_type='hl7v2'`; the property aliases. **Write semantics:** component/subcomponent writes escape
  structural delimiters (`^ ~ & | \`) as data and pass other chars (CJK/accented) through; a whole-field
  write rejects `|` (`ValueError` XFORM-1); CR/LF in any write raises; missing segment occurrence → `KeyError`.
  Escape format `\F\ \S\ \R\ \T\ \E\` (+ `\X..\`); read MSH-1/MSH-2 via the encoding chars, never hardcoded
  (`ValueError` XFORM-2/3 if undeterminable). *(Note 2026-11-20, vault BACKLOG #5972: reads and
  writes now use the delimiters the parser recorded from the first line, MSH, BHS or FHS, with a
  short MSH-2 filled by the defaults, so nothing is undeterminable once the parse accepts the
  message. The parse still accepts a short MSH-2 whose filled default is already another of its
  separators, such as `MSH|~|`, so `Peek` and every read see it as the sender sent it; a
  `Message` write that would join a value on those separators (`set`, `set_data`,
  `add_repetition`, `add_segment`) raises `ValueError` there instead.)*
- `SegmentGroup` (from `Message.groups()`): `boundary`, `ordinal` (re-indexes after delete; stale view →
  `LookupError`), `segment_ids`, `__len__`, `count`, `field`, `append_segment`, `clear`, `delete`,
  `rebuild`; `DEFAULT_BOUNDARY='OBR'`; `groups_of` raises `ValueError` on `boundary='MSH'`.
- `validate(...) -> ValidationResult` (hl7apy, **unchanged**) and `parse_tree(raw) -> list[TreeNode]`
  (separators from MSH-1/MSH-2; raises `HL7PeekError` only on no parseable MSH).

## Acceptance Criteria

> EARS, each linked (`→`) to the test that verifies it. These tests are **to be authored with the build**;
> they back the parity guarantee that makes this a safe drop-in.

- **AC-1** — WHEN a message is read by any field path through `Peek.field`/`Message.field`, THE SYSTEM SHALL
  return a value bit-identical to the python-hl7-backed result, for every path + edit combination over the
  golden corpus (every `samples/messages/*.hl7` + `generators/` synthetic output).
  → `tests/test_parsing.py::test_builtin_parity_over_corpus`
- **AC-2** — THE SYSTEM SHALL preserve the field-path return distinction (whole-field = structural text with
  repetition delimiters; component/subcomponent = unescaped leaf) AND return the whole field value, not its
  first character, when the field carries no component separator.
  → `tests/test_message.py::test_whole_field_vs_component_semantics`
- **AC-3** — IF the input is empty, has no MSH, or is unparseable, THEN `Peek.parse` SHALL raise
  `HL7PeekError` (engine records `ERROR`/dead-letters, never accept-and-drop); IF the input is
  odd-but-structurally-parseable (inconsistent field counts, extra separators, missing CR), THEN it SHALL
  parse without raising. → `tests/test_parsing.py::test_tolerant_and_no_msh`
- **AC-4** — THE SYSTEM SHALL read the field/component/repetition/escape/subcomponent separators from the
  message's own MSH-1/MSH-2 for every split, join, and re-encode, never hardcoding `|^~\&` (verified with a
  non-standard encoding-char message, e.g. MSH-2 `@#%&`). → `tests/test_message.py::test_custom_encoding_chars`
- **AC-5** — WHEN a `Message` is read, mutated (`set`/`add_repetition`/`add_segment`/`delete_segments`/group
  ops), and re-encoded, THE SYSTEM SHALL produce a CR-delimited string that round-trips components/structure
  as written and matches the python-hl7-backed `encode` byte-for-byte.
  → `tests/test_message.py::test_encode_roundtrip_parity`
- **AC-6** — WHILE running on cp314t (free-threaded), THE SYSTEM SHALL achieve ≥6× multi-core throughput
  scaling and ~14× single-thread speedup vs the python-hl7 baseline on the WS3/ADR 0052 load harness; IF the
  measured scaling is <6× multi-core or <14× single-thread, THEN the result SHALL block ship pending
  investigation. → `tests/test_benchmark_parser.py::test_freethread_scaling`
- **AC-7** — THE SYSTEM SHALL leave the strict path unchanged: `validate()` continues to build an hl7apy
  tree, and its `ValidationResult` (frozen, `__bool__ == ok`) + version cross-check are unaffected.
  → `tests/test_validate.py::test_strict_path_unchanged`

## Options considered

1. **Built-ins (dict/list/str) drop-in backing the existing `Peek`/`Message` API.** **CHOSEN** — 6.44×
   multi-core / ~158k msg/s, ~14× single-thread; removes the class-tree contention that caps free-threading;
   zero public-API change; strict tier isolated. Cost is reimplementing python-hl7's tolerant semantics
   exactly — mitigated by the parity corpus + the Phase-1 fallback guard.
2. **Keep python-hl7.** Rejected — caps at ~2.02× multi-core (the ceiling ADR 0040/0053 were waiting on a
   parser to lift); no path to the WS3 target without changing the model.
3. **Switch the tolerant tier to hl7apy.** Rejected — worse on both axes (2.04× multi-core *and* ~46× slower
   single-thread) and it violates §8's two-tier design ("Don't route everything through the hl7apy object
   model"). hl7apy stays the strict-only slow path.
4. **Fork python-hl7 to de-ABC its `Container` classes.** Rejected — still object-per-node, so it only
   softens (not removes) the contention, and it takes on fork maintenance for a smaller win than the
   purpose-built built-ins model already measured.

## Consequences

**Positive** — unlocks the ADR 0053/0040 free-threading keystone (the measured parser win deferral was
waiting on); ~14× faster tolerant parse + ~6.4× multi-core scaling for the routing/filter hot path; lower
per-message memory (no per-node class overhead) eases GC/copy pressure; drops python-hl7 from the runtime
dependency surface after the transition; strict validation stays rock-solid (hl7apy untouched, trees
disjoint); **zero public-API/semantic change** — routers/handlers, the filter path, the transform path,
store routing/correlation, and the console parse-tree view are all unaffected.

**Negative / risks** — reimplementing python-hl7's exact tolerant semantics is the bug surface (the
whole-value-no-component rule, MSH-1/MSH-2 raw handling, the unescape heuristic, the `''`-vs-`IndexError`
asymmetry) — guarded by the parity corpus + a Phase-1 python-hl7 fallback; lazy split adds first-touch
latency variance (amortized across a batch; eager-split escape hatch if >80% of messages access non-MSH
fields); held references to internal segment dicts must stay structurally stable across `set()` (mutate
in place, never restructure the lists); a mutated message rebuilds the full raw on `encode()` (no selective
per-dirty-field re-encode in the MVP); the 6.44×/~14× figures are corpus-empirical and must be re-measured
(AC-6) on a provisioned cp314t runner before ship; python-hl7 stays a dependency for the fallback window
(two re-locks: add-window, removal).

## Migration / build order

1. **Phase 1** — implement the new parser in `messagefoundry/parsing/_builtin_hl7.py` (pure, no public
   exports yet) over the dict/list/str model with MSH-eager / rest-lazy split and the existing escape rules.
2. **Phase 1a — golden-corpus parity:** feed every `samples/messages/*.hl7` + `generators/` output through
   both backends and assert bit-identical `Peek.field(*path)` results and `Message.encode()` round-trips for
   every path + edit combo; run `test_parsing.py` + `test_message.py` against both via a parametrize toggle.
   Include adversarial escapes (`O\S\Brien`), custom MSH-2 encoding chars, empty segments/fields, and the
   whole-value-no-component cases.
3. **Phase 1b** — switch `Peek`/`Message` to use `_builtin_hl7` internally behind a fallback guard (try
   built-ins, fall back to python-hl7 on unexpected exception) for the transition window.
4. **Phase 1c — benchmarks:** throughput + latency, single + multi-core on cp314t and cp314, re-confirm the
   ≥6× / ~14× gate (AC-6) before ship; record in `docs/benchmarks/`.
5. **Phase 2** — remove the fallback, retire python-hl7 from requirements (re-lock per DEP-1); keep hl7apy
   for `validate()`. Record the deprecation/removal release.

## Resolved on acceptance (2026-06-29)

- [x] **Eager-vs-lazy:** ship the **MSH-eager / rest-lazy** default as designed; revisit an eager-split
  threshold only if real-corpus touch analysis later shows >80% of messages access non-MSH fields.
- [x] **python-hl7 fallback removal:** the Phase-1 try/except fallback **stays for this build + the next
  minor release**; removal (Phase 2, drop python-hl7 + re-lock) is a **follow-up release** once parity is
  proven on production traffic — out of this build's scope.
- [x] **Module + fixture:** locked — the parser lives at `messagefoundry/parsing/_builtin_hl7.py`; a pytest
  **parametrize fixture** runs `test_parsing.py` + `test_message.py` against **both** backends during the
  parity window.
- [x] **cp314t runner:** the **265KF dev box** (the ADR 0053 spike's free-threaded venv at
  `…\Temp\mefor-ft`) is the AC-6 scaling-re-measure harness.

## Amendment (2026-09-30) — Phase 2: python-hl7 is retired, and a parser fault is refused

The owner assigned the Phase 2 retirement on 2026-09-30. python-hl7 is no longer a dependency. The
built-in parser is the only tolerant HL7 parser, and nothing can select another one:
`parsing/_backend.py` and its `USE_BUILTIN` switch are gone.

### Why Phase 2 did not wait for production traffic

The resolution above kept the fallback "until parity is proven on production traffic". MessageFoundry
has no deployment (CLAUDE.md section 0), so that condition could never fire before the first one. The
parity it asked for is held instead by a frozen oracle, described below. This moves the evidence from
traffic to a recorded corpus. It does not lower the bar the fallback served, which the next section
replaces.

### The decision: a parser fault is a refusal, never a fallback and never a drop

Until now, an unexpected error inside the built-in parse fell back to python-hl7 and logged a warning.
With no second parser, a fault now takes the same path as any unparseable message:

| Surface | Before | Now |
|---|---|---|
| `Peek.parse`, parser fault | fell back to python-hl7 | raises `HL7PeekError("could not parse HL7 message (<ErrorClass>)")` |
| `Message.parse`, parser fault | fell back to python-hl7 | raises the same `HL7PeekError` |
| `Message.parse`, no leading `MSH`/`FHS`/`BHS` | raised python-hl7's `hl7.ParseException` | raises `HL7PeekError`, a `ValueError` |
| Either surface, a header too short to read (`MSH`, `MSH\|`) | an `IndexError`, handled as a fault | raises `HL7PeekError`, not logged as a fault |

The listener already NAKs an `HL7PeekError` with AR and records the message as `ERROR` before any
ingress row. So a fault is counted and logged, and the sender learns it was refused. The reliability
and count-and-log invariants of CLAUDE.md section 2 hold without a second parser.

The refusal names only the error's class. It is raised after the exception handler, so the parser's
own error, whose text is not vetted, is not on the chain (BACKLOG #2085). The log line is `ERROR`
and carries the class name and the file and line of each frame, and no traceback text. A
traceback's messages can quote the body; a file name and line number cannot.

A header too short to hold MSH-1 and an encoding character is bad input, not a fault. The parser
refuses it as its own contract error, so it is not logged as one (BACKLOG #1601's shapes).

Two routes need no second parser to stay safe:

- **The pre-ACK streaming detach.** It re-parses with `Message.parse` a body `Peek.parse` already
  accepted. Both run the same parse function over the same normalized text, so a fault in one is a
  fault in both, and `Peek.parse` refuses it first.
- **The escape expansion budget (ASVS 1.3.3).** It still runs before the parse, so a breach never
  reaches the parser at all. `test_expansion_budget_breach_never_reaches_the_parser` pins that.

Handler authors see one change: `Message.parse` on a non-HL7 body raises `HL7PeekError`, a
`ValueError`, where it raised `hl7.ParseException`, which was not one. The CHANGELOG marks it
BREAKING.

### Parity now rests on a frozen oracle

`tests/test_builtin_hl7_parity.py` used to run both parsers side by side. Before the dependency left,
python-hl7 0.4.5's answers over the same corpus were recorded into
`tests/golden/python_hl7_oracle.json`: 39 messages, each with its own input, every probe read, a plain
encode and the encode after each named mutation. AC-1, AC-4 and AC-5 now compare the built-in parser
to that record. The script that made it was committed and then deleted in the same pull request.

What that costs, stated so nobody reads the record as more than it is:

- **Nothing can regenerate it.** A sample or generator shape added later gets no python-hl7 answer.
  Its parity is not checked; only its behaviour can be pinned.
- **One synthetic message is left out.** The generated ORU^R30 #1 carries an ORC-2 that the
  forbidden-content gate reads as a site code, so it cannot be committed. ORU^R01 #1 and #2 cover
  the shape.
- **The record includes python-hl7's bugs, on purpose, and one is now deliberately not followed.**
  Upstream python-hl7 issue 84: its `unescape` dropped a trailing, unterminated escape character, so
  `SMITH\` read as `SMITH`. The built-in parser now keeps such a run as data, as its own
  `unescape_separators` already did, because dropping it loses bytes the sender sent. The record
  keeps python-hl7's answer for the `adv:trailing-escape` case. `DELIBERATE_DIVERGENCES` in the
  parity suite names each changed read and checks the record's old answer too. The fix changed
  those six reads and nothing else across the 39 cases.
- **A second divergence is outside the record (BACKLOG #2589, #2998).** python-hl7 read a header
  line with no separator after its encoding characters (`MSH|^~\&`) through a `find` that returned
  `-1`: field 2 lost its last character and the whole line reappeared as field 3 onward. The
  built-in parser reads field 2 to the end of that line and writes it back as it came. A header
  ending in that separator (`MSH|^~\&|`) now keeps an empty field 3, so a rewrite keeps its
  trailing separator too. No case in the record has either shape.
- **`Message` now agrees with `Peek` on a fieldless line (BACKLOG #5917).** python-hl7's
  `segments()` matcher skips a line with no field separator, such as a bare `PID`, so `Peek.field`,
  `extract_field` and an occurrence-1 whole-field write never counted it. Its tolerant iteration,
  which the `Message` reads, presence check, `count_segments` and later-occurrence writes mirrored,
  did count it. The built-in parser's occurrence scan, `segment_index`, now skips a fieldless
  line, and at least the `Message` reads, presence check, writes, `count_segments`, group member
  occurrences and the `Peek` reads apply that skip, so `Message` and `Peek` number occurrences
  alike and a write lands on the segment a read names. Code that numbers occurrences from
  `segments()` or from encoded lines does not, for example `actions.copy_segment` at the time of
  this change. Group spans and `split_by_obr` stay positional on purpose, so a fieldless `OBR`
  still opens a group and a split part, and a group edit never reaches into the next order. The
  cost: `len(groups())` can exceed `count_segments("OBR")`, and a group's `ordinal` is then not
  the occurrence `field` reads. A line with even one empty field (`PID|`) is not fieldless, so
  it is an occurrence to `Message` and `Peek` alike. On a body with a bare `PID` before a
  populated one, a `Message` read at occurrence 1 now returns the populated segment where python-hl7's `Message`
  would have returned the empty bare line. `segments()` stays positional and still lists the bare
  line; `delete_segments` still removes it. The blank-line `IndexError` on the raising paths
  (`raise_if_blank_segment_scan`) is unchanged; it turns on an empty line, not a fieldless one.
  One case in the record, `adv:empty-fields`, carries a fieldless line, a lone bare `EVN` that no
  mutation writes to. Its recorded answers still hold, because python-hl7 already read that
  line's fields as `None`; only its count would now be 0, and the record holds no count.
  *(Note 2026-11-13, vault BACKLOG #5928: `actions.copy_segment` now resolves its occurrence
  through `segment_index`, so it numbers occurrences with the skip, as the `Message` reads do. It
  still reads the chosen line from the encoded lines. The `copy_segment` example above describes
  it before this change; the general caveat it illustrates still holds for other code.)*

### Other things that moved with it

- `transports/mllp.py` `reencode_delimiters` walked python-hl7's parse tree. It now calls
  `_builtin_hl7.encode_with_separators`. Before python-hl7 left, the two were compared over 1,870
  input and delimiter pairs, including malformed headers, and none differed. A header whose own
  separators repeat is still refused, as python-hl7 refused it.
- `phi_log_silencer.py` is deleted. It silenced python-hl7's loggers, which wrote whole field values
  at `ERROR`. The built-in parser logs no field value, which `tests/test_logging.py` pins.
- The strict tier is unchanged. `validate()` still builds an hl7apy tree (AC-7).

## Amendment (2026-11-28) — group-scoped occurrence methods (BACKLOG #5917)

`SegmentGroup` has gained methods since this ADR was accepted. They are new API with no python-hl7
counterpart, so they are not part of the preserved contract above. They include at least
`repetitions`, `set`, `set_data` and `add_repetition`, each numbering `occurrence` within the
group. A group's `ordinal` counts a fieldless bare boundary line such as `OBR` alone, and a
`Message` occurrence does not, so a `Message` read or write at `occurrence=group.ordinal` can
silently reach another order, or raise `KeyError`. Use the group's own method instead.
