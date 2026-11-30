# ADR 0030 — Anonymizer / de-identification for the test harness + tee (`messagefoundry.anon`)

- **Status:** **Accepted (2026-06-20) — ratified on the owner's go; built and shipped (PR #440).** The forks below
  (module home, rules model, surrogate strategy, leak-gate reconciliation) were ratified before the build.
- **Built (this ADR):** **shipped (PR #440)** — the pure-stdlib `messagefoundry.anon` package (`hl7.py`/`keying.py`/`rules.py`/`surrogates.py`/`leak.py`, vendored byte-identical to `tee/anon/`) plus the tee `anonymize-captures` subcommand. It layers on already-shipped substrate: the pure HL7 model
  [`parsing/message.py`](../../messagefoundry/parsing/message.py) (`Message.set`/`encode`, MSH-derived
  `_encoding_chars`, repetition handling) and [`parsing/peek.py`](../../messagefoundry/parsing/peek.py)
  (tolerant python-hl7 peek); the surrogate pools + datatype encoders in
  [`generators/_hl7data.py`](../../messagefoundry_toolkit/generators/_hl7data.py) (`FAMILY_NAMES`, `STREETS`,
  `cx()`/`xpn()`/`xad()`/`xcn()`, NANP-reserved fictional phones); the seeded-determinism pattern in
  [`generators/_core.py`](../../messagefoundry_toolkit/generators/_core.py) (`random.Random(f"{seed}|…")`); the
  vendored standalone HL7 reader [`tee/hl7_fields.py`](../../tee/hl7_fields.py); the tee capture/export
  path ([`tee/store.py`](../../tee/store.py) `RelayStore.captures`, [`tee/__main__.py`](../../tee/__main__.py));
  the harness capture sink ([`harness/reconcile/capture.py`](../../harness/reconcile/capture.py)) and
  file-replay loader ([`harness/reconcile/compare.py`](../../harness/reconcile/compare.py),
  [`harness/load/corpus.py`](../../harness/load/corpus.py)); and the publish leak-gate
  [`scripts/security/scan_forbidden.py`](../../scripts/security/scan_forbidden.py) (`FORBIDDEN`).
- **AMENDED 2026-08-06 (BACKLOG #331):** the leak-check's structural gap that §5 / §7 / Consequences
  below called *scoped out / a deferred improvement* is now **built** — high-precision structural
  PHI-shape detectors (dashed SSN, punctuated NANP phone, CX `MR`/`MRN`-typed identifier) over **the
  fields no rule matched**, an unmapped-field **coverage report** (`LeakReport.unmapped_fields`; address
  only, never a value, carried into the `LeakError` on a refusal and exposed via `on_report`), and the
  `token_floor_failure` signal recorded in every report and folded into the fail-closed decision under
  the `require_live_denylist` **opt-in** lever — default off, so a token-less CI/OSS/fork load still
  passes with the structural detectors as the live backstop; a deployment that must refuse on an
  unloaded denylist sets the lever. Mirrored behaviourally-identical into `tee/anon/leak.py`. The
  *aggressive/broad* shape tier (bare-digit DOB/SSN, name-like runs) stays deferred — it
  mass-false-positives on HL7 bodies (§5). This bullet is the single source of the change; the stale
  "deferred" phrasings below point back here.
- **AMENDED 2026-09-28 (BACKLOG #2248): the default map now maps these Safe Harbor date and location
  fields, and the output is NOT Safe Harbor de-identified.** A new `DATE` kind keeps a DTM/TS year and
  fills the rest at the same width (month and day `01`, since strict hl7apy refuses `00`; time and
  fraction zeros; any offset becomes `+0000`, a placeholder rather than a UTC conversion, because a
  real offset leaks the season). It takes **no salt**, so two sides anonymized apart still match,
  and it scrubs a value that is not a valid, in-range timestamp (year 1850-2199) to empty rather
  than pass it through. It maps
  `EVN-2`, `EVN-6`, `PID-29`, `PV1-44`, `PV1-45`, `ORC-9`, `OBR-7` and `OBX-14`. `PID-12` (county) and
  `PV1-3` (location) take the existing `FREETEXT` full-redact, because a CWE county and a PL location
  can carry text. **This adds to the §3 field list and changes none of its ratified choices: the `KEEP`
  set, `MSH-7` included, is unchanged.** Reasons the result falls short of Safe Harbor, at least:
  `MSH-7` keeps the full message time for tee correlation, the order and accession numbers `ORC-2/3`
  and `OBR-2/3` stay unmapped, and so do other date fields. [PHI.md](../PHI.md) §9 is the long form.
- **AMENDED 2026-10-05 (BACKLOG #2330): the follow-ups the #2248 change left open.** The default map
  adds `AIS-4`, `RXA-3`, `RXA-4`, `PR1-5` and `FT1-4` as `DATE`, and `GT1-8`, `IN1-18` and `NK1-16`
  as `DOB`. **`PR1-5` is the one place this touches the §3 `KEEP` set:** §3 keeps the coded clinical
  segments, PR1 among them, and the procedure date is not a code, so the PR1 codes stay `KEEP` and
  only the date is mapped. The `DATE` kind itself gains three behaviours. An `OBX-5` whose `OBX-2`
  is `DT` or `TS` takes it, where the preserve allowlist used to keep the value whole. A six-digit
  value that reads both as `YYYYMM` and as `YYMMDD` is scrubbed to empty. And each field it empties
  is recorded by address in the coverage report. The site-code pass (§5) and its leak-check twin
  skip a field the `DATE` kind filled. The output is still NOT Safe Harbor de-identified, for the
  reasons the bullet above gives. [PHI.md](../PHI.md) §9 is the long form.
- **AMENDED 2026-10-05 (BACKLOG #2645): nine more default rules, from the batch_18 overlay.** The
  default map adds `GT1-16`, `GT1-17`, `GT1-18`, `IN1-5`, `IN1-6`, `IN1-7`, `IN1-11`, `IN1-44` and
  `OBR-35`. **This adds to the §3 field list and changes none of its ratified choices:** `IN1-4`
  stays `KEEP`. That field and the non-standard `DST` segment are in a committed overlay fixture,
  `tests/fixtures/anon/batch_18.anon.toml`, which says why neither is a default.
- **AMENDED 2026-10-12 (vault BACKLOG #3000): what the §2 overlay loader does with a retarget.** A
  retarget of a default path to a different kind loads and is warned about, not refused;
  `retargeted_defaults` lists them. A `drop` blanks the field and does not warn. A different kind
  can leave part of the field as captured. A schema error from the overlay quotes at most 80
  characters of any one key or value, and of the list of unknown keys. **This changes none of the
  §2 ratified choices:** the overlay still only maps a field to an existing kind.
  [PHI.md](../PHI.md) §9 is the long form for the retarget.
- **AMENDED 2026-10-27 (vault BACKLOG #3000, #3493): a retarget is refused now, unless the overlay
  lists it.** This reverses the amendment above on one point: the loader refuses a retarget of a
  default path to a different kind, other than `drop` or `freetext`, unless the overlay also
  names that path in a new `[hl7]` list, `retarget_acknowledged`. A listed retarget loads and is
  warned about. **This changes none of the §2 ratified choices:** the new key selects nothing and
  maps nothing, and the overlay still only maps a field to an existing kind.
  [PHI.md](../PHI.md) §9 is the long form.
- **AMENDED 2026-11-04, SIGNED OFF BY THE OWNER (BACKLOG #1192,
  [ADR 0201](0201-a-messagefoundry-toolkit-distribution-carries-the-authoring-and-development-tooling-out-of-the-engine-wheel.md)
  section 5 and slice 5): the package's home moves out of the engine.** Proposed 2026-10-27. The
  owner signed it off on 2026-11-04, the UTC date of decision record `d20261104T051906109-4feca5`,
  answering in the batch 448 Manager's session. Asked *"Sign the ADR 0030 amendment? It moves the
  de-identification package from messagefoundry/anon/ to messagefoundry_toolkit/anon/ (the tee
  keeps its vendored copy; behaviour unchanged) and withdraws the never-landed CLAUDE.md section 4
  carve-out for anon/..."*, the owner answered *"Sign it (Recommended)"*. The question is quoted as
  that Manager relayed it, elision included; the decision record holds the answer, not the
  question. ADR 0201 was accepted on 2026-09-29 and designs this amendment. Its section 5 says that
  changing this ADR's ratified home needs the owner's sign-off on its own, in its own pull request;
  this bullet records the sign-off. The four items below are ratified. The sign-off builds nothing:
  the package is still at `messagefoundry/anon/`, and every path in this ADR describes the tree
  until ADR 0201 slice 6 moves it. That slice re-points the guards and tests that pin the path, in
  the same change. **Built by ADR 0201 slice 6, after the sign-off:** the two sentences before
  this one describe the tree on the day of the sign-off, and the package now lives at
  `messagefoundry_toolkit/anon/`. So `messagefoundry/anon/` and `messagefoundry.anon`, in this
  bullet and elsewhere in this ADR, name the package's home before the move.
  1. **The home becomes `messagefoundry_toolkit/anon/`**, in the `messagefoundry-toolkit`
     distribution rather than the engine wheel. This replaces the §1 *"engine-owned"* home *"sitting
     beside `parsing/`"*, one of the forks ratified before the build.
  2. **The rule table stays the single authority, and the tee still vendors a copy at
     `tee/anon/`.** ADR 0201 section 5 calls it a byte-identical copy, as §1 does. Not every file
     is: [`tests/test_anon_parity.py`](../../tests/test_anon_parity.py) records which are.
  3. **The parity check re-points to the new path**, in slice 6.
  4. **The carve-out extension is withdrawn.** The Related line and §1 say acceptance extends the
     CLAUDE.md §4 pure-library carve-out from `parsing/` to `anon/`, and §8 and *To resolve on
     acceptance* list that as a doc flip. That flip never landed: CLAUDE.md §4 names `parsing/`
     alone. Once `anon/` is not an engine package there is nothing for the carve-out to cover, so
     the flip is withdrawn rather than left pending. Each of those four places carries a marker,
     and so does the *On acceptance* footer.

  What the package does, its rules, its fail-closed behaviour and its limits are unchanged.
  **One correction here needs no sign-off**, because it records what the tree and an owner ruling
  already say: §1 claimed the harness imports the package, and none does. The correction stands
  where that sentence stood, with markers on the two other places that read as permission.
  > **Superseded text, kept as a record.** Until 2026-11-04 this bullet opened *"AMENDMENT
  > PROPOSED 2026-10-27, AWAITING THE OWNER'S SIGN-OFF"*. After its sentence on ADR 0201's
  > acceptance it read *"Its section 5 also says that changing this ADR's ratified home needs the
  > owner's sign-off on its own, in its own pull request. So the four items below are proposed, not
  > ratified, until that sign-off is recorded in this bullet. This builds nothing either way: the
  > package is still at `messagefoundry/anon/`, and every path in this ADR describes the tree until
  > ADR 0201 slice 6 moves it."*
- **AMENDED 2026-11-10 (BACKLOG #5533): fourteen more default rules, inside segments the map
  already scrubbed.** The default map adds `PID-2` and `PID-21` as `MRN`, `PID-23` (birth place) as
  `FREETEXT`, `NK1-13` (an organization name, whose numeric XON.3 a person name would break) as
  `FREETEXT`, `NK1-30` as `NAME`, `NK1-31` as `PHONE`, `NK1-32` as `ADDRESS`, `NK1-33`
  and `GT1-2` as `ID`, `NK1-37` as `SSN`, and the prior, temporary, pending and prior temporary
  locations `PV1-6`, `PV1-11`, `PV1-42` and `PV1-43` as `FREETEXT`, like `PV1-3`. **This adds to
  the §3 field list and changes none of its ratified choices:** the coded fields of those segments
  stay `KEEP` by omission, and `rules.py` names them with the reason. A field of those segments
  that is neither mapped nor named there still has no rule; the coverage report names it.
- **AMENDED 2026-11-10 (BACKLOG #5532, #5541): the leak-check reads an escaped value decoded.**
  The structural detectors read each unmapped value as written and each of its components and
  subcomponents decoded from its HL7 escape sequences, the parts the engine's `Message` and `Peek`
  readers decode, and the token scan reads the message as written and decoded both ways, by the
  escape character `MSH-2` declares. `Seps` gains that `escape` character. The
  tee's token scan reads the guard's tables at each call rather than a copy taken at import, and
  its no-guard reason no longer claims a refusal: `require_live_denylist` stays the opt-in
  that refuses, as the 2026-08-06 bullet above records. [PHI.md](../PHI.md) §9 is the long form.
- **AMENDED 2026-11-10 (BACKLOG #5534): an identifier surrogate keeps only its issuer.** The
  `MRN`, `ID` and `SSN` kinds fabricated component 1 and kept every other component as captured,
  and kept a non-ASCII letter of the id. They now fabricate every letter as ASCII, keep CX.3 to
  CX.6, CX.9 and CX.10, the components that name who issued the id, and blank the rest: CX.2,
  the check digit, the CX.7 and CX.8 dates, and anything past CX.10. A new `DLN` kind takes
  `PID-20`, a driver's licence rather than a CX: it fabricates the number, keeps the issuing state
  and blanks the expiry. **This changes one §3 choice:** `PID-20` moves from `ID` to `DLN`. An
  overlay that points `PID-20` back at `id` is now a retarget and must list it. Nothing else in
  the `KEEP` set or the field list moves. The leak-check scans the components these kinds keep
  for a dashed SSN and a punctuated phone, as written and decoded, though a rule maps the field,
  so the fields #5533 mapped refuse those shapes as they did unmapped.
- **AMENDED 2026-11-16 (BACKLOG #5533): twenty more default rules of the same class.** The
  default map adds the names `GT1-4`, `GT1-42`, `GT1-45` and `NK1-26` as `NAME`; the ids
  `GT1-19`, `GT1-29`, `NK1-12`, `PV1-5` and `PV1-50` as `ID`; `GT1-46` as `PHONE`; `GT1-24`
  (the guarantor's death date) as `DATE`, like `PID-29`; the birth places `GT1-56` and `NK1-38`,
  the organization names `GT1-21` and `GT1-51`, and `PV1-37` (a discharge location with its
  date) as `FREETEXT`; and `PV1-52` as `PROVIDER`. `MRG-2`, `MRG-5` and `MRG-6` take `ID`, the
  kind of the field each is the prior value of (`PID-4`, `PV1-19`, `PV1-50`). The `ID`, `MRN`
  and `NAME` kinds key a surrogate on the dataset salt, the kind and the whole repetition's text.
  So a prior value in one of these three gets the same surrogate as that value carried as current
  in its pair field of an earlier message, as `MRG-1` does with `PID-3` and `MRG-7` with `PID-5`,
  when it is written identically in both. Two older rules keep no such link, and this amendment
  leaves them as they are. `MRG-3`, the prior account number, takes `MRN`, while `PID-18` takes
  `ID`. `MRG-4`, the prior patient id, is a CX paired with `PID-2`, yet takes `NAME`. `PV1-37`
  is redacted whole, its table-coded location with its date, because no kind rewrites one
  component of a field. **This adds to the §3 field list; §3 named none of these fields.**
- **AMENDED 2026-11-25 (BACKLOG #5533): a third pass.** The default map adds the dates `PID-33`,
  `NK1-8`, `NK1-9`, `GT1-13`, `GT1-14`, `GT1-31`, `GT1-32`, `PV1-25`, `PV1-30` and `PV1-35` as
  `DATE`, and the job titles `NK1-10` and `GT1-49` as `FREETEXT`. `MRG-4` stays `NAME` in this
  pass. `MRN` would key it like `PID-2` and keep its CX.3 to CX.6, CX.9 and CX.10 as captured, as
  every `MRN` field does, where `NAME` rewrites the whole repetition; BACKLOG #5533 leaves that
  choice open.
- **AMENDED 2026-11-29 (BACKLOG #5533): a fourth pass.** The default map adds the job codes
  `NK1-11`, `GT1-50` and `IN2-47`, the job titles `IN2-23` and `IN2-46`, the organization names
  `PD1-14`, `IN1-9`, `IN2-69` and `IN2-70`, the military unit and station `IN2-12` and `IN2-13`,
  the birth place `IN1-52`, the authorization `IN1-14`, and the ids `PD1-10` (a duplicate patient
  id), `IN1-28`, `IN2-1`, `IN2-6`, `IN2-8`, `IN2-10`, `IN2-26` and `IN2-61` as
  `FREETEXT`; the names `IN2-7`, `IN2-9`, `IN2-22`, `IN2-40`, `IN2-49` and `IN2-52` as `NAME`;
  the phones `IN2-50`, `IN2-53`, `IN2-58`, `IN2-63` and `IN2-64` and the v2.7 telecoms `PID-40`,
  `NK1-40` and `NK1-41` as `PHONE`; and the operator `EVN-5` and the verifier `IN1-30` as
  `PROVIDER`. Its ids take `FREETEXT`, not `ID` or `MRN`, and it maps no date, because those kinds
  keep part of the sender's value, the issuer components or the year, which
  `require_full_coverage` refused while the field had no rule. `rules.py` names at least some of
  the fields of those segments left unmapped, on purpose or not yet; `IN1-10` is one, because a
  committed test corpus writes an `id` surrogate there. **This adds to the §3 field list; §3
  named none of these fields.**
- **Decision in one line:** ship a **pure-stdlib, dependency-free `anon` package** that turns real,
  messy HL7 v2 into structurally-faithful **PHI-free** datasets via a **two-layer rule model — a
  declarative field-*selection* map (data) over a code registry of pure surrogate *functions* (logic)** —
  with **deterministic keyed surrogates**; the engine **owns** it beside `parsing/` *(amended: the home moved to `messagefoundry_toolkit/anon/` in ADR 0201 slice 6; see the status banner)* and the tee **vendors a
  byte-identical copy** (mirroring [`tee/hl7_fields.py`](../../tee/hl7_fields.py)), every output proven clean
  by `scan_forbidden` before it can be committed. *(On landing this would be the first built slice of the
  de-id capability PHI.md §9 / CLAUDE.md §9 still call planned-not-built — see §8; the docs only flip on
  code landing, never on ADR acceptance.)*
- **Related:** [ADR 0004](0004-payload-agnostic-ingress.md) (payload-agnostic ingress — the
  `content_type` seam this anonymizer dispatches on); [ADR 0012](0012-x12-edi-codec.md) (the vendor-a-pure-
  codec precedent the tee already follows); [ADR 0010](0010-handler-callable-db-lookup.md) (the one
  sanctioned non-pure input — contrast: the anonymizer is strictly pure); BACKLOG #36 (this item), #14
  (the tee parity relay), #26 (visual/declarative *logic* authoring — declined; this is *not* that);
  [PHI.md](../PHI.md) §9 (de-identification `[ROADMAP]` — on landing this *would be* the first concrete
  slice that flips it) / §7 (redaction is *not* de-id); [CLAUDE.md](../../CLAUDE.md) §9 (de-id planned-not-
  built, centralize the rules) / §8 (read separators from MSH, never string-slice, parse defensively) / §4
  (`parsing/` is the one pure carve-out lib; this ADR extends that carve-out to `anon/` on acceptance
  (*withdrawn, see the status banner*) — dependency direction one-way) / §12 (don't drift to declarative *logic*).

## Context

The highest-value test inputs MessageFoundry can have are **real-world HL7 shapes** — messy, non-
conformant, vendor-quirky messages from an actual feed. Those are precisely the inputs we **cannot
commit**: they carry PHI. The synthetic generators ([`generators/`](../../messagefoundry_toolkit/generators/),
mirroring Synthea) produce conformant messages but not the off-spec shapes that break parsers. BACKLOG
#36 asks for an **anonymizer** that converts captured real messages into **structurally-faithful, PHI-free**
fixtures safe to commit/share/replay — consumed by both the standalone **tee** relay
([`tee/`](../../tee/), #14) and the PySide6 **test harness** ([`harness/`](../../harness/)).

This is the **first concrete consumer** of the de-identification capability that
[CLAUDE.md](../../CLAUDE.md) §9 and [PHI.md](../PHI.md) §9 call **"planned, not built"** — with the
standing rule *"centralize the rules — don't inline ad-hoc de-id logic. Don't reference a framework that
doesn't exist."* That rule binds this ADR: while it is **Proposed** nothing is built, and the PHI.md/CLAUDE.md
flips below are gated on **code landing**, never on acceptance. De-id is also a **distinct** capability: it is
**not** the store cipher and **not** the `safe_exc()`/`redact()` log chokepoint, which PHI.md §7 states
verbatim is *"conservative redaction, **not** de-identification."* This ADR must not conflate them.

The constraint that shapes everything is a **dependency-split asymmetry**:
- The **harness** freely imports the engine (`messagefoundry.parsing`, `.generators`, …) — it already
  imports engine packages directly, so a new `messagefoundry.anon` is an ordinary import for it.
  *(Corrected 2026-10-27: no harness file imports this package; see the correction under §1's
  vendored-copy paragraph.)*
- The **tee** is **deliberately `messagefoundry`-free** (verified: zero `from messagefoundry` imports). It
  **vendors** [`tee/hl7_fields.py`](../../tee/hl7_fields.py) and `tee/mllp.py` precisely so the cutover
  relay can sit on the Epic/Corepoint boundary without dragging in the engine or its attack surface.

So "one shared module both import" is a trap: it would force `tee/ → messagefoundry`, breaking the tee's
standalone invariant. The obvious-but-wrong alternatives — inline the de-id into each tool (banned by §9:
"don't duplicate copy-paste logic in harness/ and tee/"), or let the tee keep its **own** logic port (the
same duplication) — both lose. The pure-stdlib lens makes the resolution: a module small and pure enough
that **vendoring it costs nothing and the rule *table* is the single authority** (engine-side) with a
**parity-pinned copy** on the tee.

## Decision (proposed)

### 1. A pure, dependency-free `anon` package — engine-owned, tee-vendored (additive only)

*(Amended: the home moved to `messagefoundry_toolkit/anon/` in ADR 0201 slice 6; see the status banner.)*

The anonymizer ships as **`messagefoundry/anon/`**: a small, **pure-stdlib** package — no `hl7apy`, no
`python-hl7`, no engine state, I/O, or DB — sitting beside [`parsing/`](../../messagefoundry/parsing/). Like
`parsing/` it is a pure, side-effect-free library, but the §4 carve-out is **verbatim scoped to `parsing/`**
and does **not** automatically extend to a new sibling. Accepting this ADR **amends CLAUDE.md §4** to add
`anon/` to the console carve-out (listed in *To resolve on acceptance*); until then the console may not import
it. *(Withdrawn: the flip never landed, and ADR 0201 moves `anon/` out of the
engine; see the status banner.)* The harness is unaffected — it imports engine packages freely.
*(Corrected 2026-10-27: not this package; see the correction under the vendored-copy paragraph
below.)* Files:

- `anon/rules.py` — the **default field-selection map** (data; §2): `FieldRule(path, SurrogateKind)` rows
  naming *which* HL7 field gets *which kind* of surrogate. No transform expressions — just a field→kind map.
- `anon/surrogates.py` — the **code** half: a registry of **pure surrogate functions** keyed by
  `SurrogateKind` (`surrogate_name`, `surrogate_address`, `surrogate_mrn`, …), each a deterministic
  keyed renderer over pools lifted dependency-free from `generators/_hl7data.py` (*not* `_core.py`, which
  pulls `hl7apy` + the engine validator and so is **not** vendorable). The `_hl7data` encoders
  (`xpn()`→`Family^Given^Middle`, `cx()`, `xad()`, `xcn()`) emit **pre-joined, field-level `^`-strings**, so
  a surrogate composes a whole field's value, not a bare leaf (see the whole-field write constraint in §3).
  Adding a *new* kind of surrogate is writing a Python function here — never a data edit.
- `anon/hl7.py` — a **mutate-capable** MSH-separator field model (read/replace/re-encode + escaping),
  the write-side superset of `tee/hl7_fields.py`. On the **engine/harness** side it delegates to
  [`parsing/message.py`](../../messagefoundry/parsing/message.py) `Message` (already battle-tested:
  `_encoding_chars` returns the delimiters the parser read, whole-field `set()` assigns the surrogate's `^`-joined value
  verbatim, `repetitions()` handles repeating fields); the vendored tee copy carries an **equivalent stdlib
  re-encoder** so the tee needs no engine import. These two re-encoders are **behaviourally parallel, not
  byte-identical** — a divergence risk called out in Consequences.
- `anon/__init__.py` — the public surface: `anonymize(raw: str, *, dataset_key: str, rules=DEFAULT_RULES) -> str`
  and `leak_check(text: str) -> list[Hit]`. Sketch of the surface:

```python
# anon/rules.py  — DATA: which field → which kind of surrogate. No transform expressions.
class SurrogateKind(StrEnum):
    NAME = "name"; ADDRESS = "address"; MRN = "mrn"; SSN = "ssn"; PHONE = "phone"
    DOB = "dob"; ID = "id"; PROVIDER = "provider"; FREETEXT = "freetext"; KEEP = "keep"

@dataclass(frozen=True)
class FieldRule:
    path: str               # "PID-5", "MRG-1" — a whole-FIELD HL7 address, never a component or byte offset
    kind: SurrogateKind     # selects a pure surrogate function; KEEP = leave intact

DEFAULT_RULES: tuple[FieldRule, ...] = (...)         # the frozen default map (§3)
def load_rules(overlay: Path | None) -> tuple[FieldRule, ...]: ...   # default ⊕ anon.toml
                                                                     # parser permits ONLY path→kind/keep/drop;
                                                                     # any other key is rejected at load (§2)

# anon/surrogates.py  — CODE: how a surrogate is produced, one pure function per kind.
SURROGATES: dict[SurrogateKind, Callable[[str, DatasetContext], str]] = { ... }
```

**The tee vendors a byte-identical copy** at `tee/anon/` (mirroring how `tee/hl7_fields.py`/`tee/mllp.py`
were vendored), kept in sync by a CI parity check — the same discipline the tee already lives by. The
harness's [`CaptureSink`](../../harness/reconcile/capture.py) anonymizes only when its caller passes it
an anonymizer function, and no harness file imports the package. The shipped
`python -m harness.reconcile capture` passes none, so it writes the bodies it receives as they
arrive. The tee runs the rules by a parity-pinned vendor copy.

**CORRECTED 2026-10-27 (BACKLOG #1192; see that item's status-banner bullet):** the paragraph
read, after its first sentence, *"The **harness imports `messagefoundry.anon` directly** (it already
imports `parsing`/`generators`). This is the **asymmetric resolution**: both sides run the *same
rules*, the harness by import, the tee by a parity-pinned vendor copy."* No harness file imports the
package. The owner ruled on 2026-10-12 (BACKLOG #3006 part 3) that such an import gives way to the
record's claim that no file outside the package imports it, and an author who needs the package
waits for its move. `tests/test_dependency_boundaries.py` refuses an import of it from the source
trees it walks, the harness among them.

### 2. The rule model: field-*selection* is data, surrogate *production* is code (the load-bearing call)

A de-id rule has two halves, and the project identity dictates which half is which:

- **WHICH fields are scrubbed and WHAT *kind* of surrogate each gets** is **data** — the declarative
  `DEFAULT_RULES` field map (`FieldRule(path, SurrogateKind)`), optionally overlaid by an `anon.toml`. This
  is *config*, in the same sanctioned category as [`connections.toml`](0007-gui-manageable-connections-toml.md)
  transport config: a deployment customizing *which* PHI fields to scrub is data the way a connection's
  destination is data. §9 *requires* this centralization ("centralize the rules").
- **HOW a surrogate is produced** (the actual XPN/XAD/CX value, escaped, in the field's native datatype,
  keyed for consistency) is **code** — the `SURROGATES` registry of **pure Python functions** keyed by
  `SurrogateKind`. Authoring a *new* kind of surrogate is writing a function, not editing a rule.

This split is the **§12-safe line, and it is a sharper line than a single "declarative rule table" draws**.
The field map is pure *selection* — it can say "PID-5 → `NAME`" but it **cannot express a transform**: there
is no expression language, no field arithmetic, no conditionals, no `Filter`/`TransformStep`. The overlay
`anon.toml` may only *map a field to an existing `SurrogateKind`* (or `keep`/`drop`); it can never define new
behaviour. This incapability is **enforced by the loader**, not merely intended: `load_rules` validates each
overlay entry to permit **only** a `path → SurrogateKind` (plus `keep`/`drop`) and **rejects anything else at
load** — so the data layer is provably incapable of becoming a declarative *logic* surface. The moment a rule
needs to *do* something new, that is a code change in `surrogates.py`. It never touches `pipeline/`, never
enters a Router/Handler, and is tooling-side only ([CLAUDE.md](../../CLAUDE.md) §1/§4/§12 — code-first *logic*;
data only for config/shaping). **This shapes test data, not message routing.**

**Default rule set + override + per-deployment customization.** `DEFAULT_RULES` ships frozen in
`anon/rules.py` and is the recommended scrub map (§3 lists it). A deployment overrides via an optional
`anon.toml` in the run directory: `[hl7.fields]` adds/retargets a field to a `SurrogateKind`; `[hl7.keep]`
drops a field from scrubbing. **A site can add fields to scrub, but the leak-check (§5) is the fail-closed
backstop only for *known tokens* if its map under-scrubs** (a missed field with no denylisted token is not
caught — §5) — the overlay widens or narrows *selection*, never the surrogate logic.

### 3. Structure-preserving surrogates (replace, don't blank) — keyed and deterministic

Default behaviour is **`surrogate`, not `redact`**: PHI fields are replaced with **realistic synthetic
values of the same HL7 datatype** so field widths, repetitions, component grammar, and routing keys still
exercise the pipeline. The surrogate *functions* (the `SURROGATES` code registry, §2) draw from the
**vendored `_hl7data.py` pools** (`FAMILY_NAMES`, `STREETS`+`CITIES` as coherent `(city,state,zip)` tuples,
NANP-reserved fictional phones) rendered by `cx()`/`xpn()`/`xad()`/`xcn()`.

The **default field map** (`DEFAULT_RULES`) scrubs the standard PHI fields and `KEEP`s the routing/coded
ones: PID-3/4/18 (`MRN`/`ID`), PID-19 (`SSN`), PID-20 (`ID`; *amended 2026-11-10, #5534: `DLN`*), PID-5/6/9 (`NAME`), PID-7 (`DOB`), PID-11
(`ADDRESS`), PID-13/14 (`PHONE`); **MRG-1 (`MRN`), MRG-3 (`MRN`), MRG-4 (`NAME`), MRG-7 (`NAME`)** so an A40
patient-merge does not leak the prior MRN/name; NK1-2 (`NAME`), NK1-4 (`ADDRESS`), NK1-5/6/7 (`PHONE`),
**NK1-3 relationship `KEEP`** (table-coded, not identifying); GT1-3 (`NAME`), GT1-5 (`ADDRESS`), GT1-6/7
(`PHONE`), GT1-12 (`SSN`); IN1-16 (`NAME`), IN1-19 (`ADDRESS`), IN1-36/49 (`ID`), IN2-2 (`SSN`), IN2-3
(`FREETEXT`), **IN1-2/3/4 plan/company codes `KEEP`**; PV1-7/8/9/17 (`PROVIDER`), PV1-19 (`ID`); PD1-4
(`PROVIDER`); ORC-12/OBR-16/OBR-32 (`PROVIDER`); OBX-5 (`FREETEXT`, free-text observations only), OBX-16
(`PROVIDER`); NTE-3 (`FREETEXT`). **MRG-1 shares the `MRN` surrogate keying with PID-3** (same
`field_kind`), so across the merge pair old→old-surrogate and new→new-surrogate map consistently and the
merge linkage survives. **MSH-7/9/10/12 are `KEEP`** so tee correlation + parity-diff (#14) and
routing/validation realism survive, and the coded clinical segments (DG1/AL1/PR1) are `KEEP`.
*(AMENDED 2026-09-28, #2248: the event, visit, order and observation dates plus `PID-12` and `PV1-3`
were added to this list; see the status banner. AMENDED 2026-10-05, #2330: eight more date fields
were added, `PR1-5` among them, and the PR1 codes are still `KEEP`. AMENDED 2026-11-10, #5533:
`PID-2/21/23`, `NK1-13/30/31/32/33/37`, `GT1-2` and `PV1-6/11/42/43` were added; see the status
banner. AMENDED 2026-11-16, #5533: `GT1-4/19/21/24/29/42/45/46/51/56`, `NK1-12/26/38`,
`MRG-2/5/6` and `PV1-5/37/50/52` were added.)*

**Free-text default = full redaction.** `OBX-5` and `NTE-3` carry narrative that *commonly embeds
identifiers* (name/MRN/DOB/phone) which field-level surrogation cannot reach, and the leak-check (§5) only
catches *denylisted tokens*, not a stray real MRN in prose. So the **`FREETEXT` default is a blunt
full-redact** (replace the narrative wholesale), and a deployment may opt a field into surrogation via
`anon.toml` only with eyes open. Free-text is the **primary residual-leak surface** the leak-check backstops
but cannot fully cover (§5, Consequences).

All substitution goes **through the parsed model + re-encode**, **never raw string slicing**
([CLAUDE.md](../../CLAUDE.md) §8). Because the `_hl7data` encoders emit **field-level `^`-joined** values, a
`FieldRule.path` is a **whole-field** address (`PID-5`, `MRG-1` — never a component like `PID-5.1`) and the
surrogate is applied via `Message.set`'s **verbatim whole-field write**: it reads MSH-1/MSH-2 separators and
assigns the `^`-joined value as the field's components. (That write path rejects an embedded field separator,
and the repetition separator when rep-scoped — surrogate encoders never emit those.) Component-level scrubbing
of a single subfield would need a per-component surrogate emitting a bare leaf; that is **out of scope** (§7).
Parsing is **tolerant** (python-hl7 peek path on engine side / vendored splitter on tee side), **never strict
hl7apy** — the whole point is to preserve quirks, and a non-conformant message must still de-id (anonymize
what's reachable; **fail closed** = withhold + error, never emit un-anonymized).

### 4. Consistency + the re-identification hazard

Consistency is **deterministic keyed pseudonymization**: the surrogate for a value is
`Random(f"{dataset_key}|{field_kind}|{original_value}")`-seeded, so the **same MRN → same surrogate within
one dataset** (cross-message ordering/merge, e.g. A40 with MRG-1 keyed identically to PID-3, stays testable)
without storing any map.

**R6 — no persisted pseudonymization map.** A persisted original→surrogate map *is* a re-identification key
and *is* PHI; this design **never writes one** (see *Reproducibility* below and Option 4). Any in-memory
original→surrogate cache lives only for the run's lifetime, is classified PHI-equivalent, and is **never
written beside the output, never committed, never logged** ([PHI.md](../PHI.md) §9 / §1 threat model). No
original→surrogate pair is ever emitted together with `dataset_key`.

**`dataset_key` is a per-run secret salt.** It is drawn from `secrets.token_bytes`/`os.urandom` with **≥128
bits** of entropy, held **only in process memory**, classified **PHI-equivalent** (it is itself a
re-identification key for the keying construction), **never written / logged / committed**, and
**discarded at run end**. Keying is **one-way** (a keyed hash, no inverse), so no surrogate can be
inverted to its original. *(This ADR was written against a seeded-PRNG construction; the shipped one is
a keyed BLAKE2b -- see the correction below and `messagefoundry/anon/keying.py`.)*

**Irreversibility was salt-dependent rather than cryptographic WHEN THIS ADR WAS WRITTEN. THAT IS NO
LONGER THE IMPLEMENTATION.** The paragraph below described a `random.Random` seed derived from a
string, which is not a keyed hash, so brute-force resistance rested entirely on the salt never being
persisted or logged and on **no `(original, surrogate)` pair ever leaking alongside `dataset_key`** --
within a run, with a small surrogate pool, reversal was feasible if the salt or a plaintext pair
leaked. It closed by saying that if true cryptographic brute-force resistance were later required, the
seed derivation should switch to an HMAC or BLAKE2 keyed hash.

**That switch was made.** The shipped keying is a **keyed BLAKE2b** under the per-dataset salt
(`messagefoundry/anon/keying.py`), so the "not a keyed hash" premise no longer holds and the *To
resolve on acceptance* question it raised is answered. **Read the construction from `anon/keying.py`
rather than from this paragraph.** The operational rules it states are unchanged and still binding:
the salt is never persisted or logged, and an `(original, surrogate)` pair must never leak alongside
`dataset_key`.

**Reproducibility model.** The per-run random salt means the **same real message anonymized twice yields a
*different* fixture** — good for one-shot exports, but it makes a regenerated "committable anonymized
dataset" (§6 harness) **non-deterministic across runs** (a diff of regenerated fixtures will churn). The
choice — random-per-run (non-reproducible output, strongest re-id posture) vs a pinned-per-dataset salt
(reproducible commits, weaker posture because the salt must be retained) — is left to the owner pass; this
ADR **defaults to random-per-run** and flags the tension. A pinned salt, if chosen, is itself a
re-identification key and falls under R6's handling.

Errors carry field **names/types**, never the cleartext value (no `f"failed on PID-5 value {x}"`); inside the
engine/console lean on `safe_exc()`. The standalone tee has **no** `safe_exc()`/`RedactionFilter` (those live
engine-only in [`redaction.py`](../../messagefoundry/redaction.py), PHI.md §7), so the vendored tee path
carries its **own minimal exception discipline** (field names/types only) — see §6.

### 5. Leak-check: `scan_forbidden` is the single authority, with a parity-pinned tee copy, gating fail-closed

Every anonymized dataset is run through the **reconciled forbidden-token set** *after* anonymization and
**before** it may be written to any shareable location — **fail-closed** (a single surviving forbidden token
blocks the whole output). The mechanism, spelled out so the SoT claim is honest:

1. **One authoritative token list.** The `FORBIDDEN` set in
   [`scan_forbidden.py`](../../scripts/security/scan_forbidden.py) becomes an **importable module-level
   constant/function** (today it is a CLI script with two callers — `publish.ps1` and the pre-commit hook;
   making it importable is net-new work, not mere "exposure").
2. **Fold in the drifted copy.** `tests/test_load_config.py`'s `_FORBIDDEN_SUBSTRINGS` (adds the
   estate-vendor tokens) **and** its
   site-code pattern are merged into the authoritative list, and `test_load_config.py` imports the
   merged SoT (its divergent copy is **deleted**). This collapses the two drifted engine-side sources into one.
3. **The tee vendors the token *table*** under the §1 byte-parity CI check. So the honest count is **one
   engine-side authority + one parity-pinned tee copy** — *not* literally one file, but one authority with a
   byte-identical, CI-enforced fork (the same hedge §1 uses for the code). The parity check covers the
   **token list**, not just the code.

**Two coexisting match modes, not one replacing the other.** A **new, separate** case-insensitive
**substring** match mode is invoked **only by the anonymizer's `leak_check` over message bodies** — where
fail-closed-on-false-positive is acceptable and safer than missing `^ACMEHOSP^` inside a field (which the
publish-prose `\b…\b` word-boundary form misses). The existing **publish/pre-commit path keeps its `\b`
word-boundary regexes** over staged source/config files — substring matching is **not** a global change to
the publish guard. (Caveat for the owner pass: a bare site-code substring over HL7 bodies — dense with
6-digit timestamps/order numbers/set IDs — will mass-false-positive; it must be anchored to a field/component
boundary or kept prose-scoped before it lands in the body-scan path. Some short tokens may likewise
false-positive on unrelated synthetic IDs; on an anonymizer's *output* a fail-closed false positive is the
safer error, but the trade-off is real — flagged below.) This is non-negotiable: **anonymization that
silently misses a field is worse than none** — though note the limit in the next paragraph.

**What the leak-check does and does not catch.** `scan_forbidden` detects **known partner/site tokens**, not
*structural* PHI: it has no MRN-shape, SSN-shape, DOB-shape, phone-shape, or name detectors. So a field whose
PHI the rule map **missed** sails through the fail-closed gate *clean* unless that field happens to contain a
denylisted token — a real MRN is not a denylisted string. **Rule-map completeness is therefore the primary
control; the leak-check backstops known *strings*, not missed *fields*.** Adding structural detectors
(MRN/SSN/DOB/phone shape, NANP-reserved vs real) to the post-anon check as a *true* field-level backstop was a
candidate improvement — **built in BACKLOG #331** (AMENDED 2026-08-06; see the status banner): the
high-precision set (dashed SSN, punctuated NANP phone, CX `MR`/`MRN`-typed id) scoped to the UNMAPPED fields,
plus an unmapped-field coverage report (`LeakReport.unmapped_fields`) recorded on every pass and surfaced on
a refusal or via the `on_report` hook. The broad-shape tier stays scoped out (below).

### 6. Integration points

- **Tee — anonymize on export.** A **new** subcommand `tee anonymize-captures` (NOT folded into the body-
  free `tee export`, whose PHI-safe-by-construction contract is load-bearing *(amended
  2026-11-13, #5637: export is body-free but not PHI-safe, because a log row's `detail` can carry
  partner ACK text that names a patient; the corrected statement is
  [TEE-RELAY.md, Export for review](../TEE-RELAY.md#export-for-review-incl-ai-analysis))*): reads
  `RelayStore.captures(direction="corepoint_copy")`, pipes each `CaptureRow.raw` through `tee.anon.anonymize`,
  runs `leak_check`, and on a clean pass writes de-identified bodies (`--out`). **Precondition:** captures
  are written **only when the relay ran with `--capture-bodies`** (the body table is empty otherwise), so the
  subcommand must **error clearly when no captures exist** rather than silently writing an empty corpus. It
  **composes with** the test-data-only banner + `scan_forbidden` (anonymize is how you *earn* the right to
  leave test-data-only — gated by the leak-check, never bypassing the guard). **stdout/stderr discipline:**
  the path must **not echo input bodies or any pre-anon field value**; exceptions carry field names/types
  only (the tee's own minimal redaction, §4); the only normal output is the de-identified file. **Do not
  redirect raw-capture processing logs to any committed/CI sink** (mirrors [CLAUDE.md](../../CLAUDE.md) §9 on
  dryrun/generate output).
- **Harness — anonymize on capture + send.** Insert `anonymize` at the single
  [`CaptureSink._write`](../../harness/reconcile/capture.py) choke point so persisted JSONL carries
  de-identified `raw` (latin-1 round-trip preserved). Add a **file-backed corpus source** feeding
  `Corpus.next()`'s existing MSH-10 restamp so the harness can **send a committed anonymized dataset**.

### 7. Scope

**In:** HL7 v2 first (the migration need). **Seam, not built:** dispatch on `content_type` ([ADR
0004](0004-payload-agnostic-ingress.md)) so X12 (`parsing/x12/`)/FHIR/raw plug in later — never HL7-parse a
non-HL7 body. **Out:** statistical expert-determination de-id, free-text NLP scrubbing (NTE-3/OBX-5 narrative
default to **blunt full-redaction**, §3 — not entity-level NLP), **per-component (bare-leaf) surrogates** (the
default encoders are field-level `^`-joined, §3), an **aggressive/broad structural PHI search** (bare-digit
DOB/SSN, name-like alpha runs — the mass-false-positive tier; note the *high-precision* unmapped-field
detectors in the leak-check were **built in #331**, AMENDED 2026-08-06, §5), and any
re-identification/linkage tooling.

### 8. Relationship to the planned de-id framework

On landing, this **would become** the de-id framework's **first bounded slice** — a *test-data* anonymizer,
not the full enterprise pipeline. **While this ADR is Proposed nothing is built**, so it does **not** yet flip
[PHI.md](../PHI.md) §9 from `[ROADMAP]` to built — that flip, and the lockstep CLAUDE.md §9 / §4 (carve-out;
*withdrawn, see the status banner*) and PHI.md §12/§13 edits, happen **only when the code lands**, never on acceptance (CLAUDE.md §9: "don't
reference a framework that doesn't exist"). The rule table is **designed to be reusable** as the future
AI-assistant `deidentified` data-scope source (PHI.md §9 forward-links to it on landing).

## Options considered

1. **Vendored pure-stdlib module + duplicated copy (CHOSEN) vs a shared installable package both import vs the tee keeping its own logic.** A shared `messagefoundry`-package import would force `tee/ → engine`, killing the standalone invariant the cutover relay depends on. The tee keeping its *own* logic is the copy-paste duplication §9 bans. **CHOSEN:** a module pure enough that vendoring is free, with the **rule table as the single engine-side authority** and a CI parity check pinning the copies byte-identical — duplication of *bytes* under one authority, not duplication of *logic*. **Rejected** both alternatives.
2. **Two-layer model — data field-map over code surrogate functions (CHOSEN) vs a single all-declarative rule table vs pure code-only rules.** A *single declarative table* that also encoded surrogate behaviour (an `action`/transform column, conditionals) is the seductive middle and the **§12 trap** — it grows into a de-id *DSL*, declarative *logic* authoring we declined (#26). *Pure code-only* (every rule a Python function, no data layer) honours §12 but fails §9's "centralize/inspect the rules" and makes per-deployment field customization a code edit. **CHOSEN:** split them — **field *selection* is data** (like [ADR 0007](0007-gui-manageable-connections-toml.md) transport config, overlay-able, inspectable, leak-auditable) and **surrogate *production* is code** (a registry the overlay can only *select* from, never extend, **enforced by the loader** rejecting any non-`path→kind`/`keep`/`drop` key). The data layer is provably incapable of expressing a transform, so the §12 line holds tighter than a single table would. **Rejected** both the all-declarative table and the all-code form.
3. **Surrogate substitution (CHOSEN) vs blank/redact.** Blanking destroys field widths/repetitions/routing keys — the exact shapes the fixtures exist to exercise. **CHOSEN** datatype-faithful surrogates from the existing `_hl7data.py` pools. **Rejected** redaction as the default (kept only as the per-rule action for free-text, which defaults to full redaction — §3).
4. **Per-run salted keyed pseudonymization (CHOSEN) vs a persisted consistency map vs a fixed global key.** A persisted map *is* PHI and a re-identification key — **forbidden by design (R6, §4)**. A fixed key makes surrogates brute-forceable back to originals. **CHOSEN** an in-memory, per-run-salted seed (CSPRNG, ≥128 bits, discarded at run end): consistent within a dataset, irreversible across runs (salt-dependent, not cryptographic — §4), nothing persisted. **Rejected** both. (Reproducibility tension and an optional HMAC/BLAKE2 upgrade noted in §4 / *To resolve on acceptance*.)
5. **Reuse + reconcile `scan_forbidden` (CHOSEN) vs a new anonymizer-private denylist.** A second denylist is exactly the drift that already bit the repo (the `test_load_config.py` set diverged from `FORBIDDEN`). **CHOSEN** one reconciled engine-side authority (importable, folding in the test copy + the site-code pattern, that test deleting its fork) with a parity-pinned tee copy, and a **separate body-only substring match mode** (the publish/pre-commit path keeps `\b` word-boundary). **Rejected** a private list.
6. **Vendor `_hl7data.py` pools (CHOSEN) vs a new dep (e.g. Faker) vs importing `generators/`.** Importing `generators/` is impossible for the tee (`_core.py` pulls `hl7apy` + the engine). Faker is a new runtime dep, not vendorable into the dependency-free tee, and unjustified when conformant pools already exist. **CHOSEN** lifting the pure pools/encoders — **zero new dependencies**. **Rejected** Faker and the cross-package import.

## Consequences

**Positive**
- **Zero new runtime dependencies.** Pure stdlib + a lift of already-pure pools; the tee stays
  `aiosqlite`-only-plus-stdlib, the engine gains no dep. Satisfies the §5/§7 minimal-dependency gate with
  nothing to vet.
- **Tee standalone invariant preserved.** No `messagefoundry` edge added to `tee/`; the vendor-a-pure-module
  pattern is the one the tee already proves with `hl7_fields.py`/`mllp.py`.
- **Structure-faithful, replayable fixtures.** Surrogates keep widths/repetitions/grammar and never touch
  MSH-7/9/10/12/correlation keys, so #14 parity-diff and A40 merge logic (PID-3 ↔ MRG-1, keyed identically)
  still exercise on the de-identified set.
- **One reconciled denylist authority.** The fail-closed leak gate makes a "silently missed *token*" a build
  failure, and folding the two drifted denylists into one importable authority fixes a latent drift the repo
  already recorded.

**Negative / risks**
- **PHI-leak risk in the anonymizer's own paths.** It processes raw PHI by definition; a careless log/error
  could leak the **input** body, a pre-anonymization field, or the in-memory surrogate cache (PHI under R6).
  The §4/§7/§9 "no full body, no field value in an exception" rules are a **hard invariant** the build must
  honour — input stays off stdout/logs, errors carry field *names* only, output is gated behind the
  leak-check; the standalone tee carries its **own** minimal redaction (no engine `safe_exc()`).
- **Leak-check catches tokens, not structural PHI.** `scan_forbidden` detects known partner/site **strings**,
  not MRN/SSN/DOB/name *shapes*, so a field the rule map missed passes the "fail-closed" gate clean unless it
  contains a denylisted token. **Rule-map completeness is the primary control**; the leak-check is necessary,
  not sufficient. Free-text (OBX-5/NTE-3) is the **highest-risk residual** — hence its full-redact default
  (§3). **AMENDED 2026-08-06 (#331):** high-precision structural detectors over the UNMAPPED fields plus an
  unmapped-field coverage report are now **built** (that deferral is closed; the broad-shape tier stays
  deferred, §7) — rule-map completeness remains the primary control.
- **Vendored-copy drift — bytes *and* behaviour.** Two copies can diverge; the rule/surrogate/token *files*
  are mitigated by a CI **byte-parity** check (the existing tee discipline) under one authority. But the
  engine-side `anon/hl7.py` (delegating to `Message`) and the tee's **standalone stdlib re-encoder** are
  **behaviourally parallel, not byte-identical** by design — byte-parity cannot pin their escaping/repetition/
  MSH-separator semantics. A divergence (e.g. `O'Brien`, a repetition `~`) would silently yield *different*
  surrogates from the *same* rules. Mitigation: a **shared golden corpus** (same input → same anonymized
  output) run against **both** consumers, not just the byte-parity check on the data files. Real maintenance
  cost — the accepted price of the tee's standalone posture.
- **Reproducibility vs re-id posture.** Random-per-run salting (the default) makes regenerated "committable"
  fixtures non-deterministic across runs (diffs churn); a pinned-per-dataset salt would be reproducible but
  must be retained and is itself a re-identification key (R6). Tension flagged for the owner pass (§4).

**Out of scope (deferred / explicitly NOT promised)**
- X12/FHIR/raw anonymization (seam left per ADR 0004; **not** built — never HL7-parse a non-HL7 body).
- Statistical/expert-determination de-id, k-anonymity, and free-text **NLP** scrubbing depth (NTE-3/OBX-5
  default to blunt full-redact only — §3).
- Per-component (bare-leaf) surrogates and structural PHI detectors in the leak-check (§3/§5).
- Any re-identification, linkage, or persisted pseudonym-map capability — **forbidden by design (R6, §4;
  [PHI.md](../PHI.md) §9 / §1 threat model)**.
- A pipeline/Router/Handler de-id surface — this is tooling-side only and is **not** a declarative-logic
  precedent (§12).

## To resolve on acceptance

- [ ] Confirm `messagefoundry/anon/` (engine-owned) + `tee/anon/` (vendored byte-identical, CI-parity-checked)
      as the home *(amended: the home moved to `messagefoundry_toolkit/anon/` in ADR 0201 slice 6; see the status banner)* — vs a single installable package — and that the rule *table* is the named engine-side
      authority with a parity-pinned tee copy.
- [ ] Ratify the **two-layer rule model** — declarative field-*selection* map (data, overlay-able by
      `anon.toml`) over a code `SURROGATES` registry — as the §12-safe line, and confirm `load_rules`
      **validates the overlay to permit only `path → SurrogateKind`/`keep`/`drop`** (rejecting anything else
      at load, so the §12 incapability is parser-enforced).
- [ ] Ratify `DEFAULT_RULES` (the field list in §3), especially the **MRG-1/3/4/7 additions** (A40 merge,
      MRG-1 keyed identically to PID-3), the `FREETEXT` **full-redact** default for OBX-5/NTE-3, and the
      `KEEP` set (MSH-7/9/10/12, NK1-3, IN1-2/3/4, coded clinical segments) so correlation + routing realism
      survive.
- [ ] Approve the **`scan_forbidden` reconciliation**: make `FORBIDDEN` importable; fold in
      `test_load_config.py`'s tokens + the site-code pattern and **delete that test's divergent copy**; add a
      **body-only** substring match mode (publish/pre-commit stays on `\b`); **anchor or prose-scope the site-code pattern**
      before it touches the body scan (6-digit false-positive risk). This **touches owner-managed publish-guard
      config**, so it needs an explicit owner pass.
- [ ] Confirm the **CSPRNG (≥128-bit), in-memory-only, discarded-at-run-end** keying, the no-re-id-map rule
      (R6), and the **reproducibility model** (random-per-run default vs pinned-per-dataset) — and whether an
      HMAC/BLAKE2 keyed-hash upgrade is required for cryptographic brute-force resistance.
- [ ] Confirm the integration surfaces: `tee anonymize-captures` (new subcommand, **not** folded into
      `tee export`; requires `--capture-bodies`; errors when no captures exist; no raw bodies to stdout/CI),
      harness `CaptureSink._write` hook, and the file-backed corpus source.
- [ ] Approve the **doc lockstep, gated on code landing (not acceptance):** add `anon/` to the CLAUDE.md §4
      console carve-out (*withdrawn, see the status banner*); flip PHI.md §9 `[ROADMAP]`→built; update CLAUDE.md §9 and PHI.md §12/§13.

---

*On acceptance: build `messagefoundry/anon/` + the vendored `tee/anon/` behind the standard quartet gate
(`ruff format --check` · `ruff check` · `mypy messagefoundry` · `pytest` with `QT_QPA_PLATFORM=offscreen`),
add the vendored-copy byte-parity CI check (covering the rule/surrogate/token files) plus a shared golden
corpus run against both re-encoders, reconcile `scan_forbidden`, then — on that code landing — perform the
PHI.md §9 / CLAUDE.md §4 (*withdrawn, see the status banner*) / §9 doc flips and move this ADR's README row to Accepted.*
