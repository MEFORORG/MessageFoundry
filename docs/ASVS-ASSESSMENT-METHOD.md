# ASVS assessment method

| | |
|---|---|
| **Standard** | OWASP ASVS **5.0.0**, pinned to release tag `v5.0.0_release` |
| **Target level** | **Level 3** (cumulative — L1 + L2 + L3) |
| **Nature** | Point-in-time, **AI-assisted self-assessment by source review.** Not a certification, accreditation, passed audit, or penetration test. OWASP certifies nobody. |
| **Scope** | Declared positively in §2 |
| **Status** | Method of record from 2026-08-01 (ADR 0156) |

> **Why this document exists.** ASVS 5.0's assessment chapter is *"deliberately not prescriptive"* and
> supplies **no verdict rubric**. What it does supply is a stability mechanism: disclose a repeatable
> method, declare scope positively, report **every requirement checked rather than exceptions only**,
> and give a written rationale for anything non-applicable or unimplemented.
>
> This document is that disclosure. It exists because the absence of a written rubric measurably cost
> us: three cells (11.7.1, 3.7.3, 5.4.3) changed verdict in one day purely because two assessors
> applied different unwritten rules to the same code.

---

## 1. Verdicts

**ASVS 5.0 defines three verdicts: verified, exception, and non-applicable-with-rationale.** The
strings *"partially implemented"* and *"not implemented"* appear nowhere in it. Everything below
beyond those three is **our local extension**, and is defined here precisely because the standard
does not define it — an undefined grade is one two assessors will apply differently.

| Verdict | Meaning | ASVS-native? |
|---|---|---|
| `pass` | The requirement's **verb** is satisfied by a **shipped default**, or by a gate that **refuses to start** when the precondition is absent | yes (*verified*) |
| `fail` | **No implementing control exists in any configuration** | yes (*exception*) |
| `na` | The requirement does not apply to this product on the declared scope. **A written rationale is mandatory** | yes — and the rationale is the one **"must"** in ASVS's assessment chapter |
| `partial` | A control exists but ships off, warns instead of refusing, or covers only part of the in-scope surface | **local extension** — see §1.1 |
| `needs-review` | Examined, but the verdict is genuinely contested or blocked on a decision | **local extension** |
| `unverified` | **Not re-verified against the requirement text.** The cell carries a verdict from an earlier assessment that reasoned from the verb *as paraphrased in our own scorecards*, never from the pinned text at a known commit | **local extension** |

### 1.1 The decision procedure — apply in order

Ambiguity is resolved by taking the **first** rule that matches, not by judgement.

1. **Does the requirement apply to this product on the declared scope (§2)?**
   No → **`na`**, and write the rationale. No rationale, no `na`. Rule 1 scopes out a whole
   requirement, never one limb of it, and a cell grades every limb (§1.1b). §1.1d says how a limb
   that applies only when a feature is used is graded.
2. **Has this cell been read against the ASVS requirement text at a known commit?**
   No → **`unverified`**. *This is not a Pass.* **CAUTION:** It is also **not** "nobody looked" — the earlier
   lineage graded these cells. What it graded them against was a paraphrase, because the ASVS 5.0.0
   text was not held anywhere in the project until 2026-07-31. So an inherited verdict is a verdict
   about a restatement of the requirement, which is why it has to be re-derived rather than trusted —
   and why re-verification moves some of them. §3.1 says what a cell's two verification stamps
   record. A cell that has a full read on record and is owed another (§3.1) has been read against
   the text, so this rule does not catch it for that reason. That sentence is the Manager seat's
   reading, and not an owner ruling.
3. **Does code implementing the requirement's verb exist anywhere in the tree, reachable by any
   configuration?**
   No → **`fail`**. Where the verb asks what the documentation defines, §1.1c says which text
   counts. It does not pick the verdict.
4. **Is the verb satisfied by a shipped default, or by a gate that refuses to start when the
   precondition is absent?**
   Yes → **`pass`**. *"It can be configured" is never a pass. A signed relaxation is never a pass.*
   The **shipped default** earns the verdict, so a cell is graded on it. A relaxation an operator can
   author, such as a per-connection attestation that survives `[security].enforcement = enforce`,
   does not by itself hold a cell at `partial`. It is recorded as a delta in the cell's residual
   (§2.2, *One posture column only*). Owner ruling R5 of 2026-09-24 decided this. Ruling R8 of the
   same date held that R5 binds over a later same-day answer on this rule. That answer was about an
   operator acknowledgement that clears a default-on startup refusal. R8's chosen option, *"R5 binds
   (Recommended)"*, describes that case: *"The shipped default is graded, and the acknowledgement is a
   recorded delta."* R5 and R8 both leave open what "signed" means above. Owner question (a) on vault
   BACKLOG #2006 asked whether R5 also reaches a setting an operator authors without declaring any
   relaxation. The owner answered no on 2026-09-27, in session to a Manager seat, for the cells
   still held on that question. In the ruling's words, *"A silent weakening keeps the cell at
   partial. Once the engine at least warns, R5 applies."* This rule reads that answer generally. R5
   does not reach a setting an operator can weaken silently, so the delta sentence above does not
   cover one. The vault #2006 banner records that answer. The record for R5 and R8 is the
   `MessageFoundry-vault` repository's `docs/security/ASVS-OWNER-RULINGS-2026-09-24.md`.
5. **Otherwise** → **`partial`**: the control exists, but it ships off, warns rather than refuses, or
   covers part of the surface.
6. **If two assessors following 1–5 disagree** → **`needs-review`**, with the disagreement recorded.
   Forcing a premature verdict is what produces flip-flop; parking it is cheaper and honest.

### 1.1a An off-by-default control cannot reach a `pass` — owner ruling, 2026-08-16

**Rule 4 stands, and it is strict.** Asked directly whether the rubric should be relaxed, the project
owner ruled on **2026-08-16** that it should not: *"it can be configured" is never a pass*, and an
off-by-default control can **never** be graded `pass`. The §1.3 tie-breaker stands with it. The ruling
was applied to the record on the same date, and the owner accepted the consequence in advance — that
applying it moves at least one cell **down**, which is a §2.2 cause-4 movement and not a regression.

This subsection exists because rule 4 was being read correctly and then argued around. Three arguments
recur; all three are now settled.

1. **"The feature ships off, but every control inside it is unconditional."** That is **rule 5**, not
   rule 4 — first ruled on 2026-08-05 and re-affirmed by the 2026-08-16 ruling. A control whose internal
   quality is beyond reproach still does not run on a shipped default, and rule 4 asks about the
   default. The implementation's quality belongs in the residual; it does not move the verdict.
2. **"On the default there is no exposure, because the risk and the control appear and disappear
   together — so a `partial` grades a harm that cannot occur."** Rejected. This is the **vacuity
   argument**, and accepting it would make rule 4's first limb unfalsifiable: *every* off-by-default
   control removes its own trigger, so the argument is available to all of them and discriminates
   between none of them. A property predicated of an object the shipped default never creates is not
   *satisfied*. Since the owner ruling of 2026-10-11 (§1.1d), that sentence covers an object that
   some configuration of the shipped artifacts can create. An object that no configuration can
   create is §1.1d's case.
3. **"No code change could improve the cell, so a `partial` manufactures a phantom remediation item."**
   Rejected as a ground, and usually **false on the facts** as well. Before offering it, name the change
   that would make the verb hold on a stock install and say why it is impossible. Flipping a default,
   moving an optional dependency into the base dependency set, and adding a gate that refuses to start
   are all bounded, ordinary product work — and where such a change exists the remediation is real, so
   the item filed against it is not phantom.

**What rule 4's second limb actually requires.** It is *"a gate that refuses to start when the
precondition is absent"* — a **startup** refusal, of the whole instance. Two near-misses do not qualify,
and both have been argued here:

- **A warning is not a refusal.** Logging loudly at startup and then continuing is rule 5's second limb
  *verbatim* ("warns rather than refusing"), so a cell whose only startup-time response to the missing
  precondition is a log line lands **on** rule 5 rather than merely failing to earn rule 4.
- **A request-time error on a registered route is not a startup gate.** A route that exists and answers
  `400` or `503` because a component is missing describes a **feature being absent**, which is precisely
  the state rule 5 grades. Rule 4's limb is about an instance declining to run at all.

**A default-on startup refusal that an operator acknowledgement clears is not a third near-miss.** It
is graded on its default refusal, and the acknowledgement is recorded as a delta. That is owner ruling
R8 of 2026-09-24, quoted in rule 4 (§1.1).

**Two consequences for how this is written down.** First, the owner also directed that the
off-by-default defaults themselves be changed, filed as ordinary product work in the ledger and
described as product changes rather than as assessment findings. Second, **this document records the
rule and deliberately not a list of the cells it moves**: an enumeration of affected requirements over a
closed, published requirement set hands out the complement by subtraction, so the rule is public and the
per-requirement verdicts stay in the record of record.

### 1.1b Rule 1 scopes out a whole requirement, never one limb of it — owner ruling, 2026-09-24

**Every limb of a requirement stays in scope whenever the requirement does.** A limb is one of the
separate things a single requirement asks for. Rules 2 to 6 then grade the whole requirement with
every limb in it.

At least one cell used an unwritten "rule 1a". It scoped out one limb as host substrate and graded the
cell on the limbs left. Such a cell could record a `pass` on evidence that covers only part of the
requirement.

The project owner rejected rule 1a on 2026-09-24. The owner also declined a milder form: scope the limb
out, disclose it, and cap the cell below `pass`. The record is ruling R2 in the `MessageFoundry-vault`
repository's `docs/security/ASVS-OWNER-RULINGS-2026-09-24-BATCH128.md`.

**The rejected "rule 1a" is not §1.1a.** §1.1a is the 2026-08-16 off-by-default ruling on rule 4, and
it stands.

**Three questions R2 left open are answered by Manager decision (2026-10-11).** Engine PR 1488 wrote
R2 into this section and routed four questions it did not decide. The batch 309 Manager seat
answered the first three under the owner's driver rule, which tells that seat to decide calls like
these itself. They are not owner rulings, and the owner may overturn any of them. The record is
MD-19, MD-20 and MD-21 of `docs/security/ASVS-MANAGER-RULINGS-2026-10-11-BATCH309.md`, pending in
the `MessageFoundry-vault` repository on vault branch `b309-rulings-and-cells`. §1.1d answers the
fourth.

1. A reverse proxy that the assessed posture (§2.2) names cannot meet a host-substrate limb. The
   proxy is not one of the five software artifacts that §2 assesses, so a cell grades what those
   artifacts ship. The one route to `pass` for such a limb is an engine gate that refuses to start
   when the limb's precondition is absent. That is rule 4's second limb, and §1.1a says what it
   requires. A gate that an operator's declaration clears falls under rule 4's text on relaxations
   and ruling R8 (§1.1). This decision does not extend them.
2. R2 recorded no accepted consequence, though §1.1a's ruling did. This decision states one, and the
   owner has not accepted it. A limb that only the host substrate can meet never reaches `pass`
   unless an engine gate of the kind item 1 names exists. Neither does its cell. This decision rules
   out `pass` and nothing more: rules 2 to 6 still pick the verdict. A cell that moves down for this
   reason is a §2.2 cause-4 movement.
3. R2 does not reach the 5.4.3 row in §1.2. R2 bars scoping out one limb, and that row scopes out the
   whole requirement under rule 1. The row already says its verdict depends on the enterprise
   covering those paths. It is closed by owner decision (2026-08-02), and R2 gives no ground to
   reopen it.

### 1.1c What counts as documentation: a docstring or a code comment does not (owner ruling, 2026-10-08), and the method's reading of what does

Some requirements ask what the application's documentation defines. This subsection says which text
an assessor may count for them.

**Text must pass two tests to count as documentation.** A reader can reach it without opening the
source code. It also states the rule in words a reviewer can compare with the code. The two lists
below settle the cases they name. At least these count:

- a page under the project's `docs/`;
- an ADR;
- command help text that itself states the rule.

At least these do not count:

- a docstring, unless a command prints it as help, as the 2026-10-09 ruling below says;
- a code comment;
- a bare option name;
- an error message, because a reader reaches it only by breaking the rule.

**A docstring that a command prints as its help counts (owner ruling, 2026-10-09).** How the reader
reaches the text decides. A docstring that `--help` shows counts, if it states the rule. The same
docstring read only in the source code does not.

**Which lines are the owner's own words.** The owner ruled on the docstring and the code comment in
these words: *"No, neither counts"*. The first test, reach without opening the source code, is in
the option the owner chose. The second test, words a reviewer can compare with the code, is this
method's reading and not the owner's words. The help-text line is the reading of the Manager seat
that took the ruling, reached after adversarial review. The owner was told of it when ruling on
docstrings and code comments, and did not rule on it. On 2026-10-09 the owner was asked whether a
docstring printed by `--help` counts, and chose the option labelled *"It counts when printed as
help (Recommended)"*. The owner chose that label. The Manager seat wrote the options, and
*(Recommended)* is the seat's mark. The paragraph above gives the option's description, which the
Manager seat wrote and the owner chose with the label. The other lines are the reading of the
Manager seat that took the ruling, and not the owner's words.

**Why documentation is read more widely than prose pages.** ASVS 5.0 allows it. Its front matter
says a security decision may be written in a document that developers refer to. It also allows one
*"documented and implemented in a common code library"*, where every developer must use that
library. It treats both as meeting the aim. The passage is in `0x03-What-is-the-ASVS.md`, fetched at
the pinned release tag `v5.0.0_release`, under the §2.1a rule for citing prose. Only the quoted
words are verbatim, so read the passage before relying on the rest. The two tests above are this
section's line, and the standard does not draw it. The line is narrower than the passage, which
also accepts a decision kept in shared code.

**What these rulings do not decide.** They leave at least these alone:

- This section applies to requirements that ask what the documentation defines. That scope is the
  Manager seat's reading, and not the owner's words. The section does not change what counts as
  evidence that a control exists: code and tests remain evidence (§3).
- This section lists what counts and what does not. The 2026-10-08 ruling supplied two items of
  the do-not-count list, the docstring and the code comment. The 2026-10-09 ruling added that a
  docstring printed as help counts, if it states the rule. The rest is the Manager seat's reading.
  Rules 1 to 6 still grade the cell, and neither ruling says which verdict follows when no text
  counts.
- Other text can sit on both lists, such as a docstring rendered into a page under `docs/`. The
  2026-10-09 ruling covers only the docstring printed as help.
- Whether a page that counts is accurate is still the assessor's to check against the code.

The first ruling was given in session on 2026-10-08, after adversarial review, and the second on
2026-10-09. Both are recorded on pull requests in the `MessageFoundry-vault` repository, and in
the rulings file there, `docs/security/ASVS-OWNER-RULINGS-2026-10-08-BATCH206.md`. As in §1.1a, this document records the rule and deliberately not a
list of the cells it moves.

### 1.1d A conditional limb is met when no configuration can reach its condition (owner ruling, 2026-10-11)

Some requirements carry a limb that applies only when a feature is used: *if Y is used, then the
software must do Z*. R2 (§1.1b) keeps every such limb in scope. This section says how a cell grades
one.

1. If no configuration of the shipped artifacts can reach Y, the limb is met.
2. If some configuration can turn Y on, grade the limb under §1.1a, which grades the shipped default.

Branch 2 does not skip a rule. Rules 2 to 6 still run in order, and §1.1a governs where Y ships off.

This ruling does not say whether operator-authored Router or Handler code counts as a
configuration. That code can import any library. Until someone decides it, a cell whose verdict
turns on that question is `needs-review`, the verdict §1 gives a cell blocked on a decision.

Four limits come with the two-branch rule.

1. Only a limb is met this way. A requirement can be conditional as a whole. If no configuration
   can reach its Y, it still goes to rule 1, as the 10.5.5 row in §1.2 does. If some configuration
   can turn that Y on, rule 1 does not fire.
2. The vacuity argument in §1.1a item 2 does not reach a Y that no configuration can create. That
   item now says so.
3. Show that Y is unreachable with an instrument, and never assert it. The instrument must answer
   that question and not a narrower one. A search for one token shows only that the token is absent
   (§3). At least one cell in the record carried an unreachable claim that a later pass found false.
4. Applying the rule raises at least one cell. That is a §2.2 cause-4 movement, and no code changed.
   As §1.1a explains, this document records the rule and deliberately not the cells it moves. The
   owner rulings file below names that cell.

**One consequence is flagged, and nobody has decided it.** Limit 1 may change the rule under which
at least one cell is graded today. That cell is a candidate for a re-read. The owner rulings file
named below names it.

**Which parts are the owner's.** On 2026-10-11 the owner was asked about the two-branch rule above.
The question said adversarial review had upheld it with amendments. Two of the three options
adopted the split. The owner chose the one that also raises a cell, not the one that holds the cell
at `needs-review`. The four limits are those amendments. Their wording is the
batch 309 Manager seat's, after adversarial review, and the owner was not asked about them one by
one. Some text here is neither the ruling nor its amendments. It is this section's reading, added
in code review. At least these passages are that reading:

- the paragraph after the two branches, and the one on operator-authored code;
- in limit 1, the words *"If no configuration can reach its Y"*, and the last sentence;
- in limit 3, the two sentences on what the instrument must answer;
- the cause-4 sentence in limit 4, and the flagged consequence.

The ruling was given in session. Its record is B309-R3 of
`docs/security/OWNER-RULINGS-2026-10-11-BATCH309.md`, pending in the `MessageFoundry-vault`
repository on vault branch `b309-rulings-and-cells`.

### 1.2 Worked examples — the ones that actually broke

These are the real disputes. They are here so the next assessor reaches the same answer.

| Cell | Verdict | Which rule, and why |
|---|---|---|
| **5.4.3** | `na` | **Rule 1, and it moved for the same reason 11.7.1 did.** Antivirus scanning of inbound content is an **enterprise-provided** control — the deploying organisation's AV/EDR/ICAP stack over the drop directory, the SFTP landing zone and the upload path — so the verb's subject is outside the declared scope of §2. **NOTE:** Previously scored `fail` under rule 3 and cited here as the worked example of one, on the reasoning that *a scan hook exists but its only shipped implementation is `_no_scan` and there is no configuration key at all, so an operator must author the scanner*. **That reasoning is still true of the code** — it simply answers rule 3's question, and rule 1 runs first. ⛔ **This `na` is WEAKER than 11.7.1's and its rationale says so on the cell:** the engine *does* ship a scan seam, so this is a control the product **could** implement, which makes the verdict conditional on the enterprise actually covering those paths. It therefore carries a **deployment requirement**, and a consult to test that premise on outbound-initiated SFTP pulls is filed in the ledger. **CLOSED by owner decision (2026-08-02); do not re-derive it.** |
| **15.2.5** | `partial` | Rule 5, **not** rule 3. `[sandbox].mode` ships `off`, but `subprocess` mode is real and was verified by executing it. A working control that ships off. |
| **11.7.1** | `na` | **Rule 1 — the hardest call in this table, and it moved.** The verb is *"full memory encryption is in use"*: a property of the **CPU, firmware and hypervisor**, not of the software artifacts in §2. Outside the declared scope, so rule 1 fires before rule 3 is ever reached. **The objection this has to answer, because it is a good one:** ADR 0152's rungs 1–2 *do* ship in-engine, so the engine is not silent on this cell. But that code **reports on and gates against** the platform property — it never provides it. Reporting is not implementing (§2's first guard). **NOTE:** Previously scored `fail` under rule 3 and cited here as the worked example of one. That reading was not wrong on its own terms; it answered *"does code implement the verb"* without first asking *"is the verb's subject in scope"*, and rule 1 runs first. **This cell has moved four times in eighteen days — it is CLOSED by owner decision (2026-08-02); do not re-derive it.** ⛔ It buys **no** Level 3 claim: see §2.1. |
| **3.7.3** | `pass` | **Rule 4 — and this row is CORRECTED 2026-08-16.** It stood here as the table's worked example of a rule-3 `fail`, on the reasoning that there was *one off-site navigation, a bare 303, no interstitial and no cancel*. That described the code accurately when it was written. The interstitial was then **built**, and the record has carried this cell as `pass` since 2026-08-03 while this row went on saying `fail` — a worked example teaching the wrong answer for thirteen days. `[security].external_link_interstitial` ships `True` and `[security].organization_domains` ships **empty**, which is the strict position, so every absolute off-site destination is interstitialed out of the box and the verb is satisfied by a shipped default (`messagefoundry/config/settings.py:3743,3746`). **No live worked example of rule 3 remains in this table** — 5.4.3 and 11.7.1 both left it under rule 1 — and that is said plainly rather than patched with a substitute, because a stale example is worse than a missing one. |
| **10.5.5** | `na` | Rule 1. The requirement is conditional — *"**when using** OIDC back-channel logout"* — and the precondition is false and unreachable by configuration. **Building it would create applicability.** |
| **12.2.2** | `na` | Rule 1. No external-facing services on the declared scope. *Also a scoping error worth remembering: this row spent months scoring 12.3.1's verb.* |
| **12.3.1** | `partial` | Rule 5. Raw TCP and X12 cannot speak TLS in any configuration — but a substantial control exists elsewhere (TLS-by-default store hop with a refusing gate), so partial coverage, not rule 3. |

### 1.3 Standing tie-breakers

- **Default to the worse verdict** when uncertain. An unearned pass is the failure this method exists
  to prevent.
- **A verdict is only as good as its anchor.** No `pass`, `partial` or `fail` without evidence (§3).
- **Never reason from a paraphrase.** Quote the requirement's `req_description` from the pinned
  corpus before judging. Scoring a cell against a remembered or restated verb produced three wrong
  verdicts, one of which had stood for three assessment cycles against a requirement ASVS **deleted**.

---

## 2. Scope, declared positively

Per ASVS's guidance, stated as what **is** included rather than what is excluded.

**Included:** the MessageFoundry engine, the web console, the IDE extension, the test harness
(`harness/`, distributed separately as the harness wheel), and the operator-run scripts, assessed as
source, at a named commit, against **all 345 ASVS 5.0.0 requirements** at **Level 3**. The
operator-run scripts are `scripts/service/` and any script the
operator documentation tells a deployer to run; the rest of `scripts/` (CI, development, ASVS, benchmark, coordination and release
tooling) is not included, and neither is `tee/`, the tee relay.

Each part of that rests on an owner ruling of 2026-10-02, recorded in the vault as
`docs/security/ASVS-OWNER-RULINGS-2026-10-02-1130.md`:

* **R1** brought the harness in.
* **R3** answered *"Only operator-run"* for `scripts/`, choosing the option the scope sentence above
  states. Outside `scripts/service/`, its excluded kinds are categories of function, not directory
  names, so a script elsewhere is classified by whether the operator documentation tells a deployer
  to run it, not by the folder it sits in.
* **R4** answered *"No"* for `tee/`, the tee relay. It ships in no wheel, and it is outside the
  scope although `docs/TEE-RELAY.md` tells a site to run it.

`samples/config`, the example site configuration, is out of the scope, by owner ruling of
2026-10-12. That ruling is R5 of `docs/security/ASVS-OWNER-RULINGS-2026-10-12-3050.md`, in the
vault. R8 of the same file confirms it, asked with the code defaults below in its premise. The
directory ships in no wheel. The ruling names that directory only; the scope sentence above
classifies the rest of `samples/`. In-scope code still points at `samples/config` by default: at
least the engine CLI's `--config` default, the IDE extension's config directory setting, and
`scripts/service/install-service.ps1`. That code is graded as in-scope code. The samples it loads
are not assessed as shipped code, because R8 declined the option that would have made them so.

**`scripts/service/measure-store-access.ps1` is in, by owner ruling of 2026-10-05.** That ruling is
R1 of `docs/security/ASVS-OWNER-RULINGS-2026-10-05-112.md`, in the vault. It replaced a Manager's
reading under R3 of the 2026-10-02 file, and that file's R3 text still puts the script out. The
earlier reading rested on `docs/DANGEROUS-FUNCTIONALITY.md`, which then called the script *"A CI
measurement, not a deployment step"*. The option the owner chose said its writer had not read that
reason. The ruling governs all the same, and reopening it is the owner's call. The script sits
under `scripts/service/`, so the scope sentence above covers it with no exception. A cell graded
while the script was read as out is stale on this point until someone re-reads it.

**One file is classified by a Manager's reading, not by the owner, and the owner may overrule
it.** That reading is recorded in the 2026-10-02 vault file, under R3. The file is out:

* `scripts/security/scan_forbidden.py` is the CI and pre-commit leak gate.
  `messagefoundry_toolkit/anon/leak.py` loads it by path for the anonymizer's leak check, but no
  shipped engine code path calls that check. Until ADR 0201 slice 6, `anon/leak.py` itself, and
  the hazard of a by-path load, were engine code and stayed inside the scope through the engine.
  Slice 6 moved them into the `messagefoundry-toolkit` distribution, which the **Included** list
  in section 2 does not name. Whether they are still in scope is OPEN, and it is the owner's to
  settle. Until the owner rules, the by-path load of this file is UNASSESSED: this reading kept
  the file out on the ground that the load stayed in scope through engine code, and that ground
  went with the move. **The reading covers engine call paths only.** The harness's `CaptureSink` takes an optional anonymizer, and its code comment suggests
  wiring `anonymize_checked` there, which would reach the same load from the harness. The vault file
  names that wiring as a reason to revisit this reading; until someone does, treat it as open.

**The boundary that phrase implies, stated explicitly because it decides verdicts.** The subject of
this assessment is those five **software artifacts**. It is not the host, the hypervisor, the CPU, the
firmware, or the network the operator deploys onto. Where a requirement's **verb** names a property of
that substrate rather than of the software, the requirement is outside the declared scope and takes
`na` under rule 1 — with the rationale written, as always.

**This is ASVS's own principle, not a local invention.** Verbatim from `0x03-What-is-the-ASVS.md` at the
`v5.0.0` tag:

> "Conversely, ASVS generally excludes requirements that are not directly relevant to the application or
> **where configuration is outside the application's responsibility**. For example, DNS issues are
> typically managed by a separate team or function."

**WARNING: Do not over-read that, and do not reach for the fork clause to do this job.** The same chapter says
organizations are *"strongly encouraged to create an organization- or domain-specific fork that adjusts
requirements"* — but its worked examples of omission are **technology-not-used** (*"omitting irrelevant
sections (e.g., GraphQL, WebSockets, SOAP, if unused)"*), which is the functionality-based shape, and
**forking changes what you are claiming conformance TO**: your tailored ASVS, not stock ASVS 5.0. This
project does **not** fork. It applies rule 1 against a positively-declared scope, which is narrower,
cheaper to defend, and leaves the conformance target unchanged.

Two guards on that boundary, because it is exactly the kind of clause that grows to swallow
inconvenient cells:

* **Shipping code that *reports on* a platform property is not the same as *providing* it, and neither
  direction is decisive on its own.** A cell does not become in-scope merely because the engine
  observes the substrate; nor does it leave scope merely because the substrate is involved. Ask what
  the **verb** requires to be true, and of what.
* ⛔ **This boundary does not shrink the conformance claim's denominator.** A requirement excluded here
  is still a requirement OWASP assigns to Level 3. See §2.1.

### 2.1 What an out-of-scope cell does NOT buy

**It does not preserve an unqualified Level 3 claim.** Two facts, both from ASVS 5.0.0 itself:

* **4.0's clause that an organization excluding requirements "may still claim full ASVS compliance"
  was DROPPED in 5.0.** The 5.0 text says only that non-applicability must be noted in the report.
  There is no longer any standard text saying a documented exclusion preserves a compliance claim, and
  a rationale that cites the older wording is citing a superseded standard.
* **OWASP does not certify anyone — but it does retain normative authority over the requirement SET.**
  It assigns each requirement to a level. So a Level 3 claim that silently omits a requirement OWASP
  places at Level 3 is non-conformant **on OWASP's own terms**, regardless of how well-argued the
  exclusion is.

**Therefore:** scoping a cell out is a statement about *what was assessed*, never a statement that the
level was achieved anyway. Any published attestation must say which requirements were excluded, or say
something weaker than "verified at Level 3". Writing `na` in the record and "Level 3 verified" in a
brochure is the failure mode this section exists to prevent.

### 2.1a ⛔ The pinned corpus cannot settle a question about ASVS's *prose*

**A corpus that cannot express a class of claim cannot refute one.** `[scorecard].corpus_sha256` pins
the ASVS **requirements** — `req_id`, text, level. It carries **no chapter prose**: no assessment
guidance, no scoping discussion, no definitions. So a claim about *what the standard says* outside a
requirement's own text is **structurally uncheckable** against it, and every check will come back clean.

This is not hypothetical. A false statement — *"ASVS reserves non-applicable for functionality-based
exclusions"* — survived **two independent assessors** and reached a signed-adjacent risk-acceptance
block, because every one of them verified against the corpus and the corpus had nothing to say. What
`0x03` actually says is the opposite: it excludes requirements *"where configuration is outside the
application's responsibility."* One fetch of the chapter settled it; no amount of corpus checking could
have.

**So: to cite ASVS prose, fetch the chapter at the `v5.0.0` tag and quote it verbatim.** Never
paraphrase it from memory, from an earlier assessment, or from another agent — and never treat a green
corpus check as evidence about a claim the corpus cannot represent.

### 2.1b "Approved", in a V11 cryptography verb, means Appendix C status A — not the NIST list

**This is the standing definition. State it here and cite this section; do not restate it.** It is an
instance of §2.1a: which list "approved" binds to is a claim about chapter prose, so the pinned corpus
cannot settle it and every corpus check comes back clean.

The V11 chapter says so in its own words, fetched at the `v5.0.0` tag and quoted verbatim:

> "provides more in-depth technical information about the requirements in Appendix C ... includ[ing]
> algorithms and modes that are considered 'approved' for the purposes of the requirements in this
> chapter."

**Read the appendix's status column, and read the Restrictions cell beside it.** Status **A** is
approved; **L** is legacy, restricted by the text in its own row; **D** is disallowed for any
cryptographic purpose. A row's restriction binds only where the row says so, so an **L** mechanism is
not automatically out of every use.

**Substituting the NIST list is a live error with a measured cost.** It graded a keyed BLAKE2b
de-identification seed as unapproved through three successive assessment passes. BLAKE2b is status
**A** in the appendix's general-use hash table with an empty Restrictions cell. The corroborating
consequence: the same appendix approves argon2id for password storage, and argon2's core permutation
**is** BLAKE2b, so a NIST-only reading has the standard mandating a KDF built on a primitive it
disapproves. The measurement, and the wrong fix it nearly bought, are recorded once at BACKLOG #1171.

### 2.2 A count movement is not a posture movement — read the counts accordingly

**The single most misreadable thing this method produces is a change in the bucket totals.** Counts move
for four different reasons, and only one of them means the software got better:

| The count moved because… | Did the posture improve? | What actually happened |
|---|---|---|
| A control was **built or turned on by default** | **Yes** | The verb is now satisfied by shipped code |
| A cell was **re-verified against the requirement text** for the first time (`unverified` → anything) | **No** | The survey advanced. A cell moving `unverified` → `pass` is a *discovery* — or a paraphrase-based grade being corrected — never an improvement |
| A **scope boundary was stated** (→ `na`) | **No** | The requirement left the denominator. Identical code, smaller question |
| A **rule was applied more carefully** (re-grade in either direction) | **No** | The assessment got more accurate. Some of these move *down* |
| **The standard moved** (a new ASVS release changes requirement text, levels, or the requirement count) | **No** | The denominator changed. Zero code changed and zero assessment work happened — and this is the cause most easily mistaken for the survey advancing |

**The worked example, and it is recent.** On 2026-08-02 the fail count went **3 → 2** when 11.7.1 was
scoped out under rule 1. **Zero lines of engine code changed.** A reader comparing only the fail counts
across those two days would conclude a defect was fixed; nothing was. The rationale is on the cell and
the boundary is in §2, but neither is visible to someone reading a total.

**⛔ And the converse is true, and worse: a posture movement with NO count movement.** Everything above
teaches you to interrogate a number that *moved*. The more dangerous class **hides in stillness** — code
changes, an evidence anchor drifts off the line it was pinned to, and the recorded verdict quietly stops
describing the code. **The total does not move at all.** Stability reads as "nothing to see."

This is not hypothetical and it is not cause 4. Cause 4 is a deliberate act — someone re-read a cell and
graded it better. This is an evidence pointer breaking **on its own**, while every reader sees a total
that looks fine. Measured on this project on 2026-08-02: **seven anchors across six cells had drifted**,
and not one bucket total moved. Nobody could have caught it from a number. You catch it **only** if a
gate is watching, which is the entire reason the drift gate exists (ADR 0156).

**Three obligations follow, and they are cheap:**

1. **Never report a bucket total as a trend without naming which cause moved it.** "Fails went from 3
   to 2" is not a finding. "One cell was scoped out; no code changed" is.
2. **When a count improves, state what would have had to happen for it to mean an improvement, and
   whether that happened.** Same discipline as a negative control: a number that can only go one way is
   not measuring anything.
3. **A stable count is not evidence of a stable posture unless the anchors were re-verified in the same
   pass.** Report the drift check alongside the total, or you are publishing the freshness of the last
   check rather than of the software. **WARNING: Always state the pinned ASVS version with any total**, so a
   denominator change shows up as a version change instead of as progress — the corpus is pinned by
   digest in `[scorecard]`, and a 5.0.x patch release would move requirement text and counts on its own.

**NOTE: This cuts against us more often than for us, which is why it is written down.** The survey is
incomplete, so most future movement will come from cause 2 — cells being re-verified against the
requirement text for the first time — and the aggregate will get *worse* before it gets better as
`unverified` cells resolve into real verdicts. **That is the survey working, not a regression**, and it
should be reported as such rather than defended against.

**NOTE: And state the debt in the right words.** `unverified` measures **re-verification debt**, not
unassessed surface. Describing those cells as "never examined" or "nobody has looked at them"
overstates the deficit and misdescribes the lineage: they were graded, repeatedly, against a
paraphrase. The honest phrasing is *"N of 345 verified against the pinned requirement text; M carry
verdicts not yet re-verified against it."*

**The configuration assessed** — one posture, not a matrix:

> On-premises single hospital · private network, never internet-facing · SQL Server store · operator
> console behind a TLS-terminating reverse proxy on the hospital LAN · `data_class = phi` under
> `[security].enforcement = enforce` · authentication on · RBAC deny-by-default · data plane bound to
> a NIC so partners can send HL7.

**One posture column only.** A previous two-posture (A/B) split was retired because cells were scored
under one frame and carried into another, leaving at least one cell's bucket **unrecoverable from the
record**. Where a verdict would differ under a documented opt-in, the default is scored and the delta
is recorded in the cell's residual — never as a second column.

**What that posture says about OPTIONAL COMPONENTS, written down because it was being left to
inference.** The posture names components that a default install does **not** carry — *"SQL Server
store"* needs the `sqlserver` packaging extra, so the assessed configuration is demonstrably not a bare
`pip install messagefoundry`. Read the posture as exhaustive **in both directions**: an optional
component the posture **names** is present, and one it does **not** name is at its default, which for a
packaging extra means **absent**. Without that rule an assessor may silently assume whichever install
set makes a cell easier to grade, and the two readings disagree about exactly the cells §1.1a governs.

---

## 3. Evidence

ASVS expects per-requirement, artifact-backed evidence, and states that merely running an
off-the-shelf tool is insufficient. It equally endorses **purpose-written tests** — *"testable using
automation ≠ running an off the shelf tool"* — so the anchors below are squarely within its intent.

**Every non-`unverified` cell carries at least one anchor**, machine-verified on every commit
(ADR 0156):

- **Presence anchor** — `path` + `line` + an `expect` **token** that must still resolve. A token
  rather than a bare line number, so ordinary edits above it do not thrash every anchor.
- **Absence claim** — a `pattern` that must return nothing **plus a `positive_control` that must
  still match.** A grep naming the wrong token returns zero and reads exactly like proof; five
  residuals of record died that way, and two of my own greps did in a single day. **An absence claim
  without a live positive control is void**, regardless of what the pattern returns.

**Residual prose sits outside the anchors.** No gate checks the `file:line` citations inside a
`residual`; like an anchor's `line`, they are navigation aids. A residual that lists where a gap
still stands follows [SDS-3.9](Secure_Development_Standards.md): it states how the list was derived,
or is worded as a floor.

**`reviewed_by` and `reviewed_at`** are recorded on every verdict, so staleness is visible and a
verdict can be traced to the pass that set it.

**`reviewed_by` is a short structured value** (owner ruling 2026-09-27, BACKLOG #2168): who
reviewed the cell, at which engine ref, and on which date. Free text about the review goes in a
separate `review_notes` field.

`reviewer` is the label of the pass that last set or held the verdict, copied as written. It is not
a unique identity, and it does not name an independent second reviewer. A date inside a label is
part of the label. Where an owner ruling decided the verdict, the pass that applied the ruling is the
reviewer, and the ruling stays in `review_notes`.

```toml
reviewed_by = { reviewer = "a named pass", ref = "5ccff7cb3", date = "2026-09-24" }
review_notes = "what the pass read and why the verdict held"
```

All three keys are required, and no other key is allowed. `reviewer` is one line of at most 80
characters. `ref` is a git commit id of 7 to 40 lowercase hex characters, and `date` is
`YYYY-MM-DD`. When the record does not show a part, that part is the literal `"unrecorded"`,
lowercase and exact. Never reconstruct a value to fill it. The verifier refuses a malformed table and
names the cell.

A table counts as recording a reviewer when `reviewer` names one, or when `review_notes` is not
blank. A table whose `reviewer` is `"unrecorded"` with no notes records nobody, so the reviewer gate
treats it like a missing `reviewed_by`: an owner closure or a `[[reviewer_exception]]` entry must
cover it, or verify refuses it.

A plain-string `reviewed_by` is the retired legacy form. The record is migrated, so the verifier
refuses one when it loads the record and names the cell. The writer, `scripts/asvs/apply.py`,
refuses to write one. A blank string is not the legacy form: it loads, and the reviewer gate treats
it like a missing `reviewed_by`. One tool reads old copies of the record from before the migration:
`scripts/asvs/anchor_provenance.py` reads anchors, not reviewers, so it loads a legacy string as
review notes with no reviewer rather than refusing the record.

### 3.1 The verification stamps name the last full read — owner ruling, 2026-10-08

**A cell's `last_verified` date and `verified_at` commit name the last full read of the cell.** A
full read covers every limb of the requirement (§1.1b) and every ground the current verdict rests
on, read at that commit. History text the cell retains need not be re-derived.

At least these passes leave both stamps alone:

- **A partial re-read keeps both stamps.** A partial re-read reads only what a change touched and
  carries the other grounds forward unread. It records its own date and engine commit inside its own
  dated layer, which is the dated entry the pass adds to the cell's prose.
- **A pass that only repairs anchors or refreshes line numbers moves neither stamp.**

**A partial re-read that set or held the verdict becomes the reviewer (owner ruling,
2026-10-09).** This follows the `reviewed_by` text in §3 as written. A partial re-read that
re-derived the verdict, or deliberately held it, becomes the reviewer. A pass that only repairs
anchors does not.

**A cell whose current grounds are newer than its last full read keeps its stamps and is marked
as owed a full re-read (owner ruling, 2026-10-09).** The stamps stay at the last full read. The
cell carries a dated note that its current grounds are newer and that a full re-read is owed. A
ledger row is filed for those re-reads.

**Holding the verdict means changing a ground (owner ruling, 2026-10-09).** A partial re-read holds
the verdict, in the paragraph headed *A partial re-read that set or held the verdict*, only if it changed what the cell says about a ground, or why a
ground holds. A pass that weighs something new against a cell, finds it changes none of the cell's
grounds, and says the verdict stands does not hold the verdict, so it does not become the reviewer.

**Two consequences, in the Manager seat's reading.** A `reviewed_by` date can be later than
`last_verified`, and that is not an error. For a cell owed a full re-read, the stamps name an
earlier full read and not a read of every current ground. The dated note is what tells a reader
so. That case is the exception to the opening rule of this section.

**What the owner approved.** On 2026-10-08 the owner approved this statement of the rule: *"the
stamps name the last full read of every ground the verdict rests on; a partial re-read keeps them
and dates its own layer"*. On 2026-10-09 the owner chose two option labels in one dialog, and a third later that day. Asked whether a partial
re-read may move a cell's `reviewed_by`, the owner chose *"Yes, if it set or held the verdict
(Recommended)"*. Asked what a cell with no single full read on record should show, the owner chose
*"Keep the old stamps, mark a full read owed (Recommended)"*. The owner chose those labels. The
Manager seat wrote the options, and *(Recommended)* is the seat's mark. The paragraphs headed
*A partial re-read that set or held the verdict* and *A cell whose current grounds are newer*
paraphrase each option's description, which the Manager seat wrote and the owner chose with the label. Later on 2026-10-09 (US Central), a vault Builder asked whether a
pass that weighs something new against a cell, finds it changes none of the cell's grounds, and
says the verdict stands counts as holding it. The owner chose *"No: grounds must change"*. That
option's description, which the Builder wrote, reads in part *"A pass holds the verdict only if it
changed what the cell says about a ground, or why a ground holds. Recording a ruling and finding it
changes nothing does not count."* The paragraph headed *Holding the verdict means changing a ground*
paraphrases that description. Everything else here is the reading of the seats that took the rulings
and wrote this section, and not the owner's words. That covers at least the definition of a full read, the line
that an anchor-only pass moves neither stamp, and the sentence in rule 2 (§1.1) on a cell owed a
full read.

**Why the stamps are held to the whole cell.** At least two things already treat them that way:

- The record's re-pin tool is kept in the vault with the record. It renames the commit in
  `verified_at`, which is not a read, and it leaves `last_verified` alone. It refuses unless the two
  trees are identical, apart from line endings, over every path the affected cells anchor. So the
  tool treats `verified_at` as covering every file the cell anchors.
- Where the rendered table shows `last_verified`, it prints one date for the whole cell.

A note in the cell's prose can say that a read was partial. The verifier does not read that note,
and the table prints the date in its own column either way.

**What these rulings do not decide.** They leave at least these open:

- Some grounds are a test result or a measurement. No ruling says how much of such a ground a full
  read must run again, and this method does not answer that yet.
- No ruling says what the stamps hold for a cell that never had a full read.

**Tools written before these rulings may read the stamps differently.** This section governs what an
assessor writes, and the tools follow it. At least one does not yet. The rendered page's `Verdict
bases` line counts `verified_at` values as the trees the verdicts rest on. Bringing it into line is
unfiled work. The writer, `scripts/asvs/apply.py`, dated an anchor repair from the payload's
`last_verified` until BACKLOG #2865. A repair payload now states its own `anchor_repaired_at`, and
the writer refuses one that does not, or one dated before the repair the record already holds.

The first ruling was given in session on 2026-10-08, after adversarial review, and the other three on
2026-10-09. All are recorded on pull requests in the `MessageFoundry-vault` repository, and in
the rulings file there, `docs/security/ASVS-OWNER-RULINGS-2026-10-08-BATCH206.md`. As in §1.1a, this document records the rule and deliberately not a
list of the cells it moves.

### 3.2 What a partial re-read's layer says (owner ruling, 2026-11-29)

The approvals, and which lines are the seat's reading, are recorded in the vault's
`docs/security/ASVS-OWNER-RULINGS-2026-11-30-METHOD-3-2.md`.

A partial re-read's dated layer holds at least these parts, in this order:

1. **Scope.** The layer's date, the engine ref the pass read at, and what it read, by path and
   symbol.
2. **Not read.** The limbs and grounds carried forward unread.
3. **Verdict effect.** Set, held or stands, by §3.1's test, where changing what any ground means
   holds the verdict.
4. **Stamps and reviewer.** `reviewed_by` moves if, and only if, part 3 says set or held (§3.1).
   Whether a full read is now owed.
5. **Grounds changed.** For each ground added or changed, what the cell now says about it, in one
   or more sentences of at most 40 words each. A ground whose conditions need more is split, and
   each sentence sits beside its own evidence (§3); never drop a condition. Where the ground rests
   on engine text, an anchor on the code, configuration, test or §1.1c documentation it
   describes, never a code comment or a docstring §1.1c does not count. Where it rests on a
   ruling, ASVS text or a measurement, a citation to it. A ground of absence takes an absence
   claim with its positive control. A dropped ground gets one sentence of at most 40 words saying
   why.
6. **Anchors** repaired, added or removed, each with its reason.

**Nothing else in the layer restates what a control does.**

**If the engine moves mid-pass.** If the engine changes a file the pass read before the layer
merges, part 1 names the later ref as not read. If the change touches code a part 5 sentence
describes, the pass re-reads that ground at the later ref before the layer merges. Any other
re-read the change owes is filed under ledger ruling R2. `reviewed_by.ref` stays the ref read.

**What it binds.** Layers dated from this section's merge on. Existing layers are not rewritten
into this form; a false statement in one is corrected by a new dated layer. A layer that changes
what a ground means, after reading that ground's evidence at the layer's ref, is a partial
re-read here. A pass that changes only wording and leaves every ground's meaning unchanged is not
one: it records its date and moves neither stamp nor `reviewed_by`. An anchor-only pass writes no
layer: it records part 6's reasons with its repair and moves neither stamp nor `reviewed_by`
(§3.1).

---

## 4. Reporting

- **Every requirement is reported, not exceptions only** — including `unverified`. ASVS asks for a
  summary of all requirements checked; a report that shows only failures hides how much was examined.
- **No document states a count.** The count is **computed** from the scorecard, and prose renders it.
  Five documents once asserted three different counts.
- **`unverified` is reported separately from `pass`.** A headline that merges them is not a
  measurement — it is an average over verdicts reached against a paraphrase. Publish
  *verified / not-yet-re-verified*, not a single total, until the baseline sweep completes.

---

## 5. Pinning

- The corpus is the **official `v5.0.0_release` asset**, recorded with its **SHA-256**, not a fetch
  from `master`. Master is the bleeding-edge branch and a rolling *"latest"* release carries identical
  filenames — an unpinned fetch silently moves versions.
- The scorecard records `asvs_version`. **ASVS requirement IDs are not stable across versions** —
  bare `1.2.5` is *Architecture* in 4.0.3 and *Encoding and Sanitization* in 5.0.0 — and OWASP's
  referencing guidance prefers `v<version>-<chapter>.<section>.<requirement>`. A document-level
  version field satisfies that pinning.

---

## 6. What this method is not

- **Not a certification.** OWASP certifies nobody, and its assessment guidance is written for a
  third-party certifying organisation producing a certification report. Applying it to an in-repo
  self-assessment is a defensible extension, not a mandate — *"insufficient for certification"* is
  not the same as *"insufficient for a self-assessment"*.
- **Not externally validated.** No independent ASVS review, penetration test, or DAST has assessed
  this scorecard.
- **Not a guarantee of correctness.** This method makes verdicts *consistent, derived and
  drift-detecting*. A wrong verdict recorded carefully is still wrong; adversarial verification
  remains the only cure for that.
- **Not prior art.** No open-source project was found maintaining per-requirement ASVS verdicts with
  git-versioned evidence anchors — the one comparable tool keeps verdicts in a gitignored database.
  Every choice here is justified from the ASVS text directly, because there is no convention to adopt.
