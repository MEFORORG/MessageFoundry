# 0211 -- AFK-autonomy controls: decision log, kill switch, tripwires, digest

- **Status:** Accepted (2026-10-21, on build). The owner approved docs/AUTONOMY-PLAN.md, whose
  section 4 requires these controls, on 2026-10-21 (branch `autonomy-plan`, commit `18fbca9c2`).
  The storage choice, the schema and the enforcement split below are this build's design inside
  that approval; the owner may overrule them at review. **Amended 2026-10-22:** the `-Banner`
  hook also tells non-Special sessions to load driver and empower while the switch reads OFF
  (owner approval 2026-10-22); the ON banner carries no such instruction. **Amended 2026-12-01:**
  the hook reads some forms of two more tripwires, and of a third that nothing feeds yet. It records
  by default and denies only a repeated denial, so AUTONOMY-PLAN 4.4 is not met by this change
  (BACKLOG #4408; the amendment at the end).
- **Date:** 2026-10-21
- **Related:** docs/AUTONOMY-PLAN.md sections 3, 4 and 10 (wave 1); CLAUDE.md section 5 (the cloud
  session rule) and section 11 (SDS-3.6, SDS-3.7); SAIDS section 9 (a rule is not a control until
  something enforces it)

## Context

The AFK-autonomy plan lets sessions act on their own judgment and bring the owner only what is the
owner's. Its order of operations is fixed: *"build these, then retire the owner's plan go, then
widen Class B."* Section 4 names the controls. This ADR builds the first, smallest working slice of
four of them: the decision log (4.1), the kill switch (4.3), the tripwires (4.4) and the daily
digest with its blind sample and calibration arithmetic (4.2, 4.8).

Nothing in this slice widens autonomy. Until wave 2 changes the rules, every class is still in
ask-mode, so the controls are built before anything depends on them.

Constraints that bound the choice:

- The log must be **private**, **append-only in practice**, **readable by every account**, and
  **reachable over REST**.
- The owner ruled that vault work stays local (plan section 9, question 3), so the log need not
  reach a cloud session. A cloud Builder's decisions are logged by its Manager.
- Every seat posts as **one GitHub identity** and draws on one shared 5,000-an-hour REST budget.
- A record is data. Owner authority arrives only as a user turn in a session's own chat (plan R5).

## Decision

### 1. Storage: one vault issue per UTC day, one comment per record, spooled locally first

`scripts/coord/decision.ps1` writes each record to a local spool,
`<git-common-dir>/mefor-coord/decisions/spool/<id>.json`, and then posts it as one comment on the
private vault repository's issue titled `decision-log <yyyy-MM-dd>`, labelled `decision-log`. The
script creates the day's issue on first use. A posted record leaves the spool. A record that
cannot be posted stays there, and the script says so and exits 4; the next `-Log` or `-Flush`
posts it. A flush leaves alone a record whose lock another worker holds, such as a `-Log` whose
gate is still running (*Where it is enforced* below); `-Flush` counts it as `held`, and a later
`-Log` or `-Flush` posts it. No worker renames a record, and a record whose post was answered is
marked posted before its spool file is deleted, so a delete that fails does not post it again; a
flusher that dies between a post and that mark leaves a record the next flush posts again, which a
reader reads once, by id. `scripts/coord/_decisionlog.ps1`, *The spool*, says how the lock and the
posted mark work. `-NoPost` spools with no network at all, which the tripwire hook needs.

A day's issue number never changes, so it is cached in `decisions/issues.json` and the listing
is asked only on a miss; a record then costs one REST request. A cached number that answers 404
is dropped and listed again on the next flush. The scripts find the coordination directory from
where they live, not from the cwd, so a run from inside another checkout cannot spool into it.

A reader merges the vault's records with the spool's and drops duplicates by id, so a record
posted twice reads once. Two machines that create the same day's issue leave two issues with one
title, and a reader reads both. A reader pages through the whole issue listing, one request per
100 issues, so a day missing from it has no issue rather than an unread one.

### 2. The record schema (version 1)

| Field | Meaning |
|---|---|
| `v` | Schema version, `1`. |
| `id` | `d<yyyyMMddTHHmmssfff>-<6 hex>`. It carries its UTC day, so a reader finds a record by reading one day. |
| `ts` | UTC write time. |
| `kind` | `decision`, `tripwire`, `rating` (the owner's blind-sample verdict) or `outcome` (a later outcome of a decision). |
| `item` | The backlog item or PR the decision is about. |
| `seat`, `session` | Who decided. The seat defaults to the session's own declared seat in the seat registry. |
| `account`, `host` | The Claude config root's leaf and the machine name. |
| `class` | `A`, `B`, `C` or `D`, per plan R3. A tripwire is `C`. |
| `predicates` | `{name, evidence}` pairs: each state predicate checked this turn, and what the read showed. |
| `recommendation`, `alternatives` | The choice taken or proposed, and the others weighed. |
| `undo` | The named undo path. |
| `confidence` | The stated confidence, 0 to 100, or null. Logged, never used as a gate (plan R4). |
| `reviewed`, `reviewedBy` | `yes` or `no`, and by whom. |
| `outcome` | `pending` by default; `detected` on a tripwire; an `outcome` record's `reversed` is a reversal. |
| `ref` | On a `rating` or `outcome` record, the decision it refers to. |
| `rating` | `agree` or `disagree`, on a `rating` record. |
| `note` | Free text. A tripwire's note names the acts, never the command text, which can carry a secret. |

### 3. The kill switch

The repository Actions variable `MEFOR_AFK_KILL` on `MEFORORG/MessageFoundry`, read over REST with
`gh api repos/MEFORORG/MessageFoundry/actions/variables/MEFOR_AFK_KILL`. When it is ON, every class
reverts to ask-mode.

**It fails safe.** Only a read that returns exactly `off`, ignoring case and surrounding space, is
OFF. A missing variable, any other value, a gh error, no gh, or a read that does not finish inside
its timeout (10 seconds by default) is ON. `scripts/coord/afk-kill.ps1 -Status` prints the word.
`-Banner` runs at every SessionStart from `.claude/settings.json` and prints a loud banner, as a
`systemMessage` the owner sees and `additionalContext` the session reads, only when the switch is
ON. The read runs in its own runspace with its own timeout, so a hung gh cannot outlast the hook's
timeout and leave no banner, and a fault in the read prints the ON banner. A hook that
cannot start at all prints nothing: in a fresh cloud VM, pwsh does not exist until cloud-setup.sh
installs it, so the first session start there shows no banner whatever the switch says. When
the switch reads OFF, `-Banner` tells every session but a Special seat to load the `driver` and
then the `empower` skill (owner approval 2026-10-22). A seat nothing has declared yet gets it too,
and its text tells a Special seat to skip it, because a Special seat declares late. After a
SessionStart from `compact` or `clear` the text says to load both again, with no skip clause,
because a compaction may leave a summary saying both were loaded while their text is gone (not
measured here). From any other source, at least `startup`, `resume` and `fork`, it says to skip a
skill only if its full text is in context now, so a resume that kept both loads no second copy.
From every source it says an owner instruction in the conversation to stop using either skill
outranks it. Those three rules are this build's design inside the approval, and the owner may
overrule them at review. A fault on that path prints no instruction.

**The owner sets it, and nothing enforces that.** Every seat acts as the one shared GitHub
identity, which can write repository variables. The tripwire hook records a `gh variable
set|delete MEFOR_AFK_KILL` or a non-GET `gh api` call on its path; that is a record, not a block,
and a write by any other route leaves none.

**The variable does not exist when this merges, so every session reads ON until the owner sets
it to `off`.** That is the fail-safe reading, not a fault. Setting it is the one owner or Lander
step this ADR needs.

This slice reads the switch at session start only. The plan's *"read ... by every seat at turn
start"* is wave 2's driver rule, which calls `-Status`.

### 4. Tripwires: what a hook enforces, and what is a rule only

`scripts/hooks/afk-tripwire.ps1` runs under `shell-guard-dispatch.ps1` on every Bash and PowerShell
tool call. **In this slice it did not block, so the slice did not meet plan section 4.4, which says
each tripwire "stops the act".** The brief for this slice left blocking out. The amendment of
2026-12-01 below makes the hook deny a repeated denial, and record some forms of two other
tripwires, with the gaps it names; the acts this section's table lists as *Hook, not blocked* are still not blocked. Most of these acts are not
denied by anything else either: the deny rules in `.claude/settings.json` match a few command
prefixes only, and the hook's header names forms they miss. The context reaches the session
with the call, so by the time it reads "stop" the act has run. What the hook gives is the record
and the reminder. Making it block these acts is the change that would meet section 4.4 for them; it is not built.

On a hit it spools a `tripwire` record through `decision.ps1 -NoPost` and returns
`additionalContext` telling the session the act is Class C. It makes no network call. A record
means the act was **attempted**: the hook runs before the permission rules, so a command they
then refuse is recorded too, with outcome `detected`. A command an earlier guard in the dispatcher
denied never reaches the hook and leaves no record. The dispatcher now passes every non-deny
guard's `additionalContext` through, after the kept `ask` or `allow` decision's own and then in
guard order, or alone when nothing decided, and says in it when a guard failed open on the same
call.
Its timeout rises from 60 to 75 seconds, the tripwire's 15-second share.

| Section 4.4 tripwire | In this slice |
|---|---|
| `--no-verify`, and the other hook bypasses the header lists | **Hook**: recorded and flagged, not blocked. |
| `--force`, `-f`, `--force-with-lease`, `--mirror`, a `+` refspec on push | **Hook**, not blocked. Some plain forms are also refused by the deny rules in `.claude/settings.json`. |
| A ref deletion by push: `--delete`, `-d`, `--prune`, a `:<branch>` refspec | **Hook**, not blocked. |
| `reset --hard` | **Hook**, not blocked. Some plain forms are also refused by the settings deny rules. |
| `-Force` on `remove.ps1` or `claim.ps1`; `-AllowOrphanedAllocations` | **Hook**, not blocked. |
| A write to `MEFOR_AFK_KILL` (not in section 4.4; added because any seat can write it) | **Hook**, not blocked. |
| A diff touching Class C paths | **Rule only** in this slice. Since the amendment of 2026-12-01, **recorded, not blocked** for some forms of `git commit` (denied only in that amendment's deny mode); it names the forms it misses. |
| The same permission denial twice | **Rule only** in this slice. **Stopped** from the next attempt on, for a shell call, since the amendment of 2026-12-01, with the limits it names. |
| `main` red for more than two hours | **Rule only** in this slice. Since the amendment of 2026-12-01 the hook would record a merge when the PR-state cache says so (deny it only in the deny mode), but **nothing writes that field yet**. |
| Two seats on one item | **Reported, not enforced**: the digest lists items with decisions from two sessions. Still so after the amendment of 2026-12-01. |

What the hook does not see, at least: a script file that runs one of these acts, an alias or a
variable that spells the command, git plumbing that moves or deletes a ref (`update-ref -d`,
`branch -D`), and every tool other than a shell. A tripwire record is written only by the hook,
so a missing record proves nothing about an act the hook cannot see (SDS-3.7, SDS-3.10).

### 5. The digest

`scripts/coord/digest.ps1` builds one UTC day's digest from the log alone. It writes it to
`<git-common-dir>/mefor-coord/digests/<day>.md`, which only this machine reads and which is never
committed, and prints it. It holds plan section 4.8's list: decisions by class; the blind sample;
reversals and tripwire hits; the bundled open Class C questions; spend (not in the log, so the
section says so and points at `scripts/coord/usage.ps1`: designed, not built); collisions; Class D
commands; and a calibration table.

**The blind sample.** Class B decisions from the day, drawn at random and saved locally, so a
rerun shows the same sample. The target is 5 or 10 percent of the day's Class B decisions,
whichever is more, or N with `-Sample N`; each run keeps the saved draw and tops it up from
decisions logged since, so an early run does not freeze the day's sample. A decision with fewer
than two distinct options is never drawn, since its only option is the recommendation. Each
sampled decision
shows its options in an order fixed by a hash of its id, with no mark on the recommendation, and
without the confidence, the undo path, the review or the outcome. The day's decision list and the
reversals section leave the same things off a sampled decision until it is rated. `-Rate <id>
<agree|disagree|N>` records the owner's verdict as a `rating` record, and refuses a decision that
was not in the day's saved sample on that machine, whose recommendation was visible. N is the
option number the digest showed, compared with the hidden recommendation.

**Who rates is a rule, not a control.** Every seat writes as the one GitHub identity, so a rating a
session writes (`decision.ps1 -Log -Kind rating`, or `-Rate` on its own judgment) cannot be told
from the owner's. Plan R5 is what keeps ratings the owner's, and calibration is only as good as
that rule. Enforcing it needs an identity the sessions do not hold; it is not built.

**Calibration**, per seat and class, over the records `-Window` days back (60 by default): the
owner's disagreements on the trailing 60 rated decisions, calibrated at 60 samples with 3 or
fewer. After a breach, any trailing 60 with more than 3, the class stays on the review path until
60 ratings newer than the breach pass, as plan section 4.2 says. And the 14-day reversal rate, a
breach above 5 percent. A rating older than the window is not read.

**An unread vault is said aloud.** The digest is marked INCOMPLETE and exits 4, and `decision.ps1
-List` does the same, because an empty answer from an unread log looks like a quiet day. An
incomplete read of the local spool counts the same way, and the gate then answers REVIEW;
`_decisionlog.ps1` Read-DecisionSpool says what makes a spool read incomplete.

### 6. Cloud sessions

`decision.ps1` and `digest.ps1` refuse in a cloud session, with the coordination scripts' one
refusal line, and join the census in `tests/test_coord_cloud_refusal.py`. `afk-kill.ps1` reads no
local coordination state and runs there too, because the switch must hold everywhere. In a cloud
session the tripwire hook still adds its context, and says that the session's Manager logs the act.

## Acceptance Criteria

- **AC-1** -- WHEN a session logs a decision, THE SYSTEM SHALL post one comment carrying the full
  schema to the vault issue for its UTC day, creating the issue once.
  -> `tests/test_afk_decision_log.py::test_log_posts_one_comment_to_the_days_issue_with_the_full_schema`
- **AC-2** -- IF the post fails, THEN THE SYSTEM SHALL keep the record spooled, say so, exit 4, and
  post it on the next flush.
  -> `tests/test_afk_decision_log.py::test_a_failed_post_keeps_the_record_spooled_and_says_so`
- **AC-3** -- IF the vault cannot be read, THEN `-List` and the digest SHALL say INCOMPLETE and
  exit 4.
  -> `tests/test_afk_decision_log.py::test_list_says_incomplete_when_the_vault_cannot_be_read`,
  `tests/test_afk_digest.py::test_an_unread_vault_marks_the_digest_incomplete`
- **AC-4** -- IF the kill switch is missing, unreadable, hung, or set to anything but `off`, THEN
  THE SYSTEM SHALL read it as ON.
  -> `tests/test_afk_kill_switch.py`
- **AC-5** -- WHEN a shell command carries a section 4.4 act the hook detects, THE SYSTEM SHALL
  spool a tripwire record with no network call and tell the session the act is Class C, without
  blocking it.
  -> `tests/test_afk_tripwire.py::test_a_hit_is_spooled_as_a_tripwire_record_with_no_network`
- **AC-6** -- THE SYSTEM SHALL show the blind sample without marking the recommendation, and SHALL
  map an option number back to agree or disagree.
  -> `tests/test_afk_digest.py::test_the_blind_sample_hides_the_recommendation`,
  `tests/test_afk_digest.py::test_rate_by_option_number_compares_with_the_hidden_recommendation`
- **AC-7** -- THE SYSTEM SHALL report a seat and class as calibrated only at 60 rated samples with 3
  or fewer disagreements, and SHALL flag a 14-day reversal rate above 5 percent.
  -> `tests/test_afk_digest.py::test_sixty_rated_samples_calibrate_at_three_disagreements_or_fewer`,
  `tests/test_afk_digest.py::test_the_fourteen_day_reversal_rate_breaches_above_five_percent`

## Options considered

1. **Vault GitHub Issues, one issue per day, one comment per decision.** Private, because the vault
   is. Every account on every machine reads it as the one shared identity, over REST. A comment is
   one atomic write that needs no merge, and two writers never conflict. An edited comment keeps
   its edit history on GitHub, and a deletion needs a repository writer, so it is append-only in
   practice, not by construction. Costs: one REST request per record from the shared budget, about
   two per day read, and the network. The local spool answers the network cost. **CHOSEN.**
2. **A JSONL file in the vault.** Private and reachable over REST, and git history keeps every
   version. But each append is a commit and a push to a repository many seats write, so two
   writers race: the contents API's `sha` precondition makes the second fail and retry, and a
   clone-and-push path conflicts outright. A decision log written several times an hour by
   several seats would spend its effort on merges. Rejected.
3. **A local file under `.git/mefor-coord`.** Fast, private and offline, and every account on one
   machine reads it. It is not reachable over REST, it is per machine, and any session can rewrite
   it with no history. Rejected as the store; it is kept as the spool in front of option 1.

## Consequences

**Positive.** The controls exist before any autonomy widens, as the plan orders. A record survives
a network failure. The tripwire hook adds no network call and no process to a shell call that
trips nothing, because it runs inside the dispatcher's process.

**Negative and open.**

- The log is append-only in practice only: anyone with write access to the vault can edit or
  delete a comment, and GitHub keeps the edit history but not a deleted comment.
- The trailing 60 is read within a 60-day window. At fewer than one rated decision a day per seat
  and class, older ratings fall out of it.
- Spend is not in the digest; it says so.
- No tripwire blocks, so section 4.4's "stops the act" is not met. Tripwires for Class C paths,
  repeated denials and a red `main` are rules only (section 4). The amendment of 2026-12-01 changes
  this in part: it denies a repeated denial, records the other two, and says what is still not met.
- Rating authorship and kill-switch authorship are rules only: every seat holds the same identity.
- A cloud session reads the kill switch only if its GitHub proxy grants the variables read. If
  not, it reads ON, which is the safe side.
- The issue listing grows by a page every 100 days of log; a reader reads every page.
- The digest reads each day's issue in turn: about one request per day of `-Window`, once a day.
  A local cache of past days' comments would cut that; it is not built.
- On a kill-switch read that times out, the hung `gh` child is left to finish on its own.

## Steps outside this change

- **Owner or Lander:** set the repository variable to `off` when autonomy may proceed:
  `gh variable set MEFOR_AFK_KILL --repo MEFORORG/MessageFoundry --body off`. Until then every
  session prints the ON banner. Setting it is a live repository settings change, so this build
  does not make it.
- After the merge, sessions pick up the new SessionStart and PreToolUse wiring from the primary
  checkout's `.claude/settings.json` on their next start.
- **Lander: re-run the gate installer on each account**, from an up-to-date `main`:
  `pwsh -NoProfile -File scripts\worktree\install-gate.ps1 -ConfigDir <account config root>`.
  This change edits `shell-guard-dispatch.ps1`, and an account's own shell entry stands down only
  for the dispatcher copy the installer pinned, so until the re-install the worktree gate runs
  twice on every shell call (`install-gate.ps1 -Status` reports it as NOT CURRENT).

## Amendment 2026-10-26: gate, reversal budget, chain limit, cost rung

Builds plan section 4 items 5 to 7, with R4's bar for acting without review. Plan section 10
puts the no-review path itself in wave 5, as calibration passes; this builds the check that path
must pass, so it exists before anything depends on it. The design is this build's inside the
owner's 2026-10-21 approval of the plan, and the owner may overrule it at review.

### The gate

`scripts/coord/decision.ps1 -Gate -Item <item> [-Seat <seat>] [-BuildsOn <id>]` answers which path
a Class B act may take, as one word: **NO-REVIEW** (exit 10), **REVIEW** (exit 11) or **HALT**
(exit 12). None is 0 or 4, so a crash (1), a usage error (2), the cloud refusal (3) or "spooled"
(4) never reads as permission. NO-REVIEW is necessary, not sufficient: plan R4 also needs a single
revert or PR close to undo the act, no Class C path touched, and live state read this turn, which
the gate cannot see, so the session still checks those. The script's header lists the gate's own
conditions; in short, NO-REVIEW needs all of them:

- the kill switch reads exactly OFF;
- the seat's Class B is calibrated, by the digest's own arithmetic, which now lives in one shared
  function (`Get-DecisionCalibration` in `_decisionlog.ps1`) that both scripts call;
- no decision on the item was reversed, among the records the gate reads (60 days, the digest's
  default window);
- the reversal budget is open;
- the chain is no deeper than two;
- the cost rung is not hit.

**It fails closed.** A log that is not fully read, a seat that cannot be named, a decision a link
or a reversal names that the log does not hold, an unreadable thresholds file, and any error inside
the gate all answer REVIEW. It checks the cost rung first and the kill switch second, and stops at
the first that closes the no-review path, so a REVIEW for the kill switch reads no log.

**Today it answers REVIEW (or HALT) for every seat**, because no seat has 60 rated samples.
`tests/test_afk_gate.py` pins that, and pins NO-REVIEW for a calibrated seat with nothing against
it, which every other test starts from.

### Reversal budget (4.5)

An `outcome` record with outcome `reversed` is one reversal, deduplicated by its ref, dated by the
earliest such record; a decision whose latest outcome is something else is not one, as the
calibration reads it. It is charged to the seat of the **decision** it refers to, joined through
the ref, never to the seat that logged the outcome. Three inside any 24 hours close the no-review
path for every seat, and two of one seat's decisions close it for that seat, in each case for 24
hours from the reversal that reached the limit. A reversal whose id is dated after now, by a
clock running ahead, counts as now, and so does such a decision in the chain floor below; the gate
also reads tomorrow's day for them. A reversal of a decision the log does not hold has
no seat; it counts against every seat's budget, and for the item rule it closes the path for any
item, since its item cannot be told.

### Chain limit (4.6)

`-Log` takes `-BuildsOn <id>`, split at newlines like `-Predicate`, and the record schema gains
two fields, still version 1: `buildsOn`, the ids, and `gate`, the gate's answer on an unreviewed
Class B record (empty otherwise; `PENDING` until the gate answers). A reader fills both for an
older record. Depth is the unsampled
(never rated) Class B decisions on the same item reachable through `buildsOn` links, and never
less than the unsampled Class B decisions on that item logged in the trailing 24 hours. The floor
exists because `-BuildsOn` is self-reported: a session that names nothing still meets it. More
than two goes to review. The walk stops at a decision the owner rated, which ends the unsampled
chain. A record the gate answered HALT for was deferred, not acted on, so it does not count.

### Cost rung (4.7)

The gate reads `scripts/coord/usage.ps1 -Json` in a child pwsh, for the 5-hour window only: a
weekly rung names a severity and stops nobody (korus `roles/STEWARD.md` 3a). The start-nothing
rung is HOLD NEW WORK, STEWARD.md section 3's 20 minutes to cutoff and 80 percent, unless the
Steward's `thresholds.json` beside its `watch.py` overrides them as `watch.py` reads it. That file
names the window `5-hour`, not `five_hour`.

**The burn rate governs, which the brief for this build did not say.** STEWARD.md 9.6a records an
owner ruling of 2026-08-14 that a level fires the protect half and does not stop new work when the
rate says there is room. So with a rate, the rung is hit when the window is projected to run out
within 20 minutes and before it resets. Only with no rate is 80 percent the backstop. A window at
98 percent or more, `usage.ps1`'s own "at the ceiling" band, is hit whatever the rate: a flat rate
there says there is no room. `usage.ps1` skips its check of the statusLine's wiring when it reads
CRITICAL overall, so a CRITICAL reading the gate grades below the rung is UNKNOWN. A reader that
does not finish within 30 seconds is UNKNOWN. A window graded HIT stays HIT whatever
`usage.ps1` reads overall, because downgrading a hit would fail open. That covers one reading's
overall state, not its age; the 2026-10-31 amendment below says which hits survive age.

At the rung the answer is HALT. A 5-hour reading `usage.ps1` calls UNKNOWN, or an overall UNKNOWN
below the rung, answers REVIEW, not HALT:
UNKNOWN is common, because a Desktop session runs no statusLine, and halting on it would shut the
gate for good. The Steward's `status.json` fallback, which `usage-headroom-inject.ps1` prints for
such a session, is **not read**. Reading it would mean a third copy of `watch.py`'s pool rules. So
a Desktop session at the rung gets REVIEW, not HALT; that gap is open. The Lander is exempt from
HALT and from the rung entirely, as STEWARD.md 3e exempts it from all three states, and so is a
roster alias of the Lander.

> **Corrected 2026-11-08: korus moved `roles/STEWARD.md`, so this section's citations of it no
> longer resolve.** The file is now korus `roles/retired/STEWARD.md`, a record, and its live usage
> rules moved to korus `roles/COMMON.md`, *The three usage states*. The text above is kept as
> written. Where each cited rule is now: the 2026-08-14 rule cited as 3a is under COMMON's *The
> weekly window sets the STATE and carries the STOP*, in *What it replaced*; section 3's 20 minutes
> and 80 percent are in COMMON's line on the levels *"Until 2026-10-31"*; the Lander's exemption,
> cited as 3e, is COMMON's table row *The Lander*; and 9.6a stays in `roles/retired/STEWARD.md`
> as 9.6a, with COMMON's *Burn rate governs HOLD NEW WORK* the live statement.

> **Amendment (2026-10-31): the rung moves to the weekly window.** Anthropic removed the five-hour
> limit, and the owner ruled the same day that the weekly window now carries the stop. That replaces
> the 2026-08-14 ruling the section above leans on, that a weekly rung stops nobody. Where this note
> and the section above differ, this note wins; the rest of the section stands.
>
> The gate reads the `seven_day` window of `usage.ps1 -Json`, the only window that reader now
> publishes. The burn rate still governs: the rung is hit when the rate is above zero, the window is
> projected to run out within 60 minutes, and that falls before it resets. With no rate, the level is
> the backstop at 90 percent, the weekly HOLD level of the owner's ruling of 2026-09-17. At 98 percent
> or more the rung is hit whatever the rate. A reading with a rate but no reset time still counts as
> before the reset, because a missing reset must not loosen the rung.
> `Get-DecisionRungLevels` holds the two defaults, and `thresholds.json` overrides them through
> `levels.weekly` and `minutes`. Any other key under `levels`, `5-hour` included, is an unknown window
> and throws, so the gate fails closed to REVIEW. The later rungs stay 10 and 5 minutes, so the
> Steward's minutes default is (60, 10, 5), though the gate reads only the first.
>
> **A slow burn often has no rate, and that is the safe side.** Weekly usage moves in whole percents,
> `usage-collect.ps1` writes a history row only on a change, and `usage.ps1` needs two rows inside its
> 90-minute rate window. So a burn with one row in that window reads as no rate, and the 90 percent level
> decides. A timed row was tried and refused: an idle session's rows measure nothing, because they say
> only that a cached number has not changed.
>
> **The rate runs from the oldest row to the newest row, with no minimum span.** So a burn that stopped
> keeps reading as a burn until its rows leave the window, and one tick seconds apart reads as a fast burn.
> Either can stop work on a pool that has room, and a false stop is the safe direction. The highest
> percentage is taken as the level reached, so a low row cannot turn the rate negative.
>
> **Amended 2026-11-23 (BACKLOG #5494): the rate refuses history it cannot trust.** At least these
> refuse it: rows spanning under one minute that climbed one tick or less, which is mostly rounding;
> rows across a reset when the reading carries none; too few rows once those dated more than 5 minutes
> after now are set aside; rows stamped with another config root, which are skipped, filling a read
> that widens to 6400 lines without finding two rows of this root's; and a history that cannot
> be read. A row set aside for its date keeps its level but not its date, which would stretch the span
> toward a rate of zero. A refusal is not "no rate": a fresh reading with a refused rate reads UNKNOWN in
> `usage.ps1` below its ceiling, and the gate then answers REVIEW below its weekly HOLD level and hits
> at it, as with no rate. **The rate of the code before this amendment is kept as a floor under the
> guards.** That code's rate is computed beside the guarded one, read as that code read the history:
> the last 400 lines, with no root filter, on raw ages and with no minimum span. It is not read over the
> guarded read's rows. No rate `usage.ps1` reports is below it, and where it rises a refused rate is
> projected from it, so a run-out it puts before the reset stays CRITICAL and the gate halts on it inside
> `HoldMin` as before. Where that rate is not positive and the guarded one is, the guarded rate is
> refused and projected the same way, so that code's level backstop still stands. Short of a hit, a
> refused rate answers REVIEW rather than OK. So at least a single tick seconds apart, and a uniform
> backward clock step of more than 5 minutes, still halt where that code halted. **The gate is stricter
> than that code in at least two places, both failing closed:** a refused rate projected from the guarded
> rate halts on a run-out inside `HoldMin` where that code had no rate, and a refused rate short of a hit
> answers REVIEW where that code answered OK. Where this note and the paragraph above differ, this note
> wins.
>
> **The highest reading in a reset period binds.** An idle session keeps reporting its cached
> percentage, so no one session's reading is the truth; each is a valid floor. Against a published
> window of this root's, the collector therefore refuses a reading with the same reset that is not
> higher, and a reading whose reset is earlier than the published one and has already passed. A refused
> reading reaches neither `latest.json` nor the history. Any other reset is a new window and replaces
> the value in either direction. A reading with no readable reset is refused while the published reset
> is ahead, higher or not, because it cannot prove which window it belongs to.
>
> **A reading below the rung with no reset time answers UNKNOWN**, so the gate answers REVIEW. It cannot
> prove which window it belongs to, so it may be last week's number. At the rung it still hits, because a
> missing reset must not loosen the rung.
>
> **The age therefore counts from the last confirmation, and a stale reading stops work at least through
> a floor or a projected run-out.**
> The payload carries no time of its own, so an idle session's cached number looks like a live flat one.
> Restamping an equal reading let one idle terminal keep a frozen number fresh, and the rung read OK on
> it. So an equal reading refreshes the age only when the session reporting it has just called the API:
> `cost.total_api_duration_ms` rose past that session's mark and the rise was written to its own mark
> file (`live-marks/mark-<session>.json`), the reset is the same and still ahead, and the session is
> pinned to this root or unpinned. A mark is per session because a shared file, written unlocked, could
> put back another session's older counter. Two processes can share one session id, so a counter that
> fell writes nothing, and neither does any counter over a mark that is there and did not read, because
> that mark may hide a higher counter. A mark that cannot be written proves nothing. Each of these leaves
> the age counting. This does not make a mark monotonic: at least unlocked writes on one shared session
> id, which can land the lower counter last, and a pruned mark, which takes whichever counter fires next,
> can each still cost one false refresh, and neither loops. A pool nobody has called for 20
> minutes goes stale and reads UNKNOWN unless a floor or a projected run-out holds it, so a healthy live
> flat account stays fresh and an idle one does
> not. The statusLine docs list the counter, as read on 2026-11-01. No real payload on this box was checked
> for it; with no counter, nothing refreshes and the account goes stale as before. Whether a call that failed
> still moves the counter is also unmeasured; such a call could confirm the old number. `usage.ps1`
> publishes such a reading as `level_floor` when its reset is ahead, its age plus the time to its reset
> fits one 7-day window, and its provenance is trusted: the document and the window carry a verified
> root stamp, and the root's statusLine diagnosis is not on `usage.ps1`'s `$dxUntrusted` list. That does
> not prove the root is wired here: the list leaves out at least `SETTINGS_UNREADABLE` and
> `WIRED_POWERSHELL_SOURCE`, so a stamped stale reading holds a floor on those too, where a new reading
> may never come. At the 98 percent ceiling the provenance test does not apply,
> because a fresh reading there stops work on any provenance, and an idle session's equal reading does
> not refresh its age: the same number would otherwise read REVIEW 21 minutes later with nothing changed. A document or
> window stamped with another root is still refused. The rung is then hit at the 90 percent level or the
> ceiling. Short of a projected run-out, every other stale reading answers REVIEW at any level, including
> at least an undateable one, a stale one with no reset, and one below the ceiling with no verified stamp. So a
> fresh 95 with no rate on such a root is hit, and the same reading once stale answers REVIEW. A Desktop
> session on a root holding such a floor gets HALT, which narrows the gap this section names. A floor at
> the ceiling also sets `usage.ps1`'s verdict and exit code to CRITICAL (11). Below the ceiling the verdict
> stays UNKNOWN (20), because the number is only a lower bound, and the gate still reads `level_floor` for
> itself and hits at the rung. The spawn hook prints a floor's number as "at least". On a floor it can
> also print the cause note and the Steward's fallback, as it does on UNKNOWN, but neither is on every
> floor: the cause note prints for a Desktop or SDK session or a wiring fault, and the fallback for a
> Desktop or SDK session only. So a halted Desktop session on a correctly wired root is told why and that
> it cannot refresh the file. On a wiring fault that note replaces the publisher note, so the session is
> told about the wiring instead. A terminal session on a correctly wired root gets the number with neither
> note. The window's own state stays UNKNOWN, unless its history projects a run-out, which is what the
> gate reads below the rung, so the verdict cannot clear anything.
>
> **A stale reading keeps a projected run-out, and nothing short of one.** Its history rows still give a
> rate, and a projection to run out before the reset, or with no reset, makes the window CRITICAL, so the
> gate hits on it within the rung's minutes (`HoldMin`, 60 by default) as it would on a fresh reading. The
> run-out is counted from now, with the reading's age taken off, for a fresh reading and a stale one alike,
> so one already past hits. The code
> before this amendment reached the same answer by restamping an idle repeat. Short of a run-out nothing
> is projected: a fresh 70 percent whose rate does not run it out before the reset reads OK, and once
> stale it answers REVIEW. From 90 to 97
> percent the level decides instead: the rung is hit even where a fresher reading's rate would have
> cleared it, because the window resets first. That departs from the rate-governs rule for stale readings
> and for readings dated after now.
>
> **A reading dated after now can stop work and cannot clear it.** It reads UNKNOWN, because nothing proves
> when it was taken, so OK and WARN cannot come from it. But a small backward clock step dates a real
> reading ahead, so it keeps a `level_floor` at its number on any provenance, unless its reset has passed.
> A projection to run out before the reset stays CRITICAL, and with no reset any projection does. The gate
> halts on a projection only inside `HoldMin`, 60 minutes by default, and answers REVIEW beyond that. Any
> distance ahead counts, with no tolerance: the collector stamps before it writes, and the reader opens the
> document before it reads the clock. A history row dated up to 5 minutes ahead stays in the rate at its
> own date; past that its date is set aside and its level kept, as the 2026-11-23 amendment above says,
> and the rate of the code before it still stands as a floor. When the
> gate halts on such a reading, its reason and the spawn hook's line say the machine's clock looks wrong.
>
> The rule has at least these limits, all of them open:
>
> - It needs a published window to compare with. At least these gone readings are published and reach
>   the history: one on an empty directory, one over a window stamped with another root or with no reset,
>   one higher than the published window for the same gone reset, and one with a later reset than the
>   published window. `usage.ps1` reports any window past its reset as UNKNOWN with no percentage, so its
>   level is not graded. With no current reset the rate cannot filter its rows by reset, so rows that
>   change reset or fall refuse it, under the 2026-11-23 amendment above.
> - With no published reset ahead, the collector holds no floor: a reading with no reset is taken whatever
>   its value, and an equal one refreshes the age, until a reading brings a reset. Below the rung the gate
>   answers REVIEW for it, unless a burn is projected. A reading dated after now still sets the reader's
>   own `level_floor`.
> - Refusing a reading with no reset while the published reset is ahead drops true evidence too. A real
>   99 over a published 89 cannot raise the number, so the rung does not hit on it until a reading that
>   carries a reset arrives.
> - A `level_floor` holds only while the published reset is right. After a re-login or a moved reset, a
>   stale number can keep the gate at HALT on a refilled pool until the old reset, up to a week. At the
>   ceiling only a new reading clears it, and only an interactive terminal session on that root publishes
>   one. Such a floor needs no verified stamp, so on an unpinned root that number may not be this
>   account's. Below the ceiling a floor also ends when one unpinned fire rewrites the document's stamp,
>   because the fire is refused but the document is still rewritten; the gate then answers REVIEW.
> - A session pinned to another root that publishes here does the same at any level, the ceiling included
>   and fresh or stale, because the reader refuses a document stamped with another root. The gate answers
>   REVIEW until this root's next fire restores the stamp, so that mis-wire is an exception to "only a new
>   reading clears it". Measured 2026-11-01 on a fresh 100.
> - A moved reset defeats the rule. It is one of at least three limits here that can CLEAR a stop rather
>   than hold one; the unlocked read and write and the dropped fire below are two others.
>   A reading with a later reset, or an earlier one that has not passed, counts as a new window and is
>   restamped fresh, so after a re-login two sessions holding different resets replace each other on
>   every fire: measured 80, 5, 80, 5, with four history rows. A frozen 5 replaces a published 100 the same
>   way, and the rung then reads that fresh 5. The code before this amendment did this too, and more
>   widely: measured 2026-11-01, its `five_hour` window read OK at 5 after a spent 100, with the same or an
>   earlier reset. The same-reset case is what this amendment closes.
> - It applies only against this root's own window. A window stamped with another root is no floor.
> - The read and the write are not locked, so a concurrent publisher can still land a lower number, and
>   the gate can clear on it. The next live reading corrects it.
> - A fire whose percentage cannot be read is dropped as an absent window, at least NaN, "99%", a negative
>   or an object, so a published lower reading stands for up to 20 minutes, and the gate can clear on it
>   until then.
> - One wrong high reading binds until the reset, up to a week. The highest reading in a period binds and
>   a reading over 100 stays a number, so every true lower reading for that reset is refused and the
>   window goes stale. Its floor then keeps the gate at HALT only at the ceiling, or at the rung with
>   trusted provenance; otherwise the gate answers REVIEW. This fails closed.
> - If usage ever does fall inside a period, the kept reading stops being refreshed and goes stale in
>   20 minutes. The gate then answers REVIEW below the rung and HALT at it, until the reset.
>
> **A reading whose reset has passed describes a window that is gone.** `usage.ps1` reports it UNKNOWN
> with no percentage, so the gate answers REVIEW, neither clearing nor halting on a gone week's number.
>
> **The Steward and this gate can disagree.** The 2026-11-03 amendment below says how.

> **Amendment (2026-11-03): the gate and the Steward's hook read different things, and a flat pool
> splits them.** On 2026-11-02 the owner lifted the 2026-08-14 suppression of the rate projection in
> the Steward's `watch.py`, and ruled that a measured flat pool counts as room. Where this note and the
> text above differ, this note wins. As read on 2026-11-03, against `usage.ps1` here and the vault's
> `scripts/coord/watch.py` at `origin/main`, the gate (`usage.ps1 -Json`) and the hook (`watch.py`)
> differ in at least these ways:
>
> - **Source.** The gate reads the statusLine's published files, `latest.json` and `history.jsonl`,
>   under the session's config root. A Desktop session runs no statusLine, so it never writes them.
>   On a root no statusLine session has published to, a Desktop session's gate reads UNKNOWN and
>   answers REVIEW. On a root one did publish to, a Desktop session reads that session's numbers, and
>   once they go stale a floor can still HALT it, as the 2026-10-31 amendment says. `watch.py` reads
>   the live usage API through the token file mapped to the session's org, and slopes those reads only.
> - **Window.** `usage.ps1` slopes at most 90 minutes of history (`RateWindowMinutes`), oldest row to
>   newest, with no plateau cut, and the collector writes a row only when the number changes.
>   `watch.py` slopes at most 60 minutes (`BURN_LOOKBACK`), and 30 minutes of equal reads
>   (`BURN_MIN_SPAN`) is a plateau that cuts the climb. One tick past a plateau is rated from the
>   plateau's start, the one case where its slope reaches past 60 minutes. So the two can print
>   different rates for one pool.
> - **Flat.** In `watch.py`, a pool whose reads show one level for at least 30 minutes inside the
>   current weekly window, with a reset time and a newest read at most 15 minutes old
>   (`SAMPLE_MAX_AGE`), is measured flat. Below 98 percent that counts as room, as a rate with room
>   does, for a session whose pool `watch.py` established and whose read nothing contradicts; a
>   guessed or contradicted pool gets no flat. The gate cannot measure a flat. No row is written
>   without a change, so a flat pool keeps the rate of its last rise while two of its rows stay inside
>   the 90-minute window, and the rate governs as it would on a live burn: it can halt on a projected
>   run-out or clear the rung. Once fewer than two rows remain, the pool has no rate, and from 90
>   percent the level decides. On such a pool at 90 to 97 percent the gate answers HALT on a fresh
>   reading or a floor, and REVIEW on a stale or UNKNOWN one, while `watch.py` withholds its
>   start-stop half. From 90 to 93 its headline is OK, with a line saying the pool is measured flat;
>   from 94 to 97 its protect rungs still fire. At 98 percent or more neither treats a flat as room.
>
> On a pool flat past the rate window the gate is the stricter of the two, and a false stop is the safe
> direction. Inside the window the gate grades the pool by its last rise, which can be stricter or
> looser than the flat. Making the gate see a flat would mean another copy of `watch.py`'s rules, the
> cost the section above names, and it is not built.

### Where it is enforced, and where it is not

**`-Log` is the enforcement point.** A `decision` record of Class B with `-Reviewed no` is locked,
then spooled with `gate` `PENDING`, so the log keeps its rule that every record is spooled locally
first. The gate then runs, skipping that record's own id, and its answer replaces `PENDING` in the
spooled copy before the lock is given up, so no flusher posts it first. The lock stands while the
`-Log` process that took it runs, whatever the clock reads; once that process has exited, the
record is posted as it stands. A gate that crashes or hangs loses no record, and a record left `PENDING` counts
toward the chain floor. The record is posted whatever the answer. When the answer is not
NO-REVIEW, `-Log` prints `GATE <word>` and the reasons, and exits 11 or 12 in place of 0 or 4. The
`LOGGED` line still says whether the record was posted. Under `-NoPost` the gate reads no network,
so it can answer HALT or REVIEW but never NO-REVIEW. A reviewed record is not gated, because its
review has already run; a session that wants the rung before spending a review runs `-Gate` first.
**`-Log` stops an act only when the log comes before it.** The empower skill, as read on
2026-10-26, says to log each decision and not when, so a session following it should run `-Gate`
before it acts. Making the skill say so is a skill edit, outside this change.

**At least these do not call `-Gate`:** the spawn hooks, `wait-pr.ps1`, and the driver and empower
skills. None of them halts on the cost rung, so plan 4.7's *"spawning, polling ... halt"* is
**designed, not built**. The gate also enforces nothing against a session that does not log, or that logs
`-Reviewed yes` without a review: like the rest of this ADR, it is a check a cooperating session
meets, not a boundary.

### The digest

`digest.ps1` gains two sections. **Gate state**: the fleet budget, the cost rung on the account the
digest ran on (today's digest only, since it is a live reading), each seat's budget and whether its Class B is calibrated, and each item past the
chain floor, all from the gate's own functions. **The attic**: every `refs/attic` ref on this clone
with its age, as a Class C prune question (plan 6.3). The digest deletes nothing.

### Cost

A gate that reaches the log reads about one REST request per UTC day in the 60-day window that
has an issue, plus the listing: the digest's read, once per unreviewed Class B record. It is not
cached; the cache that Consequences names for the digest would cut both.

## Amendment 2026-12-01: the hook records more tripwire acts and denies a repeated denial (BACKLOG #4408)

**It records by default, and AUTONOMY-PLAN 4.4 is not met by this change.** A second file,
`scripts/hooks/afk-tripwire-stops.ps1`, the **stop pass**, reads some forms of two more plan section
4.4 tripwires, and of a third that nothing yet feeds. **The one call it denies by default is a
repeated denial**, so that command does not run. A commit touching a Class C path, a commit in a
moved repository and a merge onto a red `main` are recorded with outcome `detected` and not blocked.

**The deny mode.** Those three are denied too only when the hook's own process environment holds
`MEFOR_AFK_TRIPWIRE_STOPS` with the exact value `deny`. Missing, any other value or an error means
record-only. The hook reads the value from no file, and the judged command, which runs after the
hook in another process, cannot set it for its own call. Claude Code can put it in that
environment at least from a settings file's `env` block or from its own environment, and nothing
here stops a session from editing one: that turning the mode on or off is the owner's is a rule, not
a control. The Lander decided record-only under the
owner's delegation of 2026-11-29; the question (*"does this merge with a live deny of Class C
commits?"*), the options and the reasons are in the Lander's hold on PR 3599 at `6328f13ea65`. One
reason is that a live stop leaves a subagent's stopped commit with no approval path. The
repeated-denial deny has the same gap for a subagent, and the header says so. The rest of this amendment says what
the deny mode does with those three; where it says one is stopped, over-stopped or approved,
record-only mode records it and asks for no approval.

**The stop pass may only add.** The detector's own code is unchanged and runs first, record
included; the stop pass then runs from the end of `afk-tripwire.ps1`. It writes its own records
beside the detector's and keeps the detector's message in its answer. When it throws, fails or runs
out of time, the detector's record and message stand, and the session is told, at least when the
judge did not finish. The acts are judged in a child process killed at a deadline inside the hook's
15-second share and the dispatcher's 75 seconds; the file's header states the deadlines and what
bounds each scan. It widens nothing the detector records.

**The deny mode would not meet section 4.4's "stops the act" for any of the four either:** each stop below has known gaps, and the fourth tripwire is not built.
**The hook is a speed bump, not a gate:** it stops the command shapes it reads, and an act written
in a shape it does not read runs. Every list here of what it misses, over-stops or fails to approve
is an "at least" list. The stop pass's header is the record of what each one reads and of the gaps
known when it was written; it numbers some of them, at least bypasses 1 to 10 and over-stops 11
to 14, names others without a number, and a test in `tests/test_afk_tripwire_stops.py` pins each
numbered gap as it stands, so closing one
fails its pinning test, and the change that closes it updates that test and the header's entry
together. This section names the gaps that decide what the stops are worth; where it and the
header differ, the header is the record.

| Section 4.4 tripwire | Since this amendment |
|---|---|
| A diff touching Class C paths | **Recorded, and in the deny mode stopped, for a `git commit` the hook can read, with known gaps.** In the deny mode the hook stops a `git commit` whose diff, as the index and work tree stand BEFORE the call runs, includes a Class C path. During a merge, a cherry-pick or a revert, the diff is taken against the tree git produces by itself (`git merge-tree`), so what git merged cleanly is not the commit's own change, and a resolution or an added edit is. A file that an earlier `git add`, `git rm` or `git mv` in the same call names as a literal path is judged by its name too (in any case on Windows), where the commit may record it: in its repository and within its own paths. A file as HEAD has it is judged as well, because the same call may write it before the add, which the hook cannot see: an over-stop where it does not. A root CLAUDE.md added that way is judged by the sections its work-tree diff changes when the hook runs, so a write to it earlier in the same call is not seen. Where a `#` may or may not open a comment, the hook reads the text under up to three comment rules (the most text, as bash, as PowerShell with block comments as white space) and keeps a stop any of them finds, because each alone can hide a command. These rules are not every way a shell reads a `#`: at least the header's bypasses 1, 3 and 4 are places where the shell that runs the text reads a `#` as none of them does, and each hides a commit. **`git add <paths> && git commit` is the commonest way a session here commits, and only that literal-path form is covered.** A commit in a repository, work tree or index the call moves (GIT_DIR, GIT_WORK_TREE, GIT_INDEX_FILE or GIT_COMMON_DIR given a value, or `--git-dir`, `--work-tree` or `--bare`) is stopped whatever it touches, unless it is a dry run, with an approval code taken from the command's text; a mention that sets no value (`export GIT_DIR`, `declare -p`, a read, `= $null`) leaves the commit judged. It does not stop at least: a Class C change staged by a broad form earlier in the same call (`git add -A`, `git add .`, a directory, a glob, a variable) or written and committed with `-a`, which a check at the pre-commit stage would see, but `--no-verify` skips that stage, and the check is owed, not built; a commit made any other way (an alias, `commit-tree`, a rebase, merge, cherry-pick, revert or `am` that commits itself, a script, or `git commit` run through `xargs`, `timeout`, `eval`, `Invoke-Expression` and the like); a commit whose directory the text does not tell (a variable), and a repository or index moved in a way the hook does not read (a variable sourced from a file, an inherited environment); paths outside plan section 3's text as a path can say it, such as `.github/actions/` and plugin hook files (review finding 7); and, in a clone whose origin URL is not in a GitHub form, the engine-only and korus-only paths (finding 5, not confirmed for the cloud proxy); the header's other numbered bypasses (2, 5 and 7 to 10); and a commit whose diff git cannot give an answer for, which is let through with nothing on stderr. A stopped rebase is judged against HEAD, so a replayed change is stopped again (finding 10 of an earlier round). Text inside a PowerShell block comment is also read as code by the other readings, so a commit inside one can be stopped though PowerShell never runs it: a false stop. So can a commit limited to a path the text does not expand: a path word holding `$`, `%` or a backtick has every tracked change judged, index and work tree, an over-stop where that path is outside Class C. The header numbers at least four more over-stops (11 to 14). |
| The same permission denial twice | **Stopped from the next attempt on, in either mode**, for a Bash or PowerShell call whose exact text the session's transcript shows denied twice in a row since the last owner turn. The two denials are not stopped; nothing sees a denial before it happens. The stop takes no approval code: an owner turn already starts the count again. Not stopped: a denial of another tool, a denial by a hook, and a retry with different text. |
| `main` red for more than two hours | **Inert: records and stops nothing until a writer for `data.mainRedSince` exists.** The hook would record, or in the deny mode stop, `gh pr merge` and a REST merge when the PR-state cache's `data.mainRedSince` is over two hours old, but `scripts/coord/pr_state.py` does not write that field, and no writer is built. |
| Two seats on one item | **Not built.** Claiming an item another worktree holds is already refused by `claim.ps1`, and a code commit citing it by `claim_check.py`; the takeover, `claim.ps1 -Release -Force`, is BACKLOG #3998's act; unclaimed work leaves nothing local to read. |

**A stopped act is recorded and sent to the Class C bundle in words, not in the log's bundle.** The
hook spools a `tripwire` record with outcome `stopped`, which the digest lists under *Reversals and
tripwire hits*. The digest's *Class C questions for you, bundled* lists `decision` records only, so
the deny reason tells the session to take the act to the owner itself.

**The owner's own turn approves a stopped commit or merge.** Each gets an approval code, a hash of
the act: for a commit, the repository, HEAD, the full diff of its Class C paths, the content of
each Class C file an earlier add in the call named, every word of the commit's own command in
order, and the whole command text less a marker comment that ends it, so `--no-verify`,
`--amend`, another message on the command line, or a write in front of the add is another act
(a message read from a file is in the code only as its flag and file name); for a commit in a
moved repository, the command text alone. The act runs only when the session's
most recent owner turn in its transcript names that code after `MEFOR-CLASS-C-OWNER-OK`, and a call
with several stopped acts needs every code. The hook reads owner turns as the same-denial tripwire
does, so at least a peer's message, a subagent's brief, a meta or injected entry, an
AskUserQuestion answer and anything the session writes, its command included, approve nothing.
**One code may cover more than one run, and more than one act, and more than the owner's own most
recent turn can approve.** The hook's header names at least the cases, in its approval paragraph
and its bypasses 6 and 10, and is their record. **Nothing approves a subagent's stopped act, at least when the payload
carries `agent_id`:** the approval then reads no transcript at all, never the session's own, which
holds the parent's turns. So a subagent's stopped act has no approval path: a Builder subagent
whose commit touches a Class C path stays stopped, and the work waits until its Manager makes the
commit in its own session, where the owner's turn there must approve it. Whether a subagent's
payload always carries `agent_id` is not measured. An approved run is recorded with outcome
`owner-approved`.

**The remedy for an over-stop is the owner's:** the approval code in the owner's own most recent
turn, where the stop gives one and the call is not a subagent's (a repeated denial takes no code,
and any owner turn with text starts its count again, but not a subagent's); otherwise the owner turns the deny mode off,
which releases every stop but a repeated denial's, or removes
`afk-tripwire.ps1` from the shell-guard dispatcher's list in `.claude/settings.json`. A session has no sanctioned way to
release a stop: routing around one, through a known bypass or otherwise, is the act it is for.

**Class B tightenings under a Class C path are stopped too.** Plan section 3 keeps "the tightening and
follow-on edits that Class B names" out of Class C. A path cannot say whether an edit tightens, so
every commit touching one is stopped, and goes to the owner.

**Unreadable input fails open**, as the rest of the hook does, **except, at least in part, for the
approval**: a transcript that is missing or cannot be read at all approves nothing, so a stop
decided from git or the cache stays, and the hook says so on stderr. A transcript line that does
not parse is passed over (the header says what that lets approve). An unexpected error in the stop pass
stops nothing more; the detector's answer stands. Generic read failures and dialect
disagreement can let a stoppable act run, at least: a git call that fails or runs past its time
budget, a transcript the same-denial stop cannot read or a cache that cannot be read, a stop that
only a reading other than the running shell's own would see, and an unexpected error. The
transcript tail is read on every shell call. A call naming `git` with `commit` or `gh` with `merge`,
or one whose text the tail holds twice beside two denials, also starts the judge's process.
