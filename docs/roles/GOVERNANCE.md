# Merge and repair governance, moved from CLAUDE.md section 5

This file holds the Lander's merge rules, its auto-merge safeguards and the repair rules for a held
pull request, and ends with one pointer to a separate owner ruling, which binds by its own record
rather than as moved text. Every paragraph between a `moved-verbatim` begin marker and its end
marker moved here verbatim from root `CLAUDE.md` section 5 on 2026-11-30, under record
d20261130T205934217-adcecf (vault decision log). It was decided by the Manager under the owner's
delegation of 2026-11-29, whose message reads *"I want you to decide on everything the classifier
will let you decide using /driver rules"*. The question was *"should CLAUDE.md section 5 seat
governance move out of the always-loaded file to cut Builder context cost?"*. An adversarial review
returned AFFIRM-WITH-CHANGES, and the narrower move it asked for was adopted. The empower skill's
standing delegation (Owner instruction 2026-11-29) is the authority; its paragraph 'Where written
rules disagree' names the conflict with the per-question delegation rule, which it cites as
CLAUDE.md section 5 and which now stands in this file, and says the standing delegation governs who
decides. The text moved byte for byte, but for the one link target noted below. Nothing in it was
reworded or corrected.

**These paragraphs bind exactly as `CLAUDE.md` section 5 does.** Moving them changed where they are
read, never what they require or whom they bind. `CLAUDE.md` section 5 keeps an index stub at each
place they left, listing every paragraph's lead, so a citation of section 5 resolves here in one
hop.

**The Lander, the Watchdog, the Repair Manager and every Manager read this file on arrival.**

Read the moved text with these notes, which are not part of it:

- Some passages below name `CLAUDE.md` section 5 as the place this text stands, at least the
  owner confirmation of 2026-11-15 in the Repair Manager's chat, the 2026-11-11 delegated question,
  and the text decided under record d20261127T025715932-3a52ad. They were written while this text
  stood in `CLAUDE.md` section 5, and they were not altered. The text they named now stands in this
  file (note added 2026-11-30).
- A bare section number in the moved text, such as *"which section 0 forbids"*, means that section
  of root `CLAUDE.md`.
- Some positional references point at paragraphs that stayed in `CLAUDE.md` section 5. At least:
  in the repair-Builder paragraph, *"as the paragraph above says"* about a non-trivial fix going to
  a spawned Manager session names `CLAUDE.md`'s paragraph led *"A MANAGER AND THE LANDER MAY SPAWN A
  SESSION"*; and in the merge bullet, *"cited under R5 above"* names `CLAUDE.md`'s paragraph on
  ledger ruling R5. *"The merge bullet"* and *"the merge bullet under Branch, commit one layer, open
  the PR"* now name the merge bullet in this file.
- One link target in the merge bullet was rewritten so it resolves from this directory: the
  link shown as `docs/METHOD.md` targets `../METHOD.md` here, where `CLAUDE.md` targeted
  `docs/METHOD.md`. Its visible text did not change, and no other byte did (note added 2026-11-30).
- Editing the moved text is a deliberate change: `tests/test_claude_md_governance_move.py` pins its
  bytes and their leads, and a change to them must change that pin and `REQUIRED_LEADS` in the
  same commit and correct this header, which says the text was not reworded.

## Conflict resolution and auto-merge

<!-- moved-verbatim:begin 1 -->
**THE LANDER MAY RESOLVE A CONFLICT THAT TOUCHES CODE. OWNER RULING 2026-09-29, IN SESSION.** The
owner was told two documents disagreed on this case and answered: *"fix that to allow the Lander to do
so"*. korus `roles/LANDER.md` *4c-quinquies* governs the route. A resolution the Lander wrote itself
still needs its own code review before the merge; the merge bullet under *Branch, commit one layer,
open the PR* says so.

**The Lander may arm auto-merge in two cases (owner ruling 2026-10-07).** One is a PR into a
`main` that requires the merge queue. The other is a repository with no queue, such as the vault.
In both, re-read the head SHA right before arming, and check that the review covers it. korus
`roles/LANDER.md` *4c* still binds.

**Safeguards for both cases (Manager decision 2026-10-07; the owner was told).** The added danger
is a push after arming that merges with no review. GitHub's docs name at least two events that
disable auto-merge: a push by an account *"without write permissions"*, and a base-branch switch.
A write-access push is neither, so auto-merge stays armed. The vault's `main` needs no approval. On
the engine, arming while any required context is pending sets a deferred request. **A required
context with no check run on the head yet is pending**, even when every run listed so far is
green. That deferred request is not yet a queue entry, so the same window opens.

1. Arm only once every required context in branch protection's live list has a COMPLETED,
   SUCCESSFUL result on the head you re-read, as a check run or a commit status. Read the list from
   the API, never from memory or `.github/required-contexts.txt`. On the engine, run `gh pr merge
   <N> --match-head-commit <sha>`. On the vault, add `--auto` and the merge-method flag, because gh
   refuses a no-queue merge without one when no terminal is attached. Then read back through
   GraphQL the PR's `merged`, `mergeQueueEntry` and `autoMergeRequest`, never
   `PullRequest.mergeQueue`, which names the target queue whether or not the PR is in it. Merged,
   or on the engine an entry with a null `autoMergeRequest`, is the goal. A non-null
   `autoMergeRequest`, on either repository, is a deferred request: disarm it, read it back as
   null, then wait for the missing context, or triage that context if it went red. Not merged, no
   entry and a null request means nothing is queued, for example because the call silently
   no-opped, was refused, or the queue evicted the PR. Read the command's output and the checks
   again, and re-run only once this step's condition holds.
2. Pin the full 40-character SHA of the head you re-read, since gh refuses a short one. If you
   updated the branch, wait for the new head, and confirm it adds only a clean merge of `main`.
   Post the pinned SHA on the PR as a comment. On both paths, gh 2.93.0 sends it as
   `expectedHeadOid` to `enablePullRequestAutoMerge`. GitHub's schema describes that field only as
   *"The expected head OID of the pull request."* Nothing documented says GitHub checks it again
   at merge time.
3. After the merge, compare the PR's `headRefOid` to the latest SHA you posted. If they differ by
   more than a clean merge of `main`, read what merged, because a queue may have merged the earlier
   head. If unreviewed content landed, revert it and send it to code review. This check is the
   binding control, whatever the pin does. Nothing runs it for you, so check every PR you armed at
   the start of each Lander session.

Where *4c* tells an author to push again, disarm first with `gh pr merge <N> --disable-auto`, and
read the state back. Once a PR is queued, that command does not remove the entry (korus
`docs/TIPS-AND-TRICKS.md`), so tell the author to wait. A required status check bound to the reviewed SHA would close this gap at the merge gate.
That is a branch-protection change, and it is unfiled.
<!-- moved-verbatim:end 1 -->

## Repairing a held pull request

<!-- moved-verbatim:begin 2 -->
**The Lander may send a repair Builder subagent to a held PR as soon as the hold is posted** (owner
instruction 2026-11-26, in the Lander's chat: *"Change the rules to allow you and future landers to
be more proactive"*). That sentence named no number. The 30-minute windows and the cap of two
repairs here, and the 30-minute transfer and `hold-ack` expiry in the next paragraph, were set in
the Lander's brief written under that instruction, which the owner directed the Manager to follow
exactly (2026-11-26, in the Manager's chat); the not-live guard's question window in the next
paragraph stays at 2 hours. All of these must hold: the hold names one determinate fix, such as a
doc, a comment, a test, or a code change the hold spells out, and not a question of intent, of an
owner ruling or of behaviour; the hold still names the PR's head, and no author answer since the
hold disputes it; the PR is not queued and has no armed auto-merge request; the PR carries no
unminimized repair-owner marker (next paragraph), since its repairs are then the Repair Manager's;
the PR is not ASVS record content, which stays a Manager's (owner ruling 2026-09-23); and the author
has not answered the hold in the last 30 minutes, with a `hold-ack` (next paragraph), a comment or a
commit. If the author has, the Lander reads that answer on its turn and waits for that author until
30 minutes after it. A commit moves the head, so a repair after one needs a fresh hold at the new
head. The Builder fetches before it pushes, never force-pushes, stops if the head moved, stops at
any refusal, and makes only the fixes the hold names. At most two repairs per PR. A further hold
then follows the next paragraph's ordinary transfer rule, with whatever acknowledgement and not-live
tests that rule sets. Every other non-trivial fix still goes to a spawned Manager session, as the
paragraph above says. Before it merges a repair head, the Lander re-reads the PR's comments since
the hold, and an author objection returns the PR to the author (fleet wiki lesson
20261124T012815379Z-wd9e1o). The Lander merges only once a code-review fork at `xhigh` that the
Lander starts itself, on the repair head, covers it, its tag read with `review_tag.py`; the repair
Builder's own QA does not count. That independent review is what keeps authoring apart from landing.
This paragraph's change left it unchanged, along with the review proof the merge bullet below
requires, and did not change what goes to the owner. **Repairing at once, and the shorter windows in
the next paragraph, raise at least this risk:** an author's own Builder may already be mid-fix on a
held PR that looks quiet. Fleet wiki lesson 20261103T145659705Z-kqwvhx found one on 2 of 4 quiet
PRs, measured under the old 2-hour window, so at once is likely worse. The change removed at least
two checks that also guarded against it, the mail to the author and the live-session test. The
collision controls left include at least the head-moved check that binds repair Builders, which are
briefed with it, the test that the hold still names the head, and the 30-minute answer exception. On
a PR that looks quiet, the last two see nothing; what still bears on this risk there includes at
least the head-moved check, which acts only if the author pushes first. An author's in-flight
Builder is not briefed with that check and may have none.

**A held PR whose author has not acknowledged the hold within 30 minutes transfers to the Repair
Manager.** The owner ruling of 2026-11-03 adopted the transfer, at 2 hours: asked *"Which tiers do
you want to adopt?"* of the Repair Manager proposal, the owner answered *"Tiers 1 and 2"*. The
paragraph above says where the 30-minute window comes from. This covers a hold the paragraph above
does not take, so the Repair Manager is the spawned Manager that paragraph sends a non-trivial fix
or a hold after its second repair to. An acknowledgement is an author comment or commit; the
`hold-ack` marker `scripts/coord/held_pr_turns.py` reads is its unambiguous form, and since every
seat acts as the owner's GitHub identity, only the original author's comment or commit counts, a
commit its own Builders push included; one from the Lander, another seat or a workflow is not one,
the Lander's branch updates included. A `hold-ack` expires 30 minutes after it while it is still the
original author's newest event since the hold and no commit by the original author has landed since
it (2026-11-26, as the paragraph above says; the earlier 2 hours was decided by the Lander under the
owner's delegation of 2026-11-03, record d20261103T190111765-2aa8b6: asked *"should a hold-ack
expire 2h after it"*, the owner answered *"/driver"*). The hold then counts as unacknowledged, which
`scripts/coord/held_pr_turns.py` shows as the Lander's turn, flagged `ack-expired` only while the
head is unchanged; any other head move already reads as the Lander's turn. A transfer on an expired
`hold-ack` also needs the author to read not live: the author's claim and seat record show no live
session, or the author's transcript ENDS on a question unanswered for more than 2 hours, which
counts as no live session whatever its running state. The 2026-11-26 brief set the 30-minute windows
in this paragraph and none for this one, so it was left at 2 hours (decided by the Manager under the
owner's standing instruction of 2026-10-22). The Lander reads this with `list_events` or korus
`scripts/board/seatstate.py`, and confirms the question is the transcript's last turn rather than an
older orphaned ask. The paragraph above's repair takes no such test. An author commit or ordinary
reply hands the turn back to the Lander, and nothing expires then. The author may also hand the PR
over sooner. The explicit form is a comment whose first line is
`<!-- author-session-closed session=<id> -->`, posted only by the original author session, `<id>`
being its own session id; `scripts/coord/held_pr_turns.py` flags it `author-closed` where its
header says it counts. The script cannot tell which session posted the marker, so the Lander
confirms it against the author's seat record; a flagged PR so confirmed is transfer-eligible at
once, without the
30-minute window or the not-live test, and the transfer's other conditions still hold, at least
the next sentence's and the transfer steps in order (owner approval 2026-11-27, in the Manager's
chat). The PR must not be queued or carry an armed auto-merge request. The Lander spawns one
Manager for repairs in its own CCD instance, so `send_message` can wake it, and keeps it alive,
respawning it if it dies. The transfer is, in order: the hold's URL sent to the Repair Manager with
`send_message` as its brief; no transfer unless the send reports delivered, not queued or an error;
the repair-owner marker `<!-- repair-owner session=<id> -->` on the PR, `<id>` being the Repair
Manager's CCD `local_` id copied whole; the hold's URL sent to it again; and mail to the original
author's seat-record worktree where it has one, naming the PR URL and that id. A Repair Manager that
does not find the marker stops and waits to be woken. It never briefs a Builder without the marker
naming it. Minimizing the newest marker, and any older one still unminimized, cancels the transfer
and hands the PR back to the original author. At least stacks, landing order, author intent and
anything already waiting on an owner ruling stay with the original author. Like the Lander and the
Watchdog, the Repair Manager never uses `AskUserQuestion`; an owner question its own repair raises
goes in a table. It never opens a PR, enqueues or merges. Its Builders fetch before they push, never
force-push, stop if the head moved, stop at any refusal, and make only the fixes the hold names; the
paragraph above names the collision risk that leaves. Every repair head it pushes takes the Lander's
own independent review the paragraph above requires, before the merge. The procedure is in korus
`roles/LANDER.md` and `roles/MANAGER.md`.
<!-- moved-verbatim:end 2 -->

## The merge bullet

<!-- moved-verbatim:begin 3 -->
- **The merge is the Lander's, and NO LABEL BLOCKS IT.** What blocks a merge on GitHub includes
  branch protection and the required contexts, and no label; the holds below are the Lander's own.
  **The Lander checks for PROOF THAT CODE REVIEW RAN on the change (owner ruling 2026-09-29, in
  session).** Proof is a code-review tag on the PR, such as the Builder's QA line under the `qa`
  label, or other evidence that code review ran against this change. Without it, the Lander sends
  the change to code review. The proof must cover the change being merged, so a conflict resolution
  the Lander wrote itself needs its own review. The Lander reads what the review found. **The Lander
  may merge when none of the open findings changes behaviour or weakens a control, or the owner has
  ruled that each one that does may merge, once it has named each open finding on the PR.** The
  owner's ruling of 2026-10-12, in session, approved the condition that none changes behaviour or
  weakens a control, as part of the Lander's proposal *"Let me merge when the open findings are
  filed as rows and none changes behaviour or weakens a control"*. The naming step, and the order
  the ledger ruling R2 paragraph below states, replace the proposal's filing-first step. A finding
  that changes behaviour or weakens a control still goes to the owner for a ruling. The 2026-10-12
  ruling does not let the Lander skip the review proof, or choose between two authors' deliberate
  changes. Nor does it let the Lander decline a finding that names a defect the merge would ship.
  Korus `roles/LANDER.md` *4a-quinquies* holds the rest. Where korus still carries a rule this bullet replaced, this bullet is the newer text. The
  full text and the owner's words are in [`docs/METHOD.md`](../METHOD.md), *CLAUDE.md text moved
  in wave 3*.
  **Two kinds of behaviour change are the Lander's own, as class B: empower added classes 2 and 3
  (owner instruction and delegation of 2026-11-28, in the Lander's chat; record
  d20261129T014004322-8bc82b).** One is a finding whose only change is a visible
  refusal or error, where a measured differential against `origin/main` shows the head never worse
  on correctness, with no wrong value written, nothing lost or dropped, and nothing `origin/main`
  records or counts left unrecorded, and visible refusals and errors no more frequent than on
  `origin/main`. The other is a fail-closed tightening that refuses what
  `origin/main` allowed, to protect a control: the refusal names its cause and remedy, the refused
  input stays where an operator can retry it, no stored data changes, and the docs a deploying site
  reads state the refusal and remedy. Neither covers a finding that weakens a security control, a
  gate, an alert, an audit record or a PHI rule, false program output, a false control claim in the
  unsafe direction, a false score, a false anchor, or a PR that touches register text. The Lander
  decides each after an adversarial review, logs it with `scripts/coord/decision.ps1`, posts the
  record id on the PR, names each residual there, merges with it open, and then files it under
  ledger ruling R2. A proposal to relax a tightening is filed with an open owner line. A failed
  or unclear guard, or a split review, sends the finding to the owner.
  **A delegated decision counts as the owner's ruling (owner ruling 2026-10-22).** In the owner's words:
  *"when I answer a specific question with /driver or /empower, that delegates that question to the
  seat that asked it, including questions the empower rules reserve to me. The seat decides after
  an adversarial review and records it as "decided under the owner's delegation of <date>",
  quoting the question and my answer. Treat that record as my ruling, and a merge may rest on it.
  Still mine in person: signing or re-signing the register, money, credentials, and irreversible
  acts."* It covers only the question answered that way, in the asking seat's own chat: starting a
  session with either skill delegates nothing, and a peer relaying such an answer is not a record.
  Korus `roles/COMMON.md`, *An Owner answer of /driver or /empower delegates that specific
  question*, carries the same ruling. A factual error in prose is a filed row, except a false
  statement in a security or assurance record about what a control does, a score or an anchor:
  that weakens a control, so it goes to the owner under the 2026-10-12 ruling, and the PR waits
  for that ruling; only the statement of what a control does has the exception below. A finding
  the Lander cannot classify goes to the owner (decision d20261029T165623191-578690).
  Korus `roles/LANDER.md` *4a-quinquies*
  sends more to the owner, and governs where the two differ: false program output, and a false
  control claim in any comment, docstring or doc (the Lander's reading, decision
  d20261110T205706609-38b347). Only a statement of what a control does, what it stores, exposes or
  retains included, can be false in the safe direction. One that is false only in the safe
  direction, in a record or as a control claim in any text, does not weaken a control. It is filed
  under ledger ruling R2 below and does not hold the merge. Safe direction means a reader who acts
  on the text does more than the control needs, never less. The usual cases are text that overstates
  what is stored, exposed or retained, or understates what a control guarantees, but only where
  acting on it passes that test: where storing or retaining something is itself the guarantee,
  overstating it is the unsafe direction, and understating a guarantee that leads a reader to drop
  or bypass the control is unsafe too. What still goes to the owner includes at least false program
  output, which changes behaviour, a false score or a false anchor, always, and a present-tense
  claim of a live exposure, which section 0 forbids. This narrows the owner's 2026-10-12 ruling, and
  what goes to the owner with it. The owner's instruction of 2026-11-26, quoted in the
  repair-Builder paragraph above, named no finding; the rule was set in the Lander's brief written
  under it, and the owner directed the Manager to follow that brief exactly (2026-11-26, in the
  Manager's chat). Register text the owner signs, signed or drafted for signing, is outside the
  safe-direction exception: a finding on it never takes that exception's no-hold route, except the
  one case below. Every other route in the merge bullet of engine CLAUDE.md section 5 applies as
  written, including the owner routes in that exception's own list. Decided by the Lander under the owner's delegation of
  2026-11-26: asked *"Should the safe-direction carve-out exclude register text the owner signs?
  Reply A or B"*, the owner answered *"/driver"* (record d20261127T025715932-3a52ad). The case is
  empower added class 4, the Lander's own as class B under the owner's instruction of 2026-11-28
  and record d20261129T014004322-8bc82b. A PR
  whose code makes a signed line false only in the safe direction, by the test above, may merge
  before the owner re-signs, decided and logged as for the two kinds above, if the PR does not
  edit, record or put up for signature any register text, and the falsehood is not a false score
  or a false anchor. The Lander names the redraft on the PR and files it under ledger ruling R2. A
  Manager drafts the corrected text as record work, with a dated marker beside the signed line until
  the owner re-signs in person, and re-anchors any anchor the PR only moved, as a mechanical
  re-anchor. No seat signs, re-signs or edits the signed text.
  **Ledger ruling R2 (owner-signed 2026-11-04, in session: *"Sign R1-R9"*) changes how the findings
  are filed, and the Lander reads it as setting when.** A merged PR files at most one row, holding
  its open findings as numbered items. Its deferred scope becomes steps on the row it cites, or is
  briefed to that row's next Builder, and goes into a new row only when the PR cites none. A finding
  about code the PR did not touch goes instead into the one open row for that module, as an item.
  The signed text is cited under R5 above. It says *"The merge still never waits on an open finding,
  and no finding goes unrecorded."* Decision d20261111T061703900-432f31 reads R2's signed text as
  governing the order of filing and merging. The order is: the Lander names each open finding on the
  PR, one line each, with its filed row or "queued for filing", naming its subject and pasting no
  row text; it merges; it files the queued ones in the next ledger pass, under the sweep in korus
  `roles/LANDER.md`, *An item left in a PR comment is yours to carry*. **Filing an open finding
  never holds the merge. A finding that goes to the owner holds the merge until the owner rules.**
  That last rule is not R2's text. It is the owner's ruling of 2026-11-15, in the Repair Manager's
  chat. Asked *"Under ledger ruling R2's 'the merge never waits on an open finding', does a finding
  sent to you for a ruling still hold the merge until you rule?"*, the owner answered *"owner
  findings still hold the merge"*. The Lander decided the order under the owner's delegation of
  2026-11-11; the decision's record gives the question as *"does CLAUDE.md s5 file-before-merge or
  R2 merge-first govern?"* and the owner's answer as *"/driver"*. The authority for this text is the
  owner confirmation in the Repair Manager's chat, 2026-11-15: *"Confirmed: fix all 11 findings on
  korus PR 270 and whatever engine PR 2891 leaves open, including the edits to engine CLAUDE.md
  section 5 and korus roles/LANDER.md, so both repos state one merge order. R5 does not block this
  pair."*
<!-- moved-verbatim:end 3 -->

## Refusal-affected work

Refusal-affected work: owner ruling 2026-11-30 (AskUserQuestion in a Manager's chat, answer
'Adopt revised rule (Recommended)', record d20261130T212032740-ab4069). Its text is in korus
`roles/COMMON.md`, section *A refusal stops the act: Q1 and Q3*, and `roles/LANDER.md`, section
*Work a refusal touched: Q1 and Q3 are fixed, and Q2 is decided by the merge seat*, at korus main
`8cefd945`, and in the empower skill's paragraph 'Refusal-affected work'.
