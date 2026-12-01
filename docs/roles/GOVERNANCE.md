# Conflict, auto-merge and held-PR repair governance, moved from CLAUDE.md section 5

This file holds the Lander's conflict-resolution and auto-merge rules, the auto-merge safeguards,
and the rules for repairing and transferring a held pull request. Every paragraph between a
`moved-verbatim` begin marker and its end marker moved here verbatim, byte for byte, from root
`CLAUDE.md` section 5 on 2026-11-30, under record d20261130T205934217-adcecf. A Manager made this
class C decision under the Owner's delegation of 2026-11-29 (the `empower` skill, *The standing
delegation*). The Owner did not answer this question, and this note is not authority for any other
change. Record d20261201T031319508-c10934 narrowed the move. The move is narrower than the one the
decision's review recommended: the merge bullet under *Branch, commit one layer, open the PR* stayed
in `CLAUDE.md` section 5.

**These paragraphs bind exactly as `CLAUDE.md` section 5 does.** `CLAUDE.md` section 5 keeps an
index stub at each place they left, listing every lead.

The Lander reads this file at the start of each session. The Watchdog and every Repair Manager read
it on arrival. Anyone else reads it before an act listed in `CLAUDE.md` section 5's stubs. Anyone
who has read it, or does one of those acts, reads it again after any compaction.

The reading instructions here, in the stubs and in the role cards are new, because this text no
longer loads with `CLAUDE.md`. They do not change a moved rule or who decides anything.

Location note, 2026-11-30: a reference to a neighbouring moved paragraph means that paragraph in
this file. The references below name text that stayed in `CLAUDE.md` section 5. At least these: in
the repair-Builder paragraph, *"as the paragraph above says"* about a non-trivial fix names the
paragraph led *"A MANAGER AND THE LANDER MAY SPAWN A SESSION"*; and *"the merge bullet"*, in that
paragraph and in the conflict paragraph, names the merge bullet under *Branch, commit one layer,
open the PR*. Both stay in `CLAUDE.md` section 5.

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
