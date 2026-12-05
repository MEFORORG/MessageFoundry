# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
<#
.SYNOPSIS
    Prune sibling git worktrees that are merged, clean, AND unoccupied.

.DESCRIPTION
    Automates the recurring cleanup so finished worktrees don't pile up.

    THE RULE IS:  prune = merged AND clean AND NOT occupied.
    Occupancy is a VETO ONLY. It can stop a removal; it can never authorise one. There is no heartbeat
    anywhere on this host, so nothing here can PROVE a session is gone -- a DEAD/STALE/absent verdict is
    the absence of a veto, not a permission. When the fence cannot look at all, nothing is pruned.

    Enumerates the <repo>-<name> sibling worktrees and removes each one that is ALL of the following.
    It never touches a tree under .claude/worktrees, including one `new.ps1 -Nested` made, and
    remove.ps1 -Path refuses it too. The one script that removes such a tree is the opt-in nightly
    step, run-daily-prune.ps1 -RemoveFinishedClaudeWorktrees (owner request 2026-11-05), acting on this
    script's REPORT-ONLY list after its own re-checks. Which mechanism makes which layout is stated once, in the
    "WHICH MECHANISM MADE THIS WORKTREE" block of scripts/hooks/worktree_gate.ps1 (BACKLOG #1038).

      (a) merged     -- no commits beyond origin/main, OR a PR merged into main from this repo whose
                        head is this exact tip, OR its OWN upstream branch is gone (squash-merged +
                        remote-deleted) and the PR probe did not answer that no such PR exists,
      (b) clean      -- no uncommitted tracked changes AND no untracked files (see below), and none of
                        the work git status cannot see: skip-worktree or assume-unchanged edits, an
                        ignored entry that is not a regenerable cache, a nested checkout or link, or an
                        inherited git redirect variable (worktree-gates.ps1 Test-WorktreeClean),
      (c) unlocked   -- `git worktree lock` is git's own "in use" flag and this script honours it,
      (d) unoccupied -- no live Claude session is sitting in it OR in a worktree nested inside it, no
                        DEAD or STALE session record is placed there (signal 1 says why), its
                        git metadata and working tree (its top level and cache files, below) have
                        not been written within -IdleHours, and it does not contain another
                        registered worktree.

    "SIBLING" IS NOT A PREFIX MATCH. The candidate set used to be every registered worktree whose path
    starts with `<primary>-`, which silently includes `<primary>-pins/.claude/worktrees/x` -- a
    CLAUDE-MANAGED nested worktree, the exact place EnterWorktree relocates a live session to, and the
    one population this header promised never to touch. Nested trees under the PRIMARY escaped only by
    the accident that `<primary>/` is not `<primary>-`. Now anything living inside another registered
    worktree, and anything with a `.claude/worktrees/` path segment, is excluded outright and listed as
    a non-candidate. -Name cannot reach them either.

    THIS TOOL DESTROYS OTHER SESSIONS' WORK IF IT IS WRONG. It removed an occupied worktree once:
    `git worktree remove --force` deleted the .git pointer, deregistered the tree, then failed to
    delete the directory, leaving a folder git no longer recognised -- the session working there had
    every subsequent git command fail. So the bias here is fixed and not negotiable: a false SKIP is a
    minor annoyance, a false PRUNE destroys a session. Every check that cannot reach a confident
    answer SKIPs. Nothing is ever traded for tidiness.

    OCCUPANCY IS NOT IMPLIED BY CLEAN+MERGED. A session can sit in a worktree with nothing
    uncommitted -- a brand-new worktree has zero commits, so it is "an ancestor of origin/main" and
    perfectly clean from the second it is created, which is exactly the state that got destroyed. Two
    independent occupancy signals are therefore required, and either one vetoes:

      1. THE LIVENESS FENCE (scripts/coord/occupancy.ps1, shared with presence.ps1). Reads
         <config-root>/sessions/<pid>.json, maps each session's recorded cwd onto a worktree, and
         fences it on pid + process start time. Only LIVE / UNVERIFIED / UNREADABLE veto, for the
         veto-only reason above. A session in a NESTED worktree vetoes its ancestor too.
         A DEAD or STALE record is not a veto, and it still keeps its tree, for a different reason:
         removing the tree would leave a record naming a checkout that is gone, which the fence
         cannot place, so every later run would refuse (exit 2) until someone cleared the record.
         This script does not clear it, because nothing here can prove the session ended, and -Name
         does not lift the hold. It covers records present at this run's two reads.
      2. RECENT ACTIVITY (-IdleHours, default 72). Newest mtime of the worktree's PRIVATE git metadata
         (index, HEAD, ORIG_HEAD, FETCH_HEAD, COMMIT_EDITMSG, MERGE_MSG) crossed with the timestamp of
         the LAST ENTRY IN logs/HEAD -- the reflog is read by CONTENT, never by mtime, because a
         `git gc` rewrites every reflog in place and moved all 48 of them to one identical mtime on
         2026-08-18, vetoing the whole repository at once (Get-ReflogLastEntry has the measurement).
         The WORKING TREE is read too, against the same window, through the read
         finished-worktree-removal.ps1 makes (worktree-gates.ps1 Get-WorkingTreeActivity): its top
         folder, each entry directly under it, and the files in the caches that function names at
         the tree's root, so a session that ran pytest or mypy there and no git command still vetoes
         (BACKLOG #5603). Not every run writes its cache: ruff leaves .ruff_cache untouched when no
         file changed. A file edited in place two levels down moves none of these. The newer of the
         two readings is the tree's activity. An unreadable working tree, which includes a cache too
         big to date, vetoes even under -Name and -IdleHours 0, as unreadable git metadata does.
         This is the signal that does NOT depend on a recorded cwd, and it is what covers the fence's
         biggest blind spot -- so it is not a nicety, it is the load-bearing one for the class of
         worktree this tool actually prunes. If it cannot be read, that is a veto too. Confirm a
         specific worktree past this veto with -Name <slug>; -Name never overrides signal 1, the DEAD
         or STALE record hold, a nested worktree, or a lock.

    WHAT THE FENCE CANNOT SEE (printed on every run, because a fence believed to be wider than it is
    is worse than no fence):
      * a session that writes into this worktree BY ABSOLUTE PATH from somewhere else -- measured on
        this repo, 29% of the writes made by sessions sitting in the primary land in a sibling. That
        is a share of those sessions' own writes, not of every write in the repo.
        Measured again 2026-07-30: 5 live sessions, 9 worktrees, and signal 1 vetoed NONE of the four
        `<primary>-<slug>` siblings, including one a session was demonstrably building in. Signal 2 is
        what stood between that session and this script;
      * a cwd recorded as a UNC (\\host\C$\...) or 8.3 short path -- the match is a normalised string
        compare, and neither spelling normalises to the worktree's own path;
      * a session that never registered;
      * a session that only Writes/Edits files below the top level and runs no git command, and no
        test or type-check run that rewrites a root-level cache (a lint run with nothing changed
        writes none): it touches none of the git metadata, top-level entries or cache files signal 2
        reads, so signal 2 goes quiet on it as well;
      * a session whose ONLY git command rewrites the reflog without appending to it -- in practice
        `git gc` or `git reflog expire`. Signal 2 stopped counting that on 2026-08-18 and this is the
        price: the same write that used to veto the entire repository for 36 hours now vetoes nothing.
        It is a deliberate trade and the cheap half of it, because a session doing real work runs
        commands that DO append, and every one of those is still seen.
    It DOES see VS Code sessions: the file registry carries every surface, and the match is purely
    path-based (the Desktop app's own session tooling only lists what it spawned).

    FENCE UNAVAILABLE => NOTHING IS PRUNED, LOUDLY (exit 2). "The fence found nobody" and "the fence
    could not look" are the same empty answer, so availability is checked explicitly.
    Get-WorktreeOccupancy in scripts/coord/occupancy.ps1 withholds it on five conditions of two
    DIFFERENT kinds, and a flat list of the five drops the half that matters:

      * IT COULD NOT LOOK -- the -Repo hint resolves to no worktree at all, the session registry throws
        on read, no config root carries a registry, or not one readable record is in them. Nothing was
        examined, so nothing can be cleared. The first of those sets RepoFound false too and this
        script refuses on THAT at its first read, but the re-check before each removal reads Available
        alone, so it arrives here instead.
      * IT LOOKED, AND A SESSION IS SOMEWHERE IT CANNOT NAME -- one or more records it did examine can
        be placed in no worktree. Three shapes qualify: a file that will not parse, a record that
        parses but carries no cwd, and a record whose cwd is a checkout of THIS repo that `git worktree
        list` no longer carries. This is the only refusal resting on POSITIVE evidence. A session
        demonstrably exists, the fence cannot say which tree it is in, so it clears NONE of them -- and
        the tree it is in could be the one this run is about to delete. A file caught half-written is
        precisely what a session that launched a second ago looks like, and the third shape is what the
        incident above LEAVES BEHIND: deregister a worktree out from under its occupant and that
        session's recorded cwd names a checkout git no longer lists.

    The second kind is tested BEFORE the empty-record count, so a registry holding nothing but
    unreadable files reports the unplaceable record rather than "not one readable record".

    When it is unavailable every candidate becomes SKIP and the run exits non-zero rather than silently
    pruning unfenced, and the fence is re-read immediately before each removal so a fence that DIES
    mid-run stops the rest. There is deliberately no override flag.

    EVERYTHING THAT NARROWS THE FENCE IS DECLARED IN RED, on the run and in the JSON receipt --
    -IdleHours 0, an -IdleHours below the 12h floor (an occupied worktree has been measured at 10.4h,
    so anything under that releases trees that measurement says are in use), an explicit -ConfigRoot,
    a FAILED fetch (merge decisions then rest on stale refs), a gh PR probe that errored, and every
    -Name-confirmed worktree. -Name is the one worth spelling out: it is -IdleHours 0 scoped to one
    tree, and since signal 1 has been measured vetoing 0 of 4 real siblings, `-Apply -Name <slug>` can
    leave a candidate with at least signal 1 and signal 2's unknown-reading veto. It stays available because there are
    legitimate uses, but it is never silent -- an operator who believes they are fenced when they are
    not is worse off than one who knows they aren't.

    OUTCOMES, NOT INTENTIONS. The summary counts what actually happened -- removed / failed / skipped,
    branches deleted / kept -- because a destructive tool that over-reports what it destroyed is
    actively misleading (it used to print the count of candidates it INTENDED to remove). A removal is
    only counted as removed once the directory is verified gone and deregistered. A failed removal is
    diagnosed on the spot: git deregisters a worktree even when it cannot finish deleting the files, so
    this reports whether the directory, its .git pointer and its registration survived, and prints the
    recovery recipe for the orphaned case. `git worktree prune` is never run -- it deregisters ANY
    worktree whose directory is momentarily missing, including the .claude/worktrees ones this script
    must never touch, and it would finish the destruction a failed removal left half done.

    AN ORPHAN OUTLIVES THE RUN THAT MADE IT, SO IT IS REMEMBERED. Once git has deregistered a worktree
    it is no longer in `git worktree list`, so it drops out of the candidate set and the NEXT run
    reported a green all-clear over a directory this script had broken -- the recovery recipe existed
    only in the first run's scrollback. Every orphan is now recorded in <git-common-dir>/
    prune-merged-orphans.json and re-reported, with the recipe, on every subsequent run until the
    directory is gone or re-registered. An entry whose directory is gone stays in the ledger while a
    coordination claim still names that tree; the run names the claim and releases none. A directory that still carries a .git FILE pointing into this
    repo's worktree admin area while git no longer lists it is reported the same way, ledger or not.

    EXIT CODES, highest severity wins: 0 nothing wrong; 1 something was attempted and failed without
    destroying anything, or git exited 0 on a tree it still lists whose end state could not be read;
    2 REFUSED -- something you asked for was not attempted, because safety could not be established;
    3 ORPHANED -- a directory is broken on disk right now and needs the recovery recipe, or git exited
    non-zero on a tree it still lists whose end state could not be read. 3 outranks 2 because damage
    on disk outranks a refusal to act.

    2 IS PER-REQUEST, AND ITS CAUSES ARE NOT A CLOSED LIST. This paragraph read "nothing was
    attempted ... (bad cwd, unavailable fence, a -Name that matched nothing)". The list went stale
    silently: -ReapVenvs added four refusal causes of its own -- the fence down, transcript roots
    unreadable, no config root carrying a projects/ directory, and -IdleHours 0 emptying both idle
    windows -- and it did not move. So read 2 as "some request of yours was refused", and read the
    removed / failed counts for what the run did.

    BUT 2 STILL MEANS NOTHING WAS REMOVED, AND THIS PARAGRAPH SAID OTHERWISE FOR ONE COMMIT. It read
    "The universal is false on its own terms too: a fence that dies PART WAY through the apply loop
    sets 2 over removals that already landed ... the mid-run fence death does not [report 1]". No
    such run exists. Seven sites can produce 2, and not one of them can co-occur with a removal:

      * three bare `exit $EXIT_REFUSED` in the preamble -- a negative -IdleHours, not a repository,
        not the primary checkout -- every one of them before a candidate set exists;
      * the decision-pass fence check, where an unavailable $occ adds a SKIP reason to EVERY
        candidate, so $prunable is empty and the apply loop never runs at all;
      * the mid-loop fence check, where $occ2 is read ONCE on the line above
        `foreach ($d in $prunable)` and nothing inside the loop re-reads it or mutates Available --
        so a fence that is down skips iteration 1 and every later one, and $removed stays 0;
      * the -Name and -ReapVenvs guards, both explicitly ternary on `$removed -gt 0`.

    ESTABLISHED OVER THE AST RATHER THAN BY GREP, because a grep for ^\s*exit misses four keywords
    and any wrapper that reads the exit variable. Parsing the file and classifying every Exit,
    Return, Throw, Break and Continue statement by whether an ancestor is a FunctionDefinitionAst
    gives 86 (re-counted 2026-12-04). Outside a function: 5 Exit, 3 Throw, 21 Continue, 2 Return.
    Inside one: 38 Return, 16 Continue, 1 Break.

    THE 2 RETURNS OUTSIDE A FUNCTION ARE NOT SCRIPT-LEVEL EITHER, and the line is worth spending
    because a reader re-running the predicate above will meet them. They are the `return $true` /
    `return $false` of the `$matchesName` scriptblock literal, and they return from that
    scriptblock. Counting a ScriptBlockExpressionAst as a nesting level too moves exactly those two
    rows and nothing else, which is the whole of what the two predicates disagree about. This
    paragraph published the broader reading, 49 Return nested, while naming the narrower predicate;
    the broader reading gives 40 Return nested on the 2026-12-04 count.

    WHAT THE ARGUMENT RESTS ON SURVIVES BOTH READINGS: 0 Exit sits inside a function under either,
    so no `exit` here is scoped to anything narrower than the process, and the two that end an
    ordinary run are both `exit $exit`. tests/test_worktree_prune_merged.py's
    test_a_fence_that_dies_mid_run_refuses_and_says_so is the standing pin: it kills the fence
    between the decision pass and the removal pass, and asserts counts.removed is 0 beside the 2.

    A BRANCH IS NEVER FORCE-DELETED ON A STALE VERDICT. `git branch -d` refuses a branch merged only
    into origin/main when the local main lags, so `-D` used to be the ROUTINE path and git's last
    protection was overridden every time. Now: `-d` first, and `-D` only after re-verifying, at that
    moment, that `origin/main..<branch>` is empty -- i.e. every commit on it is already reachable from
    origin/main and the delete cannot lose anything. Otherwise the BRANCH IS KEPT and reported. A stale
    ref costs nothing; a destroyed commit costs a session.

    DRY-RUN by default: prints the decision table and does nothing. -Apply re-evaluates everything
    from scratch in the same run and acts on THAT table, never on a table you read a minute ago.

    -ReapVenvs REPORTS REAPABLE VIRTUALENVS AND DELETES NOTHING. THERE IS NO DELETION PATH FOR A
    VENV IN THIS SCRIPT -- not behind -Apply, not behind a confirmation, not at all. A `.venv` is
    REBUILDABLE state (`.venv/` is gitignored, `constraints.lock` is tracked, and new.ps1 rebuilds
    with `pip install --constraint constraints.lock`), so deleting one costs a rebuild while deleting
    a worktree costs work. Different blast radii, so different gates -- and the gate for the cheaper
    loss is still the ENTIRE conjunction above plus two more, because an adversarial review returned
    NEEDS_A_GUARD on every reaper proposed and the standing instruction is to arm the dry run for a
    week before anything destructive ships. This IS the dry run. See "THE NINE CONJUNCTS" below.

    THE NINE CONJUNCTS a venv must satisfy to be reported reapable. Numbered here; EVALUATED in a
    different order, cheapest first, because C8 can cost a gh round trip:

      C1 venv-present     the tree carries a `.venv` directory at all (the population gate)
      C2 rebuildable      the tree carries `constraints.lock` -- the file new.ps1 rebuilds FROM.
                          NOT `uv.lock`: that file is also present, is also a lockfile, and is not
                          what any install here reads. A predicate on it is a neighbouring value
                          dressed as agreement.
      C3 fence-available  the liveness fence could look at all (same rule as the worktree pass)
      C4 unlocked         `git worktree lock` is git's own "in use" flag
      C5 unoccupied       no live session in it or in a worktree nested inside it (signal 1)
      C6 clean            no uncommitted tracked changes and no untracked files
      C7 idle             its private git metadata and its working tree's top level and cache files
                          have not been written within -IdleHours (signal 2)
      C8 merged           the same merge test the worktree pass uses
      C9 unowned          NO SESSION TRANSCRIPT FOR THE OWNING SESSION HAS BEEN WRITTEN WITHIN
                          -IdleHours. The owning session id is parsed out of the worktree name (the
                          six-hex token Claude-managed slugs carry) and looked for as
                          `<config-root>/projects/*<id>*/*.jsonl` across every `.claude*` root.
                          NO ID PARSED AND NO TRANSCRIPT FOUND BOTH MEAN SKIP: absence of a
                          transcript is not proof of death, it is the absence of evidence either
                          way. Measured: nine idle venvs of about 8.0 GB belonged to a session that
                          had written a transcript 4.4 hours before the sweep, and C1-C8 cleared
                          every one of them.

    THE VENV PASS REACHES TREES -Apply NEVER WILL, and that is safe ONLY because it removes nothing.
    It considers every registered worktree of this repo except the primary, including the
    .claude/worktrees population the candidate set excludes outright -- which is where most of the
    bytes are. If anybody ever arms a removal here, the population question has to be answered again
    from scratch; do not read this report's reach as a licence for one.

    EVERY COUNT IT PRINTS CARRIES ITS DENOMINATOR, and the reason is a measured false zero: a claim
    of "462 of 462 process module lists read, 0 unreadable" did not survive re-measurement, which
    found 464 processes, 222 readable and 242 unreadable. A fail-closed rule built on that zero
    either reclaims nothing or means nothing, and no reader could tell which from the number alone.
    So wherever this counts what it could inspect it prints BOTH numbers and says which way it
    failed closed.

    NEVER touches: the primary checkout, the .claude/worktrees Claude-managed worktrees, the Temp
    scratchpad worktrees, detached worktrees, or the separate sibling REPOS living beside this one.
    Must be run FROM the primary checkout; it refuses loudly anywhere else rather than reporting
    "nothing to consider". See docs/WORKTREES.md.

.EXAMPLE
    scripts\worktree\prune-merged.ps1                      # dry run: the decision table, no action
    scripts\worktree\prune-merged.ps1 -Fetch               # dry run, refreshing origin/* first
    scripts\worktree\prune-merged.ps1 -Apply               # remove the ones that pass every check
    scripts\worktree\prune-merged.ps1 -Apply -Name pins    # also confirm past the activity veto
    scripts\worktree\prune-merged.ps1 -Apply -SkipFetch    # offline / faster
    scripts\worktree\prune-merged.ps1 -Json                # machine-readable decisions + receipt
    scripts\worktree\prune-merged.ps1 -ReapVenvs           # ALSO report reapable .venv dirs (no deletion)
#>
[CmdletBinding()]
param(
    # Actually remove. Default is a dry run.
    [switch]$Apply,
    # Skip the `git fetch --prune` even under -Apply (offline / speed). Stale refs decide the merge test.
    [switch]$SkipFetch,
    # Fetch during a DRY RUN too. Off by default: fetch --prune rewrites remote-tracking refs, which is
    # what turns an upstream into [gone] -- a "safe, does nothing" preview should not enlarge the next
    # apply's blast radius.
    [switch]$Fetch,
    # Restrict to these worktrees (slug `<repo>-<name>` or bare `<name>`), and confirm them past the
    # recent-activity veto. Never overrides the liveness fence, the DEAD or STALE record hold, a nested
    # worktree, or a worktree lock.
    # Positions 0 to 5 are explicit, and match the implicit ones origin/main had (Name, RepoRoot,
    # ConfigRoot, IdleHours, StartSkewMinutes, MainRef). Once any parameter names a Position, a parameter
    # without one is named-only, so -ReceiptPath takes no position and a seventh positional argument is
    # refused at binding, as before.
    [Parameter(Position = 0)][string[]]$Name,
    # Don't ask gh about merged PRs (offline, or no gh).
    [switch]$SkipGh,
    # Emit JSON: the same decision objects the table renders, plus the fence receipt and the counts.
    [switch]$Json,
    # ALSO report which `.venv` directories are reapable. REPORT ONLY -- this switch has no
    # destructive path anywhere in this script, and adding one needs the week of dry-run evidence the
    # header describes, not an -Apply. It adds a receipt to the report and does NOT return: the run
    # CONTINUES past the pass, so `-ReapVenvs -Apply` still prunes worktrees. That is why the suite
    # covers the combination, and why the refusal exit code is decided after the apply loop.
    [switch]$ReapVenvs,
    # Repo to operate on. Defaults to this script's own checkout; tests point it at a fixture so the
    # real logic is what gets exercised.
    [Parameter(Position = 1)][string]$RepoRoot,
    # Config roots for the liveness fence. Defaults to every <userprofile>\.claude* registry. Setting it
    # explicitly REPLACES the real registry, so the run is reported as reduced-assurance.
    [Parameter(Position = 2)][string[]]$ConfigRoot,
    # A worktree whose git metadata or working tree was written more recently than this is treated as
    # occupied.
    #
    # RAISED FROM 36 TO 72, AND THE OLD NUMBER'S OWN MEASUREMENT IS WHY. This comment used to read
    # "36h: longer than any plausible working day ... it was once measured within 1.6h of expiring on
    # two OCCUPIED worktrees" -- i.e. the largest idle reading ever taken on a worktree somebody was
    # demonstrably in was 34.4h, against a 36h window. A margin of 1.6h on the only signal that sees a
    # session writing in by absolute path is not a margin, it is a coincidence. 72h is that worst
    # measured reading doubled. It is longer than a weekend, which is the point: the window has to
    # outlive the gap between two working days, and 36 did not.
    #
    # THE COST IS FEWER REMOVALS, WHICH IS THE CHEAP DIRECTION. A false SKIP is a minor annoyance and
    # a false PRUNE destroys a session, so widening the veto trades nothing this script values.
    #
    # 0 lifts a recent signal 2 reading (an unknown one still vetoes) and the run says so in red --
    # and so does anything under the 12h floor, because only the literal 0 used to be declared:
    # `-IdleHours 0.5`, typed for "half an hour",
    # released every worktree on this repo and printed no warning at all.
    [Parameter(Position = 3)][double]$IdleHours = 72,
    # Liveness fence tolerance, passed through to the shared fence. Unbounded by default, as in
    # remove.ps1 (vault BACKLOG #2985, item 9 and added item 4): the registry's own default of 15 reads a
    # record as STALE, which vetoes nothing, when its live process started more than 15 minutes before
    # the session registered. Only a process started after the record then reads as a reused pid.
    [Parameter(Position = 4)][int]$StartSkewMinutes = [int]::MaxValue,
    # The ref a branch must be merged into.
    [Parameter(Position = 5)][string]$MainRef = 'origin/main',
    # ALSO write that same JSON receipt to this file, whatever -Json says, so a caller can read the
    # REPORT-ONLY rows of THIS run instead of running a second full scan for them. run-daily-prune.ps1
    # -RemoveFinishedClaudeWorktrees passes it; its header says why that keeps the step's decisions.
    # Written at the end of the run, after the apply loop, and on the three preamble refusals; an
    # unhandled error before the receipt is written leaves none, which the caller reads as no list.
    # Named-only on purpose: it carries no Position, and the explicit positions above make every
    # parameter without one named-only, so no positional call can bind a stray argument here.
    [string]$ReceiptPath
)

$ErrorActionPreference = "Stop"
# This script decides what to destroy from git EXIT CODES (a non-zero `rev-list`, `branch -d`, or
# `worktree remove` is data, not a failure). Never let a native non-zero exit turn into a throw.
$PSNativeCommandUseErrorActionPreference = $false

# The cwd -> worktree matcher, the liveness fence, and the availability receipt. One copy, shared with
# presence.ps1: two copies of a safety check drift, and the copy that drifts is the untested one.
. "$PSScriptRoot\..\coord\occupancy.ps1"
# Signal 2, the idle reading, in its own file so the nightly .claude/worktrees removal that
# run-daily-prune.ps1 makes re-checks with this exact code rather than with a copy of it.
. "$PSScriptRoot\worktree-gates.ps1"

$EXIT_OK = 0
$EXIT_FAILED = 1   # something was attempted and did not fully succeed
# 2 is per-REQUEST: safety could not be established for something that was ASKED FOR, and the causes
# are not a closed list. It DOES promise nothing was removed, and the header's exit-code paragraph
# walks all seven sites that can set it. This comment read "It does not promise the run removed
# nothing" for one commit, on the strength of a mid-run fence death that paragraph now retracts as
# unreachable.
$EXIT_REFUSED = 2
$EXIT_ORPHANED = 3 # a directory is broken on disk right now (this run, or one before it)

# The MOST SEVERE outcome decides the code, and severity is the numeric order above. A run that
# refuses AND leaves an orphan must report the orphan: a refusal costs the operator a re-run, a broken
# directory costs a session every git command it tries.
$exit = $EXIT_OK
function Set-Exit([int]$Code) { if ($Code -gt $script:exit) { $script:exit = $Code } }

# $IDLE_FLOOR_HOURS, the floor under -IdleHours, is defined in worktree-gates.ps1 beside the reading
# it bounds, so the nightly removal refuses a narrowed window against the same number.

function Write-Note([string]$Text, [string]$Colour = 'DarkGray') {
    if (-not $Json) { Write-Host $Text -ForegroundColor $Colour }
}

# CONSOLE PROGRESS, on STDERR in every mode, each line starting `[progress] `. On a repository with
# ~1,700 worktrees a run took about 13 minutes and printed nothing between its fetch line and its table
# (2026-12-04). Stderr keeps -Json's stdout one parseable receipt; run-daily-prune.ps1 echoes these lines
# to its console and keeps them out of its log (its header says how that log changed). A line at each phase start
# and end, a running count every $PROGRESS_EVERY trees, and one line per tree the apply loop handles.
$PROGRESS_EVERY = 50
$progressClock = [System.Diagnostics.Stopwatch]::StartNew()
# A progress write NEVER throws: under ErrorActionPreference Stop a failed stderr write (a closed or
# broken pipe) would otherwise end the run part way, losing a removal's record, the orphan ledger or the
# receipt, or changing the exit code. So every failure here is swallowed, deliberately and whatever it
# is: progress is display only, and nothing the run decides or records depends on it.
function Write-ProgressLine([string]$Text) {
    try {
        $s = $script:progressClock.Elapsed.TotalSeconds.ToString('0.0', [cultureinfo]::InvariantCulture)
        [Console]::Error.WriteLine("[progress] prune-merged: $Text (+$s s)")
    }
    catch { $null = $_ }
}

# Writes $Receipt as JSON to -ReceiptPath when one was given: to a temp file of this run's own in the
# same folder, then renamed onto the path, so the path holds either a whole receipt or what was there
# before. A write that fails is said on stderr and removes only that temp file, never anything at the
# caller's path; it changes no decision or exit code here.
function Write-ReceiptFile([object]$Receipt) {
    if (-not $ReceiptPath) { return }
    $tmp = $null
    try {
        $target = [System.IO.Path]::GetFullPath($ReceiptPath, (Get-Location -PSProvider FileSystem).ProviderPath)
        $tmp = Join-Path ([System.IO.Path]::GetDirectoryName($target)) ".$([System.IO.Path]::GetFileName($target)).$([guid]::NewGuid().ToString('N')).tmp"
        ($Receipt | ConvertTo-Json -Depth 6) | Set-Content -LiteralPath $tmp -Encoding utf8 -ErrorAction Stop
        [System.IO.File]::Move($tmp, $target, $true)
        $tmp = $null
    }
    catch [System.IO.IOException], [System.UnauthorizedAccessException], [System.Management.Automation.RuntimeException], [System.ArgumentException], [System.NotSupportedException] {
        # Never throws, for the reason Write-ProgressLine gives.
        try { [Console]::Error.WriteLine("prune-merged: could not write the receipt to ${ReceiptPath}: $($_.Exception.Message)") } catch { $null = $_ }
        if ($tmp) { Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue }
    }
}

# --- Resolve and validate where we are ----------------------------------------------------------
if (-not $RepoRoot) { $RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..\..")).Path }
elseif (-not (Test-Path -LiteralPath $RepoRoot)) { throw "RepoRoot does not exist: $RepoRoot" }
else { $RepoRoot = (Resolve-Path -LiteralPath $RepoRoot).Path }

# A negative -IdleHours puts the cut-off in the FUTURE, so `$activity -gt $idleCut` can never fire and
# signal 2 is silently dead. Refuse rather than run with a disarmed veto that still looks armed.
if ($IdleHours -lt 0) {
    Write-ReceiptFile @{ error = 'IdleHours must be >= 0'; idleHours = $IdleHours; exitCode = $EXIT_REFUSED }
    if ($Json) { @{ error = 'IdleHours must be >= 0'; idleHours = $IdleHours; exitCode = $EXIT_REFUSED } | ConvertTo-Json -Depth 4 | Write-Output }
    else { Write-Host "REFUSED: -IdleHours $IdleHours is negative, which would disarm the activity veto while appearing to set it." -ForegroundColor Red }
    Write-ProgressLine "done, exit $EXIT_REFUSED (REFUSED: -IdleHours is negative)"
    exit $EXIT_REFUSED
}

Write-ProgressLine "started (mode $(if ($Apply) { 'APPLY' } else { 'DRYRUN' }), repo $RepoRoot); reading the worktree list and the session registry"
$occ = Get-WorktreeOccupancy -Repo $RepoRoot -ConfigRoot $ConfigRoot -StartSkewMinutes $StartSkewMinutes
Write-ProgressLine "read $(@($occ.Worktrees).Count) registered worktree(s); fence available: $([bool]$occ.Available)"

if (-not $occ.RepoFound) {
    Write-ReceiptFile @{ error = 'not a git repository'; repoRoot = $RepoRoot; exitCode = $EXIT_REFUSED }
    if ($Json) { @{ error = 'not a git repository'; repoRoot = $RepoRoot; exitCode = $EXIT_REFUSED } | ConvertTo-Json -Depth 4 | Write-Output }
    else { Write-Host "REFUSED: $RepoRoot is not inside a git repository." -ForegroundColor Red }
    Write-ProgressLine "done, exit $EXIT_REFUSED (REFUSED: not a git repository)"
    exit $EXIT_REFUSED
}

# Run from the primary, and say so when you are not. The old script silently found no `<self>-*`
# siblings from inside a worktree and printed a green "nothing to consider", which reads exactly like
# "everything is tidy".
if ((ConvertTo-Norm $RepoRoot) -ne (ConvertTo-Norm $occ.PrimaryPath)) {
    Write-ReceiptFile @{ error = 'not the primary checkout'; repoRoot = $RepoRoot; primary = $occ.PrimaryPath; exitCode = $EXIT_REFUSED }
    if ($Json) {
        @{ error = 'not the primary checkout'; repoRoot = $RepoRoot; primary = $occ.PrimaryPath; exitCode = $EXIT_REFUSED } |
            ConvertTo-Json -Depth 4 | Write-Output
    }
    else {
        Write-Host "REFUSED: this is a linked worktree, not the primary checkout." -ForegroundColor Red
        Write-Host "  here:    $RepoRoot" -ForegroundColor Red
        Write-Host "  primary: $($occ.PrimaryPath)" -ForegroundColor Red
        Write-Host "  Sibling worktrees are named after the PRIMARY, so from here the candidate set is" -ForegroundColor Red
        Write-Host "  empty for the wrong reason. Re-run it from the primary." -ForegroundColor Red
    }
    Write-ProgressLine "done, exit $EXIT_REFUSED (REFUSED: not the primary checkout)"
    exit $EXIT_REFUSED
}

$RepoRootFwd = ($RepoRoot -replace '\\', '/')
$RepoLeaf = Split-Path $RepoRoot -Leaf

# Anything that narrows what the two occupancy signals can see. Named on the run and in the JSON, so a
# reduced fence is never mistaken for a full one.
$activityVeto = ($IdleHours -gt 0)
$reducedAssurance = @()
if (-not $activityVeto) {
    $reducedAssurance += 'recent-activity veto lifted (-IdleHours 0): a RECENT signal 2 reading no longer vetoes, so a session writing in by absolute path is invisible to this run; an unknown reading still vetoes'
}
elseif ($IdleHours -lt $IDLE_FLOOR_HOURS) {
    # Only the literal 0 used to be declared. Everything between 0 and the floor disarmed signal 2 just
    # as effectively and printed nothing.
    $reducedAssurance += "activity window NARROWED to $IdleHours h (floor $IDLE_FLOOR_HOURS h): an OCCUPIED worktree has been measured at 10.4 h idle, so signal 2 will release trees somebody is in"
}
if ($ConfigRoot) {
    $reducedAssurance += "liveness fence scoped to an explicit -ConfigRoot ($($ConfigRoot -join ', ')): the machine's real session registry was NOT consulted"
}

# --- Refresh refs (see -Fetch) -------------------------------------------------------------------
$fetched = $false
$fetchDetail = ''
if ($SkipFetch) { $fetchDetail = 'skipped (-SkipFetch): merge decisions use whatever refs are on disk' }
elseif (-not ($Apply -or $Fetch)) { $fetchDetail = 'skipped (dry run): pass -Fetch to refresh origin/* first' }
else {
    Write-Note "Fetching origin (--prune)..."
    Write-ProgressLine 'fetch: started (git fetch origin --prune)'
    # --no-auto-maintenance (BACKLOG #7614): a plain fetch ends with `maintenance run --auto`, which
    # runs `git worktree prune` (git 2.55 measured: on any repo with an expired prunable registration)
    # and expires registrations this pass is about to reason about -- detached by default, so possibly
    # in the middle of it.
    & git -C $RepoRoot fetch origin --prune --quiet --no-auto-maintenance 2>$null
    if ($LASTEXITCODE -eq 0) { $fetched = $true; $fetchDetail = 'origin fetched (--prune)' }
    else {
        $fetchDetail = "FETCH FAILED (exit $LASTEXITCODE): merge decisions are being made against stale refs"
        # Its own text says the merge decisions rest on stale refs, which IS reduced assurance. It used
        # to render in the same dark grey as "-SkipGh", below the notice an operator actually reads.
        $reducedAssurance += $fetchDetail
    }
    Write-ProgressLine "fetch: done, $fetchDetail"
}

# --- Merge signal --------------------------------------------------------------------------------
function Get-GitHubSlug([string]$Repo) {
    $url = & git -C $Repo remote get-url origin 2>$null
    if ($LASTEXITCODE -ne 0 -or -not $url) { return $null }
    if ($url -match '^(?:https?://[^/@]*@?[^/]*github\.com/|git@github\.com:|ssh://git@github\.com/)(?<o>[^/]+)/(?<r>[^/]+?)(?:\.git)?/?$') {
        return "$($Matches['o'])/$($Matches['r'])"
    }
    return $null
}

$ghSlug = if ($SkipGh) { $null } else { Get-GitHubSlug $RepoRoot }
# The base branch a merged PR must have gone INTO to count (BACKLOG #7615). The probe is scoped to
# origin's slug, so an origin/ prefix names that repo's branch; any other spelling simply matches no
# PR, which fails closed.
$mainBase = ($MainRef -replace '^refs/remotes/', '') -replace '^origin/', ''
$hasGh = (-not $SkipGh) -and $ghSlug -and [bool](Get-Command gh -ErrorAction SilentlyContinue)
# The receipt is written AFTER the probes, from what they actually answered. It used to be decided up
# front from "gh is installed and origin is GitHub", so an unauthenticated, rate-limited, offline or
# unauthorised gh produced "PR probe scoped to <slug>" on a run where every probe errored -- the same
# defect class (a receipt asserting a check that never ran) this script was rewritten to remove.
$ghAttempts = 0
$ghFailures = 0
$ghFirstError = ''

# Is `origin/main..<branch>` empty right now? Used twice: once as the cheap merge signal, and again
# immediately before a branch delete, so a verdict formed seconds earlier can never authorise -D.
function Test-ContainedInMain {
    param([string]$Branch)
    $n = (& git -C $RepoRoot rev-list --count "$MainRef..refs/heads/$Branch" 2>$null)
    if ($LASTEXITCODE -ne 0) { return @{ Ok = $false; Unique = -1 } }
    return @{ Ok = $true; Unique = [int]$n }
}

# A branch with exactly one reflog entry ("branch: Created from ...") never advanced. That is NOT the
# same thing as merged, even though both look like "0 commits beyond origin/main" -- and the never-used
# case is precisely the state of the worktree that got destroyed.
function Test-BranchNeverUsed {
    param([string]$Branch)
    $log = @(& git -C $RepoRoot reflog show --format='%gs' "refs/heads/$Branch" 2>$null)
    if ($LASTEXITCODE -ne 0) { return $false }
    return ($log.Count -eq 1 -and $log[0] -match '^branch: Created from')
}

function Test-Merged {
    param([string]$Branch)
    $notes = @()
    $tip = (& git -C $RepoRoot rev-parse --verify --quiet "refs/heads/$Branch^{commit}" 2>$null)
    if ($LASTEXITCODE -ne 0 -or -not $tip) {
        return @{ Merged = $false; Reason = "branch $Branch has no resolvable tip"; Unique = -1; Notes = $notes; NeverUsed = $false }
    }
    $tip = $tip.Trim()

    # 1) Nothing beyond origin/main. Cheap, offline, and true by construction for a brand-new
    #    worktree -- which is why (d) occupancy exists.
    $c = Test-ContainedInMain -Branch $Branch
    if (-not $c.Ok) {
        return @{ Merged = $false; Reason = "cannot compare against $MainRef (does it exist?)"; Unique = -1; Notes = $notes; NeverUsed = $false }
    }
    $uniq = $c.Unique
    if ($uniq -eq 0) {
        if (Test-BranchNeverUsed -Branch $Branch) {
            return @{
                Merged = $true; Unique = 0; Notes = $notes; NeverUsed = $true
                Reason = "never used: 0 commits and the branch never advanced (nothing was merged FROM here)"
            }
        }
        return @{ Merged = $true; Reason = "no commits beyond $MainRef"; Unique = 0; Notes = $notes; NeverUsed = $false }
    }

    # 2) A merged PR -- but only when its head is THIS EXACT TIP. `--head <branch>` matches by NAME, so
    #    a branch continued after its PR merged (or a name reused from an earlier life) otherwise reads
    #    as merged and gets its later commits force-deleted. Repo-scoped: gh resolves the repo from the
    #    CALLER'S cwd otherwise, so launching this by absolute path from another checkout would answer
    #    from that repo's merged PRs.
    #    `--json number,headRefOid,...` is ONE argv entry. A space after a comma makes PowerShell pass
    #    several, gh rejects the extra ones, and this whole block silently never ran (it didn't, for a
    #    while) while the receipt still claimed a PR probe was scoped. Keep the commas tight.
    #    `--head` also matches a PR into ANY base and a fork's PR from a branch of the same name, so only
    #    a PR into $mainBase from this repository counts (BACKLOG #7615). A row that does not say fails
    #    closed. No `--base` on the call: it would change which PRs fill `--limit`, and could then find
    #    a match the unfiltered query never saw, widening what this removes.
    #    $probeRan: gh exited 0, so whatever it printed is the answer, and it held no such PR. Step 3
    #    reads it. An exit-0 answer that is not a JSON array is counted as a FAILED probe in the receipt
    #    but still sets $probeRan, so it never re-enables the gone upstream: origin/main crashed on a
    #    non-array answer and removed nothing, and this must not remove more.
    $probeRan = $false
    if ($hasGh) {
        $script:ghAttempts++
        $raw = & gh pr list --repo $ghSlug --head $Branch --state merged --json number,headRefOid,baseRefName,isCrossRepository --limit 20 2>&1
        $ghExit = $LASTEXITCODE
        # 2>&1 folds stderr in as ErrorRecords; keep them out of the JSON but keep them as the reason.
        $ghText = (@($raw | Where-Object { $_ -isnot [System.Management.Automation.ErrorRecord] }) -join "`n").Trim()
        $prs = $null
        if ($ghExit -eq 0) {
            $probeRan = $true
            # ConvertFrom-Json throws ArgumentException on malformed text and InvalidOperationException
            # on an empty or case-colliding key (measured, pwsh 7.6).
            try { $prs = ConvertFrom-Json -InputObject $ghText -NoEnumerate } catch [System.ArgumentException], [System.InvalidOperationException] { $prs = $null }
        }
        if ($prs -isnot [array]) {
            $script:ghFailures++
            $what = if ($ghExit -ne 0) { "gh exited $ghExit" } else { 'gh exited 0 without a JSON array' }
            $why = if ($ghExit -ne 0) { (@($raw) -join ' ').Trim() } elseif ($ghText) { "${what}: $($ghText.Substring(0, [Math]::Min(200, $ghText.Length)))" } else { '' }
            if (-not $script:ghFirstError) { $script:ghFirstError = if ($why) { $why } else { $what } }
            $notes += "the merged-PR probe FAILED for this branch ($what), so only the local merge signals were available"
        }
        else {
            $atTip = @($prs | Where-Object { $_.headRefOid -eq $tip })
            $exact = @($atTip | Where-Object { $_.baseRefName -ceq $mainBase -and $_.isCrossRepository -eq $false })
            if ($exact.Count -gt 0) {
                return @{ Merged = $true; Reason = "PR #$($exact[0].number) merged at this exact tip"; Unique = $uniq; Notes = $notes; NeverUsed = $false }
            }
            foreach ($pr in $atTip) {
                $why = if ($null -eq $pr.baseRefName -or $null -eq $pr.isCrossRepository) { 'gh did not say which base it merged into or whether it came from a fork' }
                elseif ($pr.isCrossRepository -ne $false) { 'it came from a fork' }
                else { "it merged into '$($pr.baseRefName)', not '$mainBase'" }
                $notes += "PR #$($pr.number) merged at this exact tip, but $why -- not a merge signal"
            }
            if ($prs.Count -gt 0 -and $atTip.Count -eq 0) {
                $head = [string]$prs[0].headRefOid
                $notes += "a merged PR (#$($prs[0].number)) exists for the branch NAME '$Branch', but its head was $($head.Substring(0, [Math]::Min(8, $head.Length))) and this branch is at $($tip.Substring(0,8)) -- the two differ (the branch moved on after that merge, or the PR head gained commits this branch lacks)"
            }
        }
    }

    # 3) Upstream gone: the remote branch was deleted, the usual squash-merge + auto-delete shape. Only
    #    when the upstream is the branch's OWN remote branch -- a branch whose upstream points at a
    #    PARENT (set by hand, or by any tracking `-b <child> origin/<parent>`) makes a merged parent
    #    read [gone] on a never-pushed child, and its commits would go with the branch.
    #    This used to name new.ps1 as the source of that shape. It no longer is: new.ps1 passes
    #    --no-track since BACKLOG #1087. Two consequences, and the second is worth knowing -- a fresh
    #    new.ps1 branch now has NO upstream, so this signal cannot fire for it (it could not before
    #    either, since origin/main is not origin/<branch>); and once it is pushed with `push -u` its
    #    upstream IS origin/<branch>, so this signal starts working for it, which it never did while
    #    the upstream was pinned to the base. The guard stays regardless: the parent-upstream shape is
    #    still reachable by hand and refusing it is cheap.
    #    `gone` means THE REMOTE REF IS ABSENT, never `merged`: a branch whose PR was CLOSED, or that was
    #    deleted with `push --delete`, reports exactly this. So it is a signal to remove the WORKTREE, and
    #    never a licence to delete the branch -- which is why the branch delete re-verifies containment
    #    in origin/main on its own and keeps the branch when it cannot.
    $refInfo = (& git -C $RepoRoot for-each-ref --format '%(upstream:short)|%(upstream:track)|%(upstream:remotename)' "refs/heads/$Branch" 2>$null)
    if ($LASTEXITCODE -eq 0 -and $refInfo) {
        $parts = ([string]$refInfo).Split('|')
        $upShort = $parts[0]
        $upTrack = if ($parts.Count -gt 1) { $parts[1] } else { '' }
        $upRemote = if ($parts.Count -gt 2) { $parts[2] } else { '' }
        if ($upTrack -match 'gone') {
            # A gone upstream is no proof once gh ANSWERED with no PR merged into $mainBase at this
            # tip: a closed PR, or a branch that moved on after its merge, leaves the same shape
            # (BACKLOG #7615). With no answer it still reads as merged, as on origin/main; at least
            # -SkipGh, no gh, an origin that is not GitHub and a gh that exited non-zero leave none.
            if ($upShort -eq "$upRemote/$Branch") {
                if (-not $probeRan) {
                    return @{
                        Merged = $true
                        Reason = "upstream $upShort is gone (squash-merged + remote-deleted); the branch is KEPT because $uniq commit(s) are not on $MainRef"
                        Unique = $uniq; Notes = $notes; NeverUsed = $false
                    }
                }
                $notes += "upstream $upShort is gone, but the merged-PR probe found no PR merged into '$mainBase' at this tip, and a closed PR or a deleted remote branch leaves the same shape -- not a merge signal"
            }
            else {
                $notes += "upstream $upShort is gone, but it belongs to ANOTHER branch (this worktree was branched off it) -- not a merge signal"
            }
        }
    }
    return @{ Merged = $false; Reason = 'no merge signal'; Unique = $uniq; Notes = $notes; NeverUsed = $false }
}

# --- Occupancy signal 2: recent activity, which does not depend on a recorded cwd ----------------
# Get-WorktreeActivity and Get-ReflogLastEntry live in worktree-gates.ps1, dot-sourced near the top
# of this script, so run-daily-prune.ps1 re-checks a .claude/worktrees tree with the SAME idle reading
# this script decides with, rather than with a second copy that could drift.

# --- Candidate set -------------------------------------------------------------------------------
# Literal prefix, NOT -like: `-like` treats [ ] in a path as a character class, so a repo living under
# a bracketed directory silently matches nothing (and every "was not pruned" assertion would pass
# vacuously).
$prefixed = @($occ.Worktrees | Where-Object {
        ($_.Path -replace '\\', '/').StartsWith("$RepoRootFwd-", [StringComparison]::OrdinalIgnoreCase)
    })

# Everything the prefix caught but that must never be a candidate -- said out loud rather than leaving
# the operator to wonder whether it was considered at all.
$siblings = @()
$excluded = @()
foreach ($w in $prefixed) {
    $fwd = ($w.Path -replace '\\', '/')
    # A worktree INSIDE another registered worktree is not a sibling of anything. `<primary>-pins/
    # .claude/worktrees/x` passes the prefix test, and removing it destroys the Claude-managed checkout
    # a live session was relocated into -- while the parent, protected by Get-NestedWorktrees, watches.
    $containers = @(Get-ContainingWorktrees -Occupancy $occ -Path $w.Path)
    if ($containers.Count -gt 0) {
        $excluded += [pscustomobject]@{ Wt = $w; Why = "nested inside $(Split-Path $containers[-1].Path -Leaf)" }
    }
    # Belt and braces, and it survives the containing worktree being deregistered: this path shape is
    # Claude-managed by construction, whoever currently owns it.
    elseif (Test-ClaudeManagedPath $fwd) {
        $excluded += [pscustomobject]@{ Wt = $w; Why = 'Claude-managed (.claude/worktrees)' }
    }
    elseif ($w.Detached -or $w.Bare -or -not $w.Branch) {
        $excluded += [pscustomobject]@{ Wt = $w; Why = 'detached/bare' }
    }
    else { $siblings += $w }
}

$namedMisses = @()
if ($Name) {
    $wanted = @($Name | ForEach-Object { $_.Trim() } | Where-Object { $_ })
    $matchesName = {
        param($leaf)
        foreach ($n in $wanted) { if ($leaf -ieq $n -or $leaf -ieq "$RepoLeaf-$n") { return $true } }
        return $false
    }
    $siblings = @($siblings | Where-Object { & $matchesName (Split-Path $_.Path -Leaf) })
    foreach ($n in $wanted) {
        $hit = @($siblings | Where-Object { (Split-Path $_.Path -Leaf) -ieq $n -or (Split-Path $_.Path -Leaf) -ieq "$RepoLeaf-$n" })
        if ($hit.Count -eq 0) { $namedMisses += $n }
    }
}

# --- One decision pass; two renderers ------------------------------------------------------------
$idleCut = (Get-Date).AddHours(-1 * $IdleHours)

# Occupancy signal 2, read for every pass that asks it, is Get-TreeActivity in worktree-gates.ps1:
# the newer of the git metadata and the working tree, the reading finished-worktree-removal.ps1
# holds to the same window, with which reading it was.

# Test-WorktreeClean, the ONE cleanliness routine (decision pass, report-only pass, and the re-check
# immediately before removal), lives in worktree-gates.ps1 so the nightly .claude/worktrees removal
# calls it too.

# The reported shape of an occupant. Shared with the -Apply re-check, which must WRITE BACK the
# occupants it finds: a re-check veto used to leave `Occupants: []` on the one candidate the fence
# actually stopped, so the run that signal 1 saved reported signal 1 as having contributed nothing.
function ConvertTo-OccupantRows([object[]]$Rows) {
    return @($Rows | ForEach-Object {
            [pscustomobject]@{ Short = $_.Short; State = $_.State; Surface = $_.Entrypoint; Cwd = $_.Cwd; Worktree = $_.Worktree }
        })
}

# Get-StrandableRecords, which finds these rows, is in worktree-gates.ps1, shared with hygiene-report.ps1.
function Format-StrandableRecords([object[]]$Rows) {
    $who = ($Rows | ForEach-Object { "$($_.Short) [$($_.State)] pid $($_.Pid) under $(Join-Path $_.Root 'sessions')" }) -join ', '
    return "holds $($Rows.Count) session record(s) that read as ended: $who -- removing this tree would leave a record the fence cannot place, and every later run would refuse. Nothing here can prove the session ended, so the record and the tree are both left for a person to check"
}

function Get-Decision {
    param([object]$Wt, [bool]$Confirmed)
    $leaf = Split-Path $Wt.Path -Leaf
    $reasons = @()
    $notes = @()

    # EVERY LOCAL DISQUALIFIER IS EVALUATED BEFORE THE MERGE TEST. The merge test can cost a gh round
    # trip per candidate, and that time is the window in which a session can arrive; spending it on a
    # worktree that is already occupied both widens the window and answers a question nobody asked.

    # Lock: git's own occupancy flag, and the one thing a single --force will not override.
    if ($Wt.Locked) {
        $why = if ($Wt.LockReason) { ": $($Wt.LockReason)" } else { '' }
        $reasons += "locked by git$why"
    }

    # Occupancy 1: the liveness fence. Unavailable is a REFUSAL, never an empty answer. -IncludeNested
    # because removing a parent takes the nested checkout with it, so a session in the nested tree must
    # veto the ancestor as well.
    $occupants = @()
    if ($occ.Available) {
        $occupants = @(Get-WorktreeOccupants -Occupancy $occ -Path $Wt.Path -IncludeNested)
        if ($occupants.Count -gt 0) {
            $who = ($occupants | ForEach-Object {
                    $where = if ((ConvertTo-Norm $_.WorktreePath) -eq (ConvertTo-Norm $Wt.Path)) { '' } else { " in nested $($_.Worktree)" }
                    "$($_.Short) [$($_.State)]$where"
                }) -join ', '
            $reasons += "occupied by $($occupants.Count) session(s): $who"
        }
    }

    # A worktree that CONTAINS another registered worktree is never safe to --force-remove, occupied or
    # not: git deletes the parent tree, the nested checkout goes with it, and the nested worktree stays
    # registered with no directory -- the orphan state this whole script exists to avoid causing.
    $nested = @(Get-NestedWorktrees -Occupancy $occ -Path $Wt.Path)
    if ($nested.Count -gt 0) {
        $names = (($nested | ForEach-Object { Split-Path $_.Path -Leaf }) -join ', ')
        $reasons += "contains $($nested.Count) nested registered worktree(s) ($names) -- removing this would orphan them"
    }

    if (-not $occ.Available) {
        $reasons += "liveness fence unavailable -- $($occ.Detail)"
    }

    $c = Test-WorktreeClean -Path $Wt.Path -Primary $RepoRoot
    $clean = [bool]$c.Clean
    $reasons += @($c.Reasons)

    # Occupancy 2: recent activity. The signal that does not need a recorded cwd, and the only one that
    # saw the sessions signal 1 missed.
    $tact = Get-TreeActivity -Path $Wt.Path
    $activity = $tact.When
    $activityAge = $null
    if ($null -eq $activity) {
        $reasons += "activity unknown ($($tact.What)) -- cannot establish nobody is in it"
    }
    elseif (-not $activityVeto) {
        $activityAge = [math]::Round(((Get-Date) - $activity).TotalHours, 2)
        $notes += "recent-activity veto lifted (-IdleHours 0); this worktree was touched $activityAge h ago"
    }
    else {
        $activityAge = [math]::Round(((Get-Date) - $activity).TotalHours, 2)
        if ($activity -gt $idleCut) {
            if ($Confirmed) {
                $notes += "recent activity ($($tact.What) $activityAge h ago) overridden by -Name"
            }
            else {
                $reasons += "recently active ($($tact.What) $activityAge h ago, < $IdleHours h) -- someone may be working here by absolute path; confirm with -Name $leaf"
            }
        }
    }

    # After signal 2, so a reason that already explains the skip stays the headline.
    $strandable = @()
    if ($occ.Available) {
        $strandable = @(Get-StrandableRecords -Occupancy $occ -Path $Wt.Path)
        if ($strandable.Count -gt 0) { $reasons += Format-StrandableRecords $strandable }
    }

    # Merge signal LAST -- only worth the gh round trip when nothing local already disqualifies it.
    $merged = $null
    $mergeReason = 'not evaluated (already disqualified)'
    $unique = -1
    $neverUsed = $false
    if ($reasons.Count -eq 0) {
        $m = Test-Merged -Branch $Wt.Branch
        $merged = [bool]$m.Merged
        $mergeReason = [string]$m.Reason
        $unique = [int]$m.Unique
        $neverUsed = [bool]$m.NeverUsed
        $notes += @($m.Notes)
        if (-not $merged) { $reasons += "not merged ($mergeReason)" }
    }

    return [pscustomobject]@{
        Leaf         = $leaf
        Path         = $Wt.Path
        Branch       = $Wt.Branch
        Decision     = if ($reasons.Count -eq 0) { 'PRUNE' } else { 'SKIP' }
        Reasons      = @($reasons)
        Reason       = if ($reasons.Count -eq 0) { $mergeReason } else { $reasons[0] }
        Notes        = @($notes)
        Clean        = $clean
        # $null, not $false, when the test never ran: a machine consumer reads `false` as "checked, and
        # it is not merged", which is a different claim from "never asked".
        Merged       = $merged
        MergeReason  = $mergeReason
        NeverUsed    = $neverUsed
        UniqueCommits = $unique
        Locked       = [bool]$Wt.Locked
        NestedWorktrees = @($nested | ForEach-Object { Split-Path $_.Path -Leaf })
        Occupants    = @(ConvertTo-OccupantRows $occupants)
        # Apart from Occupants: these do not veto, and the receipt's signal 1 figure counts Occupants.
        StrandableRecords = @(ConvertTo-OccupantRows $strandable)
        ActivityAgeHours = $activityAge
        Confirmed    = [bool]$Confirmed
        Outcome      = 'not attempted'
        OutcomeDetail = ''
        # NOT 'kept': every skipped candidate then claimed a decision nobody made, and the JSON said 7
        # branches were kept on a run whose summary said 0. 'kept' is now only ever set by a keep.
        BranchOutcome = 'not attempted'
        BranchDetail  = ''
        # Declared on EVERY candidate, not just removed ones, so the field's absence never has to be
        # interpreted: an empty array reads as "nothing was stranded here", which is true of a candidate
        # that was skipped, and a consumer never has to distinguish missing from empty.
        ClaimsReleased   = @()
        ClaimsUnreleased = @()
    }
}

$confirmedLeaves = @()
if ($Name) { $confirmedLeaves = @($siblings | ForEach-Object { Split-Path $_.Path -Leaf }) }

$decisions = @()
Write-ProgressLine "decision pass: started, $($siblings.Count) sibling candidate(s)"
foreach ($s in $siblings) {
    if ($decisions.Count -gt 0 -and $decisions.Count % $PROGRESS_EVERY -eq 0) { Write-ProgressLine "decision pass: checked $($decisions.Count) of $($siblings.Count)" }
    $leaf = Split-Path $s.Path -Leaf
    $decisions += Get-Decision -Wt $s -Confirmed ($confirmedLeaves -contains $leaf)
}
$prunable = @($decisions | Where-Object { $_.Decision -eq 'PRUNE' })
Write-ProgressLine "decision pass: done, checked $($decisions.Count) of $($siblings.Count), $($prunable.Count) prunable"

# --- REPORT-ONLY: the population this script must never remove (BACKLOG #1294) --------------------
# Everything REGISTERED that is not a prunable sibling: the Claude-managed trees under
# .claude/worktrees, nested trees, detached ones, Temp scratchpads, and trees whose path is not a
# `<repo>-<name>` sibling at all -- those never even reach $prefixed, so before this they were
# invisible to every line of this report.
#
# THIS REMOVES NOTHING, AND THAT IS THE DESIGN, NOT A LIMITATION. The exclusions above are deliberate
# and were paid for: .claude/worktrees is where EnterWorktree relocates a LIVE session, and this tool
# once removed an occupied worktree, deregistering it and then failing to delete the directory, after
# which every git command in the working session failed. The bias stays exactly as the header states
# it -- a false SKIP is a minor annoyance, a false PRUNE destroys a session. Widening -Apply to reach
# these would trade the property that incident bought, and the fence is not strong enough to carry it:
# its own receipt records that signal 1 cannot see a session writing by absolute path from elsewhere,
# 29% of the writes by primary-seated sessions on this repo.
#
# So the gap being closed is DISCOVERY, not reach. Before this a tree here was either removed by
# nothing or unknown, and an operator had to assemble the list by hand -- measured 2026-08-19, twelve
# were removed exactly that way off a hand-built list, which is the work this section exists to spare.
#
# ONLY TREES THAT LOOK FINISHED ARE LISTED. A dirty or occupied one is not actionable, and a report
# that lists everything trains the eye to skip it -- the same reason the claims line is conditional.
# The counts of what was withheld are printed so the omission is visible rather than silent.
$reportOnly = @()
$reportHeld = 0
$siblingPaths = @($siblings | ForEach-Object { ($_.Path -replace '\\', '/').TrimEnd('/') })

# "Does this tree contain another registered worktree?", answered from ONE pass over the list
# (occupancy.ps1 New-NestedWorktreeIndex, which says why it gives Get-NestedWorktrees's answer) rather
# than a scan of the whole list per tree, which measured 40 s per pass on ~1,580 worktrees. $null when a
# path is not printable ASCII; each tree is then asked of Get-NestedWorktrees, as before. The step that
# acts on this list calls Get-NestedWorktrees itself before each removal (finished-worktree-removal.ps1).
$nestedAncestors = New-NestedWorktreeIndex -Occupancy $occ

$roTotal = @($occ.Worktrees).Count
$roChecked = 0
Write-ProgressLine "report-only pass: started, $roTotal registered worktree(s)"
foreach ($w in $occ.Worktrees) {
    if ($roChecked -gt 0 -and $roChecked % $PROGRESS_EVERY -eq 0) {
        Write-ProgressLine "report-only pass: checked $roChecked of $roTotal ($($reportOnly.Count) look finished, $reportHeld withheld)"
    }
    $roChecked++
    $fwd = ($w.Path -replace '\\', '/').TrimEnd('/')
    if ($fwd -ieq $RepoRootFwd.TrimEnd('/')) { continue }         # the primary checkout, never
    if ($siblingPaths -contains $fwd) { continue }                # already in the decision table
    # Signal 1: a registered live session sitting in it or in a worktree nested inside it. Fails
    # closed -- an unavailable fence withholds the row rather than suggesting a removal we could not
    # check. USE THE SHARED HELPER, do not re-implement the match: the session field is
    # `WorktreePath`, and a hand-rolled filter against a guessed field name matches nothing and
    # reports every tree as unoccupied -- which is the failure direction that suggests removals.
    if (-not $occ.Available) { $reportHeld++; continue }
    if (@(Get-WorktreeOccupants -Occupancy $occ -Path $w.Path -IncludeNested).Count -gt 0) { $reportHeld++; continue }
    # A tree containing another registered worktree is structural, not finished.
    $hasNested = if ($null -ne $nestedAncestors) { $nestedAncestors.Contains((ConvertTo-Norm $w.Path)) }
    else { @(Get-NestedWorktrees -Occupancy $occ -Path $w.Path).Count -gt 0 }
    if ($hasNested) { $reportHeld++; continue }
    # Signal 2: the same idle proxy the decision pass uses. Unknown activity withholds the row. Read
    # before the cleanliness reads, whose whole-tree walk is the slow one; either only withholds.
    $act = (Get-TreeActivity -Path $w.Path).When
    if ($null -eq $act -or $act -gt $idleCut) { $reportHeld++; continue }
    $clean = Test-WorktreeClean -Path $w.Path -Primary $RepoRoot
    if (-not $clean.Clean) { $reportHeld++; continue }
    $idleH = [math]::Round(((Get-Date) - $act).TotalHours, 1)

    # WHAT REMOVAL ACTUALLY RISKS -- and the first two cuts of this both got it wrong.
    #
    # Cut 1 listed every idle clean tree under a "look finished" banner, printing a removal command
    # beside rows reading "37 commit(s) not on origin/main". The content column contradicted the
    # banner, and the banner is what gets read.
    #
    # Cut 2 over-corrected: it withheld anything whose touched paths still differed from main. That
    # FAILED ITS OWN POSITIVE CONTROL -- a branch whose content had genuinely landed (as a squash) was
    # withheld, because main's copy of a shared file had moved on for unrelated reasons. In a repo
    # where docs/BACKLOG.md changes hourly that predicate withholds everything, and a report that is
    # always empty is not a safe report, it is an ignored one.
    #
    # THE QUESTION IS NOT "DID THE CONTENT LAND". IT IS "WOULD REMOVAL LOSE ANYTHING", and
    # `git worktree remove` DOES NOT DELETE BRANCHES. So:
    #   * a tree ON A BRANCH  -> its commits stay reachable through that ref after removal. Rung 2 of
    #                            the recoverability ladder. No content test is needed or meaningful.
    #   * a DETACHED tree     -> its commits are reachable through NOTHING once the tree is gone.
    #                            Rung 3, a race against gc. This is the only case that must prove its
    #                            content is elsewhere before it can be suggested.
    if ($w.Detached -or -not $w.Branch) {
        # Reachable from some OTHER ref? Then removal strands nothing and it is rung 2 after all.
        $held = Get-TipHolders -Path $w.Path -Repo $RepoRoot
        if ($null -eq $held) { $reportHeld++; continue }
        if ($held.Holders.Count -eq 0) {
            # Nothing else points at it. Withheld -- and this is exactly the state that looks finished
            # and is not, so it is never listed however clean and idle it is.
            $reportHeld++
            continue
        }
        $landed = "detached, but $($held.Holders.Count) other ref(s) hold $($held.Tip.Substring(0,8))"
    }
    else {
        $landed = "on branch -- commits survive removal via the ref"
    }

    $reportOnly += [pscustomobject]@{
        Path   = $w.Path
        Leaf   = (Split-Path $w.Path -Leaf)
        Branch = $(if ($w.Branch) { $w.Branch } else { '(detached)' })
        IdleH  = $idleH
        Landed = $landed
    }
}
Write-ProgressLine "report-only pass: done, checked $roChecked of $roTotal ($($reportOnly.Count) look finished before the claim check, $reportHeld withheld)"

# --- REPORT-ONLY: reapable virtualenvs (-ReapVenvs) ----------------------------------------------
# THIS SECTION DELETES NOTHING AND CONTAINS NO CALL THAT COULD. It computes a verdict per `.venv` and
# hands the operator a receipt. The nine conjuncts, why a venv is fenced at all, and why the pass
# reaches trees -Apply never will are all written out in the header; do not re-derive them here.
#
# It runs BEFORE $ghDetail is written, deliberately: C8 uses the same Test-Merged as the worktree
# pass, so its probes must be inside the numbers that receipt reports. A receipt that under-counts
# the probes it made is the same defect class as one asserting a check that never ran.

# The two files that decide C2, spelled once. `uv.lock` is deliberately absent: it is a real lockfile
# sitting right beside the real one, which is exactly what makes it dangerous -- a predicate on it
# looks right, is green on this repo, and measures something no install here reads.
$VENV_DIR_NAME = '.venv'
$REBUILD_LOCK_NAME = 'constraints.lock'

# The six-hex token a Claude-managed worktree slug carries (`manager-a27813-b1572-sep` -> `a27813`).
# Returns EVERY such token, not the first: a slug can carry more than one, and we cannot tell which
# is the session. Taking them all and letting ANY of them find a recent transcript is the fail-closed
# direction -- more evidence of life, more SKIPs. A token that is hex by coincidence (`decade`,
# `facade`) finds no project directory and therefore also SKIPs, which is the same direction again.
function Get-OwningSessionIds([string]$Leaf) {
    $ids = @()
    foreach ($tok in ([string]$Leaf -split '-')) {
        # \A..\z, not ^..$: .NET's '$' also matches before a final newline. Same anchoring rule
        # new.ps1's -Name pattern carries, for the same reason.
        if ($tok -match '\A[0-9a-f]{6}\z') { $ids += $tok.ToLowerInvariant() }
    }
    return @($ids | Select-Object -Unique)
}

# Enumerate <config-root>/projects ONCE, with the denominators. Every field here exists so that "no
# transcript was found" can be told apart from "the transcript store could not be read".
#
# RootsSeen is the DENOMINATOR and it is deliberately every `.claude*` directory, not only the ones
# carrying a registry: a root that has lost its `projects` directory is a root whose sessions this
# pass cannot see, and counting it out of the denominator would hide exactly that.
function Get-TranscriptIndex {
    param([string[]]$ConfigRoot)
    $rootsSeen = @()
    if ($ConfigRoot) { $rootsSeen = @($ConfigRoot) }
    else {
        # -LiteralPath: a profile folder whose name holds [ or ] is not a pattern (vault BACKLOG #2985,
        # added item 2).
        $rootsSeen = @(Get-ChildItem -LiteralPath $env:USERPROFILE -Directory -Filter '.claude*' -Force -EA SilentlyContinue |
                ForEach-Object { $_.FullName })
    }
    $withProjects = @()
    $unreadable = @()
    $dirs = @()
    foreach ($r in $rootsSeen) {
        $p = Join-Path $r 'projects'
        if (-not (Test-Path -LiteralPath $p)) { continue }
        $withProjects += (Split-Path $r -Leaf)
        try { $dirs += @(Get-ChildItem -LiteralPath $p -Directory -Force -EA Stop) }
        catch { $unreadable += "$p -- $($_.Exception.Message)" }
    }
    return [pscustomobject]@{
        RootsSeen         = @($rootsSeen)
        # NAMED, not just counted. The denominator is every `.claude*` directory, and on a real
        # machine most of them are not transcript stores at all -- backups, tool directories, and the
        # deliberate `.claude-DOES-NOT-EXIST` control. "6 of 21" alone reads as fifteen stores missed;
        # naming the six lets the reader check that the six are the right six.
        RootsWithProjects = @($withProjects)
        RootsUnreadable   = @($unreadable)
        Dirs              = @($dirs)
    }
}

# The newest transcript write for any of $Ids, with its denominators. $null Newest means NOTHING WAS
# FOUND, which the caller must read as "cannot clear this tree", never as "nobody is there".
function Get-NewestTranscriptWrite {
    param([object]$Index, [string[]]$Ids)
    $dirsMatched = 0; $filesSeen = 0; $filesRead = 0
    $unreadable = @()
    $newest = $null
    foreach ($d in $Index.Dirs) {
        $hit = $false
        foreach ($id in $Ids) { if ($d.Name -like "*$id*") { $hit = $true; break } }
        if (-not $hit) { continue }
        $dirsMatched++
        $files = @()
        try { $files = @(Get-ChildItem -LiteralPath $d.FullName -Filter '*.jsonl' -File -Force -EA Stop) }
        catch { $unreadable += "$($d.FullName) -- $($_.Exception.Message)"; continue }
        foreach ($f in $files) {
            $filesSeen++
            try {
                $t = (Get-Item -LiteralPath $f.FullName -Force -EA Stop).LastWriteTime
                $filesRead++
                if ($null -eq $newest -or $t -gt $newest) { $newest = $t }
            }
            catch { $unreadable += "$($f.FullName) -- $($_.Exception.Message)" }
        }
    }
    return [pscustomobject]@{
        Newest = $newest; DirsMatched = $dirsMatched; DirsScanned = $Index.Dirs.Count
        FilesSeen = $filesSeen; FilesRead = $filesRead; Unreadable = @($unreadable)
    }
}

# Bytes on disk, with the count of entries the walk could NOT read. A walk that hit a denied
# directory returns a number that is a LOWER BOUND, and the receipt says so rather than printing it
# as a total.
function Get-VenvSize {
    param([string]$Path)
    $errs = $null
    $items = @(Get-ChildItem -LiteralPath $Path -Recurse -File -Force -ErrorAction SilentlyContinue -ErrorVariable errs)
    $sum = ($items | Measure-Object -Property Length -Sum).Sum
    return [pscustomobject]@{
        Bytes = [int64]$(if ($null -eq $sum) { 0 } else { $sum })
        Files = $items.Count
        Unreadable = @($errs).Count
    }
}

# One row of the per-candidate verdict sheet. Accumulates into $script:VenvVerdicts, which the
# candidate loop resets per tree -- a plain array captured by the loop would need passing through
# every branch below and is exactly where a missing append hides.
function Add-Verdict([string]$Id, [string]$Name, [string]$V, [string]$Detail) {
    $script:VenvVerdicts += , [pscustomobject]@{ id = $Id; name = $Name; verdict = $V; detail = $Detail }
}

function Format-Bytes([int64]$B) {
    if ($B -ge 1073741824) { return "{0:N2} GB" -f ($B / 1073741824) }
    if ($B -ge 1048576) { return "{0:N1} MB" -f ($B / 1048576) }
    return "$B B"
}

$venvReap = $null
if ($ReapVenvs) {
    $idx = Get-TranscriptIndex -ConfigRoot $ConfigRoot

    # WHY THE PASS MIGHT NOT RUN AT ALL. "Nobody was reapable" and "the check could not run" are the
    # same empty list, so they are never allowed to print the same thing. Each of these disarms a
    # conjunct rather than merely narrowing it, and a conjunction with a disarmed member is not the
    # conjunction this report claims to have applied.
    $cannotRun = @()
    if (-not $occ.Available) {
        $cannotRun += "C3: the liveness fence could not look -- $($occ.Detail)"
    }
    if ($idx.RootsUnreadable.Count -gt 0) {
        $cannotRun += ("C9: $($idx.RootsUnreadable.Count) of $($idx.RootsWithProjects.Count) transcript " +
            "store(s) could not be enumerated, so no tree can be cleared: $($idx.RootsUnreadable -join '; ')")
    }
    if ($idx.RootsWithProjects.Count -eq 0) {
        $cannotRun += ("C9: 0 of $($idx.RootsSeen.Count) config root(s) carry a projects/ directory, " +
            "so the ownership conjunct has nothing to read and can never clear anybody")
    }
    if (-not $activityVeto) {
        # -IdleHours 0 makes C7's window empty AND C9's window empty. "Older than 0 hours ago" is true
        # of every transcript ever written, so the ownership conjunct would clear everything while
        # still printing as though it had been applied. That is the inverted-guard shape, not a
        # narrowed one, so it refuses instead of declaring.
        $cannotRun += 'C7/C9: -IdleHours 0 leaves both idle windows empty, which would clear every tree rather than fence it'
    }

    $rows = @()
    $examined = 0
    if ($cannotRun.Count -eq 0) {
        Write-ProgressLine "venv pass: started, $(@($occ.Worktrees).Count) registered worktree(s)"
        foreach ($w in $occ.Worktrees) {
            if ((ConvertTo-Norm $w.Path) -eq (ConvertTo-Norm $RepoRoot)) { continue }   # the primary, never
            if ($examined -gt 0 -and $examined % $PROGRESS_EVERY -eq 0) { Write-ProgressLine "venv pass: examined $examined, $($rows.Count) venv(s) found" }
            $examined++
            $venv = Join-Path $w.Path $VENV_DIR_NAME
            if (-not (Test-Path -LiteralPath $venv -PathType Container)) { continue }   # C1: not a candidate

            $leaf = Split-Path $w.Path -Leaf
            # EVERY CONJUNCT'S VERDICT, not only the ones that said no. A row carrying five FAILs and
            # silence about the other four cannot be told from one where those four were never asked,
            # and "not asked" is exactly what C8 is on a short-circuited row.
            $notes = @()
            $script:VenvVerdicts = @()

            Add-Verdict 'C1' 'venv-present' 'PASS' "$VENV_DIR_NAME is present"

            # C2: one Test-Path, and it is the conjunct most likely to be false for a tree that is not
            # a MessageFoundry checkout at all.
            if (Test-Path -LiteralPath (Join-Path $w.Path $REBUILD_LOCK_NAME) -PathType Leaf) {
                Add-Verdict 'C2' 'rebuildable' 'PASS' "$REBUILD_LOCK_NAME is present, which is the file new.ps1 rebuilds from"
            }
            else {
                Add-Verdict 'C2' 'rebuildable' 'FAIL' "no $REBUILD_LOCK_NAME in the worktree, so nothing here proves the venv can be rebuilt (uv.lock is NOT a substitute: no install in this repo reads it)"
            }

            # C3 is a run-level condition: the pass does not start at all when the fence is down, so
            # reaching this line already means it passed. Recorded anyway, so a row carries all nine.
            Add-Verdict 'C3' 'fence-available' 'PASS' "$($occ.RecordsExamined) record(s) across $($occ.RootsExamined) root(s), $($occ.RecordsUnplaceable) unplaceable"

            # C4
            if ($w.Locked) {
                $why = if ($w.LockReason) { ": $($w.LockReason)" } else { '' }
                Add-Verdict 'C4' 'unlocked' 'FAIL' "locked by git$why"
            }
            else { Add-Verdict 'C4' 'unlocked' 'PASS' 'git holds no lock on this worktree' }

            # C5 -- the same helper, with -IncludeNested, that the worktree pass uses. Stricter than a
            # venv strictly needs (a nested checkout is not inside .venv), and kept that way on
            # purpose: this is the fence the destructive pass would inherit.
            $occupants = @(Get-WorktreeOccupants -Occupancy $occ -Path $w.Path -IncludeNested)
            if ($occupants.Count -gt 0) {
                $who = ($occupants | ForEach-Object { "$($_.Short) [$($_.State)]" }) -join ', '
                Add-Verdict 'C5' 'unoccupied' 'FAIL' "occupied by $($occupants.Count) session(s): $who"
            }
            else { Add-Verdict 'C5' 'unoccupied' 'PASS' 'no veto-worthy session is placed in it or in a nested tree' }

            # C6. Status, and the whole-tree walk, which reaches inside the .venv for a nested checkout, a
            # link or a data file that clearing it would delete. The flagged-file and ignored-entry reads
            # find work outside the .venv, which clearing it leaves, so they are left to a removal of
            # the whole tree. The walk refuses on a hit anywhere in the tree, the stricter direction.
            $c = Test-WorktreeClean -Path $w.Path -StatusOnly
            $c6 = @($c.Reasons) + @(Get-HiddenWorkReasons -Path $w.Path -Checks 'nested')
            if ($c6.Count -gt 0) { Add-Verdict 'C6' 'clean' 'FAIL' ($c6 -join '; ') }
            else { Add-Verdict 'C6' 'clean' 'PASS' 'no uncommitted tracked change, no untracked file, and no nested checkout, link or cached data file' }

            # C7
            $tact = Get-TreeActivity -Path $w.Path
            $act = $tact.When
            $actAge = $null
            if ($null -eq $act) {
                Add-Verdict 'C7' 'idle' 'FAIL' "activity unknown ($($tact.What)) -- cannot establish nobody is in it"
            }
            else {
                $actAge = [math]::Round(((Get-Date) - $act).TotalHours, 2)
                if ($act -gt $idleCut) {
                    Add-Verdict 'C7' 'idle' 'FAIL' "$($tact.What) $actAge h ago, inside the $IdleHours h window"
                }
                else { Add-Verdict 'C7' 'idle' 'PASS' "git metadata, and the working tree's top level and cache files, last written $actAge h ago, outside the $IdleHours h window" }
            }

            # C9 -- ownership. BOTH of its empty answers are a SKIP, and they are reported as
            # different sentences because they have different remedies: no id parsed means this slug
            # carries no session token at all, and no transcript found means the token found nothing.
            $ids = @(Get-OwningSessionIds $leaf)
            $tr = $null
            if ($ids.Count -eq 0) {
                Add-Verdict 'C9' 'unowned' 'FAIL' "no session id could be parsed from the worktree name '$leaf', so its owner is unknown -- unknown is not absent"
            }
            else {
                $tr = Get-NewestTranscriptWrite -Index $idx -Ids $ids
                if ($tr.Unreadable.Count -gt 0) {
                    Add-Verdict 'C9' 'unowned' 'FAIL' "$($tr.FilesRead) of $($tr.FilesSeen) transcript(s) read, $($tr.Unreadable.Count) unreadable -- an unread transcript could be the newest one"
                }
                elseif ($null -eq $tr.Newest) {
                    Add-Verdict 'C9' 'unowned' 'FAIL' "id(s) $($ids -join '/') matched $($tr.DirsMatched) of $($tr.DirsScanned) project director(ies) and $($tr.FilesSeen) transcript(s); no transcript found is not proof the session is gone"
                }
                else {
                    $trAge = [math]::Round(((Get-Date) - $tr.Newest).TotalHours, 2)
                    $notes += "newest transcript for $($ids -join '/') is $trAge h old ($($tr.FilesRead) of $($tr.FilesSeen) read across $($tr.DirsMatched) of $($tr.DirsScanned) project dirs)"
                    if ($tr.Newest -gt $idleCut) {
                        Add-Verdict 'C9' 'unowned' 'FAIL' "the owning session wrote a transcript $trAge h ago, inside the $IdleHours h window"
                    }
                    else { Add-Verdict 'C9' 'unowned' 'PASS' "the owning session's newest transcript is $trAge h old, outside the $IdleHours h window" }
                }
            }

            # C8 LAST: it is the only conjunct that can cost a network round trip, and spending it on
            # a tree something local already stopped answers a question nobody asked. It is therefore
            # the one conjunct that can legitimately read NOT-EVALUATED.
            $mergeReason = 'not evaluated (already disqualified)'
            $merged = $null
            if (@($script:VenvVerdicts | Where-Object { $_.verdict -eq 'FAIL' }).Count -eq 0) {
                if ($w.Detached -or -not $w.Branch) {
                    $mergeReason = 'detached HEAD: there is no branch to test for containment'
                    Add-Verdict 'C8' 'merged' 'FAIL' $mergeReason
                }
                else {
                    $m = Test-Merged -Branch $w.Branch
                    $merged = [bool]$m.Merged
                    $mergeReason = [string]$m.Reason
                    $notes += @($m.Notes)
                    if (-not $merged) { Add-Verdict 'C8' 'merged' 'FAIL' "not merged ($mergeReason)" }
                    else { Add-Verdict 'C8' 'merged' 'PASS' $mergeReason }
                }
            }
            else { Add-Verdict 'C8' 'merged' 'NOT-EVALUATED' $mergeReason }

            # Re-ordered to the DECLARED numbering, not the evaluation order, so a reader comparing
            # two rows compares the same positions -- and so "which conjunct stopped it" is the
            # LOWEST-NUMBERED failure rather than whichever happened to be evaluated first.
            $verdicts = @($script:VenvVerdicts | Sort-Object id)
            $failed = @($verdicts | Where-Object { $_.verdict -eq 'FAIL' })

            $size = Get-VenvSize -Path $venv
            $rows += [pscustomobject]@{
                Leaf         = $leaf
                Path         = $w.Path
                VenvPath     = $venv
                Branch       = $(if ($w.Branch) { $w.Branch } else { '(detached)' })
                Verdict      = $(if ($failed.Count -eq 0) { 'REAPABLE' } else { 'SKIP' })
                StoppedBy    = $(if ($failed.Count -eq 0) { '' } else { "$($failed[0].id) $($failed[0].name)" })
                StoppedDetail = $(if ($failed.Count -eq 0) { '' } else { [string]$failed[0].detail })
                Verdicts     = @($verdicts)
                Failed       = @($failed)
                Notes        = @($notes)
                Bytes        = $size.Bytes
                Files        = $size.Files
                UnreadableEntries = $size.Unreadable
                SessionIds   = @($ids)
                ActivityAgeHours = $actAge
                MergeReason  = $mergeReason
                Merged       = $merged
            }
        }
        Write-ProgressLine "venv pass: done, examined $examined, $($rows.Count) venv(s) found"
    }

    $reapRows = @($rows | Where-Object { $_.Verdict -eq 'REAPABLE' })
    $skipRows = @($rows | Where-Object { $_.Verdict -eq 'SKIP' })
    $reapBytes = [int64]0; foreach ($r in $reapRows) { $reapBytes += $r.Bytes }
    $heldBytes = [int64]0; foreach ($r in $skipRows) { $heldBytes += $r.Bytes }
    $sizeFaults = @($rows | Where-Object { $_.UnreadableEntries -gt 0 })
    # Grouped by the conjunct that STOPPED each tree, so the table below can be read as a work list.
    $byConjunct = @{}
    foreach ($r in $skipRows) {
        $k = $r.StoppedBy
        if (-not $byConjunct.ContainsKey($k)) { $byConjunct[$k] = 0 }
        $byConjunct[$k]++
    }

    $venvReap = [pscustomobject]@{
        ran            = ($cannotRun.Count -eq 0)
        cannotRun      = @($cannotRun)
        idleHours      = $IdleHours
        lockFile       = $REBUILD_LOCK_NAME
        # EVERY COUNT WITH ITS DENOMINATOR. See the header: a bare zero here is indistinguishable
        # from a detector that never fired.
        worktreesExamined = $examined
        worktreesTotal    = $occ.Worktrees.Count
        venvsFound        = $rows.Count
        reapable          = $reapRows.Count
        skipped           = $skipRows.Count
        reapableBytes     = $reapBytes
        heldBytes         = $heldBytes
        sizeWalkFaults    = $sizeFaults.Count
        configRootsSeen       = $idx.RootsSeen.Count
        configRootsWithProjects = $idx.RootsWithProjects.Count
        configRootsRead         = @($idx.RootsWithProjects)
        configRootsUnreadable   = $idx.RootsUnreadable.Count
        projectDirsScanned      = $idx.Dirs.Count
        stoppedByConjunct = [pscustomobject]($byConjunct)
        failsClosedToward = 'SKIP: every unreadable root, unreadable transcript, unreadable size entry and unparsed session id keeps the venv, and the byte totals are LOWER bounds'
        rows           = @($rows | ForEach-Object {
                [pscustomobject]@{
                    leaf = $_.Leaf; path = $_.Path; venv = $_.VenvPath; branch = $_.Branch
                    verdict = $_.Verdict; stoppedBy = $_.StoppedBy; stoppedDetail = $_.StoppedDetail
                    # ALL NINE, in declared order, so a consumer never has to read a conjunct's
                    # absence as a pass. `failedConjuncts` is the same rows filtered to FAIL and is
                    # kept because the human table renders from it.
                    conjuncts = @($_.Verdicts)
                    failedConjuncts = @($_.Failed); notes = @($_.Notes)
                    bytes = $_.Bytes; files = $_.Files; unreadableEntries = $_.UnreadableEntries
                    sessionIds = @($_.SessionIds); activityAgeHours = $_.ActivityAgeHours
                    merged = $_.Merged; mergeReason = $_.MergeReason
                }
            })
    }

    # THE EXIT CODE FOR A REFUSED PASS IS NOT SET HERE, and the comment that used to sit on it said
    # why without noticing: "same standing as a -Name that matched nothing". The -Name path reports
    # FAILED rather than REFUSED once a removal has happened, and it can only do that because it runs
    # AFTER the apply loop. This block runs before it, where $removed does not exist yet, so setting
    # REFUSED from here let `-ReapVenvs -Apply` remove worktrees and still exit 2, which the header
    # defines as "nothing was removed". Set beside the -Name guard instead; search for
    # `$venvReap.ran`.
}

# -Name is the loudest thing an operator can do to the fence: it is -IdleHours 0 scoped to one tree,
# and signal 1 has been measured vetoing 0 of 4 real siblings. It used to produce only a grey `note:`
# line, while the flag it is equivalent to got a red banner.
$confirmedActually = @($decisions | Where-Object { $_.Confirmed } | ForEach-Object { $_.Leaf })
if ($confirmedActually.Count -gt 0) {
    $reducedAssurance += "activity veto OVERRIDDEN by -Name for: $($confirmedActually -join ', ') -- a recent signal 2 reading no longer vetoes those (an unknown one still does), and signal 1 has been measured vetoing 0 of 4 real siblings"
}

# The gh receipt, written from what the probes ANSWERED (see Test-Merged).
$ghDetail =
if ($SkipGh) { 'PR probe skipped (-SkipGh)' }
elseif (-not $ghSlug) { 'PR probe skipped: origin is not a GitHub remote' }
elseif (-not $hasGh) { 'PR probe skipped: gh is not installed' }
elseif ($ghAttempts -eq 0) { "PR probe available ($ghSlug) but no candidate reached the merge test" }
elseif ($ghFailures -eq 0) { "PR probe scoped to ${ghSlug}: $ghAttempts candidate(s) probed" }
else { "PR probe scoped to $ghSlug FAILED on $ghFailures of $ghAttempts candidate(s): $ghFirstError" }
if ($ghFailures -gt 0) {
    $reducedAssurance += "the merged-PR probe FAILED on $ghFailures of $ghAttempts candidate(s): the exact-tip merge signal was unavailable for them ($ghFirstError)"
}

# --- The fence receipt: count what was EXAMINED, not what was found ------------------------------
$liveInRepo = @($occ.Sessions | Where-Object { Test-OccupancyVeto $_.State }).Count
# What signal 1 actually CONTRIBUTED here, which is not the same as how many sessions it saw. On this
# repo the honest number has been 0 of 4 while three of those worktrees were occupied in fact.
# Recomputed AFTER the apply loop, because a re-check veto is a signal-1 contribution too.
$fenceVetoedAtDecision = @($decisions | Where-Object { $_.Occupants.Count -gt 0 }).Count
$fenceVetoed = $fenceVetoedAtDecision
$blindSpots = @(
    'a session writing into a worktree by absolute path from elsewhere (29% of the writes by primary-seated sessions, measured on this repo)',
    'a cwd recorded as a UNC or 8.3 short path',
    'a session that never registered',
    'a session that only edits files below the top level and runs no git command and no test or type check that rewrites a root-level cache (invisible to signal 2 as well)'
)

if (-not $Json) {
    Write-Host ""
    if ($occ.Available) {
        Write-Host ("Occupancy fence: {0} config root(s), {1} record(s) examined, {2} live session(s) in this repo family." -f
            $occ.RootsExamined, $occ.RecordsExamined, $liveInRepo) -ForegroundColor DarkCyan
        Write-Host ("  Sessions it placed INSIDE a candidate: {0} of {1} candidate(s) vetoed by signal 1 (at decision time)." -f
            $fenceVetoedAtDecision, $decisions.Count) -ForegroundColor DarkCyan
    }
    else {
        Write-Host "Occupancy fence UNAVAILABLE -- $($occ.Detail)." -ForegroundColor Red
        Write-Host "  That is NOT 'nobody is live'. Nothing will be pruned." -ForegroundColor Red
    }
    Write-Host "  It DOES see VS Code sessions (the match is path-based, not surface-based). It CANNOT see:" -ForegroundColor DarkGray
    foreach ($b in $blindSpots) { Write-Host "    - $b" -ForegroundColor DarkGray }
    if ($activityVeto) {
        Write-Host ("  Which is why git metadata, or a working tree's top level or cache files, written within {0}h also counts as occupied." -f $IdleHours) -ForegroundColor DarkGray
    }
    foreach ($r in $reducedAssurance) { Write-Host "  REDUCED ASSURANCE: $r" -ForegroundColor Red }
    Write-Host "  refs: $fetchDetail" -ForegroundColor DarkGray
    Write-Host "  merge: $ghDetail" -ForegroundColor DarkGray

    Write-Host ""
    Write-Host ("{0,-42} {1,-30} {2}" -f 'WORKTREE', 'BRANCH', 'DECISION')
    Write-Host ("{0,-42} {1,-30} {2}" -f ('-' * 40), ('-' * 28), ('-' * 40))
    foreach ($d in $decisions) {
        $text = if ($d.Decision -eq 'PRUNE') { "PRUNE - $($d.Reason)" } else { "SKIP  - $($d.Reason)" }
        $colour = if ($d.Decision -eq 'PRUNE') { 'Yellow' } else { 'Gray' }
        Write-Host ("{0,-42} {1,-30} {2}" -f $d.Leaf, $d.Branch, $text) -ForegroundColor $colour
        foreach ($r in @($d.Reasons | Select-Object -Skip 1)) { Write-Host ("{0,-42} {1,-30} also: {2}" -f '', '', $r) -ForegroundColor DarkGray }
        foreach ($n in $d.Notes) { Write-Host ("{0,-42} {1,-30} note: {2}" -f '', '', $n) -ForegroundColor DarkGray }
    }
    if ($decisions.Count -eq 0) {
        Write-Host "  (no candidates)" -ForegroundColor DarkGray
    }
    foreach ($e in $excluded) {
        Write-Host ("{0,-42} {1,-30} not a candidate ({2})" -f (Split-Path $e.Wt.Path -Leaf), $e.Wt.Branch, $e.Why) -ForegroundColor DarkGray
    }
    foreach ($n in $namedMisses) {
        Write-Host "  -Name '$n' matched no PRUNABLE sibling worktree (it may be nested, detached, or not exist)." -ForegroundColor Yellow
    }
}

# --- Orphans this script left behind on an EARLIER run -------------------------------------------
# Once git deregisters a worktree it leaves `git worktree list` and therefore the candidate set, so the
# next run printed a green all-clear over a directory this script had broken and the recovery recipe
# survived only in the first run's scrollback. Two independent detectors, because either can be true
# alone: a ledger written at the moment of the failure, and a directory still carrying a .git FILE that
# points into this repo's worktree admin area while git no longer lists it.
$gitCommonDir = ''
$cd = & git -C $RepoRoot rev-parse --path-format=absolute --git-common-dir 2>$null
if ($LASTEXITCODE -eq 0 -and $cd) { $gitCommonDir = ([string]$cd).Trim() }
$ledgerPath = if ($gitCommonDir) { Join-Path $gitCommonDir 'prune-merged-orphans.json' } else { '' }

function Read-OrphanLedger {
    if (-not $ledgerPath -or -not (Test-Path -LiteralPath $ledgerPath)) { return @() }
    try { return @(Get-Content -LiteralPath $ledgerPath -Raw -EA Stop | ConvertFrom-Json -EA Stop) }
    catch { return @() }
}

# --- Coordination claims stranded by a removal (BACKLOG #345) -------------------------------------
# A work claim (scripts/coord/claim.ps1) is a JSON file in the claims directory coord-root.ps1 names,
# <git-common-dir>/mefor-coord/claims/ when nothing is configured. It lives outside any one worktree,
# so it OUTLIVES the worktree that took it. Removing a worktree
# therefore strands its claims, and `claim.ps1 -Take` hard-blocks on any claim file that exists -- so the
# key becomes unclaimable by every future session until a human happens to run `-Release <key> -Force`.
# Nothing surfaced that condition and nothing could: the registry has no way to observe that a holder
# ceased to exist, which is the same "a control that cannot see its own failure" shape as #344.
#
# WHY THIS IS NOT AN EXPIRING CLAIM. claim.ps1's docs are right that an auto-expiring claim silently
# re-opens the race it exists to prevent, and that reasoning is untouched here. This releases on
# EVIDENCE, not on elapsed time: it runs only from the branch that has already proven the directory is
# gone AND deregistered, so there is no session left in there to collide with. A claim whose holder is
# merely quiet is never touched by this.
# coord-root.ps1 is required; without it this refuses rather than guess (docs/COORD-SHARED-ROOT.md).
$coordRootScript = Join-Path $PSScriptRoot '..\coord\coord-root.ps1'
if (-not (Test-Path -LiteralPath $coordRootScript -PathType Leaf)) {
    throw "prune-merged.ps1: $coordRootScript is missing, so the coordination root cannot be resolved. Nothing was pruned or released."
}
. $coordRootScript

# The registry may sit on the shared root, so coord-root.ps1 names it. A resolver ERROR is recorded
# and shown, never replaced by a local guess: the run goes on with the claims unread, every
# report-only suggestion is withheld as if a claim were unreadable, and no claim is released.
$claimsError = ''
$claimsDir = ''
if ($gitCommonDir) {
    $resolvedClaims = Resolve-CoordDir -From $RepoRoot -Kind 'claims' -LocalRoot (Join-Path $gitCommonDir 'mefor-coord')
    if ($resolvedClaims.Error) { $claimsError = [string]$resolvedClaims.Error } else { $claimsDir = $resolvedClaims.Path }
}
if ($claimsError) {
    Write-Note "WARNING: the claim registry could not be resolved, so no claim was read or released: $claimsError" 'Yellow'
}

# --- REPORT-ONLY, second pass: a tree holding a COORDINATION CLAIM is never suggested --------------
# This runs here rather than with the rest of the report-only computation only because $claimsDir is
# not resolved until this point.
#
# WHY IT IS NEEDED AT ALL, and it is a defect the first cut of the report shipped with. The commands
# the report emits are plain `git worktree remove`, which -- unlike this script's own -Apply path
# (Remove-ClaimsHeldBy, BACKLOG #345) -- does NOT release the claims that worktree holds. So a
# reported row whose tree holds a claim hands the operator a command that strands it, and a stranded
# claim is worse than an orphaned worktree: `claim.ps1 -Release` is worktree-scoped, so once the
# holder is gone NOBODY can release it normally, and the key reads as actively-being-built forever.
# Measured 2026-08-19: 19 of 28 live claims were already orphaned exactly this way.
#
# A claim is also positive evidence the tree is NOT finished -- somebody registered work in it -- so
# withholding is the right answer rather than emitting a release command beside the removal.
#
# UNREADABLE IS NOT ABSENT, same rule as Remove-ClaimsHeldBy: a claim file we cannot parse might name
# this worktree, so it withholds. Fails closed.
if ($reportOnly.Count -gt 0) {
    # Unresolved is not empty: withhold every suggestion, the same as an unreadable claim.
    # worktree-gates.ps1's reader, shared with the nightly removal's re-check.
    $index = Get-ClaimedWorktreeIndex $claimsDir
    $claimUnreadable = [bool]$claimsError -or $index.Unreadable
    $kept = @()
    foreach ($r in $reportOnly) {
        if ($claimUnreadable -or $index.Claimed.ContainsKey((ConvertTo-Norm $r.Path))) { $reportHeld++; continue }
        $kept += $r
    }
    $reportOnly = @($kept)
}

# An UNREADABLE claim belongs to the REGISTRY, not to any one worktree -- by definition we could not read
# whose it is. So it is surveyed ONCE, here, rather than discovered inside the removal loop. Two bugs
# came out of doing it the other way, and both are the same mistake in different clothes:
#   * counted once per removed worktree, so one blocked key reported as 2 -- the over-counting the branch
#     counters in this script were already fixed for once;
#   * invisible to a dry run, because a dry run never reaches the removal branch. A preview that reports
#     a tidy registry over an unclaimable key is the same silence this whole feature removes, and it is
#     the surface an operator checks BEFORE deciding to act.
# Reading is not mutating, so this is safe on the dry-run path -- the same rule the orphan ledger follows.
$claimsUnreadable = @{}
# NEVER LOOKED is not CLEAN. $gitCommonDir is allowed to be empty (`rev-parse` can fail), and the claims
# directory need not exist at all -- in both cases the survey below does not run, and `unreadable: []`
# next to `released: 0` reads exactly like a registry that was checked and found tidy. Recorded so a
# consumer can tell the two apart, per occupancy.ps1's rule that an empty list is not a green light.
$claimsScanned = [bool]($claimsDir -and (Test-Path -LiteralPath $claimsDir))
if ($claimsScanned) {
    foreach ($f in @(Get-ChildItem -LiteralPath $claimsDir -Filter *.json -File -EA SilentlyContinue | Sort-Object Name)) {
        try { Read-CoordText $f.FullName | ConvertFrom-Json -EA Stop | Out-Null }
        catch {
            $claimsUnreadable[(ConvertTo-Norm $f.FullName)] = [pscustomobject]@{
                file = $f.Name; detail = $_.Exception.Message
            }
        }
    }
}

function Remove-ClaimsHeldBy {
    param([string]$Path)

    if (-not $claimsDir -or -not (Test-Path -LiteralPath $claimsDir)) { return @() }

    # THE FALSE POSITIVE IS WORSE THAN THE BUG. Releasing a claim held by a DIFFERENT, living worktree
    # hands its key to another session and invites the duplicate build the registry exists to stop --
    # strictly worse than the orphan being fixed. So match on the full normalised path and nothing else:
    # no leaf name, no prefix, no StartsWith. ConvertTo-Norm is the repo's own normaliser
    # (forward slashes, no trailing slash, lowercased) and agrees with claim.ps1's writer, which records
    # `worktree = $repo` from `git rev-parse --path-format=absolute` and compares it back with `-ieq`
    # over the same slash/trim folding.
    $target = ConvertTo-Norm $Path
    if (-not $target) { return @() }

    $released = @()
    foreach ($f in @(Get-ChildItem -LiteralPath $claimsDir -Filter *.json -File -EA SilentlyContinue | Sort-Object Name)) {
        try {
            $c = Read-CoordText $f.FullName | ConvertFrom-Json -EA Stop
        }
        catch {
            # UNREADABLE IS NOT ABSENT. A claim file we cannot parse might name this worktree, so we
            # cannot say it does not -- and we must not delete it on a guess either. Already surveyed and
            # reported by the run-level pass above; skipping it here must never become a silent drop.
            continue
        }
        if ((ConvertTo-Norm ([string]$c.worktree)) -ne $target) { continue }
        # Another PC's claim at the same path is that PC's live work; removing this tree did not end it.
        # A claim from ANOTHER machine names a path on that machine's disk (docs/COORD-SHARED-ROOT.md),
        # so a removal here proves nothing about it even when the path string matches.
        if (-not (Test-CoordRecordIsHere $c)) { continue }
        try {
            Remove-Item -LiteralPath $f.FullName -Force -EA Stop
            $released += [pscustomobject]@{ key = [string]$c.key; outcome = 'released'; detail = [string]$c.note }
        }
        catch {
            # Same rule as the removal itself: report the outcome, never assume the call worked.
            $released += [pscustomobject]@{ key = [string]$c.key; outcome = 'failed'; detail = $_.Exception.Message }
        }
    }
    return $released
}

# Still broken RIGHT NOW: on disk, and not registered. An entry that was repaired (re-added) or fully
# deleted leaves this report, so it cannot nag about a state that no longer exists. A fully deleted
# one stays in the ledger while a claim names its tree (the pass after the apply loop).
function Get-LiveOrphans([object[]]$Ledger) {
    $registered = @{}
    foreach ($w in @(Get-RepoWorktrees $RepoRoot)) { $registered[(ConvertTo-Norm $w.Path)] = $true }
    $seen = @{}
    $out = @()
    foreach ($e in $Ledger) {
        $p = [string]$e.path
        if (-not $p) { continue }
        $n = ConvertTo-Norm $p
        if ($registered.ContainsKey($n)) { continue }
        # Dropped only once CONFIRMED gone. Test-Path answers $false for a path it may not read, and the
        # nightly removal ledgers exactly that case (an unreadable leftover), so it must keep reporting.
        $why = 'a previous run of this script failed to finish removing it'
        # worktree-gates.ps1's one rule for "gone", which the nightly removal's end state reads too. A
        # .claude/worktrees entry is the nightly's, whose root check required the folders above it to be
        # plain, so it is read with -Plain as the nightly read it; a sibling under a linked folder is not.
        # Kept aside rather than forgotten: the -Apply pass below settles the tree's claims first.
        try { if (Test-ConfirmedGoneOrThrow $p 'the orphaned directory' -Plain:(Test-ClaudeManagedPath $p)) { $script:ledgerConfirmedGone += $e; continue } }
        catch { $why = "it is not confirmed gone: $($_.Exception.Message -replace '\s*Nothing was removed\.\s*$', '')" }
        if ($seen.ContainsKey($n)) { continue }
        $seen[$n] = $true
        $out += [pscustomobject]@{ Path = $p; Leaf = (Split-Path $p -Leaf); Branch = [string]$e.branch; At = [string]$e.at; Why = $why }
    }
    # The ledger-free detector: an unregistered sibling directory whose .git pointer still names this
    # repo. Deliberately NOT "any unregistered <repo>-* directory" -- an unrelated folder sharing the
    # prefix is not an orphan, and a destructive tool that cries wolf gets ignored.
    $parent = Split-Path $RepoRoot -Parent
    foreach ($dir in @(Get-ChildItem -LiteralPath $parent -Directory -Force -EA SilentlyContinue |
            Where-Object { $_.Name.StartsWith("$RepoLeaf-", [StringComparison]::OrdinalIgnoreCase) })) {
        $n = ConvertTo-Norm $dir.FullName
        if ($registered.ContainsKey($n) -or $seen.ContainsKey($n)) { continue }
        $dotgit = Join-Path $dir.FullName '.git'
        if (-not (Test-Path -LiteralPath $dotgit -PathType Leaf)) { continue }
        $txt = ''
        try { $txt = Get-Content -LiteralPath $dotgit -Raw -EA Stop } catch { continue }
        if ($txt -notmatch 'gitdir:\s*(.+)') { continue }
        # Resolved against the directory holding the pointer: git writes it relative under
        # worktree.useRelativePaths, and the raw text then never matched (BACKLOG #7616).
        # GetFullPath with a base leaves a fully qualified pointer as it is and resolves a relative or
        # drive-relative one; IsPathRooted would have passed `\foo` and `C:foo` through unresolved.
        $ptr = $Matches[1].Trim()
        try { $ptr = [IO.Path]::GetFullPath($ptr, $dir.FullName) } catch [System.ArgumentException], [System.NotSupportedException], [System.IO.PathTooLongException] { continue }
        $target = ConvertTo-Norm $ptr
        if (-not $gitCommonDir -or -not $target.StartsWith((ConvertTo-Norm $gitCommonDir) + '/')) { continue }
        $seen[$n] = $true
        $out += [pscustomobject]@{ Path = $dir.FullName; Leaf = $dir.Name; Branch = ''; At = ''; Why = 'it still points into this repo''s worktree admin directory, but git no longer lists it' }
    }
    return $out
}

$ledger = @(Read-OrphanLedger)
$ledgerConfirmedGone = @()
# Scanned BEFORE the apply loop, so this run's own orphans are reported as this run's, not as history.
$priorOrphans = @(Get-LiveOrphans $ledger)

# --- Apply ---------------------------------------------------------------------------------------
$removed = 0; $failed = 0; $branchesDeleted = 0; $branchesKept = 0; $orphaned = 0
$claimsReleased = 0; $claimsUnreleased = 0
$newOrphans = @()
if (-not $occ.Available) { Set-Exit $EXIT_REFUSED }
if ($priorOrphans.Count -gt 0) { Set-Exit $EXIT_ORPHANED }

# Delete the branch only when the delete is provably lossless AT THIS MOMENT. `-d` refuses a branch
# merged only into origin/main whenever the local main lags (it usually does), so `-D` was the routine
# path and git's own last protection was being overridden every time -- including on a verdict formed
# before a session pushed two more commits onto the branch. Re-verify containment here, after the
# removal, or keep the branch: a stale ref costs nothing.
function Remove-BranchSafely {
    param([object]$Decision)
    & git -C $RepoRoot branch -d $Decision.Branch 2>$null | Out-Null
    if ($LASTEXITCODE -eq 0) { return @{ Outcome = 'deleted'; Detail = '' } }

    $c = Test-ContainedInMain -Branch $Decision.Branch
    if (-not $c.Ok) {
        return @{ Outcome = 'kept'; Detail = "could not re-verify containment in $MainRef, so the branch was kept" }
    }
    if ($c.Unique -ne 0) {
        return @{
            Outcome = 'kept'
            Detail = "$($c.Unique) commit(s) are not on $MainRef, so the branch was KEPT (delete it yourself once you are sure: git branch -D $($Decision.Branch))"
        }
    }
    $out = @(& git -C $RepoRoot branch -D $Decision.Branch 2>&1)
    if ($LASTEXITCODE -eq 0) {
        return @{ Outcome = 'force-deleted'; Detail = "re-verified: 0 commits beyond $MainRef, so nothing was lost" }
    }
    return @{ Outcome = 'kept'; Detail = ($out -join ' ').Trim() }
}

$occ2 = $null
if ($Apply -and $prunable.Count -gt 0) {
    # Re-read occupancy immediately before acting: the decision pass above costs a gh round trip per
    # candidate, and a session can arrive inside that window.
    #
    # ONCE, AND OUTSIDE THE LOOP, WHICH IS WHAT KEEPS EXIT 2 HONEST. Available is a plain [bool] on
    # the object this returns; nothing in the loop re-reads it or writes it. So the refusal below is
    # all-or-nothing: down here means down on iteration 1, every candidate skips, and $removed stays
    # 0. Move this read inside the loop and that stops being true -- the Set-Exit below would then
    # need the `$removed -gt 0` guard the -Name and -ReapVenvs sites carry, and the header paragraph
    # that says 2 means nothing was removed would need retracting with it.
    $occ2 = Get-WorktreeOccupancy -Repo $RepoRoot -ConfigRoot $ConfigRoot -StartSkewMinutes $StartSkewMinutes
    Write-Note ""
    Write-ProgressLine "apply: started, $($prunable.Count) prunable sibling(s)"
    # One progress line per tree, written for each tree as the next one starts and for the last after
    # the loop, because the loop leaves each tree by one of many `continue`s.
    $applyDone = 0
    $applyPrev = $null
    # Never throws, for the reason Write-ProgressLine gives; the formatting is inside the guard too.
    $writeApplyLine = {
        param($D)
        try {
            $detail = if ($D.OutcomeDetail) { ": $($D.OutcomeDetail)" } else { '' }
            Write-ProgressLine "apply: $($D.Outcome) $($D.Leaf) [$($D.Branch)] ($applyDone of $($prunable.Count))$detail"
        }
        catch { $null = $_ }
    }
    foreach ($d in $prunable) {
        if ($null -ne $applyPrev) { & $writeApplyLine $applyPrev }
        $applyPrev = $d
        $applyDone++
        if (-not $Json) { Write-Host "Removing $($d.Leaf) [$($d.Branch)]..." -ForegroundColor Cyan }

        # Re-check the things that can change under us in seconds.
        if (-not $occ2.Available) {
            $d.Outcome = 'skipped'
            $d.OutcomeDetail = "re-check: fence became unavailable ($($occ2.Detail))"
            Set-Exit $EXIT_REFUSED
            Write-Note "  SKIPPED: $($d.OutcomeDetail)" 'Yellow'
            continue
        }
        $now = @(Get-WorktreeOccupants -Occupancy $occ2 -Path $d.Path -IncludeNested)
        if ($now.Count -gt 0) {
            $d.Outcome = 'skipped'
            $d.OutcomeDetail = "re-check: a session arrived ($(($now | ForEach-Object { $_.Short }) -join ', '))"
            # WRITE IT BACK. Without this the candidate the fence just saved still reports `Occupants:
            # []`, and the receipt's "vetoed by signal 1" figure -- the number that exists precisely so
            # "the fence ran" cannot imply "the fence covered it" -- under-reports the save to zero.
            $d.Occupants = @(ConvertTo-OccupantRows $now)
            Write-Note "  SKIPPED: $($d.OutcomeDetail)" 'Yellow'
            continue
        }
        $strandableNow = @(Get-StrandableRecords -Occupancy $occ2 -Path $d.Path)
        if ($strandableNow.Count -gt 0) {
            $d.Outcome = 'skipped'
            $d.OutcomeDetail = "re-check: $(Format-StrandableRecords $strandableNow)"
            $d.StrandableRecords = @(ConvertTo-OccupantRows $strandableNow)
            Write-Note "  SKIPPED: $($d.OutcomeDetail)" 'Yellow'
            continue
        }
        $nestedNow = @(Get-NestedWorktrees -Occupancy $occ2 -Path $d.Path)
        if ($nestedNow.Count -gt 0) {
            $d.Outcome = 'skipped'
            $d.OutcomeDetail = "re-check: a nested worktree appeared ($((($nestedNow | ForEach-Object { Split-Path $_.Path -Leaf }) -join ', ')))"
            Write-Note "  SKIPPED: $($d.OutcomeDetail)" 'Yellow'
            continue
        }
        # Same routine the decision pass used, so the reason survives: this used to flatten a vanished
        # directory, an exit-128 status, an untracked file and a real edit into "no longer clean".
        # BEFORE signal 2: its whole-tree walk is the slow read, so the fresh activity reading is the
        # last one before the removal (BACKLOG #5603).
        $c2 = Test-WorktreeClean -Path $d.Path -Primary $RepoRoot
        if (-not $c2.Clean) {
            $d.Outcome = 'skipped'
            $d.OutcomeDetail = "re-check: $($c2.Reasons -join '; ')"
            Write-Note "  SKIPPED: $($d.OutcomeDetail)" 'Yellow'
            continue
        }
        # Signal 2, re-read. It was the ONE signal missing from this block, and it is the only one with
        # measured coverage of the class of worktree this tool prunes (signal 1 vetoed 0 of 4 real
        # siblings). The window is a gh round trip per candidate -- measured at 0.56s -- plus every
        # removal before this one, which is exactly the interval the re-check exists to close.
        # Read in every mode: -IdleHours 0 and -Name lift a RECENT reading, never an unreadable one,
        # as in the decision pass, so a tree that went unreadable since then is still skipped.
        $t2 = Get-TreeActivity -Path $d.Path
        $a2 = $t2.When
        if ($null -eq $a2) {
            $d.Outcome = 'skipped'
            $d.OutcomeDetail = "re-check: activity became unreadable ($($t2.What)) -- cannot establish nobody is in it"
            Write-Note "  SKIPPED: $($d.OutcomeDetail)" 'Yellow'
            continue
        }
        if ($activityVeto -and -not $d.Confirmed) {
            $cut2 = (Get-Date).AddHours(-1 * $IdleHours)
            if ($a2 -gt $cut2) {
                $d.Outcome = 'skipped'
                $d.OutcomeDetail = "re-check: $($t2.What) $([math]::Round(((Get-Date) - $a2).TotalHours, 2)) h ago, inside the $IdleHours h window"
                Write-Note "  SKIPPED: $($d.OutcomeDetail)" 'Yellow'
                continue
            }
        }

        # --force suppresses git's refusal on untracked/modified files -- the exact refusal that would
        # have prevented the incident -- so it is only ever reached after this script has established
        # the tree is clean itself. (It is NOT needed for the ignored .venv: git's own check ignores
        # ignored files, contrary to the comment that used to live here. It also does not override a
        # lock; that needs -f -f, which this script never passes.)
        $out = @(& git -C $RepoRoot worktree remove --force $d.Path 2>&1)
        $removeExit = $LASTEXITCODE
        $err = ($out -join ' ').Trim()
        # FAIL CLOSED, through the "gone" rule the nightly removal's end state reads. Test-Path said
        # false for a not-found under a folder this user may not list, which counted as removed, and
        # threw on an unreadable leftover, which ended the run after git had deregistered the tree.
        # No -Plain: a sibling may sit under a linked folder, as Get-LiveOrphans says.
        $endState = Get-EndStatePresence $d.Path -RequireParent
        $endUnknown = $endState.StartsWith('unknown: ')
        $ptrState = 'unreadable'
        if ($endState -eq 'present') {
            try { $ptrState = if (Test-PresentOrThrow (Join-Path $d.Path '.git') 'the .git pointer') { 'intact' } else { 'DELETED' } }
            catch { $ptrState = 'unreadable' }
        }
        if ($endUnknown) {
            $notGone = "the directory is not confirmed gone: $($endState -replace '^unknown: ')"
            $err = if ($err) { "$err; $notGone" } else { $notGone }
        }
        $stillRegistered = @(Get-RepoWorktrees $RepoRoot | Where-Object { (ConvertTo-Norm $_.Path) -eq (ConvertTo-Norm $d.Path) }).Count -gt 0

        # OUTCOME, NOT EXIT CODE. Exit 0 is git's claim; the directory being gone and deregistered is
        # the fact. Only the fact is counted as removed.
        if ($removeExit -eq 0 -and $endState -eq 'absent' -and -not $stillRegistered) {
            $removed++
            $d.Outcome = 'removed'
            # Only here. This is the branch that has PROVEN the directory is gone and deregistered, so it
            # is the only place where "no session can still be working in there" is a fact rather than an
            # assumption -- and, because the whole apply loop is gated on -Apply, a dry run cannot reach
            # it. Claims are released before the branch is touched so a Remove-BranchSafely failure
            # cannot leave the claim stranded behind a removal that did happen.
            $cl = @(Remove-ClaimsHeldBy -Path $d.Path)
            $d.ClaimsReleased = @($cl | Where-Object { $_.outcome -eq 'released' } | ForEach-Object { $_.key })
            # Only claims PROVEN to belong to this worktree and still not cleared. An unreadable file is
            # not here -- we never learned whose it was, so attributing it to this decision would be a
            # guess dressed as a fact. It is a run-level condition instead.
            $d.ClaimsUnreleased = @($cl | Where-Object { $_.outcome -eq 'failed' })
            $claimsReleased += $d.ClaimsReleased.Count
            $claimsUnreleased += $d.ClaimsUnreleased.Count
            foreach ($x in $cl) {
                if ($x.outcome -eq 'released') { Write-Note "  released claim '$($x.key)' (held by this worktree)" 'DarkCyan' }
                else {
                    # A claim we could not clear is still an orphan -- the exact condition this exists to
                    # remove -- so it must be loud, and it must move the exit code. Silence here would
                    # report a tidy prune over a key that is now permanently blocked.
                    Set-Exit $EXIT_FAILED
                    Write-Note "  CLAIM NOT RELEASED '$($x.key)': $($x.detail)" 'Red'
                    Write-Note "    It is now orphaned. Clear it with: pwsh -NoProfile -File scripts\coord\claim.ps1 -Release '$($x.key)' -Force" 'Red'
                }
            }
            $b = Remove-BranchSafely -Decision $d
            $d.BranchOutcome = $b.Outcome
            $d.BranchDetail = $b.Detail
            if ($b.Outcome -eq 'kept') {
                $branchesKept++
                Write-Note "  removed; branch '$($d.Branch)' KEPT: $($b.Detail)" 'Yellow'
            }
            else {
                $branchesDeleted++
                Write-Note "  removed; branch $($b.Outcome).$(if ($b.Detail) { " $($b.Detail)" })" 'Green'
            }
        }
        elseif ($removeExit -eq 0 -and -not $endUnknown) {
            # git said it worked and it did not. Do NOT touch the branch on an unverified removal.
            $failed++
            Set-Exit $EXIT_FAILED
            $d.Outcome = 'failed'
            # A DELIBERATE keep, so it is counted as one. The failure paths used to leave the branch
            # alone and say so in prose while the summary reported "0 kept".
            $d.BranchOutcome = 'kept'
            $d.BranchDetail = 'the removal could not be verified, so the branch was left alone'
            $branchesKept++
            $d.OutcomeDetail = "git reported success but the directory $(if ($endState -eq 'present') { 'still exists' } else { 'is gone' }) and it is $(if ($stillRegistered) { 'STILL REGISTERED' } else { 'deregistered' }); branch '$($d.Branch)' was left alone"
            Write-Note "  FAILED: $($d.OutcomeDetail)" 'Red'
        }
        else {
            # A NON-ZERO EXIT DOES NOT MEAN NOTHING HAPPENED. git deletes the .git pointer and
            # deregisters the worktree before it walks the tree, and it deregisters even when that walk
            # fails ("no going back from here"). Diagnose what actually survived. An exit 0 whose end
            # state could not be read comes here too, and is not worded as a failed removal.
            $failed++
            Set-Exit $EXIT_FAILED
            $d.BranchOutcome = 'kept'
            $d.BranchDetail = if ($endUnknown) { 'the end state could not be confirmed, so the branch was left alone' } else { 'the removal failed, so the branch was left alone' }
            $headline = if ($endUnknown) { "END STATE UNKNOWN (git exit $removeExit)" } else { "FAILED (exit $removeExit)" }
            $branchesKept++
            $fileCount = 0
            if ($endState -eq 'present') {
                $probe = @(Get-ChildItem -LiteralPath $d.Path -Recurse -File -Force -EA SilentlyContinue | Select-Object -First 501)
                $fileCount = $probe.Count
            }
            $fileText = if ($endUnknown) { 'an unknown number of' } elseif ($fileCount -gt 500) { '500+' } else { "$fileCount" }

            if ($endState -eq 'absent') {
                $d.Outcome = 'failed'
                $d.OutcomeDetail = "git exited $removeExit ($err) but the directory is gone; branch '$($d.Branch)' was left alone"
                Write-Note "  FAILED (exit $removeExit): $err" 'Red'
                Write-Note "  The directory is gone but git reported an error, so the branch was NOT deleted." 'Yellow'
            }
            elseif ($stillRegistered -and ($endUnknown -or $ptrState -eq 'unreadable')) {
                # Not an orphan: git still lists it, and a read that failed says nothing about the
                # tree. So no ledger entry and no move-aside recipe, only what this run established.
                $d.Outcome = 'unknown'
                $unread = if ($endUnknown) { 'the directory' } else { 'its .git pointer' }
                $d.OutcomeDetail = "END STATE UNKNOWN: git exited $removeExit and still lists this worktree, but $unread could not be read ($err); branch '$($d.Branch)' was left alone"
                # A non-zero git exit may have deleted part of the tree before it failed, so that case
                # keeps the severity of a broken directory. No ledger entry: Get-LiveOrphans skips a
                # registered path, so the entry would be dropped on the next read.
                if ($removeExit -ne 0) { Set-Exit $EXIT_ORPHANED }
                Write-Note "  $($d.OutcomeDetail)" 'Red'
                Write-Note "  Re-check it: restore read access to it and its parent folder, then run this script again." 'Yellow'
            }
            elseif ($ptrState -ne 'intact' -or -not $stillRegistered) {
                $orphaned++
                Set-Exit $EXIT_ORPHANED
                $d.Outcome = 'orphaned'
                # Remembered on disk: git has deregistered it, so it will not be in the candidate set of
                # any future run and nothing else would ever mention it again.
                $newOrphans += [pscustomobject]@{ path = $d.Path; branch = $d.Branch; at = (Get-Date).ToString('o'); detail = $err }
                $d.OutcomeDetail = "ORPHANED: .git pointer $ptrState, $fileText file(s) left, registered=$stillRegistered ($err)"
                Write-Note "  ${headline}: $err" 'Red'
                Write-Note "  ORPHANED -- this is the state that nearly cost a session its work:" 'Red'
                Write-Note "    directory:      $(if ($endUnknown) { 'NOT CONFIRMED GONE (it could not be read)' } else { "still on disk ($fileText file(s) remain)" })" 'Red'
                Write-Note "    .git pointer:   $(switch ($ptrState) { 'intact' { 'intact' } 'unreadable' { 'could not be read' } default { 'DELETED -- git no longer recognises this directory' } })" 'Red'
                Write-Note "    registration:   $(if ($stillRegistered) { 'still listed by git worktree list' } else { 'DEREGISTERED' })" 'Red'
                if (-not $endUnknown) { Write-Note "    Any session working there will now see 'fatal: not a git repository'." 'Red' }
                if ($ptrState -eq 'intact') {
                    Write-Note "    Try 'git -C ""$RepoRoot"" worktree repair ""$($d.Path)""' FIRST -- the .git file survived, so" 'Red'
                    Write-Note "    the registration may be re-creatable in place. If that fails, use the move-aside recipe:" 'Red'
                }
                elseif ($ptrState -eq 'unreadable') {
                    Write-Note "    Restore read access to it and its parent folder first, then run this script again:" 'Red'
                    Write-Note "    the entry leaves the orphan report if the directory turns out to be gone. If it is there:" 'Red'
                }
                else {
                    Write-Note "    'git worktree repair' cannot fix it (the .git file it needs is gone) and" 'Red'
                    Write-Note "    'git worktree add --force' refuses (the directory is NOT EMPTY -- an" 'Red'
                    Write-Note "    empty one it would accept, so it is the leftover files that block it). Recover it:" 'Red'
                }
                Write-Note "      1. close anything holding files open in it (an editor, a shell sitting in it)" 'Red'
                Write-Note "      2. Move-Item '$($d.Path)' '$($d.Path).salvage'" 'Red'
                Write-Note "      3. git -C '$RepoRoot' worktree add '$($d.Path)' '$($d.Branch)'" 'Red'
                Write-Note "      4. copy anything you need out of '$($d.Path).salvage' (stashes are safe -- they live in the shared .git)" 'Red'
                Write-Note "    The branch was NOT deleted, and 'git worktree prune' was NOT run." 'Red'
            }
            else {
                $d.Outcome = 'failed'
                $d.OutcomeDetail = "nothing destroyed: directory, .git pointer and registration intact ($err)"
                Write-Note "  FAILED (exit $removeExit): $err" 'Red'
                Write-Note "  Nothing was destroyed: the directory, its .git pointer and its registration are intact." 'Yellow'
            }
        }
    }
    if ($null -ne $applyPrev) { & $writeApplyLine $applyPrev }
    Write-ProgressLine "apply: done, removed $removed, failed $failed, of $($prunable.Count)"
}
elseif ($Apply) {
    Write-Note "" ; Write-Note "Nothing to prune." 'Green'
}

$skipped = @($decisions | Where-Object { $_.Decision -eq 'SKIP' -or $_.Outcome -eq 'skipped' }).Count
# Now that the apply loop has run, count what signal 1 ACTUALLY stopped -- including the re-check saves.
$fenceVetoed = @($decisions | Where-Object { $_.Occupants.Count -gt 0 }).Count
if (-not $Json -and $fenceVetoed -gt $fenceVetoedAtDecision) {
    Write-Host ("  Signal 1 vetoed {0} further candidate(s) during the removal pass (total {1} of {2})." -f
        ($fenceVetoed - $fenceVetoedAtDecision), $fenceVetoed, $decisions.Count) -ForegroundColor DarkCyan
}

# -Name asked for something that does not exist, so the operator's instruction was NOT carried out. It
# used to print one yellow line and exit 0 with a green summary -- the same "green no-op" shape as the
# wrong-cwd case this script now refuses outright.
if ($namedMisses.Count -gt 0) { Set-Exit $(if ($removed -gt 0) { $EXIT_FAILED } else { $EXIT_REFUSED }) }

# -ReapVenvs asked for a reading and did not get one, which has the same standing and now takes the
# same guard. HERE rather than beside the pass that decided it, for the one reason that settles the
# placement: $removed does not exist until the apply loop has run, and REFUSED promises nothing was
# removed. A run that pruned two worktrees and could not judge a venv removed something.
if ($null -ne $venvReap -and -not $venvReap.ran) { Set-Exit $(if ($removed -gt 0) { $EXIT_FAILED } else { $EXIT_REFUSED }) }

# BEFORE the report, not after it. The -Json branch below emits the receipt and EXITS, so an exit-code
# decision made after it would be reached only on the human path -- the receipt would carry exitCode 0
# over a key nothing can claim, and a CI consumer reading the JSON would see a clean run.
if ($claimsUnreadable.Count -gt 0) { Set-Exit $EXIT_FAILED }

# A LEDGER ENTRY WHOSE TREE IS GONE STAYS WHILE A CLAIM STILL NAMES THAT TREE. This pass releases no
# claim, ever: a removal whose end state was unknown released none, and dropping its entry would leave
# the claim with nothing reporting it. The claim is named instead, on a dry run and under -Apply, and
# releasing it stays with claim.ps1. It costs no exit code, so another PC's claim at the same path
# cannot red every run. An entry no claim names leaves the ledger on -Apply, as it always did.
#
# THE NOTICE PRINTS NO RELEASE COMMAND. It printed one `-Release <key> -Force` recipe for every entry
# and no host, which told an operator to force-release another PC's claim from here. Whether a claim
# can be released is claim.ps1's judgement, made with the host and holder checks it owns, so each
# claim is named with its file and host and pointed at claim.ps1 -List. One host string serves the
# text and the receipt: a record with no host field reads '<no host>', and one whose host is not text
# reads coord-root.ps1's unreadable marker.
function Get-HeldClaimNote($Claim) {
    $h = Get-CoordRecordHost $Claim.Record
    if (-not $h) { $h = '<no host>' }
    return [pscustomobject]@{
        Key = $Claim.Key; File = $Claim.File; Host = $h
        Advice = "claim '$($Claim.Key)' in $($Claim.File), host ${h}: run claim.ps1 -List to see whether it can be released."
    }
}
$heldForClaims = @()
if ($ledgerConfirmedGone.Count -gt 0) {
    $claimIndex = if ($claimsError) { $null } else { Get-ClaimedWorktreeIndex $claimsDir }
    $seenGone = @{}
    foreach ($e in $ledgerConfirmedGone) {
        $p = [string]$e.path
        $n = ConvertTo-Norm $p
        if ($seenGone.ContainsKey($n)) { continue }
        $seenGone[$n] = $true
        $named = @()
        if ($null -eq $claimIndex -or $claimIndex.Unreadable) { $why = 'the claim registry could not be read in full, so a claim on this tree cannot be ruled out' }
        elseif ($claimIndex.Claimed.ContainsKey($n)) {
            $named = @($claimIndex.Claimed[$n] | ForEach-Object { Get-HeldClaimNote $_ })
            $why = "the directory is gone, but a claim still names it: $(($named | ForEach-Object { "'$($_.Key)' in $($_.File), host $($_.Host)" }) -join '; ')"
        }
        else { continue }
        $heldForClaims += [pscustomobject]@{
            path = $p; branch = [string]$e.branch; at = [string]$e.at; why = $why
            claims = @($named | ForEach-Object { [pscustomobject]@{ key = $_.Key; file = $_.File; host = $_.Host } })
            advice = @($named | ForEach-Object { $_.Advice })
        }
    }
}

# Persist the orphan ledger: what is still broken, plus anything this run broke. Written only under
# -Apply -- a dry run reports the same state without touching anything.
$ledgerOut = @()
foreach ($o in $priorOrphans) { $ledgerOut += [pscustomobject]@{ path = $o.Path; branch = $o.Branch; at = $o.At; detail = $o.Why } }
foreach ($h in $heldForClaims) { $ledgerOut += [pscustomobject]@{ path = $h.path; branch = $h.branch; at = $h.at; detail = $h.why } }
$ledgerOut += $newOrphans
$ledgerNote = ''
if ($Apply -and $ledgerPath) {
    try {
        if ($ledgerOut.Count -gt 0) { ($ledgerOut | ConvertTo-Json -Depth 4 -AsArray) | Set-Content -LiteralPath $ledgerPath -Encoding utf8 }
        elseif (Test-Path -LiteralPath $ledgerPath) { Remove-Item -LiteralPath $ledgerPath -Force }
    }
    catch { $ledgerNote = "could not write the orphan ledger at ${ledgerPath}: $($_.Exception.Message)" }
}

# --- Report --------------------------------------------------------------------------------------
# The receipt is built when it is printed (-Json) or written (-ReceiptPath): one object, so the file a
# caller reads and the JSON -Json prints are the same receipt.
#
# Guarded for the -ReceiptPath-only case: the removals, the ledger and $exit are all settled by now, so
# a receipt that cannot be built must not turn the run's code (an -Apply run's 3, say) into a crash's
# 1. It writes one note on stderr and no receipt, which the caller reads as no list, and the run goes
# on to its report and `exit $exit`. Under -Json the receipt IS the output, so a failure there still
# ends the run as it did before.
if ($Json -or $ReceiptPath) {
    $receipt = $null
    try {
    $receipt = [pscustomobject]@{
        repoRoot = $RepoRoot
        apply    = [bool]$Apply
        fence    = [pscustomobject]@{
            # FAIL-CLOSED HEADLINE: false if the fence was unavailable at EITHER read. It used to report
            # the decision-pass verdict only, so a fence that died mid-run produced `available: true`
            # next to `exitCode: 2` with no field to reconcile them.
            available          = ([bool]$occ.Available -and ($null -eq $occ2 -or [bool]$occ2.Available))
            availableAtDecision = [bool]$occ.Available
            availableAtApply   = if ($null -eq $occ2) { $null } else { [bool]$occ2.Available }
            detail             = $occ.Detail
            detailAtApply      = if ($null -eq $occ2) { '' } else { [string]$occ2.Detail }
            rootsExamined      = $occ.RootsExamined
            recordsExamined    = $occ.RecordsExamined
            recordsUnplaceable = $occ.RecordsUnplaceable
            unplaceableFiles   = @($occ.UnplaceableFiles)
            liveInRepo         = $liveInRepo
            vetoedCandidates   = $fenceVetoed
            vetoedCandidatesAtDecision = $fenceVetoedAtDecision
            blindSpots         = $blindSpots
            idleHours          = $IdleHours
            activityVeto       = $activityVeto
            reducedAssurance   = @($reducedAssurance)
        }
        refs     = $fetchDetail
        fetched  = $fetched
        gh       = $ghDetail
        ghProbes = [pscustomobject]@{ attempted = $ghAttempts; failed = $ghFailures; firstError = $ghFirstError }
        candidates = @($decisions)
        # REPORT-ONLY rows travel in the JSON too, so a consumer can tell "this tool considered the
        # tree and will not touch it" from "this tool never saw it" -- and so the rows are testable.
        # `reportOnlyHeld` is a COUNT of what was withheld, not a list: naming the withheld trees
        # would re-create the suggestion the withholding exists to avoid.
        #
        # `whyFinished` names the gates the row passed, so a consumer acting on the row --
        # run-daily-prune.ps1 -RemoveFinishedClaudeWorktrees -- logs WHY the tree looked finished
        # rather than a bare path. `claudeManaged` is the path-shape fact that consumer is scoped to.
        # Neither field is a permission: the consumer re-checks the gates itself before it acts, and
        # finished-worktree-removal.ps1's header lists which.
        reportOnly = @($reportOnly | ForEach-Object {
                [pscustomobject]@{
                    leaf          = $_.Leaf
                    path          = $_.Path
                    branch        = $_.Branch
                    idleHours     = $_.IdleH
                    safety        = $_.Landed
                    claudeManaged = (Test-ClaudeManagedPath $_.Path)
                    whyFinished   = "no registered session launched in it or in a tree nested in it (the fence reads launch directories only); contains no other worktree; clean, with no tracked change, no untracked file, no flagged file, no unsafe ignored entry and no nested checkout or link; git metadata, and the working tree's top level and cache files, idle $($_.IdleH) h, beyond the $IdleHours h window; holds no coordination claim; $($_.Landed)"
                }
            })
        # $null when -ReapVenvs was not asked for; an object with `ran: false` when it WAS asked for
        # and could not answer. A consumer must be able to tell "not requested" from "requested and
        # refused" -- collapsing them is the same empty-answer defect the fence receipt exists to fix.
        venvReap = $venvReap
        excluded = @($excluded | ForEach-Object { [pscustomobject]@{ leaf = (Split-Path $_.Wt.Path -Leaf); reason = $_.Why } })
        namedMisses = @($namedMisses)
        orphansFromEarlierRuns = @($priorOrphans | ForEach-Object { [pscustomobject]@{ leaf = $_.Leaf; path = $_.Path; branch = $_.Branch; why = $_.Why } })
        ledger   = [pscustomobject]@{
            path = $ledgerPath; persisted = ($Apply -and -not $ledgerNote); note = $ledgerNote
            heldForClaims = @($heldForClaims | ForEach-Object { [pscustomobject]@{ path = $_.path; why = $_.why; claims = @($_.claims) } })
        }
        counts   = [pscustomobject]@{
            candidates      = $decisions.Count
            prunable        = $prunable.Count
            removed         = $removed
            # `orphaned` is a SUBSET of `failed`, not a sibling of it: removed+failed+skipped covers
            # every candidate exactly once. failedNonOrphan is spelled out so a consumer cannot reach
            # the wrong total by adding all four.
            failed          = $failed
            failedNonOrphan = ($failed - $orphaned)
            orphaned        = $orphaned
            orphansFromEarlierRuns = $priorOrphans.Count
            skipped         = $skipped
            reportOnly      = $reportOnly.Count
            reportOnlyHeld  = $reportHeld
            branchesDeleted = $branchesDeleted
            branchesKept    = $branchesKept
            # Coordination claims cleared because their holder was removed (BACKLOG #345).
            # `claimsUnreleased` is reported beside it rather than folded in: a claim we could not clear
            # is still an orphan, and a single "claimsHandled" number would let a partial sweep read as a
            # complete one -- the same over-claiming the branch counters above were fixed for.
            claimsReleased   = $claimsReleased
            claimsUnreleased = $claimsUnreleased
            claimsUnreadable = $claimsUnreadable.Count
        }
        # Listed, not just counted: the operator cannot clear a key whose file we will not name.
        # `scanned` disambiguates an empty list -- false means the registry was never read, not that it
        # was read and found clean.
        claims   = [pscustomobject]@{
            scanned    = $claimsScanned
            dir        = $claimsDir
            error      = $(if ($claimsError) { $claimsError } else { $null })
            unreadable = @($claimsUnreadable.Values)
        }
        exitCode = $exit
    }
    Write-ReceiptFile $receipt
    }
    catch {
        if ($Json) { throw }
        $receipt = $null
        try { [Console]::Error.WriteLine("prune-merged: the receipt could not be built, so none was written to ${ReceiptPath}: $($_.Exception.Message)") } catch { $null = $_ }
    }
    if ($Json) {
        $receipt | ConvertTo-Json -Depth 6 | Write-Output
        Write-ProgressLine "done, exit $exit"
        exit $exit
    }
}

# --- REPORT-ONLY rows: discovery for the population this script must never remove ----------------
# Printed on BOTH a dry run and an -Apply, because the whole point is that -Apply never reaches these
# and an operator who only ever runs -Apply would otherwise never see them.
if ($reportOnly.Count -gt 0 -or $reportHeld -gt 0) {
    Write-Host ""
    Write-Host "REPORT-ONLY -- worktrees this script will NEVER remove ($($reportOnly.Count) look finished, $reportHeld withheld)" -ForegroundColor Cyan
    Write-Host "  These are outside the candidate set BY DESIGN: .claude/worktrees is where a live session" -ForegroundColor DarkGray
    Write-Host "  gets relocated, and this tool once removed an occupied worktree. Nothing below is acted on." -ForegroundColor DarkGray
    if ($reportOnly.Count -gt 0) {
        Write-Host ""
        Write-Host ("  {0,-46} {1,-28} {2,7}  {3}" -f 'WORKTREE', 'BRANCH', 'IDLE', 'CONTENT') -ForegroundColor DarkGray
        foreach ($r in $reportOnly) {
            Write-Host ("  {0,-46} {1,-28} {2,6}h  {3}" -f $r.Leaf, $r.Branch, $r.IdleH, $r.Landed)
        }
        Write-Host ""
        Write-Host "  If you want them gone, these are the commands. They are yours to run, not this script's:" -ForegroundColor DarkGray
        foreach ($r in $reportOnly) {
            Write-Host "      git -C `"$RepoRoot`" worktree remove `"$($r.Path)`""
        }
        # The removal is only safe while the row is; say so rather than letting a scrolled-back list
        # get pasted tomorrow. This is the same reason -Apply re-evaluates instead of trusting a table.
        Write-Host "  Re-run this first if the list is more than a few minutes old -- a tree can go dirty" -ForegroundColor DarkGray
        Write-Host "  or become occupied between the report and the paste, and neither is visible in it." -ForegroundColor DarkGray
    }
    # NO SILENT CAPS. A withheld row is a row the operator would otherwise assume does not exist.
    if ($reportHeld -gt 0) {
        Write-Host "  $reportHeld withheld as not-finished or not-checkable: occupied, dirty, containing another" -ForegroundColor DarkGray
        Write-Host "  worktree, active within -IdleHours, or with unreadable activity. Withholding fails closed." -ForegroundColor DarkGray
    }
}

# --- The venv receipt (-ReapVenvs). REPORT ONLY; nothing above or below acts on it ----------------
if ($null -ne $venvReap) {
    Write-Host ""
    if (-not $venvReap.ran) {
        # NOT the same sentence as "nothing was reapable", and that is the whole reason this branch
        # exists. An empty list from a check that could not run looks identical to an empty list from
        # a check that ran and found nothing.
        Write-Host "VENV REAP COULD NOT RUN -- no venv was cleared, and none was fenced either:" -ForegroundColor Red
        foreach ($r in $venvReap.cannotRun) { Write-Host "  $r" -ForegroundColor Red }
        Write-Host "  This is NOT 'nothing is reapable'. Fix the cause and re-run; nothing was deleted either way." -ForegroundColor Red
    }
    else {
        Write-Host ("VENV REAP (report only -- this script has no venv deletion path at all)") -ForegroundColor Cyan
        Write-Host ("  {0} venv(s) found across {1} of {2} registered worktree(s) (the primary is never examined)." -f
            $venvReap.venvsFound, $venvReap.worktreesExamined, $venvReap.worktreesTotal) -ForegroundColor DarkGray
        Write-Host ("  Ownership (C9) read {0} project director(ies) under {1} of {2} config root(s); {3} unreadable." -f
            $venvReap.projectDirsScanned, $venvReap.configRootsWithProjects, $venvReap.configRootsSeen,
            $venvReap.configRootsUnreadable) -ForegroundColor DarkGray
        Write-Host ("    the {0} carrying a projects/ store: {1}" -f
            $venvReap.configRootsWithProjects, ($venvReap.configRootsRead -join ', ')) -ForegroundColor DarkGray
        Write-Host ("  Rebuild predicate: {0} (NOT uv.lock). Idle window: {1} h, both for C7 and for C9." -f
            $venvReap.lockFile, $venvReap.idleHours) -ForegroundColor DarkGray
        Write-Host ("  Fails closed toward {0}" -f $venvReap.failsClosedToward) -ForegroundColor DarkGray

        if ($venvReap.rows.Count -eq 0) {
            Write-Host "  No worktree of this repo carries a .venv, so there was nothing to fence." -ForegroundColor DarkGray
        }
        else {
            Write-Host ""
            Write-Host ("  {0,-52} {1,10}  {2}" -f 'WORKTREE', 'SIZE', 'VERDICT') -ForegroundColor DarkGray
            foreach ($r in $venvReap.rows) {
                $text = if ($r.verdict -eq 'REAPABLE') { 'REAPABLE' } else { "SKIP - $($r.stoppedBy): $($r.stoppedDetail)" }
                $colour = if ($r.verdict -eq 'REAPABLE') { 'Yellow' } else { 'Gray' }
                Write-Host ("  {0,-52} {1,10}  {2}" -f $r.leaf, (Format-Bytes $r.bytes), $text) -ForegroundColor $colour
                # Every OTHER conjunct that also said no. The first one is the verdict; the rest are
                # the work list, and hiding them would make a tree look one fix away when it is four.
                foreach ($f in @($r.failedConjuncts | Select-Object -Skip 1)) {
                    Write-Host ("  {0,-52} {1,10}  also: {2} {3}: {4}" -f '', '', $f.id, $f.name, $f.detail) -ForegroundColor DarkGray
                }
                if ($r.unreadableEntries -gt 0) {
                    Write-Host ("  {0,-52} {1,10}  size is a LOWER BOUND: {2} of {3} entr(ies) unreadable" -f
                        '', '', $r.unreadableEntries, ($r.files + $r.unreadableEntries)) -ForegroundColor DarkGray
                }
            }
            Write-Host ""
            Write-Host ("  {0} of {1} venv(s) reapable, {2} ({3} bytes) reclaimable." -f
                $venvReap.reapable, $venvReap.venvsFound, (Format-Bytes $venvReap.reapableBytes), $venvReap.reapableBytes) -ForegroundColor Cyan
            Write-Host ("  {0} of {1} skipped, holding {2} ({3} bytes)." -f
                $venvReap.skipped, $venvReap.venvsFound, (Format-Bytes $venvReap.heldBytes), $venvReap.heldBytes) -ForegroundColor DarkGray
            foreach ($k in ($venvReap.stoppedByConjunct.PSObject.Properties | Sort-Object Name)) {
                Write-Host ("    stopped by {0}: {1}" -f $k.Name, $k.Value) -ForegroundColor DarkGray
            }
            if ($venvReap.sizeWalkFaults -gt 0) {
                Write-Host ("  {0} of {1} size walk(s) could not read every entry, so both byte totals are LOWER bounds." -f
                    $venvReap.sizeWalkFaults, $venvReap.venvsFound) -ForegroundColor Yellow
            }
            Write-Host ""
            Write-Host "  NOTHING WAS DELETED AND NOTHING HERE CAN DELETE. There is no -Apply for a venv, by" -ForegroundColor DarkGray
            Write-Host "  design: this report is the week of dry-run evidence a destructive path would need first." -ForegroundColor DarkGray
        }
    }
}

Write-Host ""
if (-not $Apply) {
    if ($prunable.Count -eq 0) {
        Write-Host "DRY RUN - nothing would be removed ($($decisions.Count) candidate(s) examined, all skipped)." -ForegroundColor Green
    }
    else {
        Write-Host "DRY RUN - $($prunable.Count) of $($decisions.Count) candidate(s) would be removed. Re-run with -Apply to act." -ForegroundColor Yellow
        Write-Host "  -Apply re-evaluates everything itself; it never acts on the table you read a minute ago." -ForegroundColor DarkGray
    }
}
else {
    # Outcomes, not intentions. Coloured by the EXIT CODE, not by $failed: a run where the fence died
    # and every removal was refused has failed 0 and used to print that line in green next to exit 2.
    $orphanText = if ($orphaned) { " ($orphaned ORPHANED, counted inside failed)" } else { "" }
    Write-Host "Done. removed $removed, failed $failed$orphanText, skipped $skipped of $($decisions.Count) candidate(s)." -ForegroundColor $(if ($exit -eq $EXIT_OK) { 'Green' } else { 'Red' })
    Write-Host "  branches: $branchesDeleted deleted, $branchesKept kept." -ForegroundColor DarkGray
    # Printed only when there is something to say. A standing "claims: 0 released" on every run trains
    # the eye to skip the line, which is precisely where the non-zero case needs to be noticed.
    if ($claimsReleased -gt 0 -or $claimsUnreleased -gt 0) {
        $claimColour = if ($claimsUnreleased -gt 0) { 'Red' } else { 'DarkGray' }
        Write-Host "  claims: $claimsReleased released$(if ($claimsUnreleased -gt 0) { ", $claimsUnreleased STILL ORPHANED" })." -ForegroundColor $claimColour
    }
}

# Run-level, and OUTSIDE the -Apply summary: an unreadable claim is a property of the registry, not of
# any removal, so a dry run that finds one must say so too rather than printing a tidy preview over a
# key nothing can take.
if ($claimsUnreadable.Count -gt 0) {
    Write-Host ""
    Write-Host "$($claimsUnreadable.Count) coordination claim(s) could not be READ, so it is unknown whose they are:" -ForegroundColor Red
    foreach ($u in $claimsUnreadable.Values) {
        Write-Host "  $($u.file)  --  $($u.detail)" -ForegroundColor Red
    }
    Write-Host "  They were left in place: deleting a claim we cannot attribute could free a key someone" -ForegroundColor Red
    Write-Host "  is mid-build on. Read them by hand, then clear with claim.ps1 -Release <key> -Force." -ForegroundColor Red
    Write-Host "  Until then those keys are unclaimable and claim.ps1 -Take will block on them." -ForegroundColor Red
}

# Orphans from an EARLIER run. Git no longer lists them, so nothing else in this report would.
if ($priorOrphans.Count -gt 0) {
    Write-Host ""
    Write-Host "$($priorOrphans.Count) ORPHANED director(ies) from an earlier run are still broken on disk:" -ForegroundColor Red
    foreach ($o in $priorOrphans) {
        Write-Host "  $($o.Leaf)  --  $($o.Why)" -ForegroundColor Red
        Write-Host "    Any session working there sees 'fatal: not a git repository'. Recover it:" -ForegroundColor Red
        Write-Host "      1. close anything holding files open in it (an editor, a shell sitting in it)" -ForegroundColor Red
        Write-Host "      2. Move-Item '$($o.Path)' '$($o.Path).salvage'" -ForegroundColor Red
        Write-Host "      3. git -C '$RepoRoot' worktree add '$($o.Path)'$(if ($o.Branch) { " '$($o.Branch)'" })" -ForegroundColor Red
        Write-Host "      4. copy anything you need out of '$($o.Path).salvage'" -ForegroundColor Red
    }
    if (-not $Apply) { Write-Host "  (this list is re-derived every run; an entry leaves it once the directory is gone or re-registered, and a gone tree a claim still names is listed separately)" -ForegroundColor DarkGray }
}
if ($heldForClaims.Count -gt 0) {
    Write-Host ""
    Write-Host "$($heldForClaims.Count) ledger entr(ies) kept for a tree read as gone, because a claim may still name it:" -ForegroundColor Yellow
    foreach ($h in $heldForClaims) {
        Write-Host "  $($h.path)  --  $($h.why)" -ForegroundColor Yellow
        foreach ($a in $h.advice) { Write-Host "    $a" -ForegroundColor Yellow }
    }
    Write-Host "  This script releases no claim here." -ForegroundColor Yellow
    # Each sentence only for the entries it is true of: an entry held for an unreadable registry does
    # not clear when no claim names it, because no claim named it in the first place.
    if (@($heldForClaims | Where-Object { $_.claims.Count -gt 0 }).Count -gt 0) {
        Write-Host "  An entry a claim names leaves the ledger on the next -Apply once no claim names its tree." -ForegroundColor Yellow
    }
    if (@($heldForClaims | Where-Object { $_.claims.Count -eq 0 }).Count -gt 0) {
        Write-Host "  An entry held because the claim registry could not be read in full stays until the registry reads in full and no claim names its tree." -ForegroundColor Yellow
    }
}
if ($ledgerNote) { Write-Host "  NOTE: $ledgerNote" -ForegroundColor Yellow }

foreach ($r in $reducedAssurance) { Write-Host "  REDUCED ASSURANCE: $r" -ForegroundColor Red }
# EACH LINE IS KEYED ON ITS OWN CONDITION, NEVER ON THE FINAL CODE. These used to sit inside
# `if ($exit -eq $EXIT_REFUSED)`, and two different things take a run out of that branch: the
# `$removed -gt 0` guard on the -Name miss, which reports 1 once something has been removed, and a
# more severe code from an unrelated cause, such as an orphaned directory reporting 3. Either way the
# explanation went silent on exactly the run where the halves of the report disagree -- the operator
# read `Done. removed 1` in red, or a recovery recipe, with nothing saying which request was refused.
# The -ReapVenvs line below was moved out for this reason in #1244 (6896b3921); these follow it.
#
# AND NO LINE PREFIXES THE RUN'S CODE, BECAUSE DOING SO ATTRIBUTES IT. These lines used to open
# `Exit 2:`, which was true only while the wrapper guaranteed the run WAS a 2. Interpolating $exit
# instead gets the arithmetic right and the meaning wrong: with the fence down AND a directory
# broken on disk, `Exit 3: the occupancy fence was unavailable` sends an operator to fix the fence
# to clear a 3 the fence never set. The fence is worth 2; the broken directory is what makes it 3.
#
# So each line opens with the OUTCOME WORD, which is already this file's vocabulary -- the three
# preamble refusals print bare `REFUSED:` and a failed removal prints bare `FAILED:`. The run's
# code stays where it was always authoritative: the `Done.` summary and $LASTEXITCODE. The number
# is not merely moved, either -- `FAILED (1)` would have read as a sibling of the per-candidate
# `FAILED (exit $removeExit)` above, which is a git exit code and a different thing entirely.
#
# The -ReapVenvs line takes the same treatment rather than staying the odd one out: it landed with
# `Exit ${exit}:` in #1244 (6896b3921) and has the same hole.
$refusalWord = if ($removed -gt 0) { 'FAILED' } else { 'REFUSED' }
if (-not $occ.Available -or ($null -ne $occ2 -and -not $occ2.Available)) {
    # REFUSED unconditionally, never $refusalWord: an unavailable fence makes every candidate SKIP,
    # so this branch and a non-zero $removed cannot co-occur. The header paragraph walks that.
    Write-Host "  REFUSED: the occupancy fence was unavailable, so nothing was eligible. Fix the fence, don't bypass it." -ForegroundColor Red
    if ($null -ne $occ2 -and -not $occ2.Available) {
        Write-Host "    It was available when the table was built and gone by the time of the removal: $($occ2.Detail)" -ForegroundColor Red
    }
}
if ($namedMisses.Count -gt 0) {
    Write-Host "  ${refusalWord}: -Name named $($namedMisses -join ', '), which matched no prunable sibling, so what you asked for did not happen." -ForegroundColor Red
}
# KEYED ON A RECORDED ORPHAN, NOT ON EXIT 3. A non-zero git exit on a tree git still lists, whose end
# state could not be read, also reports 3, and it records no orphan and prints no recipe; keyed on the
# code, this line told that run a directory was broken and pointed at a recipe it never printed.
if ($newOrphans.Count -gt 0 -or $priorOrphans.Count -gt 0) {
    Write-Host "  ORPHANED: a directory is broken on disk RIGHT NOW. It is not a failed no-op -- follow the recipe above." -ForegroundColor Red
}
$endUnknownCount = @($decisions | Where-Object { $_.Outcome -eq 'unknown' }).Count
if ($endUnknownCount -gt 0) {
    Write-Host "  END STATE UNKNOWN: $endUnknownCount worktree(s) git still lists could not be read after git worktree remove, so this run did not establish whether each is intact or partly deleted. Re-check: restore read access to each and its parent folder, then run this script again." -ForegroundColor Red
}
# OUTSIDE the branch above, because the venv refusal no longer decides the code on its own: a run that
# also removed a worktree reports 1. A line keyed on 2 would go silent on exactly the run where the
# two halves of the report disagree, which is the run an operator most needs it on.
if ($null -ne $venvReap -and -not $venvReap.ran) {
    Write-Host "  ${refusalWord}: -ReapVenvs was asked for and could not answer, so the empty venv list means nothing." -ForegroundColor Red
}
Write-ProgressLine "done, exit $exit"
exit $exit
