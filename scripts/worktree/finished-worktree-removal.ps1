# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
#Requires -Version 7
<#
.SYNOPSIS
    Re-check, then remove, finished .claude/worktrees trees. Dot-source it; it defines one function.

.DESCRIPTION
    The body of run-daily-prune.ps1 -RemoveFinishedClaudeWorktrees, kept in its own file so the
    re-checks can be tested against trees prune-merged.ps1 would never list (a dirty one, a locked one)
    -- which is exactly the race these re-checks exist for: a tree that looked finished when the list
    was made and stopped looking finished before it was acted on.

    THIS STEP OVERRIDES BACKLOG #1038's DECLINE, ON THE OWNER'S EXPLICIT REQUEST OF 2026-11-05. #1038
    (Manager decision, batch 184) gave .claude/worktrees no scripted deletion route, because the liveness
    fence cannot see an `isolation: worktree` subagent and a route whose check fails open on a population
    is worse than none. The owner asked for this route anyway. What stands in for the fence on that
    population is listed under WHAT THESE DO NOT SEE below, with the residual it leaves.

    THIS HEADER IS THE ONE STATEMENT OF THE RE-CHECK LIST. docs/WORKTREES.md links here rather than
    restating it (SDS-3.5); change the list here.

    WHY THIS IS SEPARATE FROM prune-merged.ps1, WHICH STILL REMOVES NOTHING UNDER .claude/worktrees.
    That script's exclusion is deliberate: .claude/worktrees is where EnterWorktree relocates a LIVE
    session, and that tool once removed an occupied worktree with --force, deregistering it and then
    failing to delete the directory. This step takes the list prune-merged.ps1 already prints as
    "look finished" and acts on it only the way the owner did by hand on 2026-11-05 -- a plain
    `git worktree remove`, which git itself refuses on a locked tree or one holding a modified or
    untracked file -- and only after re-checking every gate again immediately before each removal.

    THE RE-CHECKS, per path. The first one that fails REFUSES that path and the run moves on; a refusal
    is data, not a failure. At least these:
      * none of GIT_DIR, GIT_WORK_TREE, GIT_COMMON_DIR or GIT_INDEX_FILE is set: the base list
        remove.ps1 refuses on every route (its -Discard adds GIT_OBJECT_DIRECTORY and
        GIT_ALTERNATE_OBJECT_DIRECTORIES, because that route writes objects; this step writes none).
        The first three make `git -C <path>` answer for another repository or working tree than the
        one named; GIT_INDEX_FILE keeps the checkout but compares it against another index, which can
        make a dirty tree read clean. Checked once, and it THROWS, refusing the whole run, dry run
        included;
      * no GIT_CONFIG or GIT_CONFIG_<anything> variable is set ($GIT_CONFIG_CARRIER_PATTERN in
        worktree-gates.ps1 says which git reads, why GIT_CONFIG_GLOBAL is among them, and what it
        does not cover): git config from the environment could steer every git gate below. Checked
        once; it refuses every path rather than throwing, so in run-daily-prune.ps1 the core prune
        still runs, under that config, and each path is logged REFUSED with the reason;
      * -IdleHours is a finite number not under worktree-gates.ps1's floor, and this clone's
        coordination root resolves (both checked once, for every path);
      * FIRST for each path, its root is not a junction or link, which every later gate and git would
        read through, and can be read (a root that is not there is left to the gates below); its own
        .git entry is a plain file, not missing, a folder or a link, since every `git -C` gate reads
        through it (which git dir that file names is not checked; git's own removal refuses a tree
        whose git dir does not point back); nor is any folder above it up to the .claude folder of its
        `.claude/worktrees/`
        segment, since a link there would let the path-shape gate below accept a tree that lives
        elsewhere;
      * the path has a `.claude/worktrees/` segment -- the only population this step is for;
      * it is not the primary checkout, not a worktree the caller runs from (-Protect), and does not
        contain one;
      * it is still a registered worktree of -Primary (a fresh `git worktree list --porcelain` that
        must read), and git does not report it locked or prunable;
      * no file in it is flagged skip-worktree or assume-unchanged, whose edits git status cannot see;
      * `git status --porcelain --untracked-files=all`, run with LC_ALL=C so its warning text is
        untranslated, exits 0, prints nothing, and warns of no folder it could not open;
      * its private git metadata, and its working tree (the top level, plus the files in .pytest_cache,
        .ruff_cache and .mypy_cache, as Get-WorkingTreeActivity in worktree-gates.ps1 reads them; a
        cache past its cap cannot be dated and refuses), are both idle beyond -IdleHours;
      * no rebase, am, cherry-pick, merge, revert or bisect is in progress in its own git dir;
      * every IGNORED entry git lists is a regenerable cache directory, by the list remove.ps1 -Path
        tolerates ($REGENERABLE_IGNORED_PATTERN in worktree-gates.ps1, which names them), and a plain
        directory, so a .env, a *.db store or a build output beside them refuses the tree. Two files
        are tolerated too. By the owner's ruling of 2026-11-06: `.claude/seat.local.txt` at the
        tree's root, as a plain file, not a folder or a link. By the owner's ruling of 2026-11-14,
        which extends it: `scripts/security/scan-tokens.local.txt`, which Claude Code copies into the
        worktrees it makes (.worktreeinclude) and new.ps1 into its own, only when it is a plain file
        whose bytes (compared in full) equal those of -Primary's own copy at that path, both plain
        files reached through plain folders. A copy that differs, a primary copy that is missing, a
        folder or a link, a folder or link in the tree, and any read that fails all still refuse,
        and no refusal prints the file's contents;
      * a walk of the whole working tree, ignored directories included, finds no nested git checkout (an
        entry named .git), no link of any kind, and inside a cache directory no file named like data
        ($CACHE_DATA_NAME_PATTERN, less mypy's own cache files, $MYPY_CACHE_DB_PATTERN); a folder it
        cannot list refuses;
      * no commit is held only by its own HEAD reflog or per-worktree refs, which the removal deletes (a
        commit the branch's own reflog holds survives, so it does not count; a detached tip is covered);
      * it owns no allocation (alloc.ps1) whose item is not provably on origin/main, matched by the path
        `git worktree list` gives or the toplevel git prints inside it;
      * no coordination claim names it by either spelling, in this clone's registry or the one its
        mefor.claimsRoot names, and every claim file and directory there could be read;
      * LAST in the pass: the liveness fence (scripts/coord/occupancy.ps1, read fresh) is available,
        still lists the tree unlocked, finds no registered session launched in it or in a worktree
        nested inside it, and finds no other registered worktree inside it;
      * THEN, only under -Apply, A LATE PASS immediately before the removal, because the first pass
        read the content before its ownership and fence reads, and a write in that window (an ignored
        .env, a nested clone, an edit, a per-worktree ref, a claim) would otherwise go with the tree.
        In order: the root check, since the next reads ask git through the root; the commit,
        allocation and claim checks (Get-OwnershipRefusal); the root check again and every check from
        the flagged files through the walk (Get-ContentRefusal); the fence; and the root check a third
        time, with its .git check, as the last read before the removal, because the walk and the fence
        are the slow reads. In this pass a root that is no longer there refuses too, since no gate
        follows the last root check. So only the fence read and that root check sit between the
        content check and the removal. A refusal here reads "re-checked just before the removal". THE
        RESIDUAL, at least: a write into the tree while the late fence is being read, and a claim, an
        allocation or a per-worktree ref written while the late content check or fence is being read,
        are not seen; nor is the primary checkout's copy of scan-tokens.local.txt changed, removed or
        reached through a new link in that window, so the tree's copy can go after the primary's
        stopped matching it. The content check is the slow read (a whole-tree walk), so that is the longer
        window; it was put after the ownership reads so that the tree's own contents, the commonest
        late write, get the shorter one. A root, a folder above it or its .git swapped for a link
        between the last root check and the removal itself is not seen either.
    Every gate is the shared copy in worktree-gates.ps1 or occupancy.ps1 where one exists. The claim and
    allocation readers list through Test-PresentOrThrow and Get-EntriesOrThrow, the readers remove.ps1
    uses (both now in worktree-gates.ps1), and a registry directory reads as absent only while the
    folder holding it is there, so a coordination root that is unreachable, or drops mid-run, refuses
    rather than reading as empty. The registry and that folder must each be a plain directory, whether
    or not the registry exists yet: a file standing where the coordination folder should be, or a junction, refuses
    rather than reading as no records, and so does a linked folder anywhere below the allocation
    registry (any folder that is a reparse point), which the walk does not follow; a linked file there
    is read as a record, like any other. The
    record parsing follows remove.ps1's rules, cannot-tell refusing, without sharing its code.
    THE END STATE IS READ FAIL-CLOSED: only a tree git no longer lists, whose directory is confirmed
    gone by the rule prune-merged.ps1's orphan ledger uses (Test-ConfirmedGoneOrThrow in
    worktree-gates.ps1: not found, and the nearest folder above it that is there lists without it),
    here with that folder required to be its own parent and a plain directory, is REMOVED. A
    directory that is present or cannot be confirmed gone is ORPHANED, for a human.

    WHAT THESE DO NOT SEE, said rather than implied. The fence reads the directory a session was
    LAUNCHED in, and a subagent under `isolation: worktree` is recorded under its parent's directory, so
    the fence alone fails open on this population (docs/WORKTREES.md, *What -Path does not reach*). What
    covers that case is the rest: the harness locks a live agent's worktree (observed 2026-11-05, reason
    "claude agent <id> (pid <n>)"), and a session working there moves the git metadata or the watched
    working-tree mtimes within -IdleHours (72 h by default). THE RESIDUAL: a session that holds no lock,
    runs no git command and writes none of those for that long is not seen, and its tree can be removed
    under it. Its committed work survives through refs (the branch is never deleted, and a commit only
    the tree's own reflog holds refuses the tree); what it had not committed was already refused by the
    clean check. THE IGNORED CACHES ARE DELETED WITH THE TREE, the .venv included, and what is inside
    one is not read beyond the walk's denylist: a data file there under any other name goes with it.
    A PROCESS OUTSIDE CLAUDE that holds files in the tree (a python.exe from its .venv, an engine started
    there) is not looked for: git deletes what it can, fails on the held file, and the row ends ORPHANED
    for a human. A tree a killed run left half-deleted reads REFUSED (its .git gone, prunable or not
    clean) on later nights rather than raising the code.
    -Apply refuses inside Claude Code, here and in run-daily-prune.ps1.
    THE REMOVAL IS `git -C <primary> worktree remove <path>`, WITH NO --force, EVER. There is no switch
    to add one. git's own refusal on a locked or dirty tree is then a last fence this step keeps.

    It never deletes a branch and never releases a coordination claim. A tree that ends ORPHANED
    (deregistered, directory still on disk) is added to prune-merged.ps1's orphan ledger, so every later
    prune-merged.ps1 run re-reports it and exits 3 until a human clears it.
#>

. "$PSScriptRoot\..\coord\occupancy.ps1"
. "$PSScriptRoot\..\coord\coord-root.ps1"
. "$PSScriptRoot\worktree-gates.ps1"
. "$PSScriptRoot\progress-writer.ps1"

# Get-AllocationRefusal and Get-TreeClaimsDirs live in worktree-gates.ps1, shared with hygiene-report.ps1
# (BACKLOG #5647), so the report holds back the same trees this step refuses.

# A tree root that is a junction or symlink: every gate below, and git, would read through it into a
# directory somewhere else. A root that is not there is left to the gates after this one, which refuse
# it with their own reason, except with -Late, in the pass just before the removal, where nothing after
# the last root check would; a root that cannot be read refuses here. So does a root whose own .git entry
# is not a plain file.
# The folders above it, up to and including the .claude folder of its `.claude/worktrees/` segment, are
# held to the same rule: a link there would let the path-shape gate accept a tree that lives elsewhere.
function Get-TreeRootRefusal([string]$Path, [switch]$Late) {
    try {
        $item = Get-ItemOrThrow $Path 'its root'
        if (-not $item) { return $(if ($Late) { 'its root is no longer there' } else { '' }) }
        if ($item -isnot [System.IO.DirectoryInfo]) { return 'its root is not a directory' }
        if (-not (Test-PlainDirectoryItem $item)) { return "its root is a junction or link ($($item.LinkType)), which the gates and the removal would follow somewhere else" }
        # Paths outside the population are refused by the next gate, with their own reason.
        if (-not (Test-ClaudeManagedPath $Path)) { return '' }
        # A linked tree's .git is a file naming its git dir. Missing, a folder or a link, every
        # `git -C <path>` gate would read another git dir, or the repository above the tree. Which git
        # dir a plain .git file names is not checked here.
        if (-not (Test-PlainFile (Join-Path $Path '.git') 'its .git entry')) { return 'its .git entry is not a plain file (missing, a folder or a link), so the git gates would read through it to another git dir' }
        # Up to the .claude folder whose child on this chain is `worktrees`; a chain that never reaches
        # one (a `..` the shape test did not see) refuses rather than passing at the drive root.
        $child = $item
        $dir = $item.Parent
        while ($dir) {
            $above = Get-ItemOrThrow $dir.FullName 'a folder above it'
            if (-not $above -or -not (Test-PlainDirectoryItem $above)) { return "a folder above it ($($dir.FullName)) is not a plain directory (a link, or missing), which the path-shape gate would read through" }
            if ($dir.Name -ieq '.claude' -and $child.Name -ieq 'worktrees') { return '' }
            $child = $dir
            $dir = $dir.Parent
        }
        return 'its path does not resolve to a folder under a .claude/worktrees folder'
    }
    catch { return $_.Exception.Message }
}

# What is IN the tree: flagged files, status, the two idle readings, an operation in progress, ignored
# entries, and the walk. Run in the first pass and AGAIN in the late pass, after its ownership reads and
# before only the fence, so a write in the window refuses the tree. -Primary is the checkout whose copy
# of the leak-gate token list the tree's copy is compared with. Returns '' or the refusal.
function Get-ContentRefusal {
    param([string]$Path, [double]$IdleHours, [string]$Primary)
    # The reads Test-WorktreeClean makes for prune-merged.ps1 (BACKLOG #5603), through the same
    # functions, split so the costly ignored-entry status and walk come after the cheap idle readings.
    $hidden = @(Get-HiddenWorkReasons -Path $Path -Checks 'flagged')
    if ($hidden.Count -gt 0) { return $hidden[0] }
    $clean = Test-WorktreeClean -Path $Path -AllUntracked -StatusOnly
    if (-not $clean.Clean) { return "not clean: $($clean.Reasons -join '; ')" }

    # The reading prune-merged.ps1 decides with (worktree-gates.ps1 Get-TreeActivity), so the two
    # removals hold a tree to one idle reading. -RecentAfter keeps it cheap for a tree git already
    # dates inside the window, as the two separate readings were.
    $cut = (Get-Date).AddHours(-1 * $IdleHours)
    $act = Get-TreeActivity -Path $Path -RecentAfter $cut
    if ($null -eq $act.When) { return "its activity could not be read: $($act.What)" }
    if ($act.When -gt $cut) { return "recently active: $($act.What) $([math]::Round(((Get-Date) - $act.When).TotalHours, 1)) h ago, inside the $IdleHours h window" }

    # After the idle readings, which are cheap: these cost a second git status and a whole-tree walk.
    $ops = Get-InProgressOperation $Path
    if ($null -eq $ops) { return 'its git dir could not be read for an operation in progress' }
    if ($ops.Count -gt 0) { return "an operation is in progress in its git dir ($($ops -join ', ')), whose state the removal deletes" }
    $hidden = @(Get-HiddenWorkReasons -Path $Path -Primary $Primary -Checks 'ignored', 'nested')
    if ($hidden.Count -gt 0) { return $hidden[0] }
    return ''
}

# Why one path must not be removed now, or '' when every re-check passes. The root first, the checks
# cheapest first after it, and the fence last; the header lists them and says why that order.
function Get-FinishedWorktreeRefusal {
    param([string]$Primary, [string]$Path, [double]$IdleHours, [string[]]$ProtectNorm, [string]$OwnClaimsDir, [string]$AllocDir)
    $root = Get-TreeRootRefusal $Path
    if ($root) { return $root }
    $norm = ConvertTo-Norm $Path
    if (-not (Test-ClaudeManagedPath $Path)) { return 'outside .claude/worktrees, which is the only population this step removes' }
    if ($norm -eq (ConvertTo-Norm $Primary)) { return 'the primary checkout' }
    $guarded = @($ProtectNorm | Where-Object { $_ -eq $norm -or $_.StartsWith("$norm/") })
    if ($guarded.Count -gt 0) { return "the worktree this run is executing from, or one containing it ($($guarded[0]))" }

    # The primary is always listed, so an empty list is a failed read, never "not registered".
    $all = @(Get-RepoWorktrees $Primary)
    if ($all.Count -eq 0) { return "could not list the worktrees of $Primary" }
    $wt = @($all | Where-Object { (ConvertTo-Norm $_.Path) -eq $norm }) | Select-Object -First 1
    if (-not $wt) { return 'no longer a registered worktree' }
    if ($wt.Locked) { return $(if ($wt.LockReason) { "locked: $($wt.LockReason)" } else { 'locked' }) }
    if ($wt.Prunable) { return "git reports it prunable ($($wt.Prunable)); that needs a human" }

    $content = Get-ContentRefusal -Primary $Primary -Path $Path -IdleHours $IdleHours
    if ($content) { return $content }

    # Covers a detached tip too: `reflog show HEAD` prints the current HEAD even when the log is empty.
    $branch = if ($wt.Detached) { '' } else { [string]$wt.Branch }
    $owned = Get-OwnershipRefusal -Primary $Primary -Path $Path -Branch $branch -OwnClaimsDir $OwnClaimsDir -AllocDir $AllocDir
    if ($owned) { return $owned }
    return Get-FenceRefusal -Primary $Primary -Path $Path
}

# What the removal would take with the tree beyond its files, and who may hold it. Run in the first pass
# and again in the late pass. Returns '' or the refusal. The reads are worktree-gates.ps1's
# Get-OwnershipHolds, shared with hygiene-report.ps1 (BACKLOG #5647); this step takes the first.
function Get-OwnershipRefusal {
    param([string]$Primary, [string]$Path, [string]$Branch, [string]$OwnClaimsDir, [string]$AllocDir)
    $holds = @(Get-OwnershipHolds -Primary $Primary -Path $Path -Branch $Branch -OwnClaimsDir $OwnClaimsDir -AllocDir $AllocDir -First)
    return $(if ($holds.Count -gt 0) { $holds[0] } else { '' })
}

# The fence, read FRESH for this path and LAST in each pass, so the window between it and the removal is
# as short as it can be. Returns '' or the refusal.
function Get-FenceRefusal {
    param([string]$Primary, [string]$Path)
    $norm = ConvertTo-Norm $Path
    # The skew is unbounded, as in remove.ps1 (vault BACKLOG #2985, item 9 and added item 4): the
    # registry's default reads a live process that started more than 15 minutes before its session
    # registered as STALE, which vetoes nothing.
    $occ = Get-WorktreeOccupancy -Repo $Primary -StartSkewMinutes ([int]::MaxValue)
    if (-not $occ.RepoFound) { return "could not list the worktrees of $Primary" }
    if ((ConvertTo-Norm $occ.PrimaryPath) -ne (ConvertTo-Norm $Primary)) { return "$Primary is not the primary checkout git reports ($($occ.PrimaryPath))" }
    $wt2 = @($occ.Worktrees | Where-Object { (ConvertTo-Norm $_.Path) -eq $norm }) | Select-Object -First 1
    if (-not $wt2) { return 'no longer a registered worktree' }
    if ($wt2.Locked) { return $(if ($wt2.LockReason) { "locked: $($wt2.LockReason)" } else { 'locked' }) }
    if (-not $occ.Available) { return "the liveness fence is unavailable: $($occ.Detail)" }
    $occupants = @(Get-WorktreeOccupants -Occupancy $occ -Path $wt2.Path -IncludeNested)
    if ($occupants.Count -gt 0) { return "occupied: $(($occupants | ForEach-Object { "$($_.Short) $($_.State)" }) -join ', ')" }
    $nested = @(Get-NestedWorktrees -Occupancy $occ -Path $wt2.Path)
    if ($nested.Count -gt 0) { return "contains another registered worktree ($($nested[0].Path))" }
    return ''
}

# Record an ORPHANED tree in prune-merged.ps1's orphan ledger, in the shape that script writes, so its
# next run re-reports it. Returns '' or why it could not.
function Add-OrphanLedgerEntry {
    param([string]$Primary, [string]$Path, [string]$Branch, [string]$Detail)
    $cd = & git -C $Primary rev-parse --path-format=absolute --git-common-dir 2>$null
    if ($LASTEXITCODE -ne 0 -or -not $cd) { return 'git could not name the common dir, so the orphan ledger was not written' }
    $ledger = Join-Path ([string]$cd).Trim() 'prune-merged-orphans.json'
    try {
        $entries = @()
        if (Test-Path -LiteralPath $ledger) { $entries = @(Get-Content -LiteralPath $ledger -Raw -EA Stop | ConvertFrom-Json -EA Stop) }
        $entries += [pscustomobject]@{ path = $Path; branch = $Branch; at = (Get-Date).ToString('o'); detail = $Detail }
        ($entries | ConvertTo-Json -Depth 4 -AsArray) | Set-Content -LiteralPath $ledger -Encoding utf8
        return ''
    }
    catch [System.IO.IOException], [System.UnauthorizedAccessException], [System.ArgumentException] {
        return "the orphan ledger at $ledger could not be written: $($_.Exception.Message)"
    }
}

<#
Emits one row per input path, AS EACH PATH IS DECIDED, so a caller logging from the pipeline keeps the
record of every removal already made even if the run is killed part way. Row: Path, Outcome, Reason,
Command.
    Outcome  WOULD-REMOVE  every re-check passed; a dry run, so nothing was removed
             REMOVED       git removed it: deregistered, and the directory confirmed gone under a folder
                           that is there
             REFUSED       a re-check failed or could not complete, in the first pass or in the re-check
                           just before the removal; nothing was attempted
             DECLINED      every re-check passed and git still refused; nothing changed, but a gate here
                           disagrees with git, which is worth reading
             FAILED        the removal was attempted and the end state is not what git reported, or
                           cannot be re-read
             ORPHANED      deregistered, but the directory is still on disk or cannot be read; needs a
                           human
             NOT-REACHED   -StopAt had passed before this path was started; nothing was attempted
    Command  the exact removal command, run or (in a dry run) not run. Never carries --force.
#>
function Invoke-FinishedWorktreeRemoval {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Primary,
        [Parameter(Mandatory)][AllowEmptyCollection()][string[]]$Paths,
        [Parameter(Mandatory)][double]$IdleHours,
        # Worktrees that must never be removed whatever they look like: the one the caller runs from.
        [string[]]$Protect = @(),
        [switch]$Apply,
        # Start no path once this time has passed (run-daily-prune.ps1 -StopAfterMinutes). Each path left
        # gets a NOT-REACHED row; nothing was attempted on it.
        [Nullable[datetime]]$StopAt
    )
    $ErrorActionPreference = 'Stop'
    $PSNativeCommandUseErrorActionPreference = $false
    # Here as well as in run-daily-prune.ps1, so dot-sourcing this file is no way around it.
    if ($Apply -and $env:CLAUDECODE -eq '1') {
        throw 'Refusing Invoke-FinishedWorktreeRemoval -Apply inside Claude Code: it removes Claude-managed worktrees. The dry run is allowed.'
    }
    # The whole run, dry run included: every gate below asks `git -C <tree>`, and the header says how
    # each of these falsifies that reading.
    Assert-NoGitRedirect 'Invoke-FinishedWorktreeRemoval'

    $protectNorm = @($Protect | Where-Object { $_ } | ForEach-Object { ConvertTo-Norm $_ })
    # Refusals that hold for every path, decided once. A window under the floor releases trees a
    # measurement says are in use, 0 turns the reading off, and NaN compares false both ways, so the
    # test is written to fail closed. prune-merged.ps1 runs on with a warning there; this does not.
    $allRefusal = ''
    # A refusal of every path rather than a throw, so the runner's core prune before this step still
    # runs and each path is logged with the reason.
    $carriers = @(Get-GitConfigCarriers)
    if ($carriers.Count -gt 0) {
        $allRefusal = "$($carriers -join ', ') is set, so git config from the environment could steer every git reading of the tree; unset it and re-run"
    }
    elseif (-not [double]::IsFinite($IdleHours) -or -not ($IdleHours -ge $IDLE_FLOOR_HOURS)) {
        $allRefusal = "-IdleHours $IdleHours is not a number at or over the $IDLE_FLOOR_HOURS h floor, so idle cannot be established"
    }
    # This clone's shared coordination root names both registries; an error leaves claims and
    # allocations unknown, which refuses everything.
    $ownClaimsDir = ''
    $allocDir = ''
    if (-not $allRefusal) {
        $root = Resolve-CoordSharedRoot -From $Primary
        if ($root.Error) { $allRefusal = "the coordination root could not be resolved, so claims and allocations are unknown: $($root.Error)" }
        else {
            $ownClaimsDir = Join-Path $root.Path 'claims'
            $allocDir = Join-Path $root.Path 'alloc'
        }
    }

    # CONSOLE PROGRESS, on STDERR so the rows stay this function's only output: a line at the start and
    # the end with the elapsed time, one line per tree decided (NOT-REACHED rows are counted, not listed),
    # and a running count every 50 trees. Each re-check below is unchanged by it.
    $todo = @($Paths | Where-Object { $_ })
    $clock = [System.Diagnostics.Stopwatch]::StartNew()
    # A progress write NEVER throws: under ErrorActionPreference Stop a failed write would end the run
    # part way and could lose a REMOVED or ORPHANED row. Every failure is swallowed, deliberately and
    # whatever it is, because progress is display only. Each row is emitted BEFORE its progress line.
    # The lines go through progress-writer.ps1's queue, so this thread never writes to the console: under
    # run-daily-prune.ps1 the runner's writer takes them; called on its own, this call starts a writer
    # and gives it at most 2 s to drain at the end.
    $ownWriter = Start-ProgressWriter
    $say = {
        param([string]$Text)
        try { Write-QueuedProgress "[progress] finished-worktree-removal: $Text (+$($clock.Elapsed.TotalSeconds.ToString('0.0', [cultureinfo]::InvariantCulture)) s)" }
        catch { $null = $_ }
    }
    try {
    $tally = [ordered]@{}
    $decided = 0
    & $say "started, $($todo.Count) tree(s) to re-check, mode $(if ($Apply) { 'APPLY' } else { 'DRYRUN' })"

    foreach ($path in $todo) {
        if ($decided -gt 0 -and $decided % 50 -eq 0) {
            & $say "decided $decided of $($todo.Count) ($(($tally.GetEnumerator() | ForEach-Object { "$($_.Key) $($_.Value)" }) -join ', '))"
        }
        $decided++
        $row = [pscustomobject]@{ Path = $path; Outcome = 'REFUSED'; Reason = ''; Command = "git -C `"$Primary`" worktree remove `"$path`"" }
        # A run-wide refusal still wins: it is the one line saying the setup is broken.
        if (-not $allRefusal -and $null -ne $StopAt -and [DateTime]::UtcNow -ge $StopAt.ToUniversalTime()) {
            $row.Outcome = 'NOT-REACHED'
            $row.Reason = "the run's deadline ($($StopAt.ToLocalTime().ToString('HH:mm:ss'))) passed first; nothing was attempted"
            $tally[$row.Outcome] = 1 + [int]$tally[$row.Outcome]
            $row
            continue
        }
        try {
            $refusal = if ($allRefusal) { $allRefusal } else {
                Get-FinishedWorktreeRefusal -Primary $Primary -Path $path -IdleHours $IdleHours -ProtectNorm $protectNorm `
                    -OwnClaimsDir $ownClaimsDir -AllocDir $allocDir
            }
            if ($refusal) { $row.Reason = $refusal }
            elseif (-not $Apply) { $row.Outcome = 'WOULD-REMOVE'; $row.Reason = 'every re-check passed' }
            else { Invoke-OneRemoval -Primary $Primary -Row $row -IdleHours $IdleHours -OwnClaimsDir $ownClaimsDir -AllocDir $allocDir }
        }
        catch [System.Management.Automation.RuntimeException], [System.IO.IOException], [System.UnauthorizedAccessException] {
            # Before git was asked, a throw is a check that could not complete: nothing was attempted.
            # While the end state is being read, it is a failure, because that state is no longer known.
            # Once a verdict on the end state is in (ORPHANED, say), a later throw must not relabel it:
            # an orphan re-read as REFUSED would drop the exit code 3 that makes a human look.
            if ($row.Outcome -eq 'ATTEMPTING') { $row.Outcome = 'FAILED'; $row.Reason = "the removal was attempted and then a read threw: $($_.Exception.Message)" }
            elseif ($row.Outcome -eq 'REFUSED') { $row.Reason = "a check could not complete: $($_.Exception.Message)" }
            else { $row.Reason = "$($row.Reason); then an error: $($_.Exception.Message)" }
        }
        $tally[$row.Outcome] = 1 + [int]$tally[$row.Outcome]
        $row
        & $say "$($row.Outcome) $path ($decided of $($todo.Count)) -- $($row.Reason)"
    }
    & $say "done, decided $decided of $($todo.Count) ($(($tally.GetEnumerator() | ForEach-Object { "$($_.Key) $($_.Value)" }) -join ', '))"
    }
    finally { if ($ownWriter) { Stop-ProgressWriter -WaitMs 2000 } }
}

function Invoke-OneRemoval {
    param([string]$Primary, [object]$Row, [double]$IdleHours, [string]$OwnClaimsDir, [string]$AllocDir)
    $path = $Row.Path
    $norm = ConvertTo-Norm $path
    $wt = @(Get-RepoWorktrees $Primary | Where-Object { (ConvertTo-Norm $_.Path) -eq $norm }) | Select-Object -First 1
    # '' for a detached tree: the ledger's recovery recipe re-adds a BRANCH, and '(detached)' is not one.
    $branch = if ($wt -and -not $wt.Detached) { [string]$wt.Branch } else { '' }

    # THE LATE PASS, IMMEDIATELY BEFORE THE REMOVAL, in the order the header gives and for its reasons.
    # Any refusal leaves the row REFUSED.
    $late = Get-TreeRootRefusal $path -Late
    if (-not $late) { $late = Get-OwnershipRefusal -Primary $Primary -Path $path -Branch $branch -OwnClaimsDir $OwnClaimsDir -AllocDir $AllocDir }
    if (-not $late) { $late = Get-TreeRootRefusal $path -Late }
    if (-not $late) { $late = Get-ContentRefusal -Primary $Primary -Path $path -IdleHours $IdleHours }
    if (-not $late) { $late = Get-FenceRefusal -Primary $Primary -Path $path }
    # The root once more, as the last read before the removal: the walk and the fence are slow reads.
    if (-not $late) { $late = Get-TreeRootRefusal $path -Late }
    if ($late) { $Row.Reason = "re-checked just before the removal: $late"; return }

    # The one removal. Plain `worktree remove`: no --force, so git refuses a locked tree or one holding a
    # modified or untracked file even if every check above was somehow wrong.
    $Row.Outcome = 'ATTEMPTING'
    $gitOut = @(& git -C $Primary worktree remove $path 2>&1 | ForEach-Object { "$_" })
    $removeExit = $LASTEXITCODE
    $gitText = (($gitOut | Where-Object { $_ }) -join ' ').Trim()

    # Judge the END STATE, not the exit code alone: a removal that deregistered the tree and then failed
    # to delete the directory is the orphan this whole fence exists to prevent. An unreadable list is
    # not "deregistered", so it is read with its own exit code rather than through Get-RepoWorktrees.
    $listing = @(& git -C $Primary worktree list --porcelain 2>$null)
    $listOk = ($LASTEXITCODE -eq 0 -and $listing.Count -gt 0)
    $stillRegistered = @($listing | Where-Object { $_ -like 'worktree *' -and (ConvertTo-Norm $_.Substring(9).Trim()) -eq $norm }).Count -gt 0
    # -Plain, as the root check required of the folders above the tree; -RequireParent, so a tree whose
    # parent folder is gone too is not confirmed gone here.
    $dir = Get-EndStatePresence $path -Plain -RequireParent
    if (-not $listOk) {
        $Row.Outcome = 'FAILED'
        $Row.Reason = "git exit $removeExit, and the worktree list could not be re-read; directory $($dir): $gitText"
    }
    elseif (-not $stillRegistered -and $dir -eq 'absent' -and $removeExit -eq 0) {
        $Row.Outcome = 'REMOVED'; $Row.Reason = 'every re-check passed'
    }
    elseif ($stillRegistered -and $dir -eq 'present' -and $removeExit -ne 0) {
        $Row.Outcome = 'DECLINED'; $Row.Reason = "git declined (exit $removeExit): $gitText"
    }
    elseif (-not $stillRegistered -and $dir -ne 'absent') {
        # Present, or a directory that cannot be read: either way not confirmed gone, so a human looks.
        $Row.Outcome = 'ORPHANED'
        $Row.Reason = "deregistered but the directory is not confirmed gone ($dir; git exit $removeExit): $gitText"
        # Deliberately broad: whatever the ledger write throws, the verdict above stands and the error
        # is logged with it. The runner still exits 3 on the row.
        try { $note = Add-OrphanLedgerEntry -Primary $Primary -Path $path -Branch $branch -Detail $Row.Reason }
        catch { $note = "the orphan ledger was not written: $($_.Exception.Message)" }
        if ($note) { $Row.Reason += "; $note" }
    }
    else {
        $Row.Outcome = 'FAILED'
        $Row.Reason = "git exit $removeExit, registered=$stillRegistered, directory $($dir): $gitText"
    }
}
