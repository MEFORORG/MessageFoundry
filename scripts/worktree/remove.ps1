# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
# Windows PowerShell 5.1 has no two-argument GetFullPath and fails part-way with an error that names
# neither the cause nor the fix, and before pwsh 7.2 $ErrorActionPreference = "Stop" also turns a git
# warning on stderr into a terminating error, part-way through a removal. This stops both hosts
# before anything runs, with a message that does say why.
#Requires -Version 7.2
<#
.SYNOPSIS
    Remove one git worktree of this clone, or list every one of them.

.DESCRIPTION
    THREE WAYS IN.

      -Name <n>   The sibling worktree new.ps1 made for <n>, at <repo>-<n> beside the PRIMARY
                  checkout, run from the primary's own copy at its real path; any other copy
                  needs -RepoRoot (BACKLOG #1894; the header below says more). It must
                  be a registered worktree of this clone. It can also delete the branch.
      -Path <p>   Any registered linked worktree of this clone that is not under .claude/worktrees (a
                  segment above the primary does not count, as the list below says): a
                  harness scratchpad, a hand-made directory, a sibling. This is the CHECKED route, and
                  it is the one the worktree gate's rule 3d names (vault BACKLOG #1017). It removes
                  the directory and never the branch: it does not take -DeleteBranch.
      -List       Read-only. Every registered linked worktree, its class, and which route reaches it.

    WHAT -Path REFUSES, WHATEVER -Force SAYS:
      * a path component ending in a dot or a space, which Windows drops, so it names another directory;
      * anything that is not a registered linked worktree of this clone, compared on its full path as
        git records it. The primary, another repository's worktree, a plain directory, and a junction,
        subst or 8.3 spelling of a real target are all refused;
      * a target under a .claude/worktrees path segment. That is where the Claude Code harness puts
        its worktrees, and a subagent started with `isolation: worktree` is recorded under its
        PARENT's directory, so the occupancy check below would read its tree as empty (BACKLOG
        #1038, Manager decision batch 184). A sibling an older new.ps1 made beside a linked worktree
        also sits there; -RepoRoot <that worktree> -Name still removes it (BACKLOG #1894). A segment
        ABOVE the primary checkout does not count, so a clone that lives below one is reachable;
      * a target that CONTAINS another registered worktree, since the removal would delete that
        checkout too and leave it registered with no directory;
      * a target git has locked, which is git's own in-use flag;
      * a DETACHED target whose HEAD commit is held by no ref;
      * a target the session registry records a session in, or any target at all when the registry
        cannot be read (scripts/coord/occupancy.ps1 says why an unreadable fence must refuse). A
        registry that was read and holds no record at all clears the target. The registry is every
        %USERPROFILE%\.claude* config root, and the caller's CLAUDE_CONFIG_DIR when it names another;
        a session on any other root is not seen. A CLAUDE_CONFIG_DIR holding a backtick, [, ], * or
        ? refuses, and so does a second listing of the registry that counts a different number of
        roots than the registry's own read, or, when that read is available, of records. A record
        whose process still runs counts unless that process started more than a minute after the
        record's startedAt. This fence sees only the directory a session was launched in, never
        where it writes, so on its own it is blind to a subagent's tree. The refusals in the next
        list are the signals that are not;
      * every refusal in the next list, which -Name shares.

    WHAT BOTH REMOVAL ROUTES REFUSE, WHATEVER -Force SAYS (-Name since vault BACKLOG #2988):
      * any run with GIT_DIR, GIT_WORK_TREE, GIT_COMMON_DIR or GIT_INDEX_FILE set, since each makes
        `git -C <path>` answer for a different checkout. -List refuses it too. -Name since BACKLOG
        #5648; before that it refused only under -Discard;
      * any run with GIT_CONFIG or a GIT_CONFIG_<anything> variable set, worktree-gates.ps1's list,
        since config carried in the environment steers every git read. -List refuses it too
        (vault BACKLOG #8225 item 2);
      * the target you are standing in, and a target that holds the copy of this script being run
        (-Name since BACKLOG #5648). Each side is matched by its spelling and, where git can place
        it, by the real path git resolves, so a junction or 8.3 alias is caught (vault
        BACKLOG #8225 item 8);
      * a target whose HEAD reflog or own per-worktree refs (refs/worktree, refs/bisect,
        refs/rewritten) hold a commit no shared ref holds. The removal deletes that reflog and those
        refs, so nothing would reach the commits. -Name since vault BACKLOG #8225 item 9; there,
        without -DeleteBranch, a commit the kept branch's own reflog holds does not count;
      * a target that still holds a work claim (claim.ps1), or any target when a claim file cannot
        be read, parses to something other than one record, or names no worktree. The registry is
        found the way claim.ps1 finds it, mefor.claimsRoot included;
      * a target whose own git directory was written to in the last six hours: a commit, a checkout,
        a merge or a fetch. Nothing here can tell whether what did that has finished;
      * a target whose working tree was written to in the last six hours: its top directory, any
        entry directly under it, or anything in .pytest_cache, .ruff_cache or .mypy_cache. A worker
        that only reads files and runs tests leaves no git trace, but a FINISHED test run rewrites
        .pytest_cache (vault BACKLOG #2985, part B item 1). A run still in progress has written
        nothing there yet, so this does not see one;
      * a target holding uncommitted work written in the last six hours, at any depth (vault BACKLOG
        #1017 point (iv), #2554 finding 3). Every path `git status` lists, untracked files one by
        one, is dated, and so is every folder above it, and the git state of each nested repository
        named below. A path that cannot be dated refuses, and so does a tree listing more than 5000
        pending paths. NOT DATED, at least: ignored files, files flagged skip-worktree or
        assume-unchanged, a `git add` of an older edit, and a nested repository's working files.

    WHAT -Force OVERRIDES ON -Path: uncommitted tracked changes and untracked files older than six
    hours, and ignored files and files flagged skip-worktree or assume-unchanged of any age. Without
    -Force every one of those refuses, with ONE exception: an IGNORED directory named node_modules,
    __pycache__, .pytest_cache, .mypy_cache or .ruff_cache at any depth, or .venv at the tree root,
    goes with the worktree. An UNTRACKED directory of those names refuses. So does one that is a
    junction or a symlink, and so does a .venv below the root (vault BACKLOG #1017 point (i)).

    A GIT REPOSITORY GIT STATUS DOES NOT READ INTO refuses on both routes, and -Force overrides it
    once its own git state is six hours quiet. At least these are found: an untracked nested
    repository, a package with its own .git in an ignored .venv/src or venv/src (where pip puts
    editable clones), and one in an ignored node_modules, an @scope level included. A clone deeper
    than that, or in another ignored directory, is not looked for.
    -Force is the operator's switch. A session runs -Path without it, and a refusal is final for a
    session: it reports what was refused and why, and stops. The one exception is a cache-only
    refusal on the session's own tree, under the three conditions docs\WORKTREES.md "Remove one"
    lists (owner approval 2026-10-22).

    -Discard PARKS WHAT A REMOVAL WOULD LOSE, INSTEAD OF REFUSING OR DISCARDING IT (docs/AUTONOMY-PLAN.md
    6.3). It takes both routes, and it is not -Force and implies nothing of it. It runs after every
    refusal above and below, as the last step before the removal. What it lifts is the refusal of
    tracked changes and untracked files, which it parks instead; every other refusal still holds,
    at least: the claim, the session registry on -Path (-Name reads none), a lock, the allocation
    guard, the held-by-no-ref checks, nested worktrees and repositories, ignored files outside the
    tolerated caches on -Path, and files flagged skip-worktree or assume-unchanged.
    THE SIX-HOUR FENCE STILL HOLDS: a tree a session has just finished cannot be discarded for six
    hours, because its git state, its working tree or its uncommitted work is too recent.
    What it parks is every tracked change and untracked file older than that, the ones -Force would
    otherwise discard, at any size: whatever
    the tree's .gitignore does not ignore lands in the object store and stays there while the ref
    does. A temporary index file, a copy of the tree's own index set on the snapshot's own git calls
    only and never left set, takes `add -A` and `write-tree`; the shared stash is never touched.
    A copy rather than `read-tree HEAD`, because it keeps a file force-added past .gitignore
    tracked, so its disk version is parked too, and its stat cache spares re-hashing. `commit-tree -p HEAD`
    makes one commit, with a second parent holding the index when what was staged differs from both
    HEAD and the files on disk, so a staged version is parked too. commit-tree needs a committer
    identity, so a clone with none refuses; it does not sign. The commit goes on refs/attic/<UTC date>-<name>, <name> being the -Name or the
    directory's leaf cut to [A-Za-z0-9._-], created only if it does not exist yet, with -2, -3 and on
    after a clash. refs/attic is in the clone's SHARED ref namespace, so it outlives the tree.
    push_guard refuses a push whose REMOTE ref is under refs/attic; pushing the parked commit to a
    branch is an ordinary branch push, which it does not stop. Nothing sweeps the attic.
    A clean tree parks nothing, makes no ref, and is removed as without -Discard. When something was
    parked, git's own --force is passed to the removal at that point and nothing is read again in
    between, so a file written after the snapshot is lost.
    NOT PARKED, and refused under -Discard whatever -Force says, at least: a link among the pending
    paths, which git reads through; an untracked git repository (-Force alone discards it); a
    flagged file, whose disk version `add -A` does not read; a locked tree, on -Name too; and an index
    with unmerged entries. NOT PARKED and not refused: ignored files, which go with the tree on -Name,
    unless one was force-added to the index, which makes it tracked and parked. GIT_DIR, GIT_WORK_TREE, GIT_COMMON_DIR,
    GIT_INDEX_FILE, GIT_OBJECT_DIRECTORY or GIT_ALTERNATE_OBJECT_DIRECTORIES set refuses on both
    routes under -Discard, since the snapshot sets the index and writes objects.
    A COST TO EVERY LATER REMOVAL: the "held by no ref" checks above read --glob=refs/*, and a parked
    commit's parent is the HEAD it was taken on. So refs/attic now holds that commit, and a later
    removal of a tree detached at it, or whose reflog holds it, is no longer refused for it. Kept on
    purpose: the commit IS held, by a ref only this clone has.

    WHAT ONLY -AllowOrphanedAllocations OVERRIDES, on both removal routes: a target that owns a
    ledger number (alloc.ps1) whose item is not on origin/main, or an allocation record that cannot
    be read or names no worktree. It is the operator's switch too. The one ownerless record that does
    not refuse is the retired-allocator tombstone (BACKLOG #1829), matched by its fields; see
    Read-RecordFile.

    WHAT -Path DOES NOT READ. A commit that only a branch's own reflog holds is untouched, because
    the branch stays. Work a session wrote into the target by absolute path from another directory
    is seen only if it left the tree dirty, or wrote where the activity signal below reads.

    -Name KEEPS ITS OLD RULES OTHERWISE. It shares at least the detached HEAD, nested worktree and
    reflog-only refusals above; docs/WORKTREES.md lists what -Name refuses. Tracked changes refuse
    without -Force, and so do untracked files no exclude rule covers (BACKLOG #2554 finding 3)
    and files flagged skip-worktree or
    assume-unchanged (BACKLOG #5648), which git status does not read. -Force overrides all three, and the
    run names the flagged files it lets go. Ignored
    files other than the repositories named above go with the worktree, and there is no occupancy
    check. NEITHER ROUTE RUNS A BLANKET `git worktree prune` (-Name ran one until BACKLOG #5648 and
    #7619): `git worktree remove` already drops the target's own registration, and a prune also drops
    OTHER worktrees' registrations whose directories are missing for the moment, with their HEAD
    reflogs.

    NEITHER ROUTE RELEASES A CLAIM. The work has to land, or the claim be released with
    claim.ps1 -Release, which records the release in the claims .history file, first. Both routes
    refuse a claimed tree, so after a removal no claim should name it. One taken in the moment between the check and the removal is reported, never deleted:
    claim.ps1 -Release -Force is the release that leaves a record.

    RUN THE PRIMARY'S COPY (BACKLOG #1894). -Name reaches <parent>\<leaf>-<Name> of the clone's
    PRIMARY checkout, the first entry of `git worktree list`, from whatever cwd outside the worktree
    being removed. A copy whose own <copy root>-<Name> is spelled differently refuses -Name unless
    -RepoRoot names the checkout: a linked worktree's copy, one below a checkout's top, and one
    reached through an alias at least. new.ps1 creates its sibling beside the primary from every copy.
    Until #1894 both anchored on the copy's own checkout, so a copy in a linked worktree
    made and searched `<that worktree>-<Name>`; -RepoRoot <that worktree> still reaches a tree made
    that way. -Path and -List read the clone's whole worktree list. See docs/WORKTREES.md.

    -Name is the DIRECTORY component only. -DeleteBranch deletes whichever branch that worktree
    actually has checked out, read from git -- not a branch named after the directory. Since new.ps1
    gained -Branch the two can differ.

    -RepoRoot exists so this script can be EXECUTION-TESTED. It used to derive its root from
    $PSScriptRoot alone, so the only repository a test could point it at was the real checkout --
    which no test may drive, because this script force-removes worktrees and force-deletes refs. The
    branch-delete path was therefore covered by review only, and it is the one place in
    scripts/worktree/ where being wrong loses commits reachable from no ref and no reflog. Same
    parameter, same reason, as prune-merged.ps1. See tests/test_worktree_remove.py and
    tests/test_worktree_remove_path.py. It is also the operator's route to a sibling an older new.ps1
    made beside a linked worktree (BACKLOG #1894): -RepoRoot <that worktree> -Name <n>.

.EXAMPLE
    .\remove.ps1 -Name alerts
    .\remove.ps1 -Name alerts -DeleteBranch
    .\remove.ps1 -Name alerts -Force        # discard uncommitted tracked changes and untracked files older than six hours too
    .\remove.ps1 -Name alerts -Discard      # park them on refs/attic/<date>-alerts instead
    .\remove.ps1 -List
    .\remove.ps1 -Path C:\Users\me\AppData\Local\Temp\claude\x\y\scratchpad\wt
#>
[CmdletBinding(DefaultParameterSetName = 'ByName')]
param(
    # The worktree DIRECTORY component, not a branch -- removal is BY PATH below, so this finds a
    # worktree whose branch carries a '/' just fine, and -DeleteBranch reads the real branch from git.
    # \A..\z for the reason given in new.ps1's param block; keep all four copies identical.
    # Position 0, and -RepoRoot position 1, are what this script bound before it had parameter sets:
    # `remove.ps1 alerts` must keep working.
    # NOT Mandatory, ON PURPOSE: any call without -Name, -Path or -List binds this default set (a bare
    # call, or -Force alone, for example), and a Mandatory prompt there hangs a caller with stdin open
    # (tests/_no_prompt.py, vault BACKLOG #3627). The refusal is right after this param block.
    [Parameter(Position = 0, ParameterSetName = 'ByName')]
    [ValidatePattern('\A[A-Za-z0-9._-]+\z')]
    [string]$Name,

    # Any registered linked worktree of this clone, by its path. The header lists what it refuses.
    [Parameter(Mandatory = $true, ParameterSetName = 'ByPath')]
    [ValidateNotNullOrEmpty()]
    [string]$Path,

    [Parameter(Mandatory = $true, ParameterSetName = 'List')]
    [switch]$List,

    # Remove even with uncommitted changes; the header says what it covers on each route.
    [Parameter(ParameterSetName = 'ByName')]
    [Parameter(ParameterSetName = 'ByPath')]
    [switch]$Force,

    # Park uncommitted tracked changes and untracked files on refs/attic before the removal, rather
    # than refuse or discard them. DELIBERATELY NOT -Force, which it never sets; the header says what
    # it parks and what still refuses.
    [Parameter(ParameterSetName = 'ByName')]
    [Parameter(ParameterSetName = 'ByPath')]
    [switch]$Discard,

    # Also delete the local branch. -Name ONLY, ON PURPOSE: -Path reaches checkouts this session did
    # not make, so "it removes the directory, never the branch" has to hold by construction there.
    [Parameter(ParameterSetName = 'ByName')]
    [switch]$DeleteBranch,

    # Remove even when this worktree OWNS a ledger number whose item is not yet on origin/main
    # (BACKLOG #1293). DELIBERATELY NOT -Force: that one means "I accept losing uncommitted changes",
    # and one consent must not silently cover an unrelated risk. Ownership is non-transferable, so a
    # number this removal strands may be one nothing can commit again; the refusal says, per record,
    # which. docs/LEDGER-GATE.md, "When the owning worktree is gone", has the rule and the recovery.
    [Parameter(ParameterSetName = 'ByName')]
    [Parameter(ParameterSetName = 'ByPath')]
    [switch]$AllowOrphanedAllocations,

    # Repo to operate on, used as given; with -Name it must be a checkout's top as git resolves it,
    # else it is refused (BACKLOG #1894). Defaults to the PRIMARY checkout of the clone this copy
    # belongs to (BACKLOG #1894); with -Name a copy whose own pre-#1894 target is spelled otherwise
    # refuses instead. Tests point it at a fixture so the real logic is what gets exercised.
    [Parameter(Position = 1)]
    [string]$RepoRoot
)

$ErrorActionPreference = "Stop"

# No target: refuse by name, before anything is read or removed. See $Name.
if ($PSCmdlet.ParameterSetName -eq 'ByName' -and -not $Name) {
    throw "remove.ps1 needs -Name <dir>, -Path <path>, or -List. Nothing was removed."
}

$byPath = $PSCmdlet.ParameterSetName -eq 'ByPath'
$listing = $PSCmdlet.ParameterSetName -eq 'List'

# ON EVERY ROUTE (-Name since BACKLOG #5648, which used to check these only under -Discard). Refused
# rather than cleared: a script run as `.\remove.ps1` shares the caller's process, so clearing them
# would change the operator's shell. Each one makes `git -C <path>` answer for a checkout other than
# the one named, so every status, ref and claim read below would describe the wrong tree, and the
# force-removal would act on what those reads cleared. -Discard sets GIT_INDEX_FILE for its snapshot
# and removes it after, so a caller's own value would be lost.
# -Discard also writes objects, so a redirected object store would park its commit where the clone's
# own refs/attic cannot reach it.
$redirectNames = @('GIT_DIR', 'GIT_WORK_TREE', 'GIT_COMMON_DIR', 'GIT_INDEX_FILE')
if ($Discard) { $redirectNames += @('GIT_OBJECT_DIRECTORY', 'GIT_ALTERNATE_OBJECT_DIRECTORIES') }
$gitRedirects = $redirectNames | Where-Object { [Environment]::GetEnvironmentVariable($_) }
if ($gitRedirects) {
    throw ("$($gitRedirects -join ', ') is set, so git would answer for a different checkout than " +
        "the one named. Unset it and re-run. Nothing was removed.")
}

# Without -RepoRoot this copy's checkout is only where to ASK; the primary replaces it below.
$anchorOnPrimary = -not $RepoRoot
if (-not $RepoRoot) { $RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..\..")).Path }
elseif (-not (Test-Path -LiteralPath $RepoRoot)) { throw "RepoRoot does not exist: $RepoRoot" }
else { $RepoRoot = (Resolve-Path -LiteralPath $RepoRoot).Path }

# Refs that do not keep a commit alive for long, so they never count as holding one. refs/stash moves
# with any session's next stash; the others are cleared by prefetch, bisect reset, a finished rebase
# or a filter-branch cleanup. Each --exclude binds to the --glob after it.
$transientRefExcludes = @('--exclude=refs/stash', '--exclude=refs/prefetch/*', '--exclude=refs/bisect/*',
    '--exclude=refs/rewritten/*', '--exclude=refs/original/*')

# Whether a path is under a .claude/worktrees segment, other than one that lies ABOVE the primary
# checkout. prune-merged.ps1 and the worktree gate exclude this population too, for the same reason,
# but count a segment anywhere, so for a clone below one they exclude more than this does.
# A segment above the primary does not count (vault BACKLOG #2985, item 3): a clone made inside
# another checkout's .claude/worktrees would otherwise have every one of its trees refused. At least
# the harness and new.ps1 -Nested put their trees under the MAIN worktree's .claude/worktrees (the
# "WHICH MECHANISM MADE THIS WORKTREE" block of scripts/hooks/worktree_gate.ps1). Every other segment
# counts, including one under a directory git does not list, so this fails closed.
# ORDINAL, because the exemption ALLOWS: the culture comparison ignores a zero-width character or a
# soft hyphen, so a primary differing by one from the segment's spelling would read as below it. The
# path is normalised here, so a caller's spelling and case cannot skip the match.
function Test-UnderManagedSegment([string]$Path) {
    $Norm = ConvertTo-Norm $Path
    $primaryNorm = ConvertTo-Norm $PrimaryRoot
    foreach ($m in [regex]::Matches($Norm, '/\.claude/worktrees(?=/|\z)')) {
        $above = $Norm.Substring(0, $m.Index + $m.Length) + '/'
        if (-not $primaryNorm.StartsWith($above, [System.StringComparison]::Ordinal)) { return $true }
    }
    return $false
}

# The caller's cwd, or the copy of this script being run, inside the target. On both routes (-Name
# since BACKLOG #5648). Standing in it, git's own removal fails part-way, after it has deleted what it
# could; the copy being run would be deleted part-way through its own run. -Force overrides neither.
#
# THE SPELLING IS NOT THE ONLY COMPARISON (vault BACKLOG #8225 item 8). A junction or 8.3 alias of the
# target is a different string, so each side is also read through git, which resolves both (measured
# 2026-11-17 on Git for Windows: `rev-parse --show-toplevel` through a junction and through an 8.3 name
# prints the real path). A subst drive was not measured. A directory git cannot place in a repository
# falls back to its spelling alone; the target itself is a worktree, so a directory inside it is one
# git can place.
function Get-ResolvedGitDir([string]$Dir) {
    $top = "$(& git -C $Dir rev-parse --path-format=absolute --show-toplevel 2>$null)".Trim()
    if ($LASTEXITCODE -ne 0 -or -not $top) { return '' }
    $prefix = "$(& git -C $Dir rev-parse --show-prefix 2>$null)".Trim()
    if ($LASTEXITCODE -ne 0) { return '' }
    # Concatenated, not Join-Path, which asks the provider for a drive and throws on a root it lacks.
    return ConvertTo-Norm $(if ($prefix) { "$top/$prefix" } else { $top })
}
function Assert-NotInsideTarget([string]$Target, [string]$Remedy) {
    $there = @(ConvertTo-Norm $Target)
    $realThere = Get-ResolvedGitDir $Target
    if ($realThere) { $there += $realThere }
    $inside = {
        param([string]$Dir)
        $mine = @(ConvertTo-Norm $Dir)
        $real = Get-ResolvedGitDir $Dir
        if ($real) { $mine += $real }
        foreach ($t in $there) { foreach ($m in $mine) { if ($m -eq $t -or $m.StartsWith("$t/")) { return $true } } }
        return $false
    }
    if (& $inside $PWD.ProviderPath) {
        throw "You are standing inside '$Target'. Run this from another checkout. Nothing was removed."
    }
    if (& $inside $PSScriptRoot) {
        throw "This copy of remove.ps1 lives inside '$Target'. $Remedy Nothing was removed."
    }
}

$PrimaryRoot = ''
$registered = @()
$linked = @()
# Get-RepoWorktrees, ConvertTo-Norm, Get-NestedWorktrees and the occupancy fence. Every route uses
# ConvertTo-Norm, because it must agree with claim.ps1's writer.
. "$PSScriptRoot\..\coord\occupancy.ps1"
# coord-root.ps1 is required; without it this refuses rather than guess (docs/COORD-SHARED-ROOT.md).
$coordRootScript = Join-Path $PSScriptRoot '..\coord\coord-root.ps1'
if (-not (Test-Path -LiteralPath $coordRootScript -PathType Leaf)) {
    throw "remove.ps1: $coordRootScript is missing, so the coordination root cannot be resolved. Nothing was removed."
}
. $coordRootScript
# Test-PresentOrThrow, Get-EntriesOrThrow and $REGENERABLE_IGNORED_PATTERN, shared with the nightly
# .claude/worktrees removal so its claim, allocation and nested-checkout reads fail closed the same way.
. "$PSScriptRoot\worktree-gates.ps1"
# GIT_CONFIG CARRIERS REFUSE ON EVERY ROUTE TOO (vault BACKLOG #5648, #8225 item 2), for the reason the
# redirects above do: config carried in the environment steers every `git -C <path>` read below, for
# example through a core.fsmonitor hook. The list is worktree-gates.ps1's, which the nightly removal
# and the hygiene report read, so the three cannot disagree on what a carrier is. Before any git call.
$gitCarriers = @(Get-GitConfigCarriers)
if ($gitCarriers.Count -gt 0) {
    throw ("$($gitCarriers -join ', ') is set, so git would read config the operator did not set up " +
        "for this clone. Unset it and re-run. Nothing was removed.")
}

# ANCHOR ON THE PRIMARY, NOT ON THIS COPY (BACKLOG #1894). $PSScriptRoot\..\.. is the checkout the
# copy sits in, so a copy in a linked worktree used to search `<that worktree>-<Name>`: what -Name
# reached depended on which copy ran. The first entry of `git worktree list` is the same from every
# worktree of one clone. FAIL CLOSED: an unreadable list must not fall back to this copy's own
# checkout. The list is reused below; nothing between here and there changes it.
#
# -NAME WITHOUT -RepoRoot NEVER MOVES ITS TARGET (BACKLOG #1894 review rounds 4 and 5). Before #1894
# this copy's -Name built `<copy root>-<Name>` from $PSScriptRoot\..\.., and a command printed then
# meant that tree. Re-anchored, it builds `<primary>-<Name>`. Where the two spellings differ, the run
# refuses and names both, whatever stands at either path: a linked worktree's copy, a copy below a
# checkout's top, one reached through a junction, subst or 8.3 alias, one inside a .git directory,
# and a primary whose .git is a gitfile all differ. Earlier rounds tested stand-ins for this (is the
# old target registered, is the copy linked), and every case a stand-in missed widened the reach.
# So -Name keeps this copy's root, origin/main's literal spelling, and runs only when that root is
# ORDINALLY equal to git's primary entry. Ordinal, not -ne on normalised text: the culture
# comparison folds case and ignores a zero-width character or soft hyphen, so a linked worktree at
# `<primary>` plus one such character would pass (BACKLOG #1894 review round 6). An alias, or a
# spelling differing only in case, that does name the primary refuses too: fail closed. On this
# route -Name therefore builds exactly the target the pre-#1894 script built, or refuses.
$anchorList = @()
if ($anchorOnPrimary) {
    $anchorList = @(Get-RepoWorktrees $RepoRoot)
    if ($anchorList.Count -eq 0) {
        throw "Could not list the registered worktrees of '$RepoRoot', so the primary checkout is unknown. Nothing was removed."
    }
    $primaryOfClone = [System.IO.Path]::GetFullPath($anchorList[0].Path).TrimEnd('\', '/')
    if ($byPath -or $listing) { $RepoRoot = $primaryOfClone }
    elseif (-not [string]::Equals($RepoRoot, $primaryOfClone, [System.StringComparison]::Ordinal)) {
        $primarySibling = Join-Path (Split-Path $primaryOfClone -Parent) "$(Split-Path $primaryOfClone -Leaf)-$Name"
        Write-Host "REFUSED: -Name $Name from the copy in '$RepoRoot' could mean two trees." -ForegroundColor Red
        Write-Host "  Before BACKLOG #1894 this copy reached: $(Join-Path (Split-Path $RepoRoot -Parent) "$(Split-Path $RepoRoot -Leaf)-$Name")" -ForegroundColor Red
        Write-Host "  The primary's sibling is:              $primarySibling" -ForegroundColor Red
        Write-Host ("Name the checkout: -RepoRoot `"$primaryOfClone`" for the second, or for the first -RepoRoot " +
            "naming the checkout top that copy sits in, as git spells it.") -ForegroundColor Red
        throw "-Name from this copy needs -RepoRoot. Nothing was removed."
    }
}
elseif (-not ($byPath -or $listing)) {
    # -Name builds its target from this spelling, so it must BE a checkout's top. A subdirectory, or a
    # positional `.` run from one, used to build `<subdir>-<Name>` and fail as "No such worktree";
    # re-anchored on the enclosing checkout it would reach `<checkout>-<Name>`, a tree the caller
    # never named (BACKLOG #1894 review round 3). An alias spelling of the top is refused too, since
    # git's list below would never match a target built from it.
    $top = "$(& git -C $RepoRoot rev-parse --path-format=absolute --show-toplevel 2>$null)".Trim()
    if ($LASTEXITCODE -ne 0 -or -not $top -or (ConvertTo-Norm $top) -ne (ConvertTo-Norm $RepoRoot)) {
        throw ("-RepoRoot '$RepoRoot' is not the top of a checkout as git resolves it" +
            $(if ($top) { " ('$top')" } else { '' }) + ". Name the checkout itself. Nothing was removed.")
    }
}
$Parent = Split-Path $RepoRoot -Parent
$RepoName = Split-Path $RepoRoot -Leaf

if ($byPath -or $listing) {
    # Every registered worktree, primary first. FAIL CLOSED: an unreadable list is the same empty
    # answer as a clone with none, and must never read as permission.
    $registered = @(if ($anchorOnPrimary) { $anchorList } else { Get-RepoWorktrees $RepoRoot })
    if ($registered.Count -eq 0) {
        throw "Could not list the registered worktrees of '$RepoRoot'. Nothing was removed."
    }
    $PrimaryRoot = $registered[0].Path
    $linked = @($registered | Select-Object -Skip 1)
}

if ($listing) {
    # The class is where a worktree sits; the route is what reaches it. A sibling is a sibling of
    # $RepoRoot, the primary unless -RepoRoot named another checkout, because that is where -Name looks.
    Write-Host "Primary: $PrimaryRoot   -Name root: $RepoRoot   linked worktrees: $($linked.Count)"
    $siblingPrefix = (ConvertTo-Norm (Join-Path $Parent $RepoName)) + '-'
    # -Name's own pattern, read off the parameter rather than written out a fifth time.
    $namePattern = ($MyInvocation.MyCommand.Parameters['Name'].Attributes |
            Where-Object { $_ -is [System.Management.Automation.ValidatePatternAttribute] }).RegexPattern
    $counts = @{ sibling = 0; managed = 0; other = 0 }
    $byPathCount = 0
    foreach ($w in $linked) {
        $norm = ConvertTo-Norm $w.Path
        $leafName = ''
        # The no-further-slash test comes FIRST: only then is the leaf the whole remainder, and only
        # then is it long enough to cut. A tree below a sibling has a short leaf of its own.
        if ($norm.StartsWith($siblingPrefix) -and -not $norm.Substring($siblingPrefix.Length).Contains('/')) {
            $rest = (Split-Path $w.Path -Leaf).Substring($RepoName.Length + 1)
            if ($namePattern -and $rest -match $namePattern) { $leafName = $rest }
        }
        $isManaged = Test-UnderManagedSegment $norm
        $class = if ($leafName) { 'sibling' } elseif ($isManaged) { 'managed' } else { 'other' }
        $counts[$class]++
        $routes = @()
        if ($leafName) { $routes += '-Name' }
        if (-not $isManaged) { $routes += '-Path'; $byPathCount++ }
        $how = if ($routes) { $routes -join ',' } else { 'none' }
        $flags = @()
        if ($w.Locked) { $flags += 'locked' }
        if ($w.Prunable) { $flags += 'prunable' }
        $branch = if ($w.Branch) { $w.Branch } else { '?' }
        $flagText = if ($flags) { "  [$($flags -join ', ')]" } else { '' }
        # The column after the route is the ARGUMENT -Name takes, or '-'. It is never the branch, which
        # can differ from the directory, so `-Name <branch>` would reach a different worktree.
        $arg = if ($leafName) { $leafName } else { '-' }
        Write-Host ("{0,-8} {1,-11} {2,-24} {3,-30} {4}{5}" -f $class, $how, $arg, $branch, $w.Path, $flagText)
    }
    Write-Host "Columns: class, route(s), -Name argument ('-' for none), branch, path."
    Write-Host ("sibling {0}, managed {1}, other {2}. -Name reaches {3} of {4} and -Path reaches {5}." -f
        $counts.sibling, $counts.managed, $counts.other, $counts.sibling, $linked.Count, $byPathCount)
    Write-Host ("A 'managed' row is under .claude/worktrees, not counting a segment above the primary. -Path never removes one; the header of this " +
        "script says why.")
    return
}

if ($byPath) {
    # A COMPONENT ENDING IN A DOT OR A SPACE NAMES A DIFFERENT DIRECTORY: Windows drops both, and
    # GetFullPath, Test-Path and git all follow it.
    $parts = @($Path -split '[\\/]' | Where-Object { $_ -and $_ -ne '.' -and $_ -ne '..' })
    if (@($parts | Where-Object { $_ -match '[. ]\z' }).Count -gt 0) {
        throw ("A path component ends in a dot or a space, which Windows drops, so it would name a " +
            "different directory. Nothing was removed.")
    }
    $WorktreePath = [System.IO.Path]::GetFullPath($Path, $PWD.ProviderPath).TrimEnd('\', '/')
    if (-not (Test-Path -LiteralPath $WorktreePath)) { throw "No such worktree: $WorktreePath" }

    $there = ConvertTo-Norm $WorktreePath
    if ($there -eq (ConvertTo-Norm $PrimaryRoot)) {
        throw "'$WorktreePath' is the primary checkout. This script never removes it. Nothing was removed."
    }
    # EXACT full-path equality against git's own list, and exactly one hit. A junction, subst or 8.3
    # spelling of a real worktree is a different string, so it is refused here rather than followed.
    $entry = @($linked | Where-Object { (ConvertTo-Norm $_.Path) -eq $there })
    if ($entry.Count -ne 1) {
        Write-Host "REFUSED: '$WorktreePath' is not a registered linked worktree of $PrimaryRoot." -ForegroundColor Red
        Write-Host "List them with:  scripts\worktree\remove.ps1 -List" -ForegroundColor Red
        throw "Not a registered worktree. Nothing was removed."
    }
    $entry = $entry[0]
    Assert-NotInsideTarget $WorktreePath "Run the copy in the primary checkout ($PrimaryRoot)."

    # NOT REACHED, ON PURPOSE (BACKLOG #1038, Manager decision batch 184). The occupancy fence below
    # reads the directory a session was LAUNCHED in. A subagent under `isolation: worktree` is
    # recorded under its parent's directory (measured: 0 occupants for a live subagent's tree), and
    # its tree is one of these. A fence that fails open on a population is worse than no route to it.
    if (Test-UnderManagedSegment $there) {
        Write-Host "REFUSED: '$WorktreePath' is under .claude/worktrees, where the Claude Code harness puts its worktrees." -ForegroundColor Red
        Write-Host ("-Path never removes one: a subagent's tree there is recorded under its parent's directory, " +
            "so the occupancy check would read it as empty.") -ForegroundColor Red
        Write-Host ("If an older new.ps1 made it as a sibling of a linked worktree, remove.ps1 -RepoRoot <THAT " +
            "worktree> -Name <n> removes it. Otherwise removing it is the user's decision.") -ForegroundColor Red
        throw "Target is under .claude/worktrees. Nothing was removed."
    }

    # A worktree nested inside the target goes with it and stays registered with no directory. Remove
    # the nested ones first, deepest first. Not overridable: -Force means "discard changes", nothing else.
    $nestedTrees = @(Get-NestedWorktrees -Occupancy ([pscustomobject]@{ Worktrees = $registered }) -Path $WorktreePath)
    if ($nestedTrees.Count -gt 0) {
        Write-Host "REFUSED: '$WorktreePath' contains $($nestedTrees.Count) other registered worktree(s):" -ForegroundColor Red
        $nestedTrees | ForEach-Object { Write-Host "  $($_.Path)" -ForegroundColor Red }
        throw "Target contains another registered worktree. Remove those first. Nothing was removed."
    }

    # `locked` is git's own occupancy flag. A single --force would fail on it anyway; saying so here
    # names the reason instead of an exit code.
    if ($entry.Locked) {
        $lockWhy = if ($entry.LockReason) { " ($($entry.LockReason))" } else { '' }
        throw "'$WorktreePath' is locked$lockWhy. That is git's own in-use flag. Nothing was removed."
    }
}
else {
    $WorktreePath = Join-Path $Parent "$RepoName-$Name"
    # Read from the clone's own list, never from the target, so a directory that is not this clone's
    # worktree is refused before any git call runs inside it.
    $nameRegistered = @(if ($anchorOnPrimary) { $anchorList } else { Get-RepoWorktrees $RepoRoot })
    if ($nameRegistered.Count -eq 0) {
        throw "Could not list the registered worktrees of '$RepoRoot'. Nothing was removed."
    }
    $linkedNorms = @($nameRegistered | Select-Object -Skip 1 | ForEach-Object { ConvertTo-Norm $_.Path })
    if (-not (Test-Path $WorktreePath)) { throw "No such worktree: $WorktreePath" }
    # The target must be a registered LINKED worktree of this clone. A directory that only sits at the
    # sibling path, such as a separate clone beside the primary, would have every read below asked of
    # the wrong repository's refs and registries.
    if (@($linkedNorms | Where-Object { $_ -eq (ConvertTo-Norm $WorktreePath) }).Count -ne 1) {
        throw "'$WorktreePath' is not a registered linked worktree of '$RepoRoot'. Nothing was removed."
    }
    Assert-NotInsideTarget $WorktreePath "Run a copy in another checkout of this clone, such as $RepoRoot."
    # A worktree registered INSIDE the target goes with it, and a harness tree under the target's own
    # .claude/worktrees is one: a session launched in the target puts its subagents there. Refused as
    # on -Path, and for the same reason not overridable.
    $nestedTrees = @(Get-NestedWorktrees -Occupancy ([pscustomobject]@{ Worktrees = $nameRegistered }) -Path $WorktreePath)
    if ($nestedTrees.Count -gt 0) {
        Write-Host "REFUSED: '$WorktreePath' contains $($nestedTrees.Count) other registered worktree(s):" -ForegroundColor Red
        $nestedTrees | ForEach-Object { Write-Host "  $($_.Path)" -ForegroundColor Red }
        throw "Target contains another registered worktree. Remove those first. Nothing was removed."
    }
}

# Every git call that is not aimed at the target itself. On -Path it is the primary, so nothing here
# stands in a checkout that is about to go.
$GitRoot = if ($byPath) { $PrimaryRoot } else { $RepoRoot }

# THE SPELLINGS A RECORD MAY NAME THIS WORKTREE BY, computed once and used by every check that
# matches a record to this tree: the claim refusal, the allocation guard, and the claim report after
# the removal. So no two of them can disagree about which tree this is. Both routes match the
# resolved path and `rev-parse --show-toplevel` run inside the tree, which is the spelling alloc.ps1
# and claim.ps1 record. It has to be read now: after the removal there is no tree to ask.
# A JUNCTION ALIAS OF THE TREE IS NOT MATCHED (vault BACKLOG #2985, part B item 2): claim.ps1 records
# the toplevel git prints, so no route found writes one.
# MATCH ON THE FULL NORMALISED PATH AND NOTHING ELSE: no leaf name, no prefix, no StartsWith. A record
# of a DIFFERENT, living worktree must never be taken for this one.
$ownTop = "$(& git -C $WorktreePath rev-parse --path-format=absolute --show-toplevel 2>$null)".Trim()
if ($LASTEXITCODE -ne 0) { $ownTop = '' }
$targetNorms = @(@($WorktreePath, $ownTop) | Where-Object { $_ } | ForEach-Object { ConvertTo-Norm $_ } | Sort-Object -Unique)

# A DETACHED HEAD WHOSE COMMIT NO REF HOLDS is lost with the worktree: removal deletes the HEAD reflog
# too, so nothing reaches it afterwards. -Force does not override it -- -Force means
# "discard changes", nothing else. The shape is the vault remove.ps1's (vault PR 2125). Refs are read
# with --glob=refs/*, not --all, which would add this worktree's own HEAD and so never find anything
# at risk.
& git -C $WorktreePath symbolic-ref -q HEAD *> $null
if ($LASTEXITCODE -ne 0) {
    $head = "$(& git -C $WorktreePath rev-parse --verify --quiet HEAD 2>$null)".Trim()
    if ($LASTEXITCODE -ne 0 -or -not $head) {
        throw "Could not read the detached HEAD of '$WorktreePath'. Nothing was removed."
    }
    $unheld = "$(& git -C $GitRoot rev-list --count $head --not @transientRefExcludes --glob=refs/* 2>$null)".Trim()
    if ($LASTEXITCODE -ne 0 -or $unheld -notmatch '^\d+$') {
        throw "Could not tell whether the detached HEAD $head is held by a ref. Nothing was removed."
    }
    if ([int]$unheld -gt 0) {
        Write-Host "Keep them first, for example:  git -C `"$GitRoot`" branch <name> $head" -ForegroundColor Red
        throw ("'$WorktreePath' is detached at $head, and $unheld commit(s) there are held by no ref. " +
               "Removing it would leave them in no ref and no reflog. Nothing was removed.")
    }
}

# ON BOTH ROUTES (-Name since vault BACKLOG #5648, #8225 item 9).
& {
    # THE HEAD REFLOG GOES WITH THE WORKTREE, and the check above reads only the commit HEAD is on now.
    # A commit made on a detached HEAD before switching back to a branch is held by that reflog alone.
    # The vault copy documents this as a gap; both routes refuse it. -Force does not override it. A
    # commit a branch's own reflog still holds, an amended one for example, is counted here too: this
    # cannot tell the two apart, so it refuses. A script block rather than an `if`, so its variables
    # stay inside it.
    $logTips = @(& git -C $WorktreePath reflog show --format=%H HEAD 2>$null |
            Where-Object { $_ -match '\A[0-9a-f]{40,64}\z' })
    if ($LASTEXITCODE -ne 0) {
        throw "Could not read the HEAD reflog of '$WorktreePath' (exit $LASTEXITCODE). Nothing was removed."
    }
    # THE TREE'S OWN PER-WORKTREE REFS GO WITH IT TOO. refs/worktree/*, refs/bisect/* and
    # refs/rewritten/* live in this worktree's admin directory, and the primary's `--glob=refs/*` below
    # reads the PRIMARY's copies of those namespaces, never this tree's. So what they point at is
    # checked the same way as the reflog. Read from INSIDE the target, which is the only place they
    # resolve.
    $ownRefTips = @(& git -C $WorktreePath for-each-ref '--format=%(objectname)' refs/worktree/ refs/bisect/ refs/rewritten/ 2>$null |
            Where-Object { $_ -match '\A[0-9a-f]{40,64}\z' })
    if ($LASTEXITCODE -ne 0) {
        throw "Could not read the per-worktree refs of '$WorktreePath' (exit $LASTEXITCODE). Nothing was removed."
    }
    $logTips = @(@($logTips) + @($ownRefTips) | Sort-Object -Unique)
    # The tips ride on one command line, which has a length limit. Past it, refuse rather than sample.
    if ($logTips.Count -gt 400) {
        throw ("The HEAD reflog and per-worktree refs of '$WorktreePath' name $($logTips.Count) commits, " +
            "more than this route checks. Nothing was removed.")
    }
    # ON -Name WITHOUT -DeleteBranch THE BRANCH STAYS, and its own reflog lives in the common dir, so
    # a commit that reflog holds (an amend, a rebase) survives the removal and is not counted. -Path is
    # unchanged: it reaches checkouts the caller did not make. A branch reflog that cannot be read, or
    # is longer than the cap, is used as far as it goes, which only makes this stricter. The cap is
    # 100, not 400, because these ride on the same command line as up to 400 tips below.
    $branchKept = @()
    if (-not $byPath -and -not $DeleteBranch) {
        $ownBranch = "$(& git -C $WorktreePath symbolic-ref -q HEAD 2>$null)".Trim()
        if ($LASTEXITCODE -eq 0 -and $ownBranch -like 'refs/heads/*') {
            $branchKept = @(& git -C $GitRoot reflog show --format=%H $ownBranch 2>$null |
                    Where-Object { $_ -match '\A[0-9a-f]{40,64}\z' } | Select-Object -Unique -First 100)
        }
    }
    if ($logTips.Count -gt 0) {
        $looseCommits = @(& git -C $GitRoot rev-list @logTips --not @transientRefExcludes --glob=refs/* @branchKept 2>$null)
        if ($LASTEXITCODE -ne 0) {
            throw ("Could not tell whether a ref holds the commits in the HEAD reflog and per-worktree " +
                "refs of '$WorktreePath'. Nothing was removed.")
        }
        if ($looseCommits.Count -gt 0) {
            Write-Host ("REFUSED: the HEAD reflog or a per-worktree ref of '$WorktreePath' holds " +
                "$($looseCommits.Count) commit(s) that no shared ref holds:") -ForegroundColor Red
            $looseCommits | Select-Object -First 5 | ForEach-Object { Write-Host "  $_" -ForegroundColor Red }
            Write-Host "Keep one with:  git -C `"$GitRoot`" branch <name> <commit>" -ForegroundColor Red
            throw "Removing it would delete that reflog and leave those commits in no ref. Nothing was removed."
        }
    }
}

if ($byPath) {
    # The occupancy fence. The registry is found under $env:USERPROFILE, and CLAUDE_CONFIG_DIR below,
    # which is how the tests point it at a fixture.
    #
    # UNREADABLE REFUSES; READABLE AND EMPTY CLEARS (Manager decision, batch 184, ported from the
    # vault copy). occupancy.ps1 reports Available false in both cases. An unreadable registry,
    # meaning no registry at all, a record that cannot be placed, or an enumeration that failed, could
    # hide a session in the target. A registry that was read and holds no record at all is what every
    # session exiting cleanly leaves, and nobody is recorded in the target.
    #
    # THE REGISTRY IS LISTED A SECOND TIME, INDEPENDENTLY, AND ON EVERY RUN. The enumeration beneath
    # the receipt lists with -ErrorAction SilentlyContinue, and Get-ClaudeConfigRoots drops a root
    # whose `sessions` Test-Path is false, which is also what access-denied returns. So a root it could
    # not read reads as a root with nothing in it. This listing walks every .claude* directory under
    # USERPROFILE through Get-EntriesOrThrow: any error refuses, and a different root count refuses,
    # because the two reads then disagree. NOT Get-ChildItem -ErrorAction Stop, which lists a
    # directory this user may not read as empty and does not throw (vault BACKLOG #2985, item 15).
    # A `sessions` entry that is not a directory refuses by name: the receipt counts it as a root, and
    # no session of that root can register there (item 4).
    #
    # THE CALLER'S OWN CONFIG ROOT IS READ TOO WHEN IT IS NOT ONE OF THOSE (item 6). CLAUDE_CONFIG_DIR
    # can name any directory, and the sessions sharing it are then invisible to a listing of
    # USERPROFILE. So that root joins both reads. A session on some OTHER root outside USERPROFILE is
    # still not seen: nothing on this machine lists the roots in use.
    #
    # A RECORD WHOSE RUNNING PROCESS STARTED BEFORE ITS startedAt READS AS LIVE HERE (item 9). The
    # registry's default reads such a record as STALE, which vetoes nothing. The skew is unbounded
    # here, so only a process started AFTER the record's startedAt reads as a reused pid. The
    # receipt also matches sessions against the worktree list read above, not a second read (item 5).
    $pinRoot = ''
    if ($env:CLAUDE_CONFIG_DIR) {
        if (-not [System.IO.Path]::IsPathFullyQualified($env:CLAUDE_CONFIG_DIR)) {
            throw "CLAUDE_CONFIG_DIR is the relative path '$env:CLAUDE_CONFIG_DIR', so its session registry cannot be placed. Occupancy unknown. Nothing was removed."
        }
        # A root holding a backtick, [, ], * or ? refuses. The registry reads every path literally
        # (session-registry.ps1, vault BACKLOG #2985).
        if ($env:CLAUDE_CONFIG_DIR -match '[\[\]*?`]') {
            throw "CLAUDE_CONFIG_DIR '$env:CLAUDE_CONFIG_DIR' holds a wildcard character or a backtick, which this route refuses rather than read. Occupancy unknown. Nothing was removed."
        }
        # TrimEndingDirectorySeparator keeps a drive root whole: `D:` alone would name D:'s cwd.
        $pin = [System.IO.Path]::TrimEndingDirectorySeparator([System.IO.Path]::GetFullPath($env:CLAUDE_CONFIG_DIR))
        $underHome = $env:USERPROFILE -and ((Split-Path $pin -Leaf) -like '.claude*') -and
            ((ConvertTo-Norm (Split-Path $pin -Parent)) -eq (ConvertTo-Norm $env:USERPROFILE))
        if (-not $underHome -and (Test-PresentOrThrow (Join-Path $pin 'sessions') 'the session registry CLAUDE_CONFIG_DIR names')) {
            $pinRoot = $pin
        }
    }
    $occArgs = @{ Repo = $PrimaryRoot; Worktrees = $registered; StartSkewMinutes = [int]::MaxValue }
    if ($pinRoot) { $occArgs.ConfigRoot = @(@(Get-ClaudeConfigRoots) + $pinRoot) }
    $occ = Get-WorktreeOccupancy @occArgs
    $listedRoots = 0
    $listedRecords = 0
    $listingError = ''
    try {
        if (-not $env:USERPROFILE) { throw 'USERPROFILE is not set' }
        $homes = Get-EntriesOrThrow $env:USERPROFILE 'config roots' '.claude*'
        $rootDirs = @($homes | Where-Object { $_ -is [System.IO.DirectoryInfo] } | ForEach-Object { $_.FullName })
        if ($pinRoot) { $rootDirs += $pinRoot }
        foreach ($d in $rootDirs) {
            $registry = Get-EntriesOrThrow $d 'registry entries' 'sessions' | Select-Object -First 1
            if (-not $registry) { continue }
            if ($registry -isnot [System.IO.DirectoryInfo]) {
                throw "'$($registry.FullName)' is not a directory, so no session of that config root can be read"
            }
            $listedRoots++
            $listedRecords += @(Get-EntriesOrThrow $registry.FullName 'session records' '*.json' -FilesOnly).Count
        }
    }
    # Never empty, so an exception with no message cannot read as a clean listing.
    catch { $listingError = "the second listing failed: $($_.Exception.Message)" }
    # A record count that differs means the receipt read a different set of records, so a receipt
    # that is available cannot clear.
    # An unavailable receipt clears only as readable-empty below, which needs both counts at zero.
    $why = if ($listingError) { $listingError }
    elseif ($listedRoots -ne $occ.RootsExamined) {
        "the receipt examined $($occ.RootsExamined) registry root(s) and a second listing found $listedRoots" }
    elseif ($occ.Available -and ($listedRecords -ne $occ.RecordsExamined)) {
        "the receipt examined $($occ.RecordsExamined) session record(s) and a second listing found $listedRecords" }
    if ($why) {
        Write-Host "REFUSED: the session registry could not be listed consistently: $why." -ForegroundColor Red
        throw "Occupancy unknown. Nothing was removed."
    }
    # Readable and empty: both reads found no record in any root, and nothing failed to parse.
    $readableEmpty = (-not $occ.Available) -and $occ.RegistryRead -and $occ.RootsExamined -gt 0 -and
        $occ.RecordsUnplaceable -eq 0 -and $occ.RecordsExamined -eq 0 -and $listedRecords -eq 0
    if (-not $occ.Available -and -not $readableEmpty) {
        Write-Host ("REFUSED: the session registry could not clear '$WorktreePath': $($occ.Detail) " +
            "(roots $($occ.RootsExamined), records $($occ.RecordsExamined), faults $($occ.RecordsUnplaceable)).") -ForegroundColor Red
        throw "Occupancy unknown. Nothing was removed."
    }
    $who = @(Get-WorktreeOccupants -Occupancy $occ -Path $WorktreePath -IncludeNested)
    if ($who.Count -gt 0) {
        Write-Host "REFUSED: $($who.Count) session(s) are recorded in '$WorktreePath':" -ForegroundColor Red
        $who | ForEach-Object { Write-Host "  $($_.State) $($_.Short) pid $($_.Pid) cwd $($_.Cwd)" -ForegroundColor Red }
        throw "Target is occupied. Nothing was removed."
    }
}

# --- IN-USE SIGNALS THAT DO NOT DEPEND ON WHERE A SESSION WAS LAUNCHED, ON BOTH ROUTES -------------
#
# THE -Path FENCE ABOVE IS BLIND TO MOST OF WHAT THIS SCRIPT REACHES, and that was measured, not
# feared. It reads the directory a session was LAUNCHED in. A subagent Builder is recorded under its
# parent's directory, and so is any session that works in a tree by absolute path. Read off this
# machine's live registry on 2026-10-05: of 18 live records, 17 sat under .claude/worktrees and 1
# in the primary. NONE sat in any of the 158 trees -Path reaches, while nine sibling trees of a
# running batch held 14 claims and fresh git state. With the fence alone, six of those nine
# would have been removed under their Builders. (Found by the Lander's review of PR 2014.)
#
# -Name HAD NONE OF THESE (vault BACKLOG #2988). A session can run it, and a sibling that held a
# claim and untracked work was removed with exit 0. So the signals below run on both routes. Neither
# is overridable by -Force, which means "discard changes" and nothing else. An operator who must
# remove such a tree now uses git from a plain terminal.
#
# SIGNAL ONE: A WORK CLAIM. claim.ps1 records the worktree that took a key, whoever launched the
# session. A tree that still holds a claim is work in flight: a Builder's claim on built work
# stays until the Lander releases it at landing.
# CANNOT-TELL REFUSES: a claim file that will not parse might name this tree.
#
# THE REGISTRY IS FOUND THE WAY claim.ps1 FINDS IT (vault BACKLOG #2985, part B item 3). claim.ps1
# reads mefor.claimsRoot in the tree that holds the claim, which for a claim naming this target is
# the target, and follows it ONE hop to that repository's common dir. Reading only this clone's
# own registry would be blind to every claim once the setting is made. The clone's own registry is
# read AS WELL: a claim taken before the setting was made, or by an older claim.ps1, is there.
# THIS REPOSITORY'S SHARED ROOT, resolved and probed ONCE, here, for both claims/ and alloc/
# (docs/COORD-SHARED-ROOT.md). The target worktree and $GitRoot share one common dir, so either names
# the same root. A resolver error leaves both registries unknown, so it refuses on both routes before
# either is read (vault BACKLOG #2985, item 11). One refusal for both: a later one for the allocation
# registry alone could never fire, because this one has already stopped the run.
$ownShared = Resolve-CoordSharedRoot -From $GitRoot
if ($ownShared.Error) {
    throw ("The coordination registries of '$GitRoot' could not be resolved ($($ownShared.Error)), so its " +
        "claims and allocations are unknown. Nothing was removed.")
}

function Get-TargetClaimsDirs {
    $setting = "$(& git -C $WorktreePath config --get mefor.claimsRoot 2>$null)".Trim()
    # Exit 1 is "not set". Anything else is a config git could not read, which could hide the key.
    $code = $LASTEXITCODE
    if ($code -ne 0 -and $code -ne 1) {
        throw "git could not read mefor.claimsRoot in '$WorktreePath' (exit $code), so claims are unknown. Nothing was removed."
    }
    $dirs = @(Join-Path $ownShared.Path 'claims')
    if ($code -eq 0 -and $setting) {
        # claim.ps1 hands the value to git as it stands, so a relative one resolves against the
        # caller's shell. Nothing here can tell which shell that was.
        if (-not [System.IO.Path]::IsPathFullyQualified($setting)) {
            throw ("mefor.claimsRoot in '$WorktreePath' is the relative path '$setting', which claim.ps1 resolves " +
                "against its caller's directory. Claims are unknown. Nothing was removed.")
        }
        $rootTop = "$(& git -C $setting rev-parse --path-format=absolute --show-toplevel 2>$null)".Trim()
        if ($LASTEXITCODE -ne 0 -or -not $rootTop) {
            throw ("mefor.claimsRoot in '$WorktreePath' names '$setting', which is not a git repository, so " +
                "claims are unknown. Nothing was removed.")
        }
        $hop = Resolve-CoordDir -From $rootTop -Kind 'claims'
        if ($hop.Error) {
            throw "the claim registry of '$rootTop' could not be resolved ($($hop.Error)), so claims are unknown. Nothing was removed."
        }
        $dirs += $hop.Path
    }
    return @($dirs | Sort-Object -Unique { ConvertTo-Norm $_ })
}

# A claims or allocation registry, read with the nightly removal's readers but not its exact rule
# (vault BACKLOG #2985, added item 1): $false only when it is CONFIRMED absent, which
# Test-ConfirmedGoneOrThrow decides by listing the nearest folder above it, so a registry under a dead
# link or an unreachable share is not "no records". The nightly also requires the folder above to be
# there (Test-RegistryPresentOrThrow); this does not, because a clone that never used coordination has
# no such folder. A clone with no coordination folder at all still reads as absent, because its git dir
# lists without it. $true means "there; list it", and the caller MUST list through Get-EntriesOrThrow:
# a plain FILE there returns $true so that listing refuses it with "Could not list ..."
# (test_a_registry_path_whose_listing_throws_refuses). Anything carrying a reparse point (a junction,
# a symlink of either kind, a mount point or a cloud placeholder) is refused from its own attributes
# at the time of this read, without being followed.
function Test-RegistryDirPresent([string]$Dir, [string]$What) {
    $item = Get-ItemOrThrow $Dir $What
    if (-not $item) {
        if (Test-ConfirmedGoneOrThrow $Dir $What -Plain) { return $false }
        throw "$What ('$Dir') appeared while it was being read, so what it holds is unknown. Nothing was removed."
    }
    if ($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) {
        throw "$What ('$Dir') is a link or another reparse point, not a plain directory, so what it holds is unknown. Nothing was removed."
    }
    return $true
}

# Every claim file in every registry this target's claims can be in, or none.
function Read-TargetClaims {
    foreach ($d in $claimsDirs) {
        if (Test-RegistryDirPresent $d 'the claims directory') { Read-ClaimFiles $d }
    }
}

# One claim or allocation record file: Record is the parsed object, Holder the normalised worktree it
# names, or '' with Problem saying why it cannot be matched. ONE record per file, with a non-blank
# string worktree, is the only shape claim.ps1 and alloc.ps1 write; any other shape might hide this
# tree, so it is a cannot-tell (vault BACKLOG #2985, item 16).
#
# Tombstone marks, with Problem kept, EXACTLY the ownerless record tombstone-retired-backlog-allocator.ps1
# writes (BACKLOG #1829): boolean `tombstone` true, `worktree` and `branch` both "". Without it every
# engine removal needed -AllowOrphanedAllocations, which also hides a REAL at-risk allocation. Only the
# allocation guard reads it; any near miss stays a cannot-tell (tests/test_worktree_remove.py).
function Read-RecordFile([System.IO.FileSystemInfo]$File) {
    $c = $null
    $problem = ''
    $tombstone = $false
    try { $c = Read-CoordText $File.FullName | ConvertFrom-Json -NoEnumerate -ErrorAction Stop }
    catch { $problem = 'does not parse' }
    if (-not $problem) {
        if ($c -isnot [System.Management.Automation.PSCustomObject]) { $problem = 'is not one JSON object' }
        elseif ($c.worktree -isnot [string] -or [string]::IsNullOrWhiteSpace($c.worktree)) {
            $problem = 'names no worktree'
            $tombstone = ($c.tombstone -is [bool]) -and $c.tombstone -and
                ($c.worktree -is [string]) -and ($c.worktree -eq '') -and
                ($c.branch -is [string]) -and ($c.branch -eq '')
        }
    }
    if ($problem) { return [pscustomobject]@{ Name = $File.Name; Record = $null; Holder = ''; Problem = $problem; Tombstone = $tombstone; Elsewhere = $false } }
    # ELSEWHERE: written on another machine, so its path names that machine's disk and can never be
    # this tree, however the strings compare (docs/COORD-SHARED-ROOT.md). No `host` is this machine.
    $elsewhere = -not (Test-CoordRecordIsHere $c)
    [pscustomobject]@{ Name = $File.Name; Record = $c; Holder = (ConvertTo-Norm $c.worktree); Problem = ''; Tombstone = $tombstone; Elsewhere = $elsewhere }
}

function Read-ClaimFiles([string]$Dir) {
    foreach ($f in @(Get-EntriesOrThrow $Dir 'claims' '*.json' -FilesOnly | Sort-Object Name)) {
        $r = Read-RecordFile $f
        $r | Add-Member -NotePropertyName Key -NotePropertyValue $(if ($r.Record) { [string]$r.Record.key } else { '' }) -PassThru
    }
}

$claimsDirs = @(Get-TargetClaimsDirs)
$claimFiles = @(Read-TargetClaims)
if ($claimFiles.Count -gt 0) {
    $heldKeys = @($claimFiles | Where-Object { $_.Holder -and -not $_.Elsewhere -and $targetNorms -contains $_.Holder } | ForEach-Object { $_.Key })
    $claimsUnreadable = @($claimFiles | Where-Object { $_.Problem })
    if ($heldKeys.Count -gt 0 -or $claimsUnreadable.Count -gt 0) {
        if ($heldKeys.Count -gt 0) {
            Write-Host ("REFUSED: '$WorktreePath' still holds $($heldKeys.Count) work claim(s): " +
                "$($heldKeys -join ', ').") -ForegroundColor Red
            Write-Host ("A held claim means the work is in flight or has not landed. It is released from " +
                "that worktree with claim.ps1 -Release, or by the Lander when the work lands.") -ForegroundColor Red
        }
        foreach ($u in $claimsUnreadable) {
            Write-Host "REFUSED: claim file $($u.Name) $($u.Problem), so it might name this worktree." -ForegroundColor Red
        }
        throw "Target still holds a work claim, or a claim file could not be matched. Nothing was removed."
    }
}

# SIGNAL TWO: RECENT ACTIVITY. Six hours is a judgement, not a measurement: long enough to cover a
# Builder between its last commit and the end of its checks, short enough that yesterday's trees are
# reachable. A clock that makes the newest write look like the future reads as recent, and refuses.
#
# IN THE TREE'S OWN GIT DIRECTORY: every commit, checkout, merge and fetch rewrites a file there. The
# index is left out on purpose: a read-only `git status` can rewrite it, and a staged change leaves
# the tree dirty anyway. Also left out: `gitdir` and `commondir`. They are pointers, not activity, and
# git's own source rewrites the `gitdir` pointer when a linked tree older than a day is merely
# opened. The checks above open this tree, so counting that file would make every old tree look
# written-to just now. git 2.55.0.windows.5 was not seen to do it; another version may.
$quietHours = 6
$ownGitDir = "$(& git -C $WorktreePath rev-parse --absolute-git-dir 2>$null)".Trim()
if ($LASTEXITCODE -ne 0 -or -not $ownGitDir) {
    throw "Could not find the git directory of '$WorktreePath', so its last activity is unknown. Nothing was removed."
}
$stateFiles = @(Get-EntriesOrThrow $ownGitDir 'git state files' -FilesOnly |
        Where-Object { $_.Name -notlike 'index*' -and $_.Name -notin @('gitdir', 'commondir') })
$headLog = Join-Path $ownGitDir 'logs/HEAD'
if (Test-PresentOrThrow $headLog 'the HEAD reflog') { $stateFiles += Get-Item -LiteralPath $headLog -Force -ErrorAction Stop }
if ($stateFiles.Count -eq 0) {
    throw "The git directory of '$WorktreePath' holds no state file to date. Nothing was removed."
}

# IN THE WORKING TREE (vault BACKLOG #2985, part B item 1). A worker whose claim names a DIFFERENT
# tree, in a reused tree, that has only read files and run tests leaves no git trace at all. What it
# does leave: pytest rewrites .pytest_cache on every run, and anything created or deleted directly
# under the root changes the root's own write time. So the root, every entry directly under it, and
# everything in the small caches worktree-gates.ps1 Get-WorkingTreeActivity reads are read, from its
# own list, $WORKING_TREE_ACTIVITY_CACHES (.mypy_cache since BACKLOG #5603: a mypy run rewrites it and
# nothing else). The worktree's
# `.git` file is a pointer, like `gitdir`.
# A cache too big to read to the end cannot be dated, so it refuses rather than samples. The cap is
# worktree-gates.ps1's, the one Get-WorkingTreeActivity reads to. This counts files and folders where
# that counts files, so a tree the other removals cannot date is not dated here either (#8251 item
# 45: this copy capped at 5000). A lost cap refuses.
$treeCacheCap = $WORKING_TREE_ACTIVITY_CACHE_CAP
if (-not ($treeCacheCap -is [int]) -or $treeCacheCap -lt 1) {
    throw "The cache cap (worktree-gates.ps1) is not set, so the tree's last activity is unknown. Nothing was removed."
}
# A lost list would date no cache, so a tree a test run just wrote to would read quiet.
if (-not $WORKING_TREE_ACTIVITY_CACHES) {
    throw "The list of caches to date (worktree-gates.ps1) is not set, so the tree's last activity is unknown. Nothing was removed."
}
$treeFiles = @(Get-Item -LiteralPath $WorktreePath -Force -ErrorAction Stop)
$treeFiles += @(Get-EntriesOrThrow $WorktreePath 'working-tree entries' | Where-Object { $_.Name -ne '.git' })
foreach ($cacheName in $WORKING_TREE_ACTIVITY_CACHES) {
    $cache = $treeFiles | Where-Object { $_.Name -eq $cacheName -and $_ -is [System.IO.DirectoryInfo] -and
        -not ($_.Attributes -band [System.IO.FileAttributes]::ReparsePoint) } | Select-Object -First 1
    if (-not $cache) { continue }
    $inCache = @(Get-EntriesOrThrow $cache.FullName 'cache entries' -Recurse -Max $treeCacheCap)
    if ($inCache.Count -gt $treeCacheCap) {
        throw ("'$($cache.FullName)' holds more than $treeCacheCap entries, more than this script dates, so the " +
            "tree's last activity is unknown. Nothing was removed.")
    }
    $treeFiles += $inCache
}

foreach ($signal in @(
        @{ Files = $stateFiles; Where = 'git last wrote to'; What = 'Something committed, checked out or fetched there recently' },
        @{ Files = $treeFiles; Where = 'a file was last written in the working tree of'; What = 'Something wrote files there recently, a test run for one' })) {
    $newest = $null
    foreach ($f in $signal.Files) { if (-not $newest -or $f.LastWriteTimeUtc -gt $newest.LastWriteTimeUtc) { $newest = $f } }
    $quietFor = [DateTime]::UtcNow - $newest.LastWriteTimeUtc
    if ($quietFor.TotalHours -lt $quietHours) {
        Write-Host ("REFUSED: $($signal.Where) '$WorktreePath' $([int][Math]::Max(0, $quietFor.TotalMinutes)) " +
            "minute(s) ago ($($newest.Name)), inside the $quietHours-hour quiet period.") -ForegroundColor Red
        Write-Host ("$($signal.What), and no check here can tell whether it has finished.") -ForegroundColor Red
        throw "Target was active recently. Nothing was removed."
    }
}

# SIGNAL THREE: RECENT UNCOMMITTED WORK, DATED PATH BY PATH (vault BACKLOG #1017, owner point (iv),
# and #2554 finding 3). The working-tree signal above dates the root and the entries directly under
# it, so an edit two folders down moves none of them. A subagent's tree is invisible to the session
# registry, and a subagent with no claim that has not committed leaves only that edit. So every path
# git status lists as pending, untracked files one by one, is dated, and one written inside the
# quiet period refuses WHATEVER -Force SAYS. -Force still discards older work, so an owner can clear
# an abandoned tree.
#
# EACH PATH AND EVERY FOLDER ABOVE IT, up to the root. A moved or renamed file keeps its own old write
# time, and a deleted one has none, but creating, deleting or moving an entry rewrites the folder
# that holds it. So a rename's source is dated through its folders too.
#
# WHAT THIS DOES NOT DATE, at least: ignored files; files flagged skip-worktree or assume-unchanged;
# a `git add` of an older edit, since the index is left out for the reason given above; and the
# working files inside a nested repository, which git lists as one folder. A nested repository's
# own git state is dated below. A path git lists that cannot be dated refuses: a name Windows reads
# differently from git, for one. Past the cap nothing is sampled, and no switch overrides that.
$pendingCap = 5000
$rawPending = $null
$pendingCode = 0
$savedEncoding = [Console]::OutputEncoding
$encodingSet = $false
try {
    # -z prints each path raw, so no quoting rule stands between git's spelling and the file. UTF-8
    # for this one call, because a name outside the console's page would decode to another string.
    # A host with no console may refuse the setter; then such a name fails to date, and refuses.
    try { [Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false); $encodingSet = $true } catch {}
    # stderr is kept: git skips a folder it cannot open, says so there, and still exits 0.
    $rawPending = @(& git -C $WorktreePath --no-optional-locks status --porcelain -z --untracked-files=all 2>&1)
    $pendingCode = $LASTEXITCODE
}
finally { if ($encodingSet) { [Console]::OutputEncoding = $savedEncoding } }
if ($pendingCode -ne 0) {
    throw "git status failed in '$WorktreePath' (exit $pendingCode), so its pending work is unknown. Nothing was removed."
}
$unopened = @($rawPending | Where-Object { $_ -is [System.Management.Automation.ErrorRecord] -and "$_" -match 'could not open' })
if ($unopened.Count -gt 0) {
    Write-Host "REFUSED: git could not read part of '$WorktreePath': $($unopened[0])" -ForegroundColor Red
    throw "Pending work under an unreadable folder is unknown. Nothing was removed."
}
# The -join puts back a path holding a newline, which PowerShell split into two elements.
$fields = @((@($rawPending | Where-Object { $_ -isnot [System.Management.Automation.ErrorRecord] }) -join "`n") -split "`0")
$toDate = [System.Collections.Generic.List[pscustomobject]]::new()
# Every git repository inside the tree that git status does not read into, by path relative to it.
$nestedRepos = [ordered]@{}
for ($i = 0; $i -lt $fields.Count; $i++) {
    if ($fields[$i].Length -lt 4) { continue }   # `XY <path>`, so 4 is the shortest real entry
    $xy = $fields[$i].Substring(0, 2)
    $rel = $fields[$i].Substring(3)
    $toDate.Add([pscustomobject]@{ Rel = $rel.TrimEnd('/'); MayBeGone = $xy.Contains('D') })
    # With every untracked file listed, only a nested git repository still shows as a folder.
    if ($xy -eq '??' -and $rel.EndsWith('/')) { $nestedRepos[$rel.TrimEnd('/')] = 'an untracked git repository inside the tree' }
    # A rename or copy carries its source as the next field.
    if ($xy -match '[RC]') {
        $i++
        if ($i -lt $fields.Count -and $fields[$i]) { $toDate.Add([pscustomobject]@{ Rel = $fields[$i]; MayBeGone = $true }) }
    }
    if ($toDate.Count -gt $pendingCap) {
        throw ("git status lists more than $pendingCap pending paths in '$WorktreePath', more than this script " +
            "dates, so the tree's last activity is unknown. Nothing was removed.")
    }
}
$rootLength = $WorktreePath.TrimEnd('\', '/').Length
$datedFolders = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
$pendingLinks = [System.Collections.Generic.List[string]]::new()
foreach ($p in $toDate) {
    $full = Join-Path $WorktreePath $p.Rel
    $stamps = @()
    $why = ''
    try {
        if (-not $p.MayBeGone -or (Test-PresentOrThrow $full 'a pending path')) {
            $stamps += Get-Item -LiteralPath $full -Force -ErrorAction Stop
        }
        # A folder already dated had its own folders dated with it.
        $dir = Split-Path $full -Parent
        while ($dir.TrimEnd('\', '/').Length -gt $rootLength -and $datedFolders.Add($dir)) {
            if (Test-PresentOrThrow $dir 'a pending folder') { $stamps += Get-Item -LiteralPath $dir -Force -ErrorAction Stop }
            $dir = Split-Path $dir -Parent
        }
    }
    # Never empty, so an exception with no message cannot read as a dated path.
    catch { $why = "$($_.Exception.GetType().Name): $($_.Exception.Message)" }
    if ($why) {
        Write-Host "REFUSED: git lists '$($p.Rel)' in '$WorktreePath' as pending, and it cannot be dated ($why)." -ForegroundColor Red
        throw "Pending work of unknown age. Nothing was removed."
    }
    foreach ($s in $stamps) {
        # Read by -Discard, which cannot park through a link: git reads through a junction and would
        # park what lies outside the tree.
        if ($s.Attributes -band [System.IO.FileAttributes]::ReparsePoint) {
            $pendingLinks.Add([System.IO.Path]::GetRelativePath($WorktreePath, $s.FullName).Replace('\', '/'))
        }
        $age = [DateTime]::UtcNow - $s.LastWriteTimeUtc
        if ($age.TotalHours -ge $quietHours) { continue }
        $by = [System.IO.Path]::GetRelativePath($WorktreePath, $s.FullName).Replace('\', '/')
        Write-Host ("REFUSED: '$($p.Rel)' in '$WorktreePath' is uncommitted, and '$by' was written " +
            "$([int][Math]::Max(0, $age.TotalMinutes)) minute(s) ago, inside the $quietHours-hour quiet period.") -ForegroundColor Red
        Write-Host ("Something may still be working on it. -Force does not override this; it discards only " +
            "work older than the quiet period.") -ForegroundColor Red
        throw "Target holds recent uncommitted work. Nothing was removed."
    }
}

# EVERY IGNORED ENTRY, read on both routes: the -Path list below refuses from it, and the clone check
# reads it.
$statusLines = @(& git -C $WorktreePath --no-optional-locks status --porcelain --ignored --untracked-files=normal 2>$null)
if ($LASTEXITCODE -ne 0) {
    throw "git status failed in '$WorktreePath' (exit $LASTEXITCODE), so its changes are unknown. Nothing was removed."
}

# A CLONE INSIDE A TOLERATED DIRECTORY (vault BACKLOG #1017, owner point (i)). Git lists an ignored
# directory as one line and never reads inside it, so the -Path exception lets the whole of it go.
# pip's `-e git+...` clones each package into .venv/src/<pkg> with its own .git, and a hand-made or
# linked-in clone can sit at node_modules/<pkg>. Either can hold commits no other ref has. Every
# ignored .venv, venv and node_modules git lists is read, at any depth, one level down (two under an
# @scope), no deeper. A link is not followed: git does not delete through one (measured, below).
# Other ignored directories are not searched.
function Get-PlainSubfolders([string]$Dir, [string]$What) {
    @(Get-EntriesOrThrow $Dir $What | Where-Object {
            $_ -is [System.IO.DirectoryInfo] -and -not ($_.Attributes -band [System.IO.FileAttributes]::ReparsePoint) })
}
# MEASURED on git 2.55.0.windows.5: an ignored directory holding NOTHING but nested repositories is
# not listed at all, so the root ones are read whether git lists them or not. A deeper one holding
# only clones is not seen.
$envNames = @('.venv', 'venv', 'node_modules')
$envDirs = @($statusLines | Where-Object { $_ -cmatch '\A!! (?:.*/)?(?:\.venv|venv|node_modules)/\z' } |
        ForEach-Object { $_.Substring(3).TrimEnd('/') })
foreach ($top in $envNames) {
    if ($envDirs -notcontains $top -and (Test-PresentOrThrow (Join-Path $WorktreePath $top) "the $top directory")) { $envDirs += $top }
}
foreach ($rel in $envDirs) {
    $dir = Join-Path $WorktreePath $rel
    $item = Get-Item -LiteralPath $dir -Force
    if (-not $item.PSIsContainer) { continue }
    if ($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) { continue }
    $packages = @()
    if ($item.Name -ne 'node_modules') {
        $src = Join-Path $dir 'src'
        if (Test-PresentOrThrow $src 'a virtual environment src directory') { $packages = @(Get-PlainSubfolders $src 'editable packages') }
    }
    else {
        $packages = @(Get-PlainSubfolders $dir 'packages')
        foreach ($scope in @($packages | Where-Object { $_.Name.StartsWith('@') })) {
            $packages += @(Get-PlainSubfolders $scope.FullName 'scoped packages')
        }
    }
    foreach ($pkg in $packages) {
        if (Test-PresentOrThrow (Join-Path $pkg.FullName '.git') 'a package .git') {
            $nestedRepos[[System.IO.Path]::GetRelativePath($WorktreePath, $pkg.FullName).Replace('\', '/')] = "a git clone inside $($item.Name)"
        }
    }
}

# A NESTED REPOSITORY'S OWN GIT STATE IS DATED, WHATEVER -Force SAYS. A commit, checkout or fetch in
# it rewrites a file directly in its .git, or its HEAD reflog, and moves no folder signal three
# reads. A .git that is a file points elsewhere, and only the file is dated.
foreach ($rel in @($nestedRepos.Keys)) {
    $gitPath = Join-Path (Join-Path $WorktreePath $rel) '.git'
    $state = @()
    if (Test-PresentOrThrow $gitPath "the .git of $rel") {
        $gitItem = Get-Item -LiteralPath $gitPath -Force
        $state = @($gitItem)
        if ($gitItem.PSIsContainer) {
            $state += @(Get-EntriesOrThrow $gitPath "git state files of $rel" -FilesOnly)
            $nestedLog = Join-Path $gitPath 'logs/HEAD'
            if (Test-PresentOrThrow $nestedLog "the HEAD reflog of $rel") { $state += Get-Item -LiteralPath $nestedLog -Force }
        }
    }
    foreach ($s in $state) {
        $age = [DateTime]::UtcNow - $s.LastWriteTimeUtc
        if ($age.TotalHours -ge $quietHours) { continue }
        Write-Host ("REFUSED: git last wrote to the nested repository '$rel' in '$WorktreePath' " +
            "$([int][Math]::Max(0, $age.TotalMinutes)) minute(s) ago ($($s.Name)), inside the $quietHours-hour quiet period.") -ForegroundColor Red
        throw "Target holds a nested repository that was active recently. Nothing was removed."
    }
}
if ($nestedRepos.Count -gt 0 -and -not $Force) {
    foreach ($rel in $nestedRepos.Keys) { Write-Host "$rel/  ($($nestedRepos[$rel]))" }
    throw ("Worktree holds a git repository that git status does not read into, which may hold commits no " +
        "other ref has. Push what matters. -Force discards it, and it is the operator's switch. Nothing was removed.")
}
# -Discard CANNOT PARK ONE GIT STATUS LISTS: `add -A` would fail on it, or record a gitlink to commits
# this store does not hold and none of its files. So it refuses even with -Force, which alone
# discards it. One inside an ignored directory is never added, and does not refuse here.
$untrackedNested = @($nestedRepos.Keys | Where-Object { $nestedRepos[$_] -like 'an untracked*' })
if ($Discard -and $untrackedNested.Count -gt 0) {
    $untrackedNested | ForEach-Object { Write-Host "$_/  (an untracked git repository inside the tree)" }
    throw "-Discard cannot park a git repository inside the tree. Nothing was removed."
}

# Files flagged skip-worktree (S) or assume-unchanged (lower case), read once for both routes. git status
# does not look at one, so an edit to one is invisible to every status read above.
$flaggedRead = Get-FlaggedFiles $WorktreePath
if (-not $flaggedRead.Read) { throw "git ls-files failed in '$WorktreePath'. Nothing was removed." }
$flagged = $flaggedRead.Lines

if ($byPath) {
    # EVERYTHING GIT WOULD DELETE IS SHOWN, whatever status.showUntrackedFiles says: tracked changes,
    # untracked files and ignored files all refuse without -Force. A -Path target is often another
    # session's checkout, so nothing goes on a guess about what is disposable.
    #
    # THE ONE EXCEPTION is an IGNORED DIRECTORY with one of six names, which every tree that ran a
    # test or built an environment carries. Git prints an ignored directory as `!! <path>/`, so the
    # pattern needs both the `!!` and the trailing slash: an untracked directory of the same name is
    # `??` and refuses, and so does an ignored FILE of that name. Case-sensitive on purpose. A path git
    # had to quote ends in a quote, not a slash, and so refuses.
    # .venv is tolerated at the ROOT only (vault BACKLOG #1017, owner point (i)): one deeper down is
    # not the tree's own environment. node_modules and the four caches at any depth, because this
    # repository's own ide/node_modules is one (new.ps1 -Ide). The clones inside both are checked above.
    # The pattern and Test-PlainDirectory live in worktree-gates.ps1, shared with the nightly
    # .claude/worktrees removal. That route reads status in --ignored=matching mode, so a cache inside
    # an untracked folder whose whole content is ignored is listed by name there and tolerated, where
    # this traditional-mode read lists the folder itself and refuses it.
    $pending = @($statusLines | Where-Object { $_ -and $_ -cnotmatch $REGENERABLE_IGNORED_PATTERN })
    # A TOLERATED NAME IS NOT ENOUGH: THE DIRECTORY MUST BE A REAL ONE, INSIDE THE TREE. A junction or
    # symlink named `node_modules` points at a directory somewhere else, so it is not this tree's
    # cache to throw away. A tolerated directory that is a reparse point, or that cannot be read,
    # goes back on the pending list. This reads the named directory only, not what is inside it.
    # MEASURED on git 2.55.0.windows.5, and recorded so the reason is not overstated: git does NOT
    # delete through a junction. In four cases the outside content survived. What git does do is
    # drop the registration, exit 0 and leave the directory behind, which this guard prevents for a
    # top-level junction. A junction INSIDE a tolerated directory still ends that way; the script
    # then reports the leftover and exits 1, after the removal.
    foreach ($line in @($statusLines | Where-Object { $_ -cmatch $REGENERABLE_IGNORED_PATTERN })) {
        if (-not (Test-PlainDirectory $WorktreePath $line.Substring(3).TrimEnd('/'))) {
            $pending += "$line  (a link, or unreadable: not a plain directory)"
        }
    }
    # git status does not look at a file flagged skip-worktree (S) or assume-unchanged (lower case), so
    # an edit to one is invisible above. Count every flagged file as pending: nothing here can tell an
    # edited one from an untouched one without reading it.
    $pending += @($flagged | ForEach-Object { "flagged $($_.Substring(2))" })
    # -Discard parks tracked changes and untracked files: exactly the status lines that are not
    # ignored. Named by what may be parked, so a line of any other kind, added later or not, refuses.
    # Named by what may be parked, so a line of any other kind refuses. A link among the pending
    # paths refuses in the -Discard block below, on both routes.
    if ($Discard) {
        $parkable = [System.Collections.Generic.HashSet[string]]::new([string[]]@($statusLines | Where-Object {
                    $_ -and -not $_.StartsWith('!! ') }), [System.StringComparer]::Ordinal)
        $pending = @($pending | Where-Object { -not $parkable.Contains($_) })
    }
    if ($pending.Count -gt 0 -and -not $Force) {
        $pending | Select-Object -First 20 | ForEach-Object { Write-Host $_ }
        if ($pending.Count -gt 20) { Write-Host "... and $($pending.Count - 20) more" }
        $what = 'ignored files outside the cache directories this route tolerates'
        $what = if ($Discard) { "$what, which -Discard does not park" } else { "uncommitted changes, untracked files, or $what" }
        if ($flagged.Count -gt 0) { $what += ', or files flagged skip-worktree or assume-unchanged' }
        throw ("Worktree has $what. Commit and push what matters. -Force discards the rest, and it is " +
            "the operator's switch. Nothing was removed.")
    }
}
else {
    # Guard against losing UNCOMMITTED work. Note this does NOT see committed-but-unpushed
    # commits -- `status --porcelain` is empty for a clean worktree holding them; -DeleteBranch's own
    # containment check below is what covers those.
    # UNTRACKED FILES REFUSE TOO, WITHOUT -Force (BACKLOG #2554 finding 3). This filter used to drop
    # every `??` line, on the reasoning that the .venv and node_modules are expected; but this
    # repository ignores a .venv directory and ide/node_modules, and this read does not pass
    # --ignored, so those do not print here. A .venv that is a link, or a node_modules no rule
    # ignores, does print, and now refuses without -Force. What a `??` line
    # names is untracked work no exclude rule covers (.gitignore, .git/info/exclude or
    # core.excludesFile), and `worktree remove --force` deleted it. The untracked mode is named,
    # because status.showUntrackedFiles=no in any config would otherwise hide every `??` line.
    # Ignored files still go with the tree. -Force overrides, as it does for tracked changes, and
    # -Discard parks them instead.
    # The exit code is read BEFORE the filter: a git that cannot read this worktree (a corrupt index, say)
    # prints nothing, and nothing read as "no changes" here would hand `worktree remove --force` the very
    # edits this guard exists for. -Force does not override it (BACKLOG #1038).
    $status = @(& git -C $WorktreePath status --porcelain --untracked-files=normal 2>$null)
    if ($LASTEXITCODE -ne 0) {
        throw "git status failed in '$WorktreePath' (exit $LASTEXITCODE), so its changes are unknown. Nothing was removed."
    }
    $tracked = $status | Where-Object { $_ -notmatch '^\?\?' }
    $untracked = $status | Where-Object { $_ -match '^\?\?' }
    # FILES FLAGGED skip-worktree (S) OR assume-unchanged (lower case), BACKLOG #5648. git status does
    # not look at one, so an edit to it is invisible to the guard above, and `worktree remove --force`
    # deletes it. Nothing here can tell an edited one from an untouched one without reading it, so
    # every flagged file refuses. -Force overrides, as it does for tracked changes, and the run names
    # each file it let go so the override leaves a record in the caller's output. -Discard refuses
    # them whatever -Force says, in its own block below.
    # ONE REFUSAL NAMES EVERY KIND, so an operator told to re-run with -Force for a tracked change has
    # also been shown every untracked and flagged file that -Force would take with it.
    $refuseFlagged = $flagged.Count -gt 0 -and -not $Discard -and -not $Force
    if ((($tracked -or $untracked) -and -not $Force -and -not $Discard) -or $refuseFlagged) {
        $why = @()
        if ($tracked -and -not $Discard) { Write-Host ($tracked -join "`n"); $why += 'uncommitted tracked changes' }
        if ($untracked -and -not $Discard) {
            $untracked | Select-Object -First 20 | ForEach-Object { Write-Host $_ }
            if (@($untracked).Count -gt 20) { Write-Host "... and $(@($untracked).Count - 20) more" }
            $why += 'untracked files that no exclude rule covers'
        }
        if ($flagged.Count -gt 0 -and -not $Discard) {
            $flagged | Select-Object -First 20 | ForEach-Object { Write-Host "flagged $($_.Substring(2))" }
            if ($flagged.Count -gt 20) { Write-Host "... and $($flagged.Count - 20) more" }
            $why += ("$($flagged.Count) file(s) flagged skip-worktree or assume-unchanged, which git status " +
                "does not read, so an edit to one would be lost unseen")
        }
        throw ("Worktree has $($why -join ', and '). Commit/push them, or re-run with -Force, which discards " +
            "them and is the operator's switch. Nothing was removed.")
    }
    if ($flagged.Count -gt 0 -and -not $Discard) {
        # Said before the checks below, any of which can still refuse; the line says "if", not "did".
        Write-Host ("-Force: not refusing $($flagged.Count) file(s) flagged skip-worktree or assume-unchanged in " +
            "'$WorktreePath'. They go, unread, if the worktree is removed:") -ForegroundColor Yellow
        $flagged | Select-Object -First 20 | ForEach-Object { Write-Host "  flagged $($_.Substring(2))" -ForegroundColor Yellow }
        if ($flagged.Count -gt 20) { Write-Host "  ... and $($flagged.Count - 20) more" -ForegroundColor Yellow }
    }
}

# --- BACKLOG #1293: refuse to strand a ledger number ---------------------------
#
# Removing the worktree an allocation record names can strand that number; PR #397 was stranded this
# way. Whether anything else can still commit it depends on the record, so the refusal says so per
# record. The ownership rule and the recoveries are in docs/LEDGER-GATE.md, "When the owning worktree
# is gone"; this guard does not restate them.
#
# WHY IT REFUSES RATHER THAN WARNS. A claim can be released after the fact; an allocation cannot be
# re-keyed, because ownership is documented non-transferable.
#
# CANNOT-TELL COUNTS AS AT-RISK. An unreadable allocation record might name this worktree, and an
# unreadable ledger read might hide a heading. Both refuse.
#
# BOTH ROUTES FAIL CLOSED on a shared root that cannot be resolved (refused above, before the claims
# are read) and on an alloc directory that cannot be listed. -Name used to read both as "no records
# found" (vault BACKLOG #2985, item 11, and #2988).
$allocDirRoot = Join-Path $ownShared.Path 'alloc'

function Format-RecordText($Value) {
    # A record field lands in prose an operator or agent acts on, so a line break or other invisible
    # character in it must not be able to forge a line (the BACKLOG #1040 route). \p{C} includes the
    # surrogate halves .NET sees for an astral format character; the cap matches _safe_for_message.
    $t = ([string]$Value).Trim() -replace '[\p{C}\p{Zl}\p{Zp}]', '?'
    if ($t.Length -gt 400) { $t = $t.Substring(0, 400) + '...' }
    $t
}

function Test-LedgerNumberOnMain([string]$Kind, [string]$Number) {
    <# $true on origin/main, $false absent, $null CANNOT TELL (which the caller treats as at-risk).

    `git show` on a missing path prints nothing and can exit 0 through a pipe, so EXISTENCE is
    probed with ls-tree and only then read -- the trap the fleet hit twice reading role playbooks. #>
    if ($Kind -eq 'adr') {
        # A number that is not all digits names no ADR file, so it is cannot-tell; escaped anyway, so
        # the record's text is never read as a pattern (the nightly removal's reader does the same).
        if ($Number -notmatch '\A\d+\z') { return $null }
        $listed = & git -C $GitRoot ls-tree -r --name-only 'origin/main' 'docs/adr/' 2>$null
        if ($LASTEXITCODE -ne 0) { return $null }
        $pad = [regex]::Escape($Number.PadLeft(4, '0'))
        foreach ($n in @($listed)) { if ($n -match "/$pad-") { return $true } }
        return $false
    }
    # A BACKLOG NUMBER CANNOT BE ANSWERED FROM THIS REPOSITORY ANY MORE (BACKLOG #1250).
    # The ledger moved to the maintainer-internal repo, so there is nothing here to read.
    #
    # $null is this function's own CANNOT TELL, and the caller already treats it as at-risk.
    # $false would be worse than wrong: it asserts the number is ABSENT from main, which is a
    # claim no evidence in this clone supports, and it would let a worktree holding a live
    # backlog claim be removed quietly.
    return $null
}

if (Test-RegistryDirPresent $allocDirRoot 'the allocation directory') {
    $atRisk = @()
    $allocUnreadable = @()
    foreach ($f in @(Get-EntriesOrThrow $allocDirRoot 'allocations' '*.json' -Recurse -FilesOnly | Sort-Object FullName)) {
        $r = Read-RecordFile $f
        # The retired-allocator tombstone names no worktree on purpose, so it can strand nothing.
        if ($r.Tombstone) { continue }
        if ($r.Problem) { $allocUnreadable += "$(Format-RecordText $f.Name) ($($r.Problem))"; continue }
        if ($r.Elsewhere -or $targetNorms -notcontains $r.Holder) { continue }
        $a = $r.Record
        $onMain = Test-LedgerNumberOnMain ([string]$a.kind) ([string]$a.number)
        if ($onMain -ne $true) {
            $why = if ($null -eq $onMain) { 'COULD NOT CHECK origin/main' } else { 'not on origin/main' }
            # The engine's gate checks only adr numbers with owns(), so only an adr record's branch is a
            # second key. alloc.ps1 records a detached HEAD as `detached@<sha>`, which names no branch.
            $recBranch = if ($a.branch -is [string]) { Format-RecordText $a.branch } else { '' }
            if ($recBranch -like 'detached@*') { $recBranch = '' }
            # Under -DeleteBranch the re-run this refusal offers can delete the branch checked out here,
            # which is usually the recorded one, so the line must not promise that branch survives.
            $outcome = if ([string]$a.kind -eq 'adr' -and $recBranch -and $DeleteBranch) {
                "-DeleteBranch on this run can delete the branch checked out here, and if that is the recorded branch $recBranch, the number then rests on a worktree recreated at this path (docs/LEDGER-GATE.md)"
            } elseif ([string]$a.kind -eq 'adr' -and $recBranch) {
                "a recorded branch $recBranch can still commit it: a worktree on a branch of that name is entitled to it"
            } else {
                'no other worktree can commit it once this one is removed, short of one recreated at this path'
            }
            # The outcome before the title, so a title cannot put a forged outcome ahead of the real one.
            $atRisk += "$(Format-RecordText $a.kind) #$(Format-RecordText $a.number) -- $why -- $outcome -- title: $(Format-RecordText $a.title)"
        }
    }
    if (($atRisk.Count -gt 0 -or $allocUnreadable.Count -gt 0) -and -not $AllowOrphanedAllocations) {
        $lines = @("This worktree OWNS ledger number(s) whose item is not yet on origin/main.", "")
        foreach ($r in $atRisk) { $lines += "  $r" }
        if ($allocUnreadable.Count -gt 0) {
            $lines += "  $($allocUnreadable.Count) allocation record(s) could not be matched, and an unreadable"
            $lines += "  record MIGHT name this worktree: $($allocUnreadable -join ', ')"
        }
        $lines += ""
        if ($DeleteBranch) {
            $lines += "A record with no branch, or whose branch is deleted (-DeleteBranch on this run can delete the"
            $lines += "branch checked out here), can then be committed from a worktree recreated at this path"
            $lines += "(docs/LEDGER-GATE.md)."
            $lines += ""
        }
        $lines += "Recovery for a stranded number: docs/LEDGER-GATE.md, `"When the owning worktree is gone`"."
        $lines += ""
        $lines += "Do this instead:"
        $lines += "  land the item(s) first, so the heading is on origin/main and ownership stops mattering;"
        $lines += "  or, if the operator accepts each line above, they may re-run with -AllowOrphanedAllocations."
        throw ($lines -join "`n")
    }
}

# The branch is a FACT ABOUT THE WORKTREE, not a function of its directory name -- since new.ps1 gained
# -Branch the two can differ, and `branch -D $Name` would then delete the WRONG branch (or fail and
# print a misleading warning). Read it FIRST: `worktree remove` destroys the per-worktree admin dir, and
# with it that worktree's HEAD reflog. Same posture prune-merged.ps1 has always used -- it sources the
# branch from git, never from the path.
$branch = ""
$tip = ""
if ($DeleteBranch) {
    $branch = "$(& git -C $WorktreePath rev-parse --abbrev-ref HEAD 2>$null)".Trim()
    if (-not $branch -or $branch -eq "HEAD") {
        throw ("Cannot resolve the branch checked out in $WorktreePath (detached HEAD?). Re-run " +
               "without -DeleteBranch, then delete the branch by name yourself.")
    }
    $tip = "$(& git -C $RepoRoot rev-parse $branch 2>$null)".Trim()
}
# Read before the removal, only to say afterwards which branch was left alone.
$keptBranch = if ($byPath -and -not $entry.Detached) { [string]$entry.Branch } else { '' }

# --- -Discard: PARK THE WORK, THEN REMOVE (docs/AUTONOMY-PLAN.md 6.3) ------------------------------
#
# LAST, ON PURPOSE: every refusal above has already run, so nothing is parked for a tree that is not
# going. A snapshot that fails throws before the removal, and nothing is removed.
function Invoke-GitOrThrow([string]$Dir, [string]$What, [string[]]$GitArgs, [switch]$Oid) {
    # stderr is kept for the refusal only: an unset identity, or the path an unmerged entry sits at.
    $all = @(& git -C $Dir @GitArgs 2>&1)
    $code = $LASTEXITCODE
    $said = @($all | Where-Object { $_ -is [System.Management.Automation.ErrorRecord] })
    if ($code -ne 0) {
        $why = if ($said) { ": $($said[0])" } else { '' }
        throw "-Discard could not $What in '$Dir' (git $($GitArgs[0]) exit $code$why). Nothing was removed."
    }
    $text = "$(@($all | Where-Object { $_ -isnot [System.Management.Automation.ErrorRecord] }) -join "`n")".Trim()
    if ($Oid -and $text -notmatch '\A[0-9a-f]{40,64}\z') {
        throw "-Discard could not $What in '$Dir': git $($GitArgs[0]) printed no object id. Nothing was removed."
    }
    return $text
}

$parkedRef = ''
if ($Discard) {
    # A LOCKED TREE IS NOT PARKED. -Path refused it above; -Name reads no lock, and git would refuse
    # the removal only after the work was parked, so each retry would park it again.
    if (-not $byPath) {
        $nameEntry = @($nameRegistered | Where-Object { (ConvertTo-Norm $_.Path) -eq (ConvertTo-Norm $WorktreePath) })
        if ($nameEntry.Count -ne 1) {
            throw "-Discard could not find '$WorktreePath' among the registered worktrees. Nothing was removed."
        }
        if ($nameEntry[0].Locked) { throw "'$WorktreePath' is locked. That is git's own in-use flag. Nothing was removed." }
    }
    # A LINK AMONG THE PENDING PATHS IS NOT PARKED, whatever -Force says. git reads through a junction,
    # so `add -A` would park what lies outside the tree, and git's removal does not delete through
    # one, so the directory would be left behind.
    if ($pendingLinks.Count -gt 0) {
        $pendingLinks | Select-Object -First 20 | ForEach-Object { Write-Host "$_  (a link)" }
        throw "-Discard cannot park untracked links, which git reads through. Nothing was removed."
    }
    # A FLAGGED FILE IS NOT PARKED, whatever -Force says: `add -A` does not read the disk version of
    # one flagged assume-unchanged or skip-worktree, so an edit to it would go unparked.
    # Both routes read $flagged above.
    if ($flagged.Count -gt 0) {
        $flagged | Select-Object -First 20 | ForEach-Object { Write-Host "flagged $($_.Substring(2))" }
        throw ("-Discard cannot park a tree with files flagged skip-worktree or assume-unchanged, a sparse " +
            "checkout among them. Nothing was removed.")
    }
    $headSha, $headTree = (Invoke-GitOrThrow $WorktreePath 'read HEAD and its tree' @('rev-parse', 'HEAD^{commit}', 'HEAD^{tree}')) -split "`n"
    if ("$headSha`n$headTree" -notmatch '\A[0-9a-f]{40,64}\n[0-9a-f]{40,64}\z') {
        throw "-Discard could not read HEAD and its tree in '$WorktreePath'. Nothing was removed."
    }
    # What is staged. A version staged and then edited again on disk lives only here. An index with
    # unmerged entries has no tree, and refuses.
    $indexTree = Invoke-GitOrThrow $WorktreePath 'write the index as a tree' @('write-tree') -Oid
    # THE SNAPSHOT STARTS FROM A COPY OF THE TREE'S OWN INDEX, not from HEAD: a file force-added past
    # .gitignore stays tracked there, so `add -A` still reads its disk version, and the stat cache
    # spares re-hashing every unchanged file. The copy is taken with nothing writing the index: the
    # six-hour fence has just held.
    $realIndex = Invoke-GitOrThrow $WorktreePath 'find the index' @('rev-parse', '--path-format=absolute', '--git-path', 'index')
    # THE TEMPORARY INDEX IS SET FOR THESE TWO CALLS ONLY. Every git call before and after this block
    # reads the tree's own index, so the variable is removed in the finally, whatever happened.
    $tempIndex = Join-Path ([System.IO.Path]::GetTempPath()) "mefor-attic-$([guid]::NewGuid().ToString('N')).index"
    try {
        Copy-Item -LiteralPath $realIndex -Destination $tempIndex -ErrorAction Stop
        $env:GIT_INDEX_FILE = $tempIndex
        $null = Invoke-GitOrThrow $WorktreePath 'add the working files to a temporary index' @('add', '-A')
        $snapTree = Invoke-GitOrThrow $WorktreePath 'write the temporary index as a tree' @('write-tree') -Oid
    }
    finally {
        Remove-Item Env:GIT_INDEX_FILE -ErrorAction SilentlyContinue
        Remove-Item -LiteralPath $tempIndex, "$tempIndex.lock" -Force -ErrorAction SilentlyContinue
    }

    if ($snapTree -eq $headTree -and $indexTree -eq $headTree) {
        Write-Host "-Discard: '$WorktreePath' holds nothing to park, so no ref was made."
    }
    else {
        $when = [DateTime]::UtcNow
        # Invariant: another culture's calendar would put another year in the ref name.
        $inv = [System.Globalization.CultureInfo]::InvariantCulture
        $message = "remove.ps1 -Discard: the uncommitted work of '$WorktreePath', parked $($when.ToString('yyyy-MM-ddTHH:mm:ssZ', $inv))"
        $parents = @('-p', $headSha)
        if ($indexTree -ne $headTree -and $indexTree -ne $snapTree) {
            $indexCommit = Invoke-GitOrThrow $GitRoot 'commit the staged index' @('commit-tree', $indexTree, '-p', $headSha, '-m', "$message (the index)") -Oid
            $parents += @('-p', $indexCommit)
        }
        $snapCommit = Invoke-GitOrThrow $GitRoot 'commit the snapshot' (@('commit-tree', $snapTree) + $parents + @('-m', $message)) -Oid

        $leaf = if ($byPath) { Split-Path $WorktreePath -Leaf } else { $Name }
        # -creplace: the case-insensitive -replace lets through a character that folds into A-Z.
        $safe = (($leaf -creplace '[^A-Za-z0-9._-]', '-') -replace '\.{2,}', '.').TrimEnd('.')
        if ($safe -match '\.lock\z') { $safe += '-' }
        $base = "refs/attic/$($when.ToString('yyyy-MM-dd', $inv))-$safe"
        # The old value is all zeros, so update-ref creates the ref and never moves one that exists.
        $zero = '0' * $snapCommit.Length
        for ($n = 1; ; $n++) {
            $ref = if ($n -eq 1) { $base } else { "$base-$n" }
            & git -C $GitRoot update-ref $ref $snapCommit $zero 2>$null
            if ($LASTEXITCODE -eq 0) { $parkedRef = $ref; break }
            & git -C $GitRoot show-ref --verify --quiet $ref
            if ($LASTEXITCODE -ne 0 -or $n -ge 100) {
                throw ("-Discard could not create $ref. The work is in commit $snapCommit, which no ref holds; " +
                    "keep it with:  git -C `"$GitRoot`" branch <name> $snapCommit. Nothing was removed.")
            }
        }
        Write-Host "-Discard: parked the uncommitted work of '$WorktreePath' as $parkedRef ($snapCommit)." -ForegroundColor Green
        Write-Host "Look at it with:  git -C `"$GitRoot`" show --stat $parkedRef"
    }
}

# -Name passes --force regardless. The reason this comment gave, that -Name lets untracked files
# go, stopped holding at BACKLOG #2554 finding 3, which refuses them without -Force; whether -Name
# should drop the unconditional --force as -Path does is left open on that row.
# -Path WITHOUT -Force PASSES NO --force, so git makes its own check at the moment it deletes: it
# refuses a tree with modified or untracked files. That closes the gap between the status read above
# and the removal, for those two kinds. Git's check does not list ignored files, so the tolerated
# cache directories still go, and so would an ignored file written in that gap.
# -Path -Discard that parked something passes --force: git's check would refuse the very files just
# parked. That reopens the gap for a file written after the snapshot, which goes unparked.
$removeArgs = @('worktree', 'remove')
if (-not $byPath -or $Force -or $parkedRef) { $removeArgs += '--force' }
& git -C $GitRoot @removeArgs $WorktreePath
$removeCode = $LASTEXITCODE
if ($removeCode -ne 0 -and $parkedRef) {
    Write-Host "-Discard: the removal failed, and $parkedRef still holds the work it parked." -ForegroundColor Yellow
}
# git can drop the registration and leave files behind, on either exit code. On a failure, because
# another process holds a file open and git had already deleted the rest and dropped the
# registration (vault BACKLOG #2985, item 19): that order is git's own, and nothing here can make it
# atomic. On exit 0, when a junction inside the tree stops the delete (item 8, measured on git
# 2.55.0.windows.5 with one inside node_modules; nothing outside the tree was deleted). Either way
# the leftover is no longer a worktree, so no route here can reach it again, and the run says so
# rather than reporting a clean removal.
# Not Test-Path, which reads a directory it may not see as gone. Gone means CONFIRMED gone, the nightly
# removal's rule (Test-ConfirmedGoneOrThrow; vault BACKLOG #2985, added item 1): a not-found under a
# folder that cannot be listed is not a removal.
# Two states, kept apart so a warning never presumes a leftover the check could not see: there, or
# not confirmed gone (the check itself failed, so the directory may or may not be there, and
# $leftoverWhy holds the reason on one line).
$leftoverThere = $false
$leftoverWhy = ''
try { $leftoverThere = -not (Test-ConfirmedGoneOrThrow $WorktreePath 'the removed directory') }
catch {
    $leftoverWhy = (($_.Exception.Message -replace '[\r\n]+', ' ') -replace '\s*Nothing was removed\.\s*\z', '').Trim().TrimEnd('.')
    if (-not $leftoverWhy) { $leftoverWhy = 'the check gave no reason' }
}
$leftover = $leftoverThere -or [bool]$leftoverWhy
if ($removeCode -ne 0) {
    $after = @(Get-RepoWorktrees $GitRoot)
    if ($leftover -and $after.Count -gt 0 -and -not ($after | Where-Object { $targetNorms -contains (ConvertTo-Norm $_.Path) })) {
        if ($leftoverThere) {
            Write-Host ("WARNING: git dropped the registration of '$WorktreePath' but could not delete all of it; " +
                "something may hold a file open there. What is left is no longer a worktree. Delete it by " +
                "hand once nothing uses it.") -ForegroundColor Yellow
        }
        else {
            Write-Host ("WARNING: git dropped the registration of '$WorktreePath' and failed, and its directory " +
                "could not be confirmed gone ($leftoverWhy). If anything is still there, it is no longer a " +
                "worktree; look, and delete it by hand once nothing uses it.") -ForegroundColor Yellow
        }
    }
    throw "git worktree remove failed (exit $removeCode)"
}
# NO BLANKET `git worktree prune`, on either route (BACKLOG #5648, #7619). `git worktree remove` has
# already dropped the target's own registration, so a prune could only touch OTHER worktrees: it drops
# every registration whose directory is missing at that moment, a tree on a drive not mounted yet or
# one half-way through another removal, with the HEAD reflog each one holds. -Name used to run one.

# --- A CLAIM TAKEN AFTER THE CHECK: reported, never released (vault BACKLOG #2988) -----------------
#
# Both routes refused any claim on this tree before the removal, so this finds one only if it was
# taken in the moment between that check and the removal. That is a LIVE session's claim, and its
# tree is now gone. Deleting the file here would release it with no line in the claims .history
# file, which is what this script used to do (BACKLOG #1295, #1068). So it is reported, and the
# release is left to claim.ps1 -Release -Force, which records who released whose claim.
#
# REPORTS, NEVER THROWS. The worktree is already gone by this point; throwing here would report the
# whole removal as failed and invite a re-run of something that already succeeded.
try {
    $late = @(Read-TargetClaims | Where-Object { $_.Problem -or (-not $_.Elsewhere -and $targetNorms -contains $_.Holder) })
    foreach ($c in $late) {
        if ($c.Problem) {
            Write-Warning "claim file $($c.Name) $($c.Problem) and was left in place; it may name the removed worktree."
        }
        else {
            # Quoted, because a key is free text and a bare one with a space would not bind.
            $quotedKey = "'" + ($c.Key -replace "'", "''") + "'"
            Write-Warning ("claim $quotedKey was taken in the removed worktree after this run checked it. It was " +
                "left in place. Release it with: claim.ps1 -Release $quotedKey -Force")
        }
    }
}
catch {
    Write-Warning "could not re-read claims after the removal: $($_.Exception.Message)"
}

if ($DeleteBranch) {
    # LOSSLESS-DELETE DISCIPLINE, as defined by prune-merged.ps1's Remove-BranchSafely: `-d` first, and
    # `-D` only after re-verifying at THAT MOMENT that the branch has nothing beyond the main ref.
    # It matters here more than anywhere: the removal above already took the per-worktree HEAD reflog,
    # and `branch -D` takes the ref AND the branch reflog, so an unmerged force-delete leaves the
    # commits reachable from no ref and no reflog. The tip is printed either way, so scrollback is the undo.
    Write-Host "Branch '$branch' is at $tip. Recover a deleted branch with: git -C `"$RepoRoot`" branch <name> $tip"
    & git -C $RepoRoot branch -d $branch 2>$null | Out-Null
    if ($LASTEXITCODE -ne 0) {
        $unique = "$(& git -C $RepoRoot rev-list --count "origin/main..$branch" 2>$null)".Trim()
        if ($LASTEXITCODE -ne 0 -or -not $unique) {
            Write-Warning ("could not re-verify '$branch' against origin/main, so the branch was KEPT. " +
                           "Delete it yourself once you are sure: git branch -D $branch")
        }
        elseif ([int]$unique -ne 0) {
            Write-Warning ("$unique commit(s) on '$branch' are not on origin/main, so the branch was KEPT " +
                           "(the worktree is gone; the branch still holds them). Delete it yourself once " +
                           "you are sure: git branch -D $branch")
        }
        else {
            & git -C $RepoRoot branch -D $branch
            if ($LASTEXITCODE -ne 0) { Write-Warning "could not delete branch '$branch'. Delete manually if intended." }
        }
    }
}

if ($leftover) {
    if ($leftoverThere) {
        Write-Host ("WARNING: git dropped the registration of '$WorktreePath' and exited 0, but the directory is " +
            "still there. What is left is no longer a worktree; a junction inside it is one known cause. Look " +
            "at it, then delete it by hand.") -ForegroundColor Yellow
    }
    else {
        Write-Host ("WARNING: git dropped the registration of '$WorktreePath' and exited 0, but the directory " +
            "could not be confirmed gone ($leftoverWhy). If anything is still there, it is no longer a " +
            "worktree; look, and delete it by hand if so.") -ForegroundColor Yellow
    }
}
else { Write-Host "Removed worktree '$WorktreePath'." -ForegroundColor Green }
if ($keptBranch) {
    Write-Host "Branch '$keptBranch' was not touched."
    # Said out loud because the tree was the visible sign of this work: commits on no remote now
    # live on the local branch alone. A note, never a refusal, and never a reason to fail a removal
    # that has already happened.
    $localOnly = "$(& git -C $GitRoot rev-list --count "refs/heads/$keptBranch" --not --remotes 2>$null)".Trim()
    if ($LASTEXITCODE -eq 0 -and $localOnly -match '\A\d+\z' -and [int]$localOnly -gt 0) {
        Write-Host ("NOTE: $localOnly commit(s) on '$keptBranch' are on no remote-tracking ref, as of the last " +
            "fetch. They are kept on the local branch.")
    }
}
# Exit 1 rather than 0, so a caller does not read a half-done removal as a clean one.
if ($leftover) { exit 1 }
