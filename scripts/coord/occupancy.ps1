# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
<#
.SYNOPSIS
    Which worktree is each live session sitting in -- the shared occupancy matcher.

.DESCRIPTION
    Dot-source this; it defines functions and does nothing on its own.

        . "$PSScriptRoot\occupancy.ps1"
        $occ = Get-WorktreeOccupancy -Repo $RepoRoot -ConfigRoot $ConfigRoot
        if (-not $occ.Available) { <refuse to do anything destructive> }
        $who = Get-WorktreeOccupants -Occupancy $occ -Path $candidate   # veto-worthy rows only

    ONE COPY OF THE MATCHER, ON PURPOSE. presence.ps1 (a read-only roster) and prune-merged.ps1 (which
    DELETES a worktree and its branch) must answer "is somebody in this checkout" identically. Two
    copies of a safety check drift, and the copy that drifts is the one nobody is testing -- so the
    matcher lives here and the liveness fence itself lives one level down in session-registry.ps1.

    AVAILABILITY IS PART OF THE ANSWER, NOT AN ABSENCE OF ONE.
    ---------------------------------------------------------
    "The fence ran and nobody is here" and "the fence could not look" produce the SAME empty row set,
    so an empty list must never be read as a green light. This returns a RECEIPT alongside the rows --
    RootsExamined / RecordsExamined / RecordsUnplaceable -- and sets Available only when there was
    something to examine: at least one config root holding a session registry, at least one readable
    record in it, AND no record that could not be PLACED. A caller about to destroy something must gate
    on Available, print the receipt, and refuse when it is false. Count what you EXAMINED, not what you
    found.

    AN UNPLACEABLE RECORD MAKES THE WHOLE FENCE UNAVAILABLE. Three shapes qualify -- a file that will
    not parse, a record that parses but carries no cwd, and a record whose cwd is a checkout of THIS
    repo that `git worktree list` no longer carries. Each one reached this file as a silent `continue`
    and so appeared in no count at all, and the third was still being dropped for as long as it took
    anyone to notice that fixing the first two had not fixed it. None can be attributed to, or cleared
    from, any particular worktree: it could be a session sitting in the very tree the caller is about to
    delete. A file caught HALF-WRITTEN is exactly this shape, which makes it the signature of a session
    that launched seconds ago. Refusing the whole run is the only answer that cannot destroy one; the
    remedy is to look at the named file and re-run. Since BACKLOG #5599 at least three more shapes
    qualify too: a cwd that is not a fully qualified path string, a cwd whose `.` and `..` segments
    move it into a different worktree, or out of one, once resolved, and a record placed in a
    worktree whose startedAt is present but not a usable time, which used to throw out of this
    function instead.
    The third shape also covers a checkout nested INSIDE a listed worktree.

    THE THIRD SHAPE IS THE STATE THE INCIDENT PRODUCED. prune-merged.ps1's header records a run that
    deregistered an occupied worktree and then failed to delete the directory, leaving a session whose
    every git command failed. From that moment its record's cwd names a checkout git does not list, and
    a bare `continue` here made that session INVISIBLE rather than UNPLACEABLE -- so RecordsUnplaceable
    could not rise, Available could not go false, and a fence that cannot fail measures nothing.

    IT IS A NARROW SHAPE ON PURPOSE. Most records on this host name OTHER repositories, and faulting
    those would leave the fence permanently unavailable -- which disarms every caller as thoroughly as
    never refusing at all. Two functions below hold the boundary and say what evidence each side
    of it rests on: Get-UnplaceableCwdReason for a record that matched no worktree, and
    Get-NestedUnplaceableReason for one that matched a listed worktree only by path prefix
    (BACKLOG #5599).

    RecordsExamined and RecordsUnplaceable deliberately OVERLAP: the first counts what parsed, the
    second counts faults in records that cannot be placed or fenced, and a cwd-less record is both.

    ONLY A POSITIVE ANSWER IS TRUSTWORTHY (see session-registry.ps1). There is no heartbeat on this
    host, so nothing here can prove a session is GONE. Occupancy may therefore only ever VETO an
    action; a DEAD/STALE/absent verdict must never by itself authorise one.

    WHAT IT CANNOT SEE -- state this wherever it is consumed:
      * A session that writes into a worktree BY ABSOLUTE PATH from somewhere else. Records carry the
        cwd a session was launched in, and measurement on this repo says 29% of the writes made by
        sessions sitting in the primary land in a sibling worktree -- a share of THOSE sessions'
        writes, not of every write in the repo. Those are invisible here, so a
        cwd-keyed fence alone is not sufficient protection for a destructive action. Measured
        2026-07-30 on this repo: 5 live sessions, 9 worktrees, and ZERO of the four `<primary>-<slug>`
        siblings drew a veto -- including the one a session was demonstrably building in. A caller that
        destroys things needs a second, non-cwd signal; this one alone is not enough.
      * A cwd recorded as a UNC path (\\host\C$\...) or an 8.3 short path: the match is a string
        compare on the normalised path, and neither spelling normalises to the worktree's own.
      * A session that never registered at all.
      * A Codex session. Codex writes no <config-root>/sessions/<pid>.json record, and this fence
        reads nothing else; where Codex records its seats instead is stated in docs/CODEX.md, "Run
        the existing scripts". A Codex session in a worktree draws no veto and costs no
        availability, so a destructive caller cannot rely on this fence while Codex sessions are
        running in the repository (BACKLOG #5599, S33-77).
    It DOES see VS Code sessions -- <config-root>/sessions/<pid>.json is the only registry carrying
    every Claude surface (the Desktop app's own session tooling lists just what it spawned). The
    match is purely path-based, so the launching surface is irrelevant to it.

    NESTED WORKTREES. At least two mechanisms make worktrees here, in two layouts, and the nested
    layout puts a worktree under the checkout that made it. Which mechanism makes which layout is
    stated ONCE, in the "WHICH MECHANISM MADE THIS WORKTREE" block of scripts/hooks/worktree_gate.ps1
    (BACKLOG #1038); read it there rather than restating it here. What matters to this file is only
    that a worktree can live INSIDE another one. Get-WorktreeOccupancy attributes a session to the LONGEST
    matching worktree, which is right for a roster (report the innermost checkout) and wrong for a
    destructive caller: a session in the nested tree does not then veto its ANCESTOR, whose --force
    removal deletes the nested tree with it. Get-WorktreeOccupants -IncludeNested folds descendants in
    for that reason, and Get-NestedWorktrees lists them so a caller can refuse outright.
#>

# The liveness fence, shared with presence.ps1 and sessions.ps1.
. "$PSScriptRoot\session-registry.ps1"

# States that must VETO a destructive action: the session is live, or we could not tell that it isn't.
# DEAD/STALE are deliberately absent -- they are not a veto, and they are not permission either.
$script:OccupancyVetoStates = @('LIVE', 'UNVERIFIED', 'UNREADABLE')

function Test-OccupancyVeto {
    [CmdletBinding()]
    param([Parameter(Mandatory)][AllowEmptyString()][string]$State)
    return ($script:OccupancyVetoStates -contains $State)
}

function ConvertTo-Norm([string]$p) {
    if (-not $p) { return "" }
    return ($p -replace '\\', '/').TrimEnd('/').ToLowerInvariant()
}

# Every worktree sharing one .git. Keyed on the worktree SET rather than a single path, because the
# whole point is seeing siblings, not just yourself.
# The Branch this returns is the WORKTREE's, read live from git, and is therefore current at the moment
# of the call. It is NOT a session attribute: a session record carries no branch at all (see
# session-registry.ps1). The session-list MCP tool reports the branch a session STARTED on, which does
# not follow a later `git switch` -- so the two legitimately disagree for a checkout that has moved, and
# a disagreement is not evidence that either is broken. Use this one for "what is that checkout on now".
function Get-RepoWorktrees([string]$RepoHint) {
    $gitArgs = @()
    if ($RepoHint) { $gitArgs = @("-C", $RepoHint) }
    $porcelain = & git @gitArgs worktree list --porcelain 2>$null
    if ($LASTEXITCODE -ne 0 -or -not $porcelain) { return @() }
    # A List, not `$out += $cur`: += copies the whole array on every entry, which is quadratic in the
    # worktree count and was a measurable share of every read on a host with ~1,700 worktrees. The
    # entries, their order and the returned array are the same.
    $out = [System.Collections.Generic.List[object]]::new()
    $cur = $null
    foreach ($line in $porcelain) {
        if ($line -like "worktree *") {
            $cur = [pscustomobject]@{
                Path = $line.Substring(9).Trim(); Branch = ""; Head = ""
                Bare = $false; Detached = $false; Locked = $false; LockReason = ""; Prunable = ""
            }
            $out.Add($cur)
        }
        elseif ($line -like "HEAD *" -and $cur) { $cur.Head = $line.Substring(5).Trim() }
        elseif ($line -like "branch *" -and $cur) {
            $cur.Branch = ($line.Substring(7).Trim() -replace '^refs/heads/', '')
        }
        elseif ($line -like "detached*" -and $cur) {
            $cur.Branch = "(detached)"
            $cur.Detached = $true
        }
        elseif ($line -eq "bare" -and $cur) { $cur.Bare = $true }
        # `locked` and `locked <reason>` are git's OWN occupancy flag, and the one thing a single
        # `worktree remove --force` will not override. Dropping it on the floor (as the parser here
        # used to) means a worktree that explicitly said "in use" is still attempted.
        elseif ($line -like "locked*" -and $cur) {
            $cur.Locked = $true
            if ($line.Length -gt 7) { $cur.LockReason = $line.Substring(7).Trim() }
        }
        elseif ($line -like "prunable*" -and $cur) {
            $cur.Prunable = if ($line.Length -gt 9) { $line.Substring(9).Trim() } else { "prunable" }
        }
    }
    return $out.ToArray()
}

# This repo's SHARED git directory, absolute and normalised, or '' when git cannot say. Every worktree
# of one repo reports the same value and a different clone never does, so it is the identity a stray
# checkout is matched against below.
function Get-RepoCommonDir([string]$RepoHint) {
    $gitArgs = @()
    if ($RepoHint) { $gitArgs = @("-C", $RepoHint) }
    $cd = & git @gitArgs rev-parse --path-format=absolute --git-common-dir 2>$null
    if ($LASTEXITCODE -ne 0 -or -not $cd) { return '' }
    return (ConvertTo-Norm ([string]$cd).Trim())
}

# The git directory a path belongs to, found by walking UP from it the way git does, normalised. '' when
# nothing up the chain is a checkout.
#
# PURE FILESYSTEM, AND THAT IS THE POINT. `git -C <path> rev-parse` fails outright once a worktree's
# admin entry under <common-dir>/worktrees/ has been pruned -- which is exactly the state this gets
# asked about -- so git would answer "not a repository" for a checkout whose own .git file still names
# this repo. Reading the pointer ourselves survives deregistration, and it is the same evidence
# prune-merged.ps1 uses to recognise an orphan it left behind.
#
# -Here reads the pointer at $Path alone and never walks: a caller that has already found a .git at
# $Path must not have the walk climb past it if that .git disappears in between.
function Get-OwningGitCommonDir([string]$Path, [switch]$Here) {
    $cur = $Path
    # Bounded: a path that never resolves to a drive root must not spin a SessionStart hook.
    $limit = if ($Here) { 1 } else { 64 }
    for ($i = 0; $i -lt $limit -and $cur; $i++) {
        $dot = Join-Path $cur '.git'
        # The primary checkout carries the common dir itself as a DIRECTORY.
        if (Test-Path -LiteralPath $dot -PathType Container) { return (ConvertTo-Norm $dot) }
        if (Test-Path -LiteralPath $dot -PathType Leaf) {
            $txt = ''
            try { $txt = Get-Content -LiteralPath $dot -Raw -EA Stop } catch { return '' }
            if (-not ($txt -match 'gitdir:\s*(\S.*)')) { return '' }
            $raw = $Matches[1].Trim()
            # `worktree add --relative-paths` (git 2.48+) writes the pointer relative to the
            # checkout. Unresolved, it compared unequal to this repo's common dir, so a deregistered
            # relative-path checkout was read as another repo's and the fence stayed available.
            if (-not [System.IO.Path]::IsPathRooted($raw)) {
                try { $raw = [System.IO.Path]::GetFullPath((Join-Path $cur $raw)) } catch { return '' }
            }
            $gitdir = ConvertTo-Norm $raw
            # A LINKED worktree's pointer names <common-dir>/worktrees/<name>. Fold it onto the common
            # dir so both spellings compare as the one identity.
            if ($gitdir -match '^(.+)/worktrees/[^/]+$') { return $Matches[1] }
            return $gitdir
        }
        $parent = Split-Path $cur -Parent
        if (-not $parent -or $parent -eq $cur) { break }
        $cur = $parent
    }
    return ''
}

# Why a record that matched no worktree is a FAULT rather than simply somebody else's session. Returns
# '' when it is not this fence's business.
#
# THIS FUNCTION HOLDS THE BOUNDARY FOR A RECORD THAT MATCHED NO WORKTREE (Get-NestedUnplaceableReason
# holds it for one that matched by prefix only), and it cuts both ways. Under-flagging is the defect this
# was written for: a session in a deregistered checkout vanished, so the fence cleared worktrees it had
# never accounted for. Over-flagging costs exactly as much in the other direction -- most records on
# this host name other repositories, and faulting those leaves the fence permanently unavailable, which
# a caller stops reading. So a fault needs EVIDENCE that the cwd is a checkout of THIS repo, and the two
# ways of getting it differ because the two states differ:
#
#   * THE DIRECTORY IS STILL THERE. Read its own .git pointer and compare git directories. That is
#     positive proof, it survives deregistration, and a directory that merely shares the `<primary>-`
#     name prefix -- an unrelated clone, or a plain folder -- fails it and is left alone. presence.ps1
#     is already pinned against that prefix trap for attribution; this must not reintroduce it.
#   * THE DIRECTORY IS GONE. Nothing on disk can say whose it was, so the only evidence left is the
#     name, and `<primary>-<slug>` is the sibling name (the "WHICH MECHANISM MADE THIS WORKTREE"
#     block of scripts/hooks/worktree_gate.ps1 says which mechanism builds it). A cwd under that naming
#     which no longer exists is a worktree of this repo that was removed from under a session. The name
#     test is admitted ONLY on this branch, never on a path that exists.
#
# A cwd inside a registered worktree never reaches here, so both branches are about checkouts git has
# stopped listing.
function Get-UnplaceableCwdReason {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][AllowEmptyString()][string]$Cwd,
        [string]$PrimaryNorm,
        [string]$RepoCommonNorm
    )
    if (-not $Cwd) { return '' }
    if (Test-Path -LiteralPath $Cwd) {
        if (-not $RepoCommonNorm) { return '' }
        if ((Get-OwningGitCommonDir $Cwd) -ne $RepoCommonNorm) { return '' }
        return 'cwd is a checkout of this repository that `git worktree list` no longer carries, so it can be attributed to no worktree and clears none. Check the named record and its cwd, then run again'
    }
    $norm = ConvertTo-Norm $Cwd
    if ($PrimaryNorm -and $norm.StartsWith("$PrimaryNorm-")) {
        return 'cwd no longer exists and is named as a worktree of this repository, so the session in it can be attributed to no worktree and clears none. Check the named record and its cwd, then run again'
    }
    return ''
}

# The worktree (from $WtIndex, keyed by normalised path) whose root is $CwdNorm or an ancestor of it,
# the LONGEST such root winning; $null when none is.
#
# -AsciiKeys says every key in $WtIndex is printable ASCII (Get-WorktreeOccupancy decides it once per
# read). With it, and a printable-ASCII $CwdNorm, the answer is found by looking up $CwdNorm and then each
# prefix of it that ends just before a '/', longest first, instead of comparing every key: the keys that
# can match are exactly those, so the longest one present is the same worktree the loop below picks. It
# was the loop that cost: every session record against every worktree, twice per record, on every fence
# read, and the nightly removal reads the fence for each tree. The guard keeps the culture-sensitive
# StartsWith below for any non-ASCII spelling, where an ordinal lookup could answer differently.
function Get-LongestWorktreeMatch([hashtable]$WtIndex, [string]$CwdNorm, [switch]$AsciiKeys) {
    if ($AsciiKeys -and $CwdNorm -cmatch '\A[\x20-\x7e]*\z') {
        if ($WtIndex.ContainsKey($CwdNorm)) { return $WtIndex[$CwdNorm] }
        $i = $CwdNorm.LastIndexOf('/')
        while ($i -ge 0) {
            $k = $CwdNorm.Substring(0, $i)
            if ($WtIndex.ContainsKey($k)) { return $WtIndex[$k] }
            if ($i -eq 0) { break }
            $i = $CwdNorm.LastIndexOf('/', $i - 1)
        }
        return $null
    }
    $best = $null
    $bestLen = -1
    foreach ($k in $WtIndex.Keys) {
        if (($CwdNorm -eq $k -or $CwdNorm.StartsWith("$k/")) -and $k.Length -gt $bestLen) {
            $best = $WtIndex[$k]
            $bestLen = $k.Length
        }
    }
    return $best
}

# Whether a record's field holds a list, such as a JSON array, rather than one value (BACKLOG #5599).
# Answered here from the value read in place, never by handing the value back: PowerShell unrolls an
# array a function returns, so Get-RecordField answers [] and [null] as $null, a MISSING field, and
# [n] as a bare n. A string is not a list.
function Test-RecordFieldIsList($Record, [string]$Name) {
    if ($null -eq $Record) { return $false }
    if ($Record -is [System.Collections.IDictionary]) {
        if (-not $Record.Contains($Name)) { return $false }
        $v = $Record[$Name]
    }
    else {
        $p = $Record.PSObject.Properties[$Name]
        if (-not $p) { return $false }
        $v = $p.Value
    }
    return ($v -is [System.Collections.IEnumerable] -and $v -isnot [string])
}

# Whether a record's startedAt is PRESENT but not a usable time: a list, whatever it holds, or a value
# Get-RecordStartedUtc cannot read. origin/main's [int64] cast threw on a list and on at least a string
# such as 'abc', and that throw was a refusal for every destructive caller in ErrorAction Stop
# (BACKLOG #5599). It did NOT throw on at least a JSON true or false or an empty string, which it read
# as a time near 1970, so faulting those is a refusal origin/main did not make. A missing or JSON
# null startedAt is absent, not unusable, as it was on origin/main.
function Test-RecordStartedAtUnusable($Record) {
    if (Test-RecordFieldIsList $Record 'startedAt') { return $true }
    return ($null -ne (Get-RecordField $Record 'startedAt') -and $null -eq (Get-RecordStartedUtc $Record))
}

# Why a record whose cwd matched a registered worktree BY PATH PREFIX is still a fault (BACKLOG #5599).
# Returns '' when the match stands.
#
# A worktree that git has stopped listing can sit INSIDE one it still lists: EnterWorktree puts them at
# <checkout>/.claude/worktrees/<slug>. Its path then starts with the outer worktree's, so the prefix
# match folded its session into the outer one, and the fence reported itself available on a roster
# that had no entry for the inner checkout. The evidence is the same as Get-UnplaceableCwdReason's,
# scoped to the directories strictly BETWEEN the matched worktree and the cwd:
#
#   * A CHECKOUT OF THIS REPOSITORY IS STILL THERE. Walking up from the cwd, and stopping before the
#     matched worktree, some directory holds a .git whose pointer names this repository. A missing cwd
#     subdirectory is walked past, so a session whose own folder was deleted inside such a checkout is
#     still caught. A checkout of ANOTHER repository, such as a clone or a submodule, is walked past
#     too: it neither faults the record nor hides a deregistered checkout of this one above it.
#   * NOTHING BETWEEN NAMES THIS REPOSITORY. The match stands. That includes a nested worktree that is
#     gone altogether: unlike a gone SIBLING, which matches no worktree and would otherwise vanish, this
#     session is still placed in the outer worktree and fenced for liveness there, so a live one vetoes
#     that worktree. Faulting it instead would turn every stale record of a nested worktree removed in
#     the ordinary way into a fence that refuses until someone deletes the record by hand.
#
# A checkout that is still on disk faults WHATEVER the record's liveness, as a deregistered sibling on
# disk does in Get-UnplaceableCwdReason. That cost is accepted: a stale record left in such a checkout
# holds the fence unavailable until the checkout or the record is removed, because the fence cannot
# tell a stale record there from a live session it has no roster entry for.
#
# The caller passes the cwd already canonicalised, so `<x>\.` or `<x>\sub\..` reads as <x>. The walk
# never reaches the matched worktree itself, so a listed worktree whose own .git has gone is not
# misread as a nested checkout. It uses .NET path calls rather than Join-Path and Split-Path, which
# throw on a drive that no longer exists. A throw that reaches the catch below is a fault. NOT EVERY
# FAILED READ GETS THERE: Get-OwningGitCommonDir catches its own throws and answers '', so at least a
# nested .git file that cannot be read, is empty, holds no `gitdir:` line, holds a blank gitdir value,
# or holds a relative pointer that cannot be resolved reads as no checkout of this repository. The
# walk carries on above it, and when nothing else between names this repository the match stands and
# the record PASSES. At least these are NOT caught either: a deregistered nested
# checkout whose .git file is gone too, and a cwd spelled through a junction or a subst drive that
# the canonical form does not resolve.
function Get-NestedUnplaceableReason {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][AllowEmptyString()][string]$Cwd,
        [Parameter(Mandatory)][string]$MatchNorm,
        [string]$RepoCommonNorm
    )
    if (-not $Cwd -or -not $RepoCommonNorm) { return '' }
    try {
        $dir = $Cwd
        # Bounded only against a path that never shortens; GetDirectoryName reaches the root and
        # returns $null long before this on any real path.
        for ($i = 0; $i -lt 1024 -and $dir; $i++) {
            $n = ConvertTo-Norm $dir
            if (-not $n.StartsWith("$MatchNorm/")) { break }
            if ((Test-Path -LiteralPath ([System.IO.Path]::Combine($dir, '.git'))) -and
                (Get-OwningGitCommonDir $dir -Here) -eq $RepoCommonNorm) {
                return ('cwd is inside {0}, a checkout of this repository nested in the listed worktree {1}, and git does not list that checkout under this path: it may be deregistered, or listed under another spelling such as a junction or an 8.3 name. The session is placed in {1} for its veto, but no worktree has a roster entry for {0}, so none can be cleared. Check the named record and that path, then run again' -f $n, $MatchNorm)
            }
            $parent = [System.IO.Path]::GetDirectoryName($dir)
            if (-not $parent -or $parent -eq $dir) { break }
            $dir = $parent
        }
    }
    catch {
        return "cwd could not be checked for a deregistered checkout nested in the listed worktree $($MatchNorm): $($_.Exception.Message) Check the named record and its cwd, then run again"
    }
    return ''
}

<#
Map every session record onto the worktree it was launched in, fenced for liveness, with a receipt.

Returns a pscustomobject:
    RepoFound        [bool]   the -Repo hint resolved to a git repo at all
    Available        [bool]   the fence had something to examine (see the header)
    RegistryRead     [bool]   the enumeration below completed without throwing. It is NOT proof that
                              every root was read: the listing ignores a per-directory error, and a
                              root whose sessions directory cannot be tested is never examined.
                              remove.ps1 -Path pairs it with a second listing that stops on any error.
    Detail           [string] why it is unavailable, '' when it is available
    RootsExamined     [int]    config roots holding a sessions registry
    RecordsExamined   [int]    records that PARSED across those roots
    RecordsUnplaceable[int]    a count of FAULTS, not of records: one record can carry two, such as a
                               deregistered nested checkout and an unusable startedAt. A fault is a
                               record that cannot be placed or fenced -- at least one that will not
                               parse, carries no usable cwd, names a checkout of this repo that git does
                               not list under its path, or is placed with an unusable startedAt -- and
                               any at all => Available false
    UnplaceableFiles  [array]  each fault's file and why, so the operator can go and look
    Worktrees         [array]  every worktree of this .git (Path/Branch/Locked/LockReason/...), or the
                               -Worktrees list the caller passed
    PrimaryPath       [string] the trunk checkout (git reports it first)
    Sessions          [array]  one row per record whose cwd falls inside one of those worktrees,
                               including one whose deregistered nested checkout also counts it as
                               unplaceable: it is placed in the listed worktree around it
#>
function Get-WorktreeOccupancy {
    [CmdletBinding()]
    param(
        [string]$Repo,
        [string[]]$ConfigRoot,
        [int]$StartSkewMinutes = 15,
        # The caller's own Get-RepoWorktrees answer, so a caller that already read the list matches
        # sessions against the same one rather than a second read that can differ from it.
        [object[]]$Worktrees
    )

    # The outer @() keeps a one-worktree list an array, which an `if` expression would unroll.
    $worktrees = @(if ($PSBoundParameters.ContainsKey('Worktrees')) { $Worktrees | Where-Object { $_ } } else { Get-RepoWorktrees $Repo })
    if ($worktrees.Count -eq 0) {
        return [pscustomobject]@{
            RepoFound = $false; Available = $false; RegistryRead = $false
            Detail = 'not inside a git repository -- nothing to scope occupancy to'
            RootsExamined = 0; RecordsExamined = 0; RecordsUnplaceable = 0; UnplaceableFiles = @()
            Worktrees = @(); PrimaryPath = ''; Sessions = @()
        }
    }

    $wtIndex = @{}
    # Each worktree's normalised path, in the order of $worktrees, returned as WorktreeNorms so the
    # per-tree scans below (Get-NestedWorktrees, Get-ContainingWorktrees) normalise each path once per
    # read rather than once per tree they are asked about.
    $wtNorms = [System.Collections.Generic.List[string]]::new()
    $asciiKeys = $true
    foreach ($w in $worktrees) {
        $n = ConvertTo-Norm $w.Path
        $wtNorms.Add($n)
        $wtIndex[$n] = $w
        if ($n -cnotmatch '\A[\x20-\x7e]*\z') { $asciiKeys = $false }
    }
    # The primary (trunk) checkout is the first entry git reports.
    $primaryPath = $worktrees[0].Path
    $primaryNorm = ConvertTo-Norm $primaryPath

    $roots = @()
    $all = @()
    try {
        $roots = @(Get-ClaudeConfigRoots -ConfigRoot $ConfigRoot)
        # ONE enumeration, faults included: reading the directory twice would let a record appear
        # between the passes and be counted in neither.
        $all = @(Get-SessionRecords -ConfigRoot $ConfigRoot -IncludeUnreadable)
    }
    catch {
        # An unreadable registry is an unavailable fence, never an empty one.
        return [pscustomobject]@{
            RepoFound = $true; Available = $false; RegistryRead = $false
            Detail = "session registry unreadable: $($_.Exception.Message)"
            RootsExamined = $roots.Count; RecordsExamined = 0; RecordsUnplaceable = 0; UnplaceableFiles = @()
            Worktrees = $worktrees; PrimaryPath = $primaryPath; Sessions = @()
        }
    }
    $records = @($all | Where-Object { -not $_.Unreadable })
    # UNPLACEABLE, which is a superset of unparseable: a record that parses but carries no cwd cannot be
    # attributed to -- or ruled out of -- any worktree either, and it used to be dropped by a bare
    # `continue`. The two counters deliberately overlap: RecordsExamined counts what PARSED,
    # RecordsUnplaceable counts FAULTS in records that cannot be placed or fenced, and a cwd-less
    # record is both.
    $faults = @($all | Where-Object { $_.Unreadable } |
            ForEach-Object { [pscustomobject]@{ File = $_.File; Why = "unparseable: $($_.Error)" } })

    $repoCommonNorm = Get-RepoCommonDir $Repo

    # PLACEMENT HAPPENS HERE, BEFORE THE AVAILABILITY VERDICT, and that ordering is the fix rather than
    # a tidy-up. The third fault shape is only visible once you have TRIED to place a record. While the
    # verdict was computed first, placement ran after it in a loop of its own and a failed placement had
    # nowhere to go -- which is how a silent `continue` there stayed invisible for as long as it did.
    $placed = @()
    foreach ($e in $records) {
        # Read through Get-RecordField, so a record missing the field answers $null under a caller's
        # Set-StrictMode rather than throwing (BACKLOG #5599, S33-78). The emptiness test runs on the
        # RAW value: a JSON false or 0 cast to [string] first would read as the non-empty 'False' or
        # '0' and drop out of every count rather than fault.
        $rawCwd = Get-RecordField $e.Record 'cwd'
        if (-not $rawCwd) {
            $faults += [pscustomobject]@{ File = $e.File; Why = 'no cwd this fence can use (it is missing, empty or not a path, or the file holds a list instead of one record), so it cannot be placed in any worktree. Check the named record, then run again' }
            continue
        }
        # A cwd that is not a fully qualified path string -- a JSON true or a number, cast to 'True'
        # or '5', a relative path, or a drive-relative one such as `\Users\...` or `C:foo`, which
        # resolves against whatever drive and directory the CALLER has -- matched no worktree and
        # left every count, which is the shape this fence exists to refuse on. IsPathRooted accepts
        # both drive-relative forms; IsPathFullyQualified, as remove.ps1 uses, does not.
        if ($rawCwd -isnot [string] -or -not [System.IO.Path]::IsPathFullyQualified($rawCwd)) {
            $faults += [pscustomobject]@{ File = $e.File; Why = 'cwd in the record is not a fully qualified path, so it cannot be placed in any worktree. Check the named record, then run again' }
            continue
        }
        $recCwd = $rawCwd
        # The canonical spelling, with `.` and `..` collapsed, for the nested check and as a second
        # opinion on the match. PLACEMENT stays on the raw spelling, as before BACKLOG #5599, so no
        # worktree loses a veto the raw spelling gave it.
        $cwdFull = $recCwd
        try { $cwdFull = [System.IO.Path]::GetFullPath($recCwd) } catch { $cwdFull = $recCwd }

        # Scope: cwd inside one of this repo's worktrees. Exact match on the worktree root, or a
        # descendant of it -- a session cd'd into a subdirectory is still that worktree's session.
        # LONGEST match wins, or a nested worktree (.claude/worktrees/x) folds into the primary and
        # gets reported as colliding in a checkout it is nowhere near.
        $match = Get-LongestWorktreeMatch -WtIndex $wtIndex -CwdNorm (ConvertTo-Norm $recCwd) -AsciiKeys:$asciiKeys
        $canonMatch = Get-LongestWorktreeMatch -WtIndex $wtIndex -CwdNorm (ConvertTo-Norm $cwdFull) -AsciiKeys:$asciiKeys
        $matchKey = if ($match) { ConvertTo-Norm $match.Path } else { '' }
        $canonKey = if ($canonMatch) { ConvertTo-Norm $canonMatch.Path } else { '' }
        if ($matchKey -ne $canonKey) {
            # `<a>\..\<b>` places in <a> by its spelling and sits in <b> on disk. Either worktree could
            # hold the session, so the record is a fault and neither can be cleared; it stays placed
            # where the raw spelling put it, so <a> keeps the veto it had before.
            $asWritten = if ($matchKey) { "'$matchKey'" } else { 'no listed worktree' }
            $normalised = if ($canonKey) { "'$canonKey'" } else { 'no listed worktree' }
            $faults += [pscustomobject]@{ File = $e.File; Why = "cwd places in $asWritten as written but in $normalised once the path is normalised, so it cannot be attributed to one worktree and clears none. Check the named record and both paths, then run again" }
            if ($match) { $placed += [pscustomobject]@{ Entry = $e; Match = $match } }
            continue
        }
        if ($match) {
            # A deregistered checkout nested in the match is a FAULT, so the fence goes unavailable
            # (BACKLOG #5599). The record STAYS placed in the outer worktree as well: that row is the
            # veto origin/main gave the outer worktree, and dropping it would leave that veto resting
            # on every caller gating on Available.
            $nested = Get-NestedUnplaceableReason -Cwd $cwdFull -MatchNorm (ConvertTo-Norm $match.Path) -RepoCommonNorm $repoCommonNorm
            if ($nested) { $faults += [pscustomobject]@{ File = $e.File; Why = $nested } }
            # A startedAt that is PRESENT but not a usable time threw out of this function before
            # BACKLOG #5599 (S33-78), and every destructive caller refused the whole run on that
            # throw. It is a fault now, so the run still refuses, through Available rather than a
            # crash; the row below also vetoes the worktree it sits in as UNREADABLE.
            if (Test-RecordStartedAtUnusable $e.Record) {
                $faults += [pscustomobject]@{ File = $e.File; Why = "record's startedAt is present but not a usable time, so the session in it cannot be fenced. Check the named record, then run again" }
            }
            $placed += [pscustomobject]@{ Entry = $e; Match = $match }
            continue
        }

        # NOT MATCHING IS TWO DIFFERENT ANSWERS, and they used to share one silent `continue`. Another
        # repo's session is none of this fence's business and must not cost a refusal. A checkout of
        # THIS repo that git has stopped listing is a session the fence cannot see, and every worktree
        # it then clears is cleared on an incomplete roster.
        # Asked of BOTH spellings: the canonical one catches a gone `<primary>-<slug>` written with
        # `..`, and the raw one keeps every fault the raw spelling gave before BACKLOG #5599.
        $why = Get-UnplaceableCwdReason -Cwd $cwdFull -PrimaryNorm $primaryNorm -RepoCommonNorm $repoCommonNorm
        if (-not $why -and $cwdFull -ne $recCwd) {
            $why = Get-UnplaceableCwdReason -Cwd $recCwd -PrimaryNorm $primaryNorm -RepoCommonNorm $repoCommonNorm
        }
        if ($why) { $faults += [pscustomobject]@{ File = $e.File; Why = $why } }
    }

    $available = $false
    $detail = ''
    if ($roots.Count -eq 0) {
        $detail = 'no Claude config root with a session registry was found (looked for <userprofile>\.claude*\sessions)'
    }
    elseif ($faults.Count -gt 0) {
        # See the header: an unplaceable record could name ANY worktree, so it clears none of them, and
        # a half-written file is what a session that just launched looks like.
        $detail = "$($faults.Count) fault(s) in session records that could not be placed or fenced, so the roster is incomplete and no worktree can be cleared: $(($faults | ForEach-Object { "$($_.File) ($($_.Why))" }) -join '; '). Change or remove a named record only when you know its session has ended; otherwise leave it, because the fence may not see a live session whose record is changed or removed"
    }
    elseif ($records.Count -eq 0) {
        $detail = "$($roots.Count) config root(s) examined, but not one readable session record in them"
    }
    else { $available = $true }

    $sessions = @()
    foreach ($p in $placed) {
        $entry = $p.Entry
        $rec = $entry.Record
        $match = $p.Match

        # A record we cannot even evaluate (e.g. a non-numeric pid, which the fence reads UNREADABLE)
        # must VETO, not vanish and not crash the caller. UNREADABLE is in the veto set for that
        # reason, and the catch stays for any throw the fence still has.
        $live = $null
        try { $live = Test-RecordLiveness -Record $rec -StartSkewMinutes $StartSkewMinutes }
        catch { $live = @{ State = "UNREADABLE"; Detail = "record could not be fenced: $($_.Exception.Message)" } }

        $matchNorm = ConvertTo-Norm $match.Path
        # Read in place, not through Get-RecordField, which unrolls [["<id>"]] on return: that record
        # then read as the plain id, and the seat lock took it for the caller's own session.
        $sidProp = $rec.PSObject.Properties['sessionId']
        $sid = if ($sidProp) { [string]$sidProp.Value } else { '' }
        # A non-numeric pid would throw on this cast; keep it reportable rather than letting the cast
        # take the whole caller down. A pid held in a list reports 0, as origin/main's [int] cast of
        # the array did, and the record keeps the state its own fence gave it: read through
        # Get-RecordField the list unrolls to the real pid, and a caller that drops its OWN process
        # by this Pid, as the seat lock's handover does, would then take another session's record
        # for its own (BACKLOG #5599).
        $recPid = 0
        if (-not (Test-RecordFieldIsList $rec 'pid')) {
            try { $recPid = [int](Get-RecordField $rec 'pid') } catch { $recPid = 0 }
        }
        # A startedAt that is missing, not a number or out of range reports '' rather than throwing
        # out of the whole roster (BACKLOG #5599, S33-78). One that is PRESENT but unusable, a list
        # included, is also a fault (see the placement loop), and VETOES the worktree it was placed in
        # as UNREADABLE, whatever its pid says.
        $startedUnusable = Test-RecordStartedAtUnusable $rec
        $startedUtc = if ($startedUnusable) { $null } else { Get-RecordStartedUtc $rec }
        $started = if ($null -ne $startedUtc) { $startedUtc.ToLocalTime().ToString("o") } else { '' }
        if ($startedUnusable -and -not (Test-OccupancyVeto ([string]$live.State))) {
            $live = @{ State = 'UNREADABLE'; Detail = "record's startedAt is present but not a usable time, so it cannot be fenced" }
        }
        $sessions += [pscustomobject]@{
            State        = $live.State
            Detail       = $live.Detail
            SessionId    = $sid
            Short        = if ($sid) { $sid.Substring(0, [Math]::Min(8, $sid.Length)) } else { "?" }
            Pid          = $recPid
            Cwd          = [string](Get-RecordField $rec 'cwd')
            Entrypoint   = [string](Get-RecordField $rec 'entrypoint')
            Kind         = [string](Get-RecordField $rec 'kind')
            Root         = $entry.Root
            StartedAt    = $started
            WorktreePath = $match.Path
            Worktree     = if ($matchNorm -eq $primaryNorm) { "primary" } else { Split-Path $match.Path -Leaf }
            IsPrimary    = ($matchNorm -eq $primaryNorm)
            Branch       = $match.Branch
        }
    }

    return [pscustomobject]@{
        RepoFound = $true; Available = $available; RegistryRead = $true; Detail = $detail
        RootsExamined = $roots.Count; RecordsExamined = $records.Count
        RecordsUnplaceable = $faults.Count
        UnplaceableFiles = @($faults | ForEach-Object { "$($_.File) -- $($_.Why)" })
        Worktrees = $worktrees; PrimaryPath = $primaryPath; Sessions = @($sessions)
        WorktreeNorms = $wtNorms.ToArray()
    }
}

# ConvertTo-Norm of each $Occupancy.Worktrees path, in order: the WorktreeNorms Get-WorktreeOccupancy
# returned when it is there and lines up with Worktrees, otherwise computed here, so a caller's own
# occupancy object (a test's, say) reads the same.
function Get-WorktreeNormList([object]$Occupancy) {
    $wts = @($Occupancy.Worktrees)
    $prop = $Occupancy.PSObject.Properties['WorktreeNorms']
    if ($prop -and $null -ne $prop.Value -and @($prop.Value).Count -eq $wts.Count) { return , [string[]]@($prop.Value) }
    $norms = [string[]]::new($wts.Count)
    for ($i = 0; $i -lt $wts.Count; $i++) { $norms[$i] = ConvertTo-Norm $wts[$i].Path }
    return , $norms
}

# The rows that must VETO an action against $Path. Veto-worthy states only; DEAD/STALE are dropped
# here so no caller can mistake them for permission.
#
# -IncludeNested also returns sessions attributed to a worktree nested INSIDE $Path. A roster wants the
# innermost attribution (that is where the session actually is); anything about to delete $Path wants
# the ancestor vetoed too, because `worktree remove --force` on a parent takes the nested tree with it
# and leaves it registered-but-gone -- the exact orphan state this whole fence exists to prevent.
function Get-WorktreeOccupants {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][object]$Occupancy,
        [Parameter(Mandatory)][string]$Path,
        [switch]$IncludeNested
    )
    $norm = ConvertTo-Norm $Path
    # A foreach statement rather than a Where-Object pipeline: the same test on the same rows, in the
    # same order, at a fraction of the per-row cost, which counts when a pass asks it of every tree.
    $hits = [System.Collections.Generic.List[object]]::new()
    foreach ($s in @($Occupancy.Sessions)) {
        $wt = ConvertTo-Norm $s.WorktreePath
        if ((Test-OccupancyVeto $s.State) -and ($wt -eq $norm -or ($IncludeNested -and $wt.StartsWith("$norm/")))) { $hits.Add($s) }
    }
    return $hits.ToArray()
}

# Registered worktrees living INSIDE $Path (excluding $Path itself). A worktree that contains another
# one is never safe to remove: git deletes the parent's tree, the nested checkout goes with it, and the
# nested worktree stays registered while its directory no longer exists.
function Get-NestedWorktrees {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][object]$Occupancy,
        [Parameter(Mandatory)][string]$Path
    )
    $norm = ConvertTo-Norm $Path
    # Indexed over Get-WorktreeNormList rather than piped through Where-Object, which normalised every
    # worktree's path again for every tree asked about; the test and the order are unchanged.
    $wts = @($Occupancy.Worktrees)
    $norms = Get-WorktreeNormList $Occupancy
    $hits = [System.Collections.Generic.List[object]]::new()
    for ($i = 0; $i -lt $wts.Count; $i++) {
        $p = $norms[$i]
        if ($p -ne $norm -and $p.StartsWith("$norm/")) { $hits.Add($wts[$i]) }
    }
    return $hits.ToArray()
}

# The inverse: registered worktrees that CONTAIN $Path. A caller enumerating candidates by name prefix
# needs this, because `<primary>-pins/.claude/worktrees/x` also starts with `<primary>-` and so passed a
# prefix test as a candidate in its own right -- the nested tree being, by construction, where a live
# session was just relocated to. Nesting under the PRIMARY was excluded only by the accident that
# `<primary>/` is not `<primary>-`.
function Get-ContainingWorktrees {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][object]$Occupancy,
        [Parameter(Mandatory)][string]$Path
    )
    $norm = ConvertTo-Norm $Path
    # As Get-NestedWorktrees: the same test and order, over the normalised list.
    $wts = @($Occupancy.Worktrees)
    $norms = Get-WorktreeNormList $Occupancy
    $hits = [System.Collections.Generic.List[object]]::new()
    for ($i = 0; $i -lt $wts.Count; $i++) {
        $p = $norms[$i]
        if ($p -ne $norm -and $norm.StartsWith("$p/")) { $hits.Add($wts[$i]) }
    }
    return $hits.ToArray()
}
