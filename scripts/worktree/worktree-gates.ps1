# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
#Requires -Version 7
<#
.SYNOPSIS
    The per-worktree gates a removal is judged by: idle, clean, tip held, Claude-managed. Dot-source it.

.DESCRIPTION
    ONE copy of each gate, shared by prune-merged.ps1 (its decision pass, its report-only pass and its
    -Apply re-check) and by finished-worktree-removal.ps1 (the re-check that run-daily-prune.ps1
    -RemoveFinishedClaudeWorktrees makes immediately before each removal). They moved here out of
    prune-merged.ps1, so the nightly removal judges a tree exactly the way the report that listed it
    did. Two copies of a safety check drift, and the copy that drifts is the one nobody tests.

    Defines in the caller's scope: $IDLE_FLOOR_HOURS, $ACTIVITY_MTIME_FILES, $WORKING_TREE_ACTIVITY_CACHES,
    $REGENERABLE_IGNORED_PATTERN,
    Test-PresentOrThrow, Get-EntriesOrThrow (both moved here from remove.ps1, which dot-sources this file
    for them), Get-ReflogLastEntry, Get-WorktreeActivity (occupancy signal 2; prune-merged.ps1's header
    says what it can and cannot see), Test-WorktreeClean, Get-HiddenWorkReasons, Get-SetGitRedirects, Get-TipHolders, Test-ClaudeManagedPath,
    Get-FlaggedFileCount, Get-WorkingTreeActivity, $WORKING_TREE_ACTIVITY_CACHE_CAP, Get-TreeActivity
    (moved here from prune-merged.ps1, #8251 item 44), Get-WorktreeOnlyCommitCount, Read-CoordRecord,
    Get-ClaimedWorktreeIndex, Test-RegistryPresentOrThrow, Get-AllocationRefusal, Get-TreeClaimsDirs
    and Get-OwnershipHolds (moved here from finished-worktree-removal.ps1, so hygiene-report.ps1 reads
    them too), Get-FlaggedFiles,
    $CACHE_DATA_NAME_PATTERN, $MYPY_CACHE_DB_PATTERN, Test-MypyCacheFile, Get-NestedHazard,
    Get-InProgressOperation, Get-UnsafeIgnoredEntries, Test-PlainDirectory, Test-PlainDirectoryItem,
    Get-ItemOrThrow, Test-ConfirmedGoneOrThrow, Get-EndStatePresence, Get-StrandableRecords, Test-PlainFile, Test-PlainFileItem, $GIT_REDIRECT_NAMES, Assert-NoGitRedirect,
    $GIT_CONFIG_CARRIER_PATTERN, Get-GitConfigCarriers, $SEAT_LOCAL_REL, $SCAN_TOKENS_REL,
    Test-SameAsPrimaryCopy, $PROGRESS_PREFIX, $PROGRESS_EVERY, Format-Elapsed and Write-RunProgress.
#>

#: Console progress for the long passes over every worktree (owner instruction 2026-12-04: a run over
#: about 1,700 worktrees printed nothing for 13 minutes). Written to STDERR, so a -Json receipt on stdout
#: stays parseable, and every line starts with $PROGRESS_PREFIX, which run-daily-prune.ps1 shows on the
#: console and keeps out of its log; that file spells the same prefix, and
#: tests/test_worktree_install_daily_prune.py pins the two equal. Progress changes no decision.
$PROGRESS_PREFIX = 'progress: '
#: A running count is printed at least this often, in trees.
$PROGRESS_EVERY = 50

# Elapsed time as minutes and seconds, the way every progress line prints it.
function Format-Elapsed([TimeSpan]$Elapsed) {
    return ('{0}m{1:00}s' -f [int][math]::Floor($Elapsed.TotalMinutes), $Elapsed.Seconds)
}

# One progress line: who, the wall clock, the time since $Clock started, then the text.
function Write-RunProgress([string]$Who, [System.Diagnostics.Stopwatch]$Clock, [string]$Text) {
    $since = if ($Clock) { " +$(Format-Elapsed $Clock.Elapsed)" } else { '' }
    [Console]::Error.WriteLine("${PROGRESS_PREFIX}[$Who $(Get-Date -Format 'HH:mm:ss')$since] $Text")
}

#: The variables that falsify a `git -C <path>` reading: the first three point git at another
#: repository or working tree, and GIT_INDEX_FILE compares the tree against another index, which can make
#: a dirty tree read clean. The same base list remove.ps1 refuses on every route (a plain -Name since
#: BACKLOG #5648; -Discard adds two object-store names, since only it writes objects);
#: tests/test_worktree_finished_claude_removal.py pins the two equal, because remove.ps1 reads its own
#: before it dot-sources this file.
$GIT_REDIRECT_NAMES = @('GIT_DIR', 'GIT_WORK_TREE', 'GIT_COMMON_DIR', 'GIT_INDEX_FILE')

# Refused rather than cleared, as in remove.ps1: a dot-sourced caller shares the operator's process, so
# clearing them would change the operator's shell.
# The redirect names set in this process. Wrap the call in @(): one name unrolls to a string.
function Get-SetGitRedirects {
    $GIT_REDIRECT_NAMES | Where-Object { [Environment]::GetEnvironmentVariable($_) }
}

function Assert-NoGitRedirect([string]$Who) {
    $set = @(Get-SetGitRedirects)
    if ($set.Count -gt 0) {
        throw "$Who refuses: $($set -join ', ') is set, so git's readings of the tree named could come from another repository, working tree or index. Unset it and re-run. Nothing was removed."
    }
}

#: git config carried in the environment, a separate list from the redirects above: GIT_CONFIG and every
#: variable named GIT_CONFIG_<anything>. git reads config from GIT_CONFIG_COUNT with its GIT_CONFIG_KEY_n
#: and GIT_CONFIG_VALUE_n, from GIT_CONFIG_PARAMETERS, and from the files GIT_CONFIG_GLOBAL and
#: GIT_CONFIG_SYSTEM name (GIT_CONFIG_NOSYSTEM drops the system file), so any of them can steer every
#: `git -C <tree>` reading, for example through a core.fsmonitor hook. GIT_CONFIG_GLOBAL is refused on
#: purpose: it swaps the global config for a file the operator did not set up as theirs. What this does
#: NOT cover, at least: the global file HOME, XDG_CONFIG_HOME or USERPROFILE names, the repository's own
#: config, and other GIT_* variables. The worktree gate's argv rules cannot see this carrier (vault
#: BACKLOG #1070). What a reader does when a carrier is set is in that reader's own header; the readers
#: include at least finished-worktree-removal.ps1, hygiene-report.ps1 and remove.ps1. prune-merged.ps1
#: does not read this list.
$GIT_CONFIG_CARRIER_PATTERN = '\AGIT_CONFIG(?:_|\z)'

# The GIT_CONFIG carriers set in this process, sorted. Wrap the call in @(): one name unrolls to a string.
function Get-GitConfigCarriers {
    [Environment]::GetEnvironmentVariables().Keys | Where-Object { $_ -match $GIT_CONFIG_CARRIER_PATTERN } | Sort-Object
}

# The floor under -IdleHours. Signal 2 has been measured at 10.4h on a worktree that was demonstrably
# occupied, so a window under this one releases trees that measurement says are in use.
$IDLE_FLOOR_HOURS = 12

#: Metadata whose MTIME is the activity reading. `logs/HEAD` is deliberately NOT in this list; it is
#: read by content instead, for the reason written out over Get-ReflogLastEntry.
$ACTIVITY_MTIME_FILES = @('index', 'HEAD', 'ORIG_HEAD', 'FETCH_HEAD', 'COMMIT_EDITMSG', 'MERGE_MSG')

#: The caches a test, lint or type-check run rewrites in place, whose files the working-tree activity
#: reads date: Get-WorkingTreeActivity here, and remove.ps1's twin of it. One list, so the two read the
#: same caches; how they read them still differs (folders, links), so the list and the cap below are
#: all they share.
$WORKING_TREE_ACTIVITY_CACHES = @('.pytest_cache', '.ruff_cache', '.mypy_cache')

#: The most one of those caches may hold and still be dated. Past it a cache is not sampled, so its
#: tree cannot be dated: Get-WorkingTreeActivity returns $null and remove.ps1 refuses. The two count
#: differently: Get-WorkingTreeActivity counts files, and remove.ps1 counts files and folders, so a
#: cache Get-WorkingTreeActivity cannot date remove.ps1 cannot date either, and remove.ps1 alone may
#: refuse a cache of many folders. #8251 item 45: remove.ps1 capped at 5000, so it dated and removed
#: trees whose caches held 2001 to 5000 files, which the other removals cannot date.
$WORKING_TREE_ACTIVITY_CACHE_CAP = 2000

#: The ignored entries a removal may delete without asking: a `git status --porcelain --ignored` line
#: for an IGNORED DIRECTORY named node_modules, __pycache__, .pytest_cache, .mypy_cache or .ruff_cache
#: at any depth, or .venv at the tree root. Every one is regenerable. remove.ps1 -Path's comment over
#: its use says why each part of the pattern is shaped as it is; the nightly removal refuses any other
#: ignored line, so a .env or a *.db is never deleted by it.
$REGENERABLE_IGNORED_PATTERN = '\A!! (?:(?:.*/)?(?:node_modules|__pycache__|\.pytest_cache|\.mypy_cache|\.ruff_cache)|\.venv)/\z'

# Test-Path answers $false for a path it may not read, so access-denied would read as "absent" and an
# unreadable claims directory as "no claims" (vault BACKLOG #2985, item 15). This answers $false only
# for a path that is not there, and throws for anything else.
function Test-PresentOrThrow([string]$LiteralPath, [string]$What) {
    return $null -ne (Get-ItemOrThrow $LiteralPath $What)
}

# The same rule, returning the item so a caller can judge it without a second read: the item, $null
# only when it is not there, and a throw for anything else.
function Get-ItemOrThrow([string]$LiteralPath, [string]$What) {
    try { return Get-Item -LiteralPath $LiteralPath -Force -ErrorAction Stop }
    catch [System.Management.Automation.ItemNotFoundException] { return $null }
    catch { throw "Could not tell whether $What exists ($($_.Exception.Message)). Nothing was removed." }
}

# THE SAME TRAP ONE LEVEL DOWN. `Get-ChildItem -ErrorAction Stop` on a directory this user may not
# LIST returns nothing and does not throw (measured on pwsh 7, a directory denied list rights), so an
# unlistable claims directory read as "no claims". This enumerates through .NET, which throws, and
# turns that into a refusal. Every entry is listed, a link included, but a recursive walk never
# descends into a linked directory, so it never leaves the tree. Hidden and system entries are kept,
# which .NET's own default would drop. -Max stops the walk one entry past it, so a cap bounds the work
# and not only the answer. The enumerable is walked by foreach directly: assigning it to a variable
# through an `if` would make PowerShell read it all first.
function Get-EntriesOrThrow([string]$Dir, [string]$What, [string]$Filter = '*', [switch]$Recurse, [switch]$FilesOnly,
    [int]$Max = [int]::MaxValue) {
    $opts = [System.IO.EnumerationOptions]::new()
    $opts.IgnoreInaccessible = $false
    $opts.AttributesToSkip = [System.IO.FileAttributes]0
    $found = [System.Collections.Generic.List[System.IO.FileSystemInfo]]::new()
    $pending = [System.Collections.Generic.Stack[string]]::new()
    $pending.Push($Dir)
    try {
        while ($pending.Count -gt 0 -and $found.Count -le $Max) {
            $here = $pending.Pop()
            foreach ($e in [System.IO.DirectoryInfo]::new($here).EnumerateFileSystemInfos('*', $opts)) {
                $isDir = $e -is [System.IO.DirectoryInfo]
                if ($Recurse -and $isDir -and -not ($e.Attributes -band [System.IO.FileAttributes]::ReparsePoint)) {
                    $pending.Push($e.FullName)
                }
                if ($FilesOnly -and $isDir) { continue }
                if ($Filter -ne '*' -and $e.Name -notlike $Filter) { continue }
                $found.Add($e)
                if ($found.Count -gt $Max) { break }
            }
        }
    }
    catch { throw "Could not list $What under '$Dir' ($($_.Exception.Message)), so $What are unknown. Nothing was removed." }
    return $found.ToArray()
}

function Get-ReflogLastEntry {
    param([string]$LogPath)
    # THE REFLOG IS READ BY CONTENT, NOT BY MTIME, AND THAT IS THE WHOLE POINT.
    #
    # A reflog line is:  <old-oid> <new-oid> <name> <<email>> <epoch> <tz>\t<message>
    # The epoch is stamped by the operation that APPENDED the entry. Nothing which rewrites the file
    # without appending to it can move that number. The file's mtime is exactly the opposite: it
    # moves for any write at all, including one that changes nothing.
    #
    # MEASURED 2026-08-18 on this repository. A `git gc` ran at 08:15:34-08:16:05 -- packed-refs
    # rewritten at 08:15:34, the packs at 08:16:02-08:16:05 -- and its reflog expiry rewrote every
    # reflog in place. **48 of 50** worktree `logs/HEAD` files came out carrying the IDENTICAL mtime
    # `2026-08-18 08:15:42`, to the second, while their contents were days older: one worktree's last
    # entry is `2026-08-14 12:55:35`, four days before its own mtime.
    #
    # Signal 2 took the newest mtime, so that single gc made EVERY worktree in the repository read
    # "recently active -- someone may be working here" for the next -IdleHours. On the run that found
    # it, 11 of 14 candidates were vetoed on that basis alone and the tool removed nothing. With 50
    # worktrees and 9 live sessions producing loose objects, gc is frequent enough that the veto can
    # sit permanently on -- and a veto that always fires carries no more information than one that
    # never fires, which is the failure class docs/adr/0158 names.
    #
    # Returns $null when there is no entry to read. The CALLER decides what that means, because "the
    # file is empty" and "the file would not parse" are not the same fact and must not act alike.
    try { $last = Get-Content -LiteralPath $LogPath -Tail 1 -ErrorAction Stop } catch { return $null }
    if (-not $last) { return $null }
    # Split at the tab FIRST, so a committer name containing '>' cannot be mistaken for the closing
    # bracket of the email. What remains ends with "<epoch> <tz>", and anchoring the match on that end
    # is what makes it exact rather than merely plausible.
    $head = ([string]$last -split "`t", 2)[0]
    $m = [regex]::Match($head, '(\d{9,11})\s+[+-]\d{4}\s*$')
    if (-not $m.Success) { return $null }
    try { return [DateTimeOffset]::FromUnixTimeSeconds([long]$m.Groups[1].Value).LocalDateTime }
    catch { return $null }
}

function Get-WorktreeActivity {
    param([string]$Path)
    # The worktree's PRIVATE git metadata only. Deliberately NOT every working file: a venv install
    # churns thousands of them, so reading them all would veto far longer than any session works. The
    # cost is that a session which only edits files and runs no git command is invisible to this
    # signal -- stated in the header rather than papered over. Its callers that remove a tree pair it
    # with Get-WorkingTreeActivity, a narrower working-tree read that a test or mypy run moves and an
    # install does not (BACKLOG #5603); a run that wrote within the window meant to hold the tree.
    if (-not (Test-Path -LiteralPath $Path)) { return $null }
    $gitdir = & git -C $Path rev-parse --absolute-git-dir 2>$null
    if ($LASTEXITCODE -ne 0 -or -not $gitdir) { return $null }
    $gitdir = ([string]$gitdir).Trim()
    if (-not (Test-Path -LiteralPath $gitdir)) { return $null }
    $newest = $null
    # A git command can delete ORIG_HEAD, MERGE_MSG or the reflog between Test-Path and Get-Item. A
    # failed read of these files is an UNKNOWN reading, which vetoes: under a caller's
    # $ErrorActionPreference = 'Stop' a throw ended prune-merged.ps1 mid -Apply loop with no receipt
    # (BACKLOG #5603). Caught: ItemNotFoundException (a vanished file), DriveNotFoundException (a
    # dropped drive), IOException and UnauthorizedAccessException. Anything else still throws, so a
    # defect is not hidden.
    try {
        foreach ($rel in $ACTIVITY_MTIME_FILES) {
            $f = Join-Path $gitdir $rel
            if (Test-Path -LiteralPath $f) {
                $t = (Get-Item -LiteralPath $f -Force -ErrorAction Stop).LastWriteTime
                if ($null -eq $newest -or $t -gt $newest) { $newest = $t }
            }
        }
        $log = Join-Path $gitdir 'logs/HEAD'
        $item = $null
        if (Test-Path -LiteralPath $log) { $item = Get-Item -LiteralPath $log -Force -ErrorAction Stop }
    }
    catch [System.Management.Automation.ItemNotFoundException], [System.Management.Automation.DriveNotFoundException], [System.IO.IOException], [System.UnauthorizedAccessException] {
        return $null
    }
    if ($null -ne $item) {
        $t = Get-ReflogLastEntry -LogPath $log
        if ($null -eq $t -and $item.Length -gt 0) {
            # Non-empty, and it would not parse. FALL BACK TO THE MTIME, which is the reading this
            # had before. A parse failure must never be the thing that makes a worktree look idle,
            # because idle is the direction that REMOVES one: a reflog shape this does not recognise
            # is a reason to keep vetoing, not a reason to stop.
            $t = $item.LastWriteTime
        }
        # A zero-length logs/HEAD contributes NOTHING, and that is not an error: every entry has
        # expired, so the reflog holds no evidence in either direction and the six mtimes above still
        # speak. Reading its mtime here would reinstate the exact bug this function exists to remove,
        # on the oldest worktrees in the repository -- which are the ones most likely to be prunable.
        if ($null -ne $t -and ($null -eq $newest -or $t -gt $newest)) { $newest = $t }
    }
    return $newest
}

# ONE cleanliness routine, called by the decision pass AND by the re-check immediately before removal.
# The re-check used to collapse "the directory vanished", "git status exited 128", "an untracked file
# appeared" and "somebody edited a tracked file" into the single string "no longer clean" -- discarding
# the distinction at the exact moment an operator most needs it, because something changed underneath a
# destructive run.
# FAILS CLOSED: an unreadable status (a moved-away or half-deleted worktree exits 128 with no output)
# used to be indistinguishable from "no changes" and pointed straight at destruction. So is a folder git
# could not open: git warns on stderr, skips it and still exits 0, so its contents are unknown.
# -AllUntracked adds `--untracked-files=all`, so an untracked file inside an untracked directory is
# counted as a file rather than folded into one directory line. The verdict is the same either way.
#
# GIT STATUS ALONE IS NOT "CLEAN" (BACKLOG #5603). It cannot see, and a forced removal deletes: an edit
# to a file flagged skip-worktree or assume-unchanged, an ignored file that is not a regenerable cache
# (a .env, a dev *.db), and a nested checkout, link or data file below an ignored directory, which status
# never reads into. And a GIT_DIR, GIT_WORK_TREE, GIT_COMMON_DIR or GIT_INDEX_FILE inherited from the
# caller makes every reading below come from another repository, tree or index. So all four are read
# here, by default (Get-HiddenWorkReasons holds the three content reads). -Primary is the primary checkout, which Get-UnsafeIgnoredEntries compares
# the leak-gate token list with; without it that copy is unsafe. -StatusOnly reads status alone, for a
# caller that runs the content reads itself (prune-merged.ps1's venv receipt, conjunct C6, and
# finished-worktree-removal.ps1, which splits them around its idle readings): the redirect refusal still
# applies there.
function Test-WorktreeClean {
    param([string]$Path, [switch]$AllUntracked, [string]$Primary, [switch]$StatusOnly)
    $redirects = @(Get-SetGitRedirects)
    if ($redirects.Count -gt 0) {
        return @{ Clean = $false; Reasons = @("$($redirects -join ', ') is set in this process, so git's readings of the tree could come from another repository, working tree or index -- unset it and re-run") }
    }
    if (-not (Test-Path -LiteralPath $Path)) {
        return @{ Clean = $false; Reasons = @('directory is missing (already half-removed? investigate before pruning)') }
    }
    # Two LITERAL calls, never a splat: hygiene-report.ps1 dot-sources this file, and its read-only scan
    # (tests/test_worktree_hygiene_report.py) cannot see the verb a splat carries. A splat had its own
    # trap too: `$x = if (...) { @('--flag') }` unrolls to a bare STRING, and splatting a string hands
    # git one character per argument, which git reads as pathspecs; a dirty tree read clean.
    # The "could not open" warning below is matched as TEXT, so git is run untranslated: a localised
    # build would print it in another language, the match would miss, and an unreadable folder would
    # read clean. LC_ALL=C also makes gettext ignore LANGUAGE; LANGUAGE is cleared anyway. The untracked
    # mode is always named, so a status.showUntrackedFiles=no in some config cannot hide untracked files.
    $savedLocale = @{}
    foreach ($k in 'LC_ALL', 'LANG', 'LANGUAGE') { $savedLocale[$k] = [Environment]::GetEnvironmentVariable($k) }
    try {
        [Environment]::SetEnvironmentVariable('LC_ALL', 'C')
        [Environment]::SetEnvironmentVariable('LANG', 'C')
        [Environment]::SetEnvironmentVariable('LANGUAGE', $null)
        if ($AllUntracked) { $raw = @(& git -C $Path --no-optional-locks status --porcelain --untracked-files=all 2>&1) }
        else { $raw = @(& git -C $Path --no-optional-locks status --porcelain --untracked-files=normal 2>&1) }
        $statusExit = $LASTEXITCODE
    }
    finally {
        foreach ($k in $savedLocale.Keys) { [Environment]::SetEnvironmentVariable($k, $savedLocale[$k]) }
    }
    if ($statusExit -ne 0) {
        return @{ Clean = $false; Reasons = @("git status failed (exit $statusExit) -- cannot establish it is clean") }
    }
    $status = @($raw | Where-Object { $_ -isnot [System.Management.Automation.ErrorRecord] } | ForEach-Object { "$_" })
    $unopened = @($raw | Where-Object { $_ -is [System.Management.Automation.ErrorRecord] -and "$_" -match 'could not open' })
    $trackedChanges = @($status | Where-Object { $_ -notmatch '^\?\?' })
    $untracked = @($status | Where-Object { $_ -match '^\?\?' })
    $r = @()
    if ($unopened.Count -gt 0) { $r += "git could not open $($unopened.Count) folder(s), so their contents are unknown" }
    if ($trackedChanges.Count -gt 0) { $r += "dirty: $($trackedChanges.Count) uncommitted tracked change(s)" }
    # Untracked files are the one loss class with no recovery THROUGH GIT: not in the index, not in a
    # stash, not in the reflog. (--force also deletes IGNORED files -- .venv, a dev DB, a generated
    # corpus -- which git status never shows here; those are unrecoverable too, merely regenerable.)
    # `--force` suppresses git's own refusal on them, so this must not wave them through.
    if ($untracked.Count -gt 0) {
        $r += "$($untracked.Count) untracked file(s) present -- --force would delete them unrecoverably"
    }
    if (-not $StatusOnly) { $r += @(Get-HiddenWorkReasons -Path $Path -Primary $Primary) }
    return @{ Clean = ($r.Count -eq 0); Reasons = $r }
}

# The work git status cannot see, as reasons: 'flagged' (skip-worktree or assume-unchanged edits),
# 'ignored' (an ignored entry that is not a regenerable cache) and 'nested' (Get-NestedHazard's walk),
# in the order -Checks names them. Test-WorktreeClean reads all three; finished-worktree-removal.ps1
# splits them around its idle readings, so it names the ones it wants. Wrap the call in @().
function Get-HiddenWorkReasons {
    param([string]$Path, [string]$Primary, [string[]]$Checks = @('flagged', 'ignored', 'nested'))
    $r = @()
    foreach ($check in $Checks) {
        switch ($check) {
            'flagged' {
                $flagged = Get-FlaggedFileCount $Path
                if ($flagged -lt 0) { $r += 'its flagged files could not be read' }
                elseif ($flagged -gt 0) { $r += "$flagged file(s) flagged skip-worktree or assume-unchanged, whose edits git status cannot see" }
            }
            'ignored' {
                $ignored = Get-UnsafeIgnoredEntries $Path $Primary
                if ($null -eq $ignored) { $r += 'its ignored files could not be listed' }
                elseif ($ignored.Count -gt 0) { $r += "$($ignored.Count) ignored entr(ies) that are not a regenerable cache, which the removal would delete (first: $($ignored[0]))" }
            }
            'nested' {
                try {
                    $hazard = Get-NestedHazard $Path
                    if ($hazard) { $r += "it holds $hazard, which git status does not read into" }
                }
                catch { $r += $_.Exception.Message }
            }
            default { throw "Get-HiddenWorkReasons: unknown check '$check'." }
        }
    }
    return $r
}

# The refs of -Repo that contain the worktree's HEAD, for a DETACHED tree: once it is removed, its
# commits are reachable through nothing else, so an empty Holders list means removal strands them.
# Returns @{ Tip; Holders } or $null when either read fails -- unreadable is never "held".
function Get-TipHolders {
    param([string]$Path, [string]$Repo)
    $tip = (& git -C $Path rev-parse HEAD 2>$null)
    if ($LASTEXITCODE -ne 0 -or -not $tip) { return $null }
    $tip = ([string]$tip).Trim()
    $holders = @(& git -C $Repo for-each-ref --contains $tip --format='%(refname)' 2>$null)
    if ($LASTEXITCODE -ne 0) { return $null }
    return @{ Tip = $tip; Holders = $holders }
}

# A `.claude/worktrees/` path segment: the population EnterWorktree relocates live sessions into, which
# prune-merged.ps1 never removes and only the opt-in nightly step may. A path SHAPE, so it holds whoever
# currently owns the tree and survives the containing worktree being deregistered.
function Test-ClaudeManagedPath([string]$Path) {
    return (($Path -replace '\\', '/') -match '(?i)/\.claude/worktrees/')
}

# Files flagged skip-worktree (`S`) or assume-unchanged (a lowercase tag) in `git ls-files -v`. git
# status does not show an edit to either, and neither does git's own check in `worktree remove`, so an
# edit there would go with the tree unseen. Returns the count, or -1 when it cannot be read.
function Get-FlaggedFileCount([string]$Path) {
    $r = Get-FlaggedFiles $Path
    if (-not $r.Read) { return -1 }
    return $r.Lines.Count
}

# The flagged `ls-files -v` lines themselves (tag, space, path), for a caller that names them: an
# object with Read ($false when git could not list them) and Lines, so an empty answer and a failed
# read cannot be confused however the caller wraps it.
function Get-FlaggedFiles([string]$Path) {
    $lines = @(& git -C $Path ls-files -v 2>$null)
    if ($LASTEXITCODE -ne 0) { return [pscustomobject]@{ Read = $false; Lines = [string[]]@() } }
    return [pscustomobject]@{ Read = $true; Lines = [string[]]@($lines | Where-Object { $_ -cmatch '^([a-z]|S) ' }) }
}

# The newest write to the WORKING TREE: the tree's own folder, each entry directly under it, and the
# files inside each cache $WORKING_TREE_ACTIVITY_CACHES names (a test, lint or type-check run rewrites
# those in place, moving no top-level mtime). The idle reading above sees only git metadata, so a
# session that edits files and runs no git command is invisible to it. Not every write moves one of
# these: a file edited in place two levels down moves none. Since Get-NestedHazard passes mypy's cache
# files, this read is what holds a tree a mypy run wrote to.
# Callers, at least: Get-TreeActivity below, which finished-worktree-removal.ps1 (Get-ContentRefusal)
# and prune-merged.ps1 (its occupancy signal 2, in the decision, report, venv and -Apply re-check
# passes, where -IdleHours 0 and -Name lift a recent reading but not an unreadable one, as for the git
# reading) call. remove.ps1 makes its own twin, with the same cache list and cap. Only caches at the
# tree's root are read, and a run that writes nothing to its cache (ruff, with no file changed) moves
# none of this.
# $null when it cannot be read, when the cache list is unset, and when a cache holds more than
# -CacheCap files, which it does not sample: a cache too big to read to the end cannot be dated.
function Get-WorkingTreeActivity {
    param([string]$Path, [int]$CacheCap = $WORKING_TREE_ACTIVITY_CACHE_CAP)
    # A lost list would read no cache at all, so a tree a test run just wrote to would read idle.
    if (-not $WORKING_TREE_ACTIVITY_CACHES) { return $null }
    try {
        $items = @(Get-Item -LiteralPath $Path -Force -ErrorAction Stop) + @(Get-ChildItem -LiteralPath $Path -Force -ErrorAction Stop)
        foreach ($cache in $WORKING_TREE_ACTIVITY_CACHES) {
            $dir = Join-Path $Path $cache
            if (Test-Path -LiteralPath $dir -PathType Container) {
                $inCache = @(Get-ChildItem -LiteralPath $dir -Recurse -Force -File -ErrorAction Stop | Select-Object -First ($CacheCap + 1))
                if ($inCache.Count -gt $CacheCap) { return $null }
                $items += $inCache
            }
        }
    }
    catch [System.Management.Automation.ItemNotFoundException], [System.IO.IOException], [System.UnauthorizedAccessException] {
        return $null
    }
    return ($items | Measure-Object -Property LastWriteTime -Maximum).Maximum
}

# The newer of the private git metadata (Get-WorktreeActivity) and the working tree
# (Get-WorkingTreeActivity), with which reading it was. The working tree is what sees a test, lint or
# mypy run that touched no git metadata (BACKLOG #5603). When is $null, and What names the reading,
# when either cannot be read: an unreadable tree is never idle. ONE definition, here, so
# prune-merged.ps1 and finished-worktree-removal.ps1 hold a tree to the same reading (#8251 item 44:
# it lived only in prune-merged.ps1, and the nightly removal combined the two readings by hand).
# -RecentAfter skips the working-tree walk when the git reading is already newer than it, for a
# caller that only asks whether a tree is inside a window; the answer to that question is the same.
function Get-TreeActivity([string]$Path, [Nullable[datetime]]$RecentAfter = $null) {
    $git = Get-WorktreeActivity -Path $Path
    if ($null -eq $git) { return [pscustomobject]@{ When = $null; What = 'git metadata unreadable' } }
    if ($null -ne $RecentAfter -and $git -gt $RecentAfter) {
        return [pscustomobject]@{ When = $git; What = 'git metadata was touched' }
    }
    $tree = Get-WorkingTreeActivity -Path $Path
    if ($null -eq $tree) { return [pscustomobject]@{ When = $null; What = 'working tree unreadable, or a cache too big to date' } }
    if ($tree -gt $git) { return [pscustomobject]@{ When = $tree; What = 'the working tree was written' } }
    return [pscustomobject]@{ When = $git; What = 'git metadata was touched' }
}

# Commits that only this worktree's own state holds: its HEAD reflog and its per-worktree refs
# (refs/worktree, refs/bisect, refs/rewritten). `git worktree remove` deletes both, so a commit no
# shared ref holds becomes unreachable. A commit the branch's OWN reflog holds (an amend, a reset, a
# rebase on that branch) survives the removal, because that reflog lives in the common dir, so it is not
# counted. Returns the count, or -1 when it cannot be read or there are more than -Cap candidates.
function Get-WorktreeOnlyCommitCount {
    param([string]$Path, [string]$Repo, [string]$Branch, [int]$Cap = 500)
    $reflog = @(& git -C $Path reflog show --format=%H HEAD 2>$null)
    if ($LASTEXITCODE -ne 0) { return -1 }
    $own = @(& git -C $Path for-each-ref --format='%(objectname)' refs/worktree refs/bisect refs/rewritten 2>$null)
    if ($LASTEXITCODE -ne 0) { return -1 }
    $sha = { param($x) @($x | ForEach-Object { ([string]$_).Trim() } | Where-Object { $_ -match '^[0-9a-f]{40,64}$' } | Select-Object -Unique) }
    # @() around each, or one SHA unrolls to a bare string, and splatting a string hands git characters.
    $held = @(& $sha (@($reflog) + @($own)))
    if ($held.Count -eq 0) { return 0 }
    if ($held.Count -gt $Cap) { return -1 }
    # Fewer exclusions only make this stricter, so a branch reflog that cannot be read, or is longer
    # than the cap, is used as far as it goes.
    $kept = @()
    if ($Branch) { $kept = @(& $sha @(& git -C $Repo reflog show --format=%H "refs/heads/$Branch" 2>$null) | Select-Object -First $Cap) }
    $n = & git -C $Repo rev-list --count @held --not --branches --tags --remotes @kept 2>$null
    if ($LASTEXITCODE -ne 0 -or -not $n) { return -1 }
    return [int]([string]$n).Trim()
}

# One claim or allocation record file, judged the way remove.ps1 judges it: ONE object per file with a
# non-blank string `worktree` is the only shape claim.ps1 and alloc.ps1 write, so anything else might
# hide a tree and is a Problem (cannot tell). Tombstone marks the ownerless record
# tombstone-retired-backlog-allocator.ps1 writes. A record another PC wrote still counts: the two PCs
# can share one path layout, so its path may name a tree here. Needs
# coord-root.ps1 (Read-CoordText) and occupancy.ps1 (ConvertTo-Norm) loaded by the caller.
function Read-CoordRecord([string]$File) {
    $out = @{ Record = $null; Holder = ''; Problem = ''; Tombstone = $false }
    # Deliberately broad: ANY failure to read is the cannot-tell verdict, recorded in Problem rather than
    # swallowed, and every caller refuses on it.
    try { $parsed = @(Read-CoordText $File | ConvertFrom-Json -EA Stop) }
    catch { $out.Problem = "unreadable: $($_.Exception.Message)"; return $out }
    if ($parsed.Count -ne 1 -or $parsed[0] -isnot [System.Management.Automation.PSCustomObject]) { $out.Problem = 'not one record'; return $out }
    $rec = $parsed[0]
    $out.Record = $rec
    if ($rec.tombstone -is [bool] -and $rec.tombstone -and [string]$rec.worktree -eq '' -and [string]$rec.branch -eq '') {
        $out.Tombstone = $true; $out.Problem = 'tombstone'; return $out
    }
    if ($rec.worktree -isnot [string] -or -not $rec.worktree.Trim()) { $out.Problem = 'no worktree string'; return $out }
    $out.Holder = ConvertTo-Norm $rec.worktree
    return $out
}

# A coordination registry directory (claims/, alloc/) that may legitimately not exist yet. ABSENT ONLY
# WHEN ITS PARENT IS THERE: on an unreachable share, Get-Item on the directory raises the same
# ItemNotFoundException as on a missing one (measured on a UNC host that does not answer), so a root
# that drops after the run's one probe would otherwise read as "no records". $true present, $false
# absent under a present parent, and a throw for anything else. BOTH MUST BE PLAIN DIRECTORIES, whether
# or not the registry exists yet: a FILE standing where the parent should be (the coordination folder as a file) is
# "present", and the registry under it then reads as absent, so no records; a junction is listed
# through, wherever it points.
function Test-RegistryPresentOrThrow([string]$Dir, [string]$What) {
    $notPlain = "exists but is not a plain directory (a file or a link), so what it holds is unknown. Nothing was removed."
    $item = Get-ItemOrThrow $Dir $What
    if ($item -and -not (Test-PlainDirectoryItem $item)) { throw "$What ('$Dir') $notPlain" }
    $parent = [System.IO.Path]::GetDirectoryName($Dir.TrimEnd('\', '/'))
    $held = if ($parent) { Get-ItemOrThrow $parent "the folder that holds $What" } else { $null }
    if ($held) {
        if (-not (Test-PlainDirectoryItem $held)) { throw "The folder that holds $What ('$parent') $notPlain" }
        return [bool]$item
    }
    throw "Neither $What ('$Dir') nor the folder that holds it can be found, so the folder above it may be unreachable. Nothing was removed."
}

# THE ONE RULE FOR "GONE", for what a removal leaves behind: prune-merged.ps1's orphan ledger and -Apply
# end state, and the nightly removal's end state, all read it here. $false when $What is there, $true only when it is
# CONFIRMED gone, a throw for anything else. Confirmed gone means two things. The path is not found. And
# the nearest item above it that IS there lists as a folder, in full, without the next name down, so a
# not-found under a dead link or under a folder this user may not list is not gone. -Plain also requires
# that folder to be a plain directory, so a link there, wherever it leads, is not read as gone; the
# folders above it are not checked. A path whose parent is gone too clears once a folder further up
# lists without it, unless -RequireParent, which throws instead. At least these throw: an item above it
# that cannot be listed (a file, a dead link, a folder this user may not list), and a path with nothing
# above it that can be found, such as a share that does not answer.
function Test-ConfirmedGoneOrThrow([string]$Path, [string]$What, [switch]$Plain, [switch]$RequireParent) {
    if (Get-ItemOrThrow $Path $What) { return $false }
    $below = $Path.TrimEnd('\', '/')
    while ($true) {
        $above = [System.IO.Path]::GetDirectoryName($below)
        if (-not $above) { throw "Neither $What ('$Path') nor any folder above it can be found, so its drive or share may be unreachable. Nothing was removed." }
        $item = Get-ItemOrThrow $above "a folder above $What"
        if (-not $item -and $RequireParent) { throw "Neither $What ('$Path') nor the folder that holds it can be found. Nothing was removed." }
        if ($item) {
            $leaf = [System.IO.Path]::GetFileName($below)
            $listed = @(Get-EntriesOrThrow $above "the entries above $What" |
                    Where-Object { [string]::Equals($_.Name, $leaf, [StringComparison]::OrdinalIgnoreCase) })
            if ($listed.Count -gt 0) { throw "'$below' is listed in '$above' but could not be found. Nothing was removed." }
            # After the listing, so a file or an unlistable folder keeps the listing's own refusal.
            if ($Plain -and -not (Test-PlainDirectoryItem $item)) { throw "'$above', the folder above $What, is a link, so a listing through it does not show where $What was. Nothing was removed." }
            return $true
        }
        $below = $above
    }
}

# Whether a tree's directory is still there after a removal: 'present', 'absent', or 'unknown: <why>'.
# FAIL CLOSED. Test-Path answers $false for a path it may not read, so it cannot say "gone". Absent is
# only what Test-ConfirmedGoneOrThrow confirms; -Plain and -RequireParent are passed to it. The nightly
# removal passes both. prune-merged.ps1 passes -RequireParent only, because a sibling may sit under a
# linked folder, which is how its orphan ledger reads one.
# A directory git has just deleted can sit delete-pending for a moment while another process (an
# indexer, an antivirus scan) still holds it, and answers access-denied until it goes; so an unreadable
# reading is taken again a few times before it stands. Only 'unknown' is retried, never 'present'.
function Get-EndStatePresence([string]$Path, [switch]$Plain, [switch]$RequireParent, [int]$Tries = 5, [int]$WaitMs = 400) {
    for ($i = 1; ; $i++) {
        try { return $(if (Test-ConfirmedGoneOrThrow $Path 'the removed tree' -Plain:$Plain -RequireParent:$RequireParent) { 'absent' } else { 'present' }) }
        catch {
            # The readers end their message "Nothing was removed.", which is false once git has run.
            if ($i -ge $Tries) { return "unknown: $($_.Exception.Message -replace '\s*Nothing was removed\.\s*$', '')" }
        }
        Start-Sleep -Milliseconds $WaitMs
    }
}

# Session records placed in $Path, or in a tree nested in it, whose state does not veto. Removing a
# `<primary>-<slug>` tree would strand them: their cwd would name a missing checkout, which
# Get-UnplaceableCwdReason faults whatever the record's liveness, and one fault makes the fence
# unavailable. The caller must have dot-sourced occupancy.ps1.
function Get-StrandableRecords {
    param([object]$Occupancy, [string]$Path)
    $norm = ConvertTo-Norm $Path
    return @($Occupancy.Sessions | Where-Object {
            $wt = ConvertTo-Norm $_.WorktreePath
            (-not (Test-OccupancyVeto $_.State)) -and ($wt -eq $norm -or $wt.StartsWith("$norm/"))
        })
}

# Which worktrees hold a coordination claim, across every claims directory given. UNREADABLE IS NOT
# ABSENT: a claim file that will not parse or has the wrong shape might name any worktree, and so might
# a directory that exists and cannot be listed, so the caller must treat Unreadable as "every tree may
# be claimed". A directory that does not exist holds no claim; with -RequireParent, only when the folder
# holding it does (Test-RegistryPresentOrThrow). prune-merged.ps1 omits it, because its default
# coordination directory may not exist yet; the nightly removal, whose root was probed, passes it.
function Get-ClaimedWorktreeIndex([string[]]$ClaimsDir, [switch]$RequireParent) {
    $claimed = @{}
    $unreadable = $false
    foreach ($dir in @($ClaimsDir | Where-Object { $_ })) {
        # Through the throwing readers: Test-Path reads an unreachable directory as absent, and
        # Get-ChildItem lists an unlistable one as empty, so either would read as "no claims".
        try {
            $present = if ($RequireParent) { Test-RegistryPresentOrThrow $dir 'the claims directory' } else { Test-PresentOrThrow $dir 'the claims directory' }
            if (-not $present) { continue }
            $files = @(Get-EntriesOrThrow $dir 'claims' '*.json' -FilesOnly)
        }
        catch { $unreadable = $true; continue }
        foreach ($f in $files) {
            $r = Read-CoordRecord $f.FullName
            if ($r.Tombstone) { continue }
            if ($r.Problem) { $unreadable = $true; continue }
            # Each holder maps to its claims' key, file and record, so a caller can name what it found
            # and read the claim's host without a second read of the file.
            $claimed[$r.Holder] = @($claimed[$r.Holder] | Where-Object { $_ }) + [pscustomobject]@{ Key = [string]$r.Record.key; File = $f.FullName; Record = $r.Record }
        }
    }
    return @{ Claimed = $claimed; Unreadable = $unreadable }
}

# Allocation records (alloc.ps1) naming the tree, by any of -Norms, whose item is not provably on
# origin/main. Removing the tree does not burn such a number outright: ledger_check.py's owns() falls
# back to the recorded BRANCH once the recorded path is gone, and neither caller deletes a branch. But
# ownership then rests on that branch alone, and a later branch deletion (prune-merged.ps1's, or a
# hand's) strands the number with nothing reporting it. remove.ps1 refuses the same case (BACKLOG #1293).
# CANNOT-TELL IS AT-RISK: an unreadable record or registry, a backlog number (no longer answerable from
# this repo), or an origin/main that cannot be listed all refuse. Returns '' or the refusal.
# Shared by finished-worktree-removal.ps1's re-check and hygiene-report.ps1's removal predicate
# (BACKLOG #5647), with Get-TreeClaimsDirs below. Needs coord-root.ps1 loaded for Resolve-CoordDir.
function Get-AllocationRefusal {
    param([string]$Primary, [string[]]$Norms, [string]$AllocDir)
    # Through the throwing readers, so an unreachable registry refuses rather than reading as empty.
    try {
        if (-not (Test-RegistryPresentOrThrow $AllocDir 'the allocation directory')) { return '' }
        $entries = @(Get-EntriesOrThrow $AllocDir 'allocations' -Recurse)
    }
    catch { return "the allocation registry could not be read, so an allocation may name it: $($_.Exception.Message)" }
    # The walk never descends a linked DIRECTORY, so the records under one (alloc/adr as a junction) would
    # read as none. A linked file is read through like any other record, so it does not refuse.
    $link = @($entries | Where-Object { $_ -is [System.IO.DirectoryInfo] -and ($_.Attributes -band [System.IO.FileAttributes]::ReparsePoint) }) | Select-Object -First 1
    if ($link) { return "the allocation registry could not be read in full: $($link.FullName) is a link, which the walk does not follow" }
    $files = @($entries | Where-Object { $_ -is [System.IO.FileInfo] -and $_.Name -like '*.json' })
    $atRisk = @()
    foreach ($f in $files) {
        $r = Read-CoordRecord $f.FullName
        if ($r.Tombstone) { continue }
        if ($r.Problem) { return "allocation record $($f.Name) cannot be read ($($r.Problem)), and it might name this tree" }
        if ($Norms -notcontains $r.Holder) { continue }
        $kind = [string]$r.Record.kind
        $number = [string]$r.Record.number
        $onMain = $null
        # A number that is not all digits cannot name an ADR file, so it stays cannot-tell. Escaped
        # anyway, so the record's text is never read as a pattern.
        if ($kind -eq 'adr' -and $number -match '\A\d+\z') {
            $pad = [regex]::Escape($number.PadLeft(4, '0'))
            $listed = @(& git -C $Primary ls-tree -r --name-only origin/main docs/adr/ 2>$null)
            if ($LASTEXITCODE -eq 0) { $onMain = [bool]@($listed | Where-Object { $_ -match "/$pad-" }).Count }
        }
        if ($onMain -ne $true) { $atRisk += "$kind #$number" }
    }
    if ($atRisk.Count -gt 0) { return "it owns allocation(s) not provably on origin/main ($($atRisk -join ', ')); removing it would leave them owned through the branch alone" }
    return ''
}

# The claims directories a claim naming this tree can be in: this clone's registry, plus the one hop
# claim.ps1 follows when the tree sets mefor.claimsRoot. Returns @{ Dirs; Error }.
function Get-TreeClaimsDirs {
    param([string]$Path, [string]$OwnClaimsDir)
    $setting = "$(& git -C $Path config --get mefor.claimsRoot 2>$null)".Trim()
    $code = $LASTEXITCODE
    # Exit 1 is "not set". Anything else is a config git could not read, which could hide the key.
    if ($code -ne 0 -and $code -ne 1) { return @{ Dirs = @(); Error = "git could not read mefor.claimsRoot (exit $code)" } }
    $dirs = @($OwnClaimsDir)
    if ($code -eq 0 -and $setting) {
        if (-not [System.IO.Path]::IsPathFullyQualified($setting)) { return @{ Dirs = @(); Error = "mefor.claimsRoot is the relative path '$setting'" } }
        $top = "$(& git -C $setting rev-parse --path-format=absolute --show-toplevel 2>$null)".Trim()
        if ($LASTEXITCODE -ne 0 -or -not $top) { return @{ Dirs = @(); Error = "mefor.claimsRoot names '$setting', which is not a git repository" } }
        $hop = Resolve-CoordDir -From $top -Kind 'claims'
        if ($hop.Error) { return @{ Dirs = @(); Error = "the claim registry of '$top' could not be resolved ($($hop.Error))" } }
        $dirs += $hop.Path
    }
    return @{ Dirs = $dirs; Error = '' }
}

# What a removal would take with the tree beyond its files, and who may hold it: commits only its own
# HEAD reflog and refs hold, allocations naming it, and claims naming it. Every reason, in that order,
# or only the first with -First. ONE copy, so the nightly removal's refusal and hygiene-report.ps1's
# removal list cannot drift apart (BACKLOG #5647). Needs coord-root.ps1 and occupancy.ps1 loaded.
function Get-OwnershipHolds {
    param([string]$Primary, [string]$Path, [string]$Branch, [string]$OwnClaimsDir, [string]$AllocDir, [switch]$First)
    $out = [System.Collections.Generic.List[string]]::new()
    $only = Get-WorktreeOnlyCommitCount -Path $Path -Repo $Primary -Branch $Branch
    if ($only -lt 0) { $out.Add('the commits its HEAD reflog and own refs hold could not be checked') }
    elseif ($only -gt 0) { $out.Add("$only commit(s) held only by its HEAD reflog or its own refs, which the removal deletes") }
    if ($First -and $out.Count -gt 0) { return $out.ToArray() }

    # A record may name the tree by either spelling remove.ps1 matches: the path `git worktree list`
    # gives, or the toplevel git prints inside it, which is what claim.ps1 and alloc.ps1 record.
    $top = "$(& git -C $Path rev-parse --path-format=absolute --show-toplevel 2>$null)".Trim()
    if ($LASTEXITCODE -ne 0 -or -not $top) {
        $out.Add('git could not name its toplevel, so a record naming it by that spelling cannot be matched')
        return $out.ToArray()
    }
    $norms = @(@((ConvertTo-Norm $Path), (ConvertTo-Norm $top)) | Sort-Object -Unique)
    $alloc = Get-AllocationRefusal -Primary $Primary -Norms $norms -AllocDir $AllocDir
    if ($alloc) { $out.Add($alloc); if ($First) { return $out.ToArray() } }
    $dirs = Get-TreeClaimsDirs -Path $Path -OwnClaimsDir $OwnClaimsDir
    if ($dirs.Error) { $out.Add("claims are unknown: $($dirs.Error)"); return $out.ToArray() }
    $claims = Get-ClaimedWorktreeIndex $dirs.Dirs -RequireParent
    if ($claims.Unreadable) { $out.Add('a claim file or directory could not be read, so any tree may be claimed') }
    elseif (@($norms | Where-Object { $claims.Claimed.ContainsKey($_) }).Count -gt 0) { $out.Add('a coordination claim names it') }
    return $out.ToArray()
}

#: Data a tolerated cache directory should never hold. git status does not read inside an ignored
#: directory, so a file of one of these names in a .venv or node_modules would go with it unseen. A
#: denylist, so it catches only these names; it does not make a cache directory safe to delete.
$CACHE_DATA_NAME_PATTERN = '(?i)\A(?:\.env(?:\..*)?|.*\.(?:db|db-wal|db-shm|db-journal|sqlite|sqlite3))\z'

#: mypy's own SQLite cache, the one carve-out from $CACHE_DATA_NAME_PATTERN: a file named `cache.db`, or
#: the sharded `cache.N.db`, whose folder is named like a Python version and sits directly in a folder
#: named `.mypy_cache` (Test-MypyCacheFile reads the folders, not the path text). Case-sensitive, as the
#: cache directory names are. Read as data, they vetoed most real clean trees. Their -wal, -shm and
#: -journal sidecars are NOT exempt: one is there while a connection holds the cache open, which a
#: removal cannot delete through on Windows. Any other data-named file in a cache directory,
#: .mypy_cache included, still refuses.
$MYPY_CACHE_DB_PATTERN = '\Acache(?:\.[0-9]+)?\.db\z'

# True only for a file of mypy's own cache, as $MYPY_CACHE_DB_PATTERN says. An unset pattern exempts
# nothing, so a lost variable refuses rather than passing every data file in every cache.
function Test-MypyCacheFile([System.IO.FileSystemInfo]$Entry) {
    if (-not $MYPY_CACHE_DB_PATTERN -or $Entry -isnot [System.IO.FileInfo]) { return $false }
    $dir = $Entry.Directory
    return ($Entry.Name -cmatch $MYPY_CACHE_DB_PATTERN) -and ($dir.Name -cmatch '\A[0-9]+\.[0-9]+\z') -and
        ($null -ne $dir.Parent) -and ($dir.Parent.Name -ceq '.mypy_cache')
}

# The first thing in the working tree that git status cannot see and the removal must not take, walked
# from the tree's own root: a nested git checkout (an entry named `.git`, file or directory, at any depth
# below the tree's own), a link of any kind (git does not delete through one, so the removal ends
# deregistered with the directory left behind, ORPHANED; remove.ps1 records the measurement), or, inside
# a tolerated cache directory, a file named like data ($CACHE_DATA_NAME_PATTERN, less mypy's own cache
# files, $MYPY_CACHE_DB_PATTERN). git status never reads into an IGNORED directory, and one holding
# nothing but nested repositories is not even listed (measured, remove.ps1), so the whole tree is
# walked rather than the directories git lists: about 20,000 entries in a tenth of a second on a tree
# with a .venv (measured 2026-11-05). The walk stops at
# the first hit and never descends a link or a nested .git. Returns '' or what it found, and THROWS when
# any directory cannot be listed, so the caller refuses.
function Get-NestedHazard([string]$Path) {
    $opts = [System.IO.EnumerationOptions]::new()
    $opts.IgnoreInaccessible = $false
    $opts.AttributesToSkip = [System.IO.FileAttributes]0
    $root = [System.IO.Path]::GetFullPath($Path).TrimEnd('\', '/')
    $own = Join-Path $root '.git'
    $cacheNames = @('node_modules', '__pycache__', '.pytest_cache', '.mypy_cache', '.ruff_cache')
    $pending = [System.Collections.Generic.Stack[object]]::new()
    $pending.Push(@($root, $false))
    try {
        while ($pending.Count -gt 0) {
            $here, $inCache = $pending.Pop()
            foreach ($e in [System.IO.DirectoryInfo]::new($here).EnumerateFileSystemInfos('*', $opts)) {
                if ($e.FullName -ieq $own) { continue }
                $rel = [System.IO.Path]::GetRelativePath($root, $e.FullName).Replace('\', '/')
                if ($e.Attributes -band [System.IO.FileAttributes]::ReparsePoint) { return "a link at $rel" }
                if ($e.Name -ieq '.git') { return "a nested git checkout at $rel" }
                if ($e -is [System.IO.DirectoryInfo]) {
                    $cache = $inCache -or ($e.Name -cin $cacheNames) -or ($here -ieq $root -and $e.Name -ceq '.venv')
                    $pending.Push(@($e.FullName, $cache))
                }
                elseif ($inCache -and $e.Name -match $CACHE_DATA_NAME_PATTERN -and -not (Test-MypyCacheFile $e)) { return "a data file inside a cache directory at $rel" }
            }
        }
    }
    catch { throw "Could not list the working tree of '$Path' in full ($($_.Exception.Message)), so a nested checkout or link may be there." }
    return ''
}

# An operation git has started in the tree's own git dir and not finished: a rebase, am, cherry-pick,
# merge, revert or bisect. Its state lives in the per-worktree git dir, which the removal deletes, and
# the commits it is part way through may be held by nothing else. Returns the names present, or $null
# when the git dir or any marker cannot be read.
function Get-InProgressOperation([string]$Path) {
    $gitdir = "$(& git -C $Path rev-parse --absolute-git-dir 2>$null)".Trim()
    if ($LASTEXITCODE -ne 0 -or -not $gitdir) { return $null }
    $present = @()
    try {
        foreach ($m in 'rebase-merge', 'rebase-apply', 'CHERRY_PICK_HEAD', 'MERGE_HEAD', 'REVERT_HEAD', 'BISECT_LOG', 'BISECT_START', 'sequencer') {
            if (Test-PresentOrThrow (Join-Path $gitdir $m) "the $m marker") { $present += $m }
        }
    }
    catch { return $null }
    return , $present
}

# Every IGNORED entry `git worktree remove` would delete that is not a regenerable cache
# ($REGENERABLE_IGNORED_PATTERN): a .env, a *.db store, a build output, a generated corpus. A cache
# directory that is a link, or cannot be read, counts too, as in remove.ps1 -Path. Two more entries are
# tolerated. By the owner's ruling of 2026-11-06: the seat record $SEAT_LOCAL_REL at the tree's root, as
# a plain file only. By the owner's ruling of 2026-11-14 (asked "Should the prune accept a scan-tokens
# copy identical to the primary checkout's?", answered "Yes, brief a fix"), which extends that one: the
# leak-gate token list $SCAN_TOKENS_REL, which Claude Code copies into the worktrees it makes
# (.worktreeinclude) and new.ps1 into its own, only as Test-SameAsPrimaryCopy says. Without -Primary
# that entry refuses. Returns the status lines, or $null when git status cannot be read.
$SEAT_LOCAL_REL = '.claude/seat.local.txt'
$SCAN_TOKENS_REL = 'scripts/security/scan-tokens.local.txt'
function Get-UnsafeIgnoredEntries([string]$Path, [string]$Primary) {
    # --ignored=matching, not the traditional mode: a directory that matches no pattern but holds only
    # ignored content (ide/ around ide/node_modules/) is then listed by what it holds, so the cache
    # inside it can be told from a .env beside it. Traditional mode lists it as one `!! ide/` line.
    $lines = @(& git -C $Path --no-optional-locks status --porcelain --ignored=matching --untracked-files=normal 2>$null)
    if ($LASTEXITCODE -ne 0) { return $null }
    $unsafe = @()
    foreach ($line in @($lines | Where-Object { "$_".StartsWith('!! ') })) {
        # A directory of that name prints with a trailing slash, so it never matches here.
        if ($line -ceq "!! $SEAT_LOCAL_REL") {
            try { $plain = Test-PlainFile (Join-Path $Path $SEAT_LOCAL_REL) 'the seat record' }
            catch { $plain = $false }
            if (-not $plain) { $unsafe += "$line (not a plain file, or unreadable)" }
            continue
        }
        if ($line -ceq "!! $SCAN_TOKENS_REL") {
            # A read error is kept, so one fault on the primary's copy is told from many copies that
            # differ. It names a path, never the contents: the file is a list of forbidden tokens.
            $why = if ($Primary) { 'not a plain file byte-identical to the primary checkout''s plain copy' } else { 'no primary checkout was named to compare it with' }
            try { $same = Test-SameAsPrimaryCopy $Path $Primary $SCAN_TOKENS_REL }
            catch { $same = $false; $why = "could not be compared: $($_.Exception.Message)" }
            if (-not $same) { $unsafe += "$line ($why)" }
            continue
        }
        if ($line -cnotmatch $REGENERABLE_IGNORED_PATTERN) { $unsafe += $line; continue }
        if (-not (Test-PlainDirectory $Path $line.Substring(3).TrimEnd('/'))) { $unsafe += "$line (a link, or unreadable: not a plain directory)" }
    }
    return , $unsafe
}

# Whether the tree's file at $Rel is a plain file whose bytes equal those of the primary checkout's own
# plain file at the same $Rel: $false for anything else, and a throw when a read fails, which the caller
# refuses on. Every folder between each root and its copy must be a plain directory too: a link on
# either side could make the two paths one file, and the removal would then delete the only copy.
# Full contents are compared byte for byte, never a size or a timestamp alone. Both files are read by the
# full path Get-Item resolved, and their plainness is read again after the bytes, so a swap for a link
# while they are read refuses. A swap there and back between the two plainness reads is not seen.
function Test-SameAsPrimaryCopy([string]$Path, [string]$Primary, [string]$Rel) {
    if (-not $Primary) { return $false }
    $dir = ''
    foreach ($part in @($Rel.Split('/') | Select-Object -SkipLast 1)) {
        $dir = if ($dir) { "$dir/$part" } else { $part }
        foreach ($root in $Path, $Primary) {
            # Get-ItemOrThrow, not Test-PlainDirectory: a folder that cannot be read throws to the
            # caller, which reports it as a read error rather than as a copy that differs.
            $item = Get-ItemOrThrow (Join-Path $root $dir) "the folder $dir above a copy"
            if (-not $item -or -not (Test-PlainDirectoryItem $item)) { return $false }
        }
    }
    $copies = @(
        (Get-ItemOrThrow (Join-Path $Path $Rel) 'the tree''s copy'),
        (Get-ItemOrThrow (Join-Path $Primary $Rel) 'the primary checkout''s copy')
    )
    if (@($copies | Where-Object { -not (Test-PlainFileItem $_) }).Count -gt 0) { return $false }
    if ($copies[0].Length -ne $copies[1].Length) { return $false }
    [byte[]]$a = [System.IO.File]::ReadAllBytes($copies[0].FullName)
    [byte[]]$b = [System.IO.File]::ReadAllBytes($copies[1].FullName)
    foreach ($c in $copies) {
        if (-not (Test-PlainFileItem (Get-ItemOrThrow $c.FullName 'a copy, read again'))) { return $false }
    }
    return [System.Linq.Enumerable]::SequenceEqual($a, $b)
}

# A tolerated cache name is not enough: the entry must be a real directory inside the tree, not a link
# to one somewhere else. Unreadable is not plain. Shared with remove.ps1 -Path.
function Test-PlainDirectory([string]$Root, [string]$Rel) {
    try { $item = Get-Item -LiteralPath (Join-Path $Root $Rel) -Force -ErrorAction Stop }
    catch { return $false }
    return Test-PlainDirectoryItem $item
}

function Test-PlainDirectoryItem([object]$Item) {
    return ($Item -is [System.IO.DirectoryInfo]) -and -not ($Item.Attributes -band [System.IO.FileAttributes]::ReparsePoint)
}

# A file that is not a link: $false for a folder, a link or nothing there, and a throw (Get-ItemOrThrow)
# when it cannot be read, so cannot-tell is told apart from not-plain.
function Test-PlainFile([string]$LiteralPath, [string]$What) {
    return Test-PlainFileItem (Get-ItemOrThrow $LiteralPath $What)
}

function Test-PlainFileItem([object]$Item) {
    return ($Item -is [System.IO.FileInfo]) -and -not ($Item.Attributes -band [System.IO.FileAttributes]::ReparsePoint)
}
