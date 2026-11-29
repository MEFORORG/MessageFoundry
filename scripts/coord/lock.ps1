# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
<#
.SYNOPSIS
    A short-lived, cross-session mutex for operations that are NOT safe to run concurrently.

.DESCRIPTION
    Dot-source this and wrap the critical section:

        . "$PSScriptRoot\..\coord\lock.ps1"
        $lock = Enter-CoordLock -Name "worktree-add"
        try { ...the operation... } finally { Exit-CoordLock $lock }

    Same atomic test-and-set as claim.ps1 and alloc.ps1: it claims by EXCLUSIVELY CREATING a file in
    <git-common-dir>/mefor-coord/locks/, and the failed create IS the mutual exclusion. A
    read-modify-write on a shared list is not an option here -- PowerShell was measured silently
    losing 4 of 8 concurrent writes.

    DIFFERENT FROM claim.ps1, deliberately. A claim is a long-lived note about WORK ("I am building
    #105"), held for a session, advisory, and released by hand. This is a short-lived mutex around a
    single OPERATION measured in seconds. That difference is why this one retries and claims do not.

    WE RETRY; WE NEVER STEAL. Breaking a lock we cannot prove is abandoned re-opens the exact race
    the lock exists to close, and on this host there is no reliable liveness signal to prove it with:
    the session registry has no heartbeat, and its shipped pid+procStart guard fails OPEN toward
    "still alive". So on timeout this FAILS LOUDLY with the holder's identity and the manual override,
    rather than quietly deciding the holder is dead. A wedged lock you can see beats a silent
    double-write you cannot.

    Do not use this for anything held longer than seconds. git's own posture works because a
    .lock is held for microseconds around one write, so a crash rarely lands inside it; the longer
    the hold, the more likely a crash leaves a lock nobody can safely break.
#>

# The exclusive create, on its own so a test can substitute a stream whose write or close fails.
function Open-CoordLockFile([string]$Path) {
    return [System.IO.File]::Open(
        $Path,
        [System.IO.FileMode]::CreateNew,
        [System.IO.FileAccess]::Write,
        [System.IO.FileShare]::None)
}

# The start of the line a lock file records, which names this process. The trailing space keeps pid=12
# from matching pid=123.
# On its own so a test can make it throw.
function Get-CoordMachineName { return [Environment]::MachineName }

# MachineName, not $env:COMPUTERNAME, which is inherited, can be overwritten, and is unset off Windows.
# MachineName can throw, and a throw here would stop the failed-write cleanup before its delete, so it
# falls back to the variable and then to a fixed placeholder.
function Get-CoordLockOwner {
    $hostName = $null
    try { $hostName = Get-CoordMachineName } catch { $hostName = $null }
    if (-not $hostName) { $hostName = $env:COMPUTERNAME }
    if (-not $hostName) { $hostName = 'unknown-host' }
    return "pid=$PID host=$hostName "
}

# A lock file's bytes, or $null where it cannot be read. Opened with delete sharing, so this file's own
# reads never make the holder's release fail.
function Read-CoordLockBytes([string]$Path) {
    try {
        $share = [System.IO.FileShare]::ReadWrite -bor [System.IO.FileShare]::Delete
        $fs = [System.IO.FileStream]::new($Path, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, $share)
        try {
            $buf = [System.IO.MemoryStream]::new()
            $fs.CopyTo($buf)
            return , $buf.ToArray()
        }
        finally { $fs.Dispose() }
    }
    catch { return $null }
}

function Read-CoordLockText([string]$Path) {
    $bytes = Read-CoordLockBytes $Path
    if ($null -eq $bytes) { return $null }
    return [System.Text.Encoding]::UTF8.GetString($bytes)
}

# Bytes, because a write that stopped inside a multi-byte character decodes to text that is no prefix.
function Test-CoordBytePrefix([byte[]]$Prefix, [byte[]]$Whole) {
    if ($Prefix.Length -gt $Whole.Length) { return $false }
    for ($i = 0; $i -lt $Prefix.Length; $i++) { if ($Prefix[$i] -ne $Whole[$i]) { return $false } }
    return $true
}

# What each successful Enter-CoordLock in this scope wrote, by full path, so a release still knows its
# own lock when the owner line it computes has changed since, as when the machine-name lookup fails.
# Every use is guarded: $script: is dynamic, so a script that did not dot-source this file can be the
# scope it names. So a record can outlive its lock, and one that does not match proves nothing.
$script:CoordLockWrote = @{}

# Deletes a lock file this process made. Returns 'gone' once no file is at the path, 'other' when the
# file there was not shown to be this caller's and so is left, and 'stuck' when it could not be deleted.
#
# One failed delete used to leave the lock behind for good, naming a holder that had let go: a delete
# fails while another process has the file open without delete sharing, such as a scanner, or while
# the file is read-only. So it retries for 2 s, clearing read-only as Remove-Item -Force did. Before
# every attempt it reads the file and deletes it only when the read shows it is this caller's, except
# that the first attempt also deletes a file it cannot read and, under -Partial, any file at all.
# Ownership is the exact text the call wrote ($Wrote) or a line that names this process, so a lock
# this process took again elsewhere counts too; once a read has shown it, a retry deletes only that
# same text. After a write that failed part way (-Partial) it is a byte prefix of $Wrote. A failed
# write can also leave bytes that are no prefix, such as zeros, which is why the first attempt there
# is not checked.
#
# THIS NARROWS A STEAL, IT DOES NOT PREVENT ONE. At least three ways remain for a lock someone removed
# by hand and another session then took to be deleted here: a replacement made between the read and
# the delete, which are two calls, is deleted unread; and each of the two first-attempt exceptions
# above can delete one, a risk main's single attempt always ran.
# Off Windows FileShare.None is advisory, so a new holder's file can read as empty or unreadable.
function Remove-CoordLockFile([string]$Path, [string]$Wrote, [switch]$Partial) {
    # One resolution for the reads, the delete and Test-Path alike.
    try { $Path = [System.IO.Path]::GetFullPath($Path) } catch { return 'stuck' }
    $owner = Get-CoordLockOwner
    $wroteBytes = [System.Text.Encoding]::UTF8.GetBytes($Wrote)
    $clock = [System.Diagnostics.Stopwatch]::StartNew()
    $first = $true
    $judged = $null
    while ($true) {
        $check = -not ($Partial -and $first)
        if ($check -and -not (Test-Path -LiteralPath $Path -PathType Leaf)) { return 'gone' }
        $bytes = Read-CoordLockBytes $Path
        if ($check -and $null -ne $bytes) {
            $text = [System.Text.Encoding]::UTF8.GetString($bytes)
            # $Wrote is tested first because no record arrives as '', which an empty file would match.
            # Equals, because -ceq ignores NUL.
            $mine = if ($Partial) { Test-CoordBytePrefix $bytes $wroteBytes }
            elseif ($null -ne $judged) { $text.Equals($judged) }
            else { ($Wrote -and $text.Equals($Wrote)) -or $text.StartsWith($owner, [System.StringComparison]::Ordinal) }
            if (-not $mine) { return 'other' }
            $judged = $text
        }
        if ($null -ne $bytes -or $first) {
            try { [System.IO.File]::Delete($Path); return 'gone' }
            catch [System.IO.IOException], [System.UnauthorizedAccessException] {
                try {
                    $attrs = [System.IO.File]::GetAttributes($Path)
                    if ($attrs -band [System.IO.FileAttributes]::ReadOnly) {
                        [System.IO.File]::SetAttributes($Path, $attrs -band -bnot [System.IO.FileAttributes]::ReadOnly)
                    }
                }
                catch { Write-Verbose "lock attributes not read: $_" }
            }
            catch { return 'stuck' }
        }
        $first = $false
        if ($clock.Elapsed.TotalSeconds -ge 2) { return 'stuck' }
        Start-Sleep -Milliseconds 50
    }
}

# Returns the lock's path, to be passed back to Exit-CoordLock.
function Enter-CoordLock {
    [CmdletBinding()]
    param(
        # Lock identity. One name = one mutex; unrelated operations should use different names.
        [Parameter(Mandatory)][string]$Name,
        # How long to wait for a sibling to finish before giving up. Sized for the operation.
        [int]$TimeoutSeconds = 90,
        # Repo to anchor the lock directory to. Defaults to the current repo's shared git dir, so
        # every worktree AND the primary checkout resolve to the same lock.
        [string]$Repo
    )
    # git is judged by its exit code alone. Continue, not a caller's Stop: under Windows PowerShell 5.1
    # a redirected stderr line from a SUCCESSFUL git call is a terminating error under Stop. Under
    # pwsh, Continue also keeps a caller's $PSNativeCommandUseErrorActionPreference from turning a
    # failed git call into a raw error ahead of the check below.
    $ErrorActionPreference = 'Continue'
    $gitArgs = @()
    if ($Repo) { $gitArgs = @("-C", $Repo) }
    $common = (& git @gitArgs rev-parse --path-format=absolute --git-common-dir 2>$null)
    if ($LASTEXITCODE -ne 0 -or -not $common) { throw "Enter-CoordLock: not inside a git repository." }

    # Load-bearing from here on. Under a caller's SilentlyContinue, or with no enclosing try, a failed
    # .NET call would not stop this function: it would run on into the block that owns and deletes the
    # lock file.
    $ErrorActionPreference = 'Stop'
    $dir = Join-Path $common.Trim() "mefor-coord/locks"
    New-Item -ItemType Directory -Force -Path $dir | Out-Null
    $safe = ($Name.Trim().ToLowerInvariant() -replace '[^a-z0-9._-]+', '-').Trim('-')
    if (-not $safe) { throw "Enter-CoordLock: name '$Name' reduces to nothing usable." }
    $lock = Join-Path $dir "$safe.lock"

    # Monotonic, so a clock or daylight-saving step cannot stretch or collapse either bound.
    $clock = [System.Diagnostics.Stopwatch]::StartNew()
    $deniedAt = $null
    $absentAt = $null
    while ($true) {
        try {
            $fs = Open-CoordLockFile $lock
        } catch [System.UnauthorizedAccessException] {
            # NTFS raises this, not IOException, for a name in delete-pending (measured on Windows
            # 10.0.26300, NTFS, with the legacy disposition; a plain File.Delete there frees the name at
            # once). A real denial raises it too. Pending shows as a file that is still there, and it
            # clears when the last handle closes, so it earns a bounded wait. The bound is short because
            # a real denial on an existing file looks the same: 5 s from the first denial. A name seen
            # empty always gets one more try, because a delete may have finished between the two reads,
            # and then 1 s from when it was first seen empty, inside the same 5 s. A directory can never
            # clear and fails at once. Each path reports the denial: the text in a file being deleted
            # names no holder.
            $now = $clock.Elapsed.TotalSeconds
            if ($null -eq $deniedAt) { $deniedAt = $now }
            $isDirectory = Test-Path -LiteralPath $lock -PathType Container
            $isFile = Test-Path -LiteralPath $lock -PathType Leaf
            $inWindow = ($now - $deniedAt) -lt 5 -and $now -le $TimeoutSeconds
            $retry = if ($isDirectory) { $false }
            elseif ($isFile) { $absentAt = $null; $inWindow }
            elseif ($null -eq $absentAt) { $absentAt = $now; $true }
            else { $inWindow -and ($now - $absentAt) -lt 1 }
            if ($retry) {
                Start-Sleep -Milliseconds 50
                continue
            }
            $advice = if ($isDirectory) { "A directory is at the lock path. Remove it." }
            elseif ($isFile) { "The file may still be pending deletion, so retry. If this repeats, check its permissions." }
            else { "No file is at the lock path, so check the permissions on its directory." }
            throw (
                "Enter-CoordLock: access denied creating the '$safe' lock at '$lock'.`n" +
                "  $advice`n" +
                "  $($_.Exception.Message)")
        } catch [System.IO.IOException] {
            # Only a name that is taken is contention. Disk full, a missing directory or an over-long
            # path would otherwise spin to the timeout and be reported as a wedged holder.
            $io = if ($_.Exception.InnerException) { $_.Exception.InnerException } else { $_.Exception }
            # Windows codes FILE_EXISTS, SHARING_VIOLATION, LOCK_VIOLATION, ALREADY_EXISTS: the codes
            # coord-root.ps1 reads as sharing and coord-race.ps1 reads as a lost race. Elsewhere
            # HResult carries an errno, so no code is read there and every IOException waits, as on
            # main, until the timeout. A name seen empty waits the same way and is never thrown on
            # early: a holder may let go and another take the name between any two reads.
            if ($env:OS -eq 'Windows_NT' -and ($io.HResult -band 0xFFFF) -notin 0x50, 0x20, 0x21, 0xB7) { throw }
            $deniedAt = $null
            $absentAt = $null
            if ($clock.Elapsed.TotalSeconds -gt $TimeoutSeconds) {
                # The last real error always goes in, because the wait may not have been on a holder
                # at all. A holder is named only from a line read from a file at the path.
                $last = "  last error: $($io.Message)"
                $isFile = Test-Path -LiteralPath $lock -PathType Leaf
                $held = if ($isFile) { Read-CoordLockText $lock } else { $null }
                if ([string]::IsNullOrWhiteSpace($held)) {
                    $seen = if ($isFile) { "A file is at the lock path, but no holder line could be read from it" }
                    else { "No file is at the lock path" }
                    # The override main printed stays, so a leftover file with no line can still be
                    # cleared, on the same confirm-first terms.
                    throw (
                        "Timed out after ${TimeoutSeconds}s waiting for the '$safe' lock at '$lock'.`n" +
                        "  $seen, so no holder is named.`n" +
                        "  NOT stealing it -- there is no reliable way to prove that session is gone, and`n" +
                        "  breaking the lock re-opens the race it exists to prevent.`n" +
                        "  If you are certain the session that made it is dead, delete it by hand:`n" +
                        "      Remove-Item -LiteralPath '$lock'`n" +
                        $last)
                }
                throw (
                    "Timed out after ${TimeoutSeconds}s waiting for the '$safe' lock.`n" +
                    "  held by: $($held.Trim())`n" +
                    "  NOT stealing it -- there is no reliable way to prove that session is gone, and`n" +
                    "  breaking the lock re-opens the race it exists to prevent.`n" +
                    "  If you are certain that session is dead, delete it by hand:`n" +
                    "      Remove-Item -LiteralPath '$lock'`n" +
                    $last)
            }
            Start-Sleep -Milliseconds 200
            continue
        } catch {
            # Not redundant with Stop above. Measured: with this clause removed, a failed create fell
            # through to the block below, which owns and deletes the lock file.
            throw
        }

        # No stream is no proof that this call made the file, so the cleanup below must not run: the
        # file at the path may be another holder's.
        if ($null -eq $fs) { throw "Enter-CoordLock: the create returned no stream for the '$safe' lock at '$lock'." }

        # The create succeeded, so this call owns the file. Outside the catches above on purpose: a
        # failed write caught there would retry against the file this call just made, spin to the
        # timeout, and leave a lock that wedges every later caller.
        $recorded = $false
        $whoText = ''
        try {
            # Recorded so a wedged lock names its holder instead of being an anonymous mystery.
            $whoText = "$(Get-CoordLockOwner)at=$((Get-Date).ToString('o'))"
            $who = [System.Text.Encoding]::UTF8.GetBytes($whoText)
            $fs.Write($who, 0, $who.Length)
            # Inside the guard because FileStream buffers: a full disk can surface only here.
            $fs.Dispose()
            $recorded = $true
        } catch {
            # Not redundant with Stop above. Measured: with this clause removed, a failed write ran
            # the cleanup and then returned the deleted lock, and the caller printed ACQUIRED.
            throw
        } finally {
            if (-not $recorded) {
                try { $fs.Dispose() } catch { Write-Verbose "lock stream close failed: $_" }
                $removed = Remove-CoordLockFile $lock -Wrote $whoText -Partial
                if ($removed -eq 'other') {
                    Write-Warning ("Left the '$safe' lock at '$lock' alone: its text is not what this call wrote, " +
                        "so it may not be this call's. docs/WORKTREES.md, 'Creating a worktree is serialised', says how to clear it.")
                }
                elseif ($removed -ne 'gone') {
                    Write-Warning "Could not remove the '$safe' lock this call created. Remove it by hand: $lock"
                }
            }
        }
        # A missing record only costs Exit-CoordLock the exact match; it falls back to the owner line.
        try {
            if ($null -eq $script:CoordLockWrote) { $script:CoordLockWrote = @{} }
            $script:CoordLockWrote[[System.IO.Path]::GetFullPath($lock)] = $whoText
        }
        catch { Write-Verbose "lock record not kept: $_" }
        return $lock
    }
}

function Exit-CoordLock {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$LockPath)
    # Never throws: a failure to release must never mask the real error from the critical section,
    # which is usually why we are unwinding in the first place. It does warn, because the lock it
    # leaves behind names a holder that has let go, and every later caller waits it out.
    # Resolved the way Remove-Item resolved it, against PowerShell's location rather than the process's.
    $path = $LockPath
    try { $path = [System.IO.Path]::GetFullPath($PSCmdlet.GetUnresolvedProviderPathFromPSPath($LockPath)) }
    catch { Write-Verbose "lock path not resolved: $_" }
    $wrote = $null
    try {
        if ($script:CoordLockWrote) {
            $wrote = $script:CoordLockWrote[$path]
            $script:CoordLockWrote.Remove($path)
        }
    }
    catch { $wrote = $null }
    $removed = 'stuck'
    try { $removed = Remove-CoordLockFile $path -Wrote $wrote } catch { $removed = 'stuck' }
    if ($removed -eq 'gone') { return }
    $message = if ($removed -eq 'other') {
        # A lock left alone may be live, so the advice asks for proof that nobody holds it, and gives no
        # command to paste: the doc's command follows a re-read and checks its host. It never says whose
        # the lock is, because it can be this process's own.
        $line = Read-CoordLockText $path
        $proof = ''
        if ($line -match 'pid=(\S+) host=(\S+)') {
            $why = "it names pid $($Matches[1]) on host $($Matches[2])"
            $proof = "pid $($Matches[1]) is no longer running on host $($Matches[2]), and that "
        }
        elseif ($null -ne $line) { $why = "its line was read but did not match 'pid=<n> host=<name>'" }
        else { $why = "it could not be read again" }
        "Exit-CoordLock: left the lock at '$path' alone: $why, and it could not be confirmed as the lock " +
        "being released. Remove it only after confirming that ${proof}nothing on any machine that uses " +
        "this clone is running what it guards. docs/WORKTREES.md, 'Creating a worktree is serialised', " +
        "has the steps, including for a pid or host you cannot check."
    }
    else {
        "Exit-CoordLock: could not remove the lock at '$path'. If no session is inside its critical " +
        "section, remove it by hand: Remove-Item -LiteralPath '$path'"
    }
    try { Write-Warning $message } catch { }
}
