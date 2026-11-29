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
function Get-CoordLockOwner { return "pid=$PID host=$env:COMPUTERNAME " }

# A lock file's text, or $null where it cannot be read. Opened with delete sharing, so this file's own
# reads never make the holder's release fail.
function Read-CoordLockText([string]$Path) {
    try {
        $share = [System.IO.FileShare]::ReadWrite -bor [System.IO.FileShare]::Delete
        $fs = [System.IO.FileStream]::new($Path, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, $share)
        try { return [System.IO.StreamReader]::new($fs).ReadToEnd() } finally { $fs.Dispose() }
    }
    catch { return $null }
}

# Deletes a lock file this process made. Returns $true once no lock of this process's is at the path.
#
# One failed delete used to leave the lock behind for good, naming a holder that had let go: a delete
# fails while another process has the file open without delete sharing, such as a waiter reading the
# holder line or a scanner. So it retries for 2 s. Before each retry it re-reads the file and deletes
# only one that is still this process's, partly written included, so a lock someone removed by hand
# and another session then took is never deleted. A file it cannot read is waited on, not deleted.
function Remove-CoordLockFile([string]$Path) {
    $owner = Get-CoordLockOwner
    $clock = [System.Diagnostics.Stopwatch]::StartNew()
    $mine = $true   # The first attempt runs on the caller's word, as the single attempt always did.
    while ($true) {
        if ($mine) {
            try { [System.IO.File]::Delete($Path); return $true }
            catch [System.IO.IOException], [System.UnauthorizedAccessException] { }
            catch { return $false }
        }
        if ($clock.Elapsed.TotalSeconds -ge 2) { return $false }
        Start-Sleep -Milliseconds 50
        if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { return $true }
        $text = Read-CoordLockText $Path
        if ($null -eq $text) { $mine = $false; continue }
        $mine = $text.StartsWith($owner, [System.StringComparison]::Ordinal) -or
            $owner.StartsWith($text, [System.StringComparison]::Ordinal)
        if (-not $mine) { return $true }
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
    $ioAbsentRetried = $false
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
            if ($env:OS -eq 'Windows_NT') {
                # FILE_EXISTS, SHARING_VIOLATION, LOCK_VIOLATION, ALREADY_EXISTS: the codes
                # coord-root.ps1 reads as sharing and coord-race.ps1 reads as a lost race.
                if (($io.HResult -band 0xFFFF) -notin 0x50, 0x20, 0x21, 0xB7) { throw }
            }
            elseif (-not (Test-Path -LiteralPath $lock)) {
                # Elsewhere HResult carries an errno, so a taken name is told by the file being there.
                # One more try covers a holder that released between the create and this read.
                if ($ioAbsentRetried) { throw }
                $ioAbsentRetried = $true
                continue
            }
            $ioAbsentRetried = $false
            $deniedAt = $null
            $absentAt = $null
            if ($clock.Elapsed.TotalSeconds -gt $TimeoutSeconds) {
                $held = Read-CoordLockText $lock
                $held = if ([string]::IsNullOrWhiteSpace($held)) { "(unreadable)" } else { $held.Trim() }
                throw (
                    "Timed out after ${TimeoutSeconds}s waiting for the '$safe' lock.`n" +
                    "  held by: $held`n" +
                    "  NOT stealing it -- there is no reliable way to prove that session is gone, and`n" +
                    "  breaking the lock re-opens the race it exists to prevent.`n" +
                    "  If you are certain that session is dead, delete it by hand:`n" +
                    "      Remove-Item -LiteralPath '$lock'")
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
        try {
            # Recorded so a wedged lock names its holder instead of being an anonymous mystery.
            $who = [System.Text.Encoding]::UTF8.GetBytes(
                "$(Get-CoordLockOwner)at=$((Get-Date).ToString('o'))")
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
                if (-not (Remove-CoordLockFile $lock)) {
                    Write-Warning "Could not remove the '$safe' lock this call created. Remove it by hand: $lock"
                }
            }
        }
        return $lock
    }
}

function Exit-CoordLock {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$LockPath)
    # Never throws: a failure to release must never mask the real error from the critical section,
    # which is usually why we are unwinding in the first place. It does warn, because the lock it
    # leaves behind names a holder that has let go, and every later caller waits it out.
    if (Remove-CoordLockFile $LockPath) { return }
    try {
        Write-Warning ("Exit-CoordLock: could not remove the lock at '$LockPath'. If no session is " +
            "inside its critical section, remove it by hand: Remove-Item -LiteralPath '$LockPath'")
    }
    catch { }
}
