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
    $emptyRetried = $false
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
            # Windows codes only (FILE_EXISTS, SHARING_VIOLATION, LOCK_VIOLATION, ALREADY_EXISTS).
            # Elsewhere HResult carries an errno. The last two count as contention only while a file
            # is at the lock path (BACKLOG #5873): a driver can return them with no file there, and
            # waiting that out would end by naming a holder that does not exist. As with a denial, a
            # name seen empty gets one more try first, because the holder may have released between
            # the create and the look.
            $code = $io.HResult -band 0xFFFF
            if ($env:OS -eq 'Windows_NT') {
                if ($code -notin 0x50, 0x20, 0x21, 0xB7) { throw }
                if ($code -in 0x21, 0xB7) {
                    if (Test-Path -LiteralPath $lock -PathType Leaf) { $emptyRetried = $false }
                    elseif (-not $emptyRetried) {
                        $emptyRetried = $true
                        Start-Sleep -Milliseconds 50
                        continue
                    }
                    else {
                        throw (
                            "Enter-CoordLock: creating the '$safe' lock at '$lock' failed with code 0x$('{0:X}' -f $code), " +
                            "but no file is at the lock path, so no holder has it.`n" +
                            "  $($io.Message)")
                    }
                }
            }
            $deniedAt = $null
            $absentAt = $null
            if ($clock.Elapsed.TotalSeconds -gt $TimeoutSeconds) {
                $held = "(unreadable)"
                try { $held = (Get-Content -LiteralPath $lock -Raw -EA Stop).Trim() } catch { }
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

        # The create succeeded, so this call owns the file. Outside the catches above on purpose: a
        # failed write caught there would retry against the file this call just made, spin to the
        # timeout, and leave a lock that wedges every later caller.
        $recorded = $false
        try {
            # Recorded so a wedged lock names its holder instead of being an anonymous mystery.
            $who = [System.Text.Encoding]::UTF8.GetBytes(
                "pid=$PID host=$env:COMPUTERNAME at=$((Get-Date).ToString('o'))")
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
                Remove-CoordLockFile $lock "the '$safe' lock this call created"
            }
        }
        return $lock
    }
}

# Deletes a lock file, retrying for a short while, and warns rather than throws when it cannot
# (BACKLOG #5873). A delete can fail for a moment because another process, such as a virus scanner,
# has the file open without delete sharing. One failed attempt used to leave the lock in place, and
# every later caller then waited out its timeout. If the delete still fails, the warning names the file,
# so the lock is never left behind silently: -WarningAction Continue overrides a caller's preference,
# which could otherwise silence it or turn it into a throw. Never throws: the callers are cleanup
# paths, and a throw there would hide the error that sent them there.
#
# A RETRY NEVER DELETES ANOTHER SESSION'S LOCK. Between two attempts the name can be freed and taken
# by a waiter, for example when a delete took effect but still reported an error. So the file's text,
# which names its holder, is read before the first attempt, and a retry stops at once if the text has
# changed. Where the text could not be read at the start, nothing can tell the two apart, and the
# retry goes ahead as before. The check and the delete are two steps, so a holder that takes the name
# between them is not seen: this narrows that window to the gap between two calls, and does not
# close it.
function Remove-CoordLockFile([string]$Path, [string]$What) {
    $clock = [System.Diagnostics.Stopwatch]::StartNew()
    $failure = $null
    try {
        # Resolved the way PowerShell resolves it, as Remove-Item did, not against the process cwd.
        $Path = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Path)
        $owned = $null
        try { $owned = [System.IO.File]::ReadAllText($Path) } catch { Write-Verbose "lock text unreadable: $_" }
        $retry = $false
        while ($true) {
            # Checked right before each retry's delete, so a change during the pause is seen.
            if ($retry -and $null -ne $owned) {
                $now = $null
                try { $now = [System.IO.File]::ReadAllText($Path) } catch { Write-Verbose "lock text unreadable: $_" }
                # Another holder's file now. Ours is gone, so there is nothing to remove or report.
                if ($null -ne $now -and -not [string]::Equals($now, $owned, [System.StringComparison]::Ordinal)) { return }
            }
            $retry = $true
            try {
                # A missing file is not an error here, so a lock already gone counts as released.
                [System.IO.File]::Delete($Path)
                return
            } catch [System.IO.DirectoryNotFoundException] {
                return
            } catch {
                $e = if ($_.Exception.InnerException) { $_.Exception.InnerException } else { $_.Exception }
                $failure = $e.Message
                $isFile = Test-Path -LiteralPath $Path -PathType Leaf
                # Remove-Item -Force used to remove a read-only lock, so clearing the flag keeps that.
                # Inside the time bound, so a flag that keeps coming back cannot loop for ever, and
                # paced like the other retries.
                if ($isFile -and $e -is [System.UnauthorizedAccessException] -and $clock.Elapsed.TotalSeconds -lt 2) {
                    $cleared = $false
                    try {
                        if ([System.IO.File]::GetAttributes($Path) -band [System.IO.FileAttributes]::ReadOnly) {
                            [System.IO.File]::SetAttributes($Path, [System.IO.FileAttributes]::Normal)
                            $cleared = $true
                        }
                    } catch { Write-Verbose "could not clear the read-only flag: $_" }
                    if ($cleared) {
                        Start-Sleep -Milliseconds 50
                        continue
                    }
                }
                # Only a file that is still there, held or denied, can clear. Anything else, such as
                # a directory at the path, warns at once rather than after the whole wait.
                $mayClear = $isFile -and ($e -is [System.IO.IOException] -or $e -is [System.UnauthorizedAccessException])
                if (-not $mayClear -or $clock.Elapsed.TotalSeconds -ge 2) { break }
                Start-Sleep -Milliseconds 50
            }
        }
    } catch {
        $failure = $_.Exception.Message
    }
    Write-Warning -WarningAction Continue "Could not remove $What, so it will block every later caller. Remove it by hand: $Path ($failure)"
}

function Exit-CoordLock {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$LockPath)
    # Best-effort: a failure to release must never mask the real error from the critical section,
    # which is usually why we are unwinding in the first place. So it warns, never throws.
    Remove-CoordLockFile $LockPath "the lock"
}
