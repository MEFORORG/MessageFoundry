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

# THE HOLDER TEXT EACH LOCK THIS SESSION TOOK, keyed by its full path (hold on PR 3521). It is how a
# release knows a file is its own before it retries a delete: only text this call or its Enter wrote
# counts, never whatever the file held when the release began. Created only if missing, so
# dot-sourcing this file again keeps the record. An entry goes once its lock is released.
if ($null -eq (Get-Variable -Name CoordLockHeldText -Scope Script -ValueOnly -ErrorAction SilentlyContinue)) {
    $script:CoordLockHeldText = [System.Collections.Generic.Dictionary[string, string]]::new([System.StringComparer]::Ordinal)
}

# A verbose note that can never throw. Under a caller's $VerbosePreference = 'Stop', a bare
# Write-Verbose throws, and on a release path that would hide the caller's real error.
function Write-CoordLockNote([string]$Message) {
    try { Write-Verbose $Message } catch { $null = $_ }
}

function ConvertTo-CoordLockKey([string]$Path) {
    return [System.IO.Path]::GetFullPath($ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Path))
}

# The delete, on its own so a test can make an attempt fail.
function Invoke-CoordLockDelete([string]$Path) {
    [System.IO.File]::Delete($Path)
}

# The lock file's whole text, read sharing read, write and delete, so the read never blocks another
# session that is writing or removing its own lock. Throws when the file cannot be read.
function Read-CoordLockText([string]$Path) {
    $share = [System.IO.FileShare]::ReadWrite -bor [System.IO.FileShare]::Delete
    $fs = [System.IO.FileStream]::new($Path, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, $share)
    try {
        $reader = [System.IO.StreamReader]::new($fs, [System.Text.UTF8Encoding]::new($false))
        try { return $reader.ReadToEnd() } finally { $reader.Dispose() }
    } finally { $fs.Dispose() }
}

# What is at the lock path: 'missing', 'file', 'directory', or 'unknown' when the look itself failed.
# 'missing' needs the parent directory listed without error and no entry of that name in it. A failed
# check, or a DirectoryNotFoundException from a delete, does not prove the lock gone.
function Get-CoordLockPathState([string]$Path) {
    try {
        $parent = [System.IO.Path]::GetDirectoryName($Path)
        $name = [System.IO.Path]::GetFileName($Path)
        if (-not $parent -or -not $name -or $name.IndexOfAny([char[]]@('*', '?')) -ge 0) { return 'unknown' }
        $hits = @([System.IO.Directory]::GetFileSystemEntries($parent, $name) | Where-Object {
                [string]::Equals([System.IO.Path]::GetFileName($_), $name, [System.StringComparison]::OrdinalIgnoreCase) })
        if ($hits.Count -eq 0) { return 'missing' }
        if ([System.IO.Directory]::Exists($Path)) { return 'directory' }
        return 'file'
    } catch { return 'unknown' }
}

# Whose the file at the lock path is: 'owned' when it holds exactly $Expected, 'other' when it holds
# anything else, or the path state when there is no file ('missing', 'directory'). 'unknown' when it
# cannot be read, or when there is no $Expected to compare with. -Final marks the check made right
# before a warning, so a test can change the owner at that moment.
function Get-CoordLockOwnership {
    param([string]$Path, [string]$Expected, [switch]$Final)
    $state = Get-CoordLockPathState $Path
    if ($state -ne 'file') { return $state }
    if (-not $Expected) { return 'unknown' }
    try { $text = Read-CoordLockText $Path } catch { return 'unknown' }
    if ([string]::Equals($text, $Expected, [System.StringComparison]::Ordinal)) { return 'owned' }
    return 'other'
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
    $emptySeen = $false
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
                # A normal wait, so a later empty name gets its own one more try (item 5 below).
                $emptyRetried = $false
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
            # the create and the look. Every normal wait resets that, so an empty name after one gets
            # its own try. It cannot repeat for ever: after the first, an empty-name try is taken only
            # inside the timeout, and each normal wait has its own bound.
            $code = $io.HResult -band 0xFFFF
            if ($env:OS -eq 'Windows_NT') {
                if ($code -notin 0x50, 0x20, 0x21, 0xB7) { throw }
                if ($code -in 0x21, 0xB7) {
                    if (Test-Path -LiteralPath $lock -PathType Leaf) { $emptyRetried = $false }
                    elseif (-not $emptyRetried -and (-not $emptySeen -or $clock.Elapsed.TotalSeconds -le $TimeoutSeconds)) {
                        $emptyRetried = $true
                        $emptySeen = $true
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
            $emptyRetried = $false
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
        $whoText = $null
        try {
            # Recorded so a wedged lock names its holder instead of being an anonymous mystery.
            $whoText = "pid=$PID host=$env:COMPUTERNAME at=$((Get-Date).ToString('o'))"
            $who = [System.Text.Encoding]::UTF8.GetBytes($whoText)
            $fs.Write($who, 0, $who.Length)
            # Inside the guard because FileStream buffers: a full disk can surface only here.
            $fs.Dispose()
            $recorded = $true
            # The exact text this call wrote, which is what lets Exit-CoordLock retry a delete. A
            # record that cannot be saved only costs that retry, so it never fails the acquire.
            try { $script:CoordLockHeldText[(ConvertTo-CoordLockKey $lock)] = $whoText }
            catch { Write-CoordLockNote "lock record not saved: $_" }
        } catch {
            # Not redundant with Stop above. Measured: with this clause removed, a failed write ran
            # the cleanup and then returned the deleted lock, and the caller printed ACQUIRED.
            throw
        } finally {
            if (-not $recorded) {
                try { $fs.Dispose() } catch { Write-Verbose "lock stream close failed: $_" }
                # An empty or partial file cannot prove it is this call's, so the cleanup retries
                # only while the file holds the whole text this call meant to write.
                $null = Remove-CoordLockFile $lock "the '$safe' lock this call created" $whoText
            }
        }
        return $lock
    }
}

# Deletes a lock file and returns 'released', 'owned' (this call's lock is still there) or 'unclear'
# (BACKLOG #5873; hold on PR 3521). Never throws: the callers are cleanup paths, and a throw there
# would hide the error that sent them there.
#
# ONE ATTEMPT, THEN A RETRY ONLY FOR A FILE PROVED TO BE THIS CALL'S. A delete can fail for a moment
# because another process, such as a virus scanner, has the file open without delete sharing. So the
# first attempt is one plain delete, as before. A retry follows only when $Expected, the exact text
# this call or its Enter-CoordLock wrote, is known, and only after a fresh read right before that
# retry finds exactly that text. Text the file happened to hold when the release began never counts.
# With no $Expected there is no retry. A read that fails deletes nothing on that pass; the release
# waits and looks again inside the same 2 s. A read-only flag is cleared only after that same check.
#
# WHAT THIS DOES NOT CLOSE. The check and the delete are two separate calls. If this call's lock goes
# and another session takes the name in the gap between them, the delete removes that session's lock,
# and no text check can see it. The check narrows the window to that gap; it does not close it. The
# first attempt has no check at all, as before.
#
# WHEN IT COUNTS AS RELEASED. A delete that returns without an error counts as released, on the
# first attempt or a checked retry. That is the delete's own word, and it does not prove the name is
# free: another session may already have taken it. After a failed first delete, released needs
# either a checked retry that returns without an error, or a listing of the directory that holds no
# entry of that name. A failed look, or a DirectoryNotFoundException on its own, proves nothing, so
# the release then says it could not confirm who holds the file.
#
# THE LAST CHECK DECIDES THE WARNING. Ownership is checked again right before any warning. A warning
# says "remove it by hand" only for a lock this call still owns, or for a directory at the path. For a
# file that is another session's, or whose owner it could not confirm, it says so and does not call
# the file this session's or safe to delete. -WarningAction Continue keeps a caller's preference from
# silencing that warning or turning it into a throw.
function Remove-CoordLockFile([string]$Path, [string]$What, [string]$Expected) {
    $clock = [System.Diagnostics.Stopwatch]::StartNew()
    $failure = $null
    try {
        # Resolved the way PowerShell resolves it, as Remove-Item did, not against the process cwd.
        $Path = ConvertTo-CoordLockKey $Path
        $denied = $false
        try {
            Invoke-CoordLockDelete $Path
            return 'released'
        } catch {
            $e = if ($_.Exception.InnerException) { $_.Exception.InnerException } else { $_.Exception }
            $failure = $e.Message
            $denied = $e -is [System.UnauthorizedAccessException]
        }
        if ($Expected) {
            while ($clock.Elapsed.TotalSeconds -lt 2) {
                Start-Sleep -Milliseconds 50
                $owner = Get-CoordLockOwnership -Path $Path -Expected $Expected
                if ($owner -eq 'missing') { return 'released' }
                if ($owner -in 'other', 'directory') { break }
                if ($owner -ne 'owned') { continue }
                # Proved this call's just now. Remove-Item -Force used to remove a read-only lock.
                if ($denied) {
                    try {
                        if ([System.IO.File]::GetAttributes($Path) -band [System.IO.FileAttributes]::ReadOnly) {
                            [System.IO.File]::SetAttributes($Path, [System.IO.FileAttributes]::Normal)
                        }
                    } catch { Write-CoordLockNote "could not clear the read-only flag: $_" }
                }
                try {
                    Invoke-CoordLockDelete $Path
                    return 'released'
                } catch {
                    $e = if ($_.Exception.InnerException) { $_.Exception.InnerException } else { $_.Exception }
                    $failure = $e.Message
                    $denied = $e -is [System.UnauthorizedAccessException]
                }
            }
        }
    } catch {
        $failure = $_.Exception.Message
    }
    $owner = 'unknown'
    try { $owner = Get-CoordLockOwnership -Path $Path -Expected $Expected -Final } catch { Write-CoordLockNote "ownership check failed: $_" }
    switch ($owner) {
        'missing' { return 'released' }
        'owned' {
            Write-Warning -WarningAction Continue "Could not remove $What, which this session still holds, so it will block every later caller. Remove it by hand: $Path ($failure)"
            return 'owned'
        }
        'directory' {
            Write-Warning -WarningAction Continue "Could not remove ${What}: a directory is at the lock path, so it will block every later caller. Remove it by hand: $Path ($failure)"
            return 'unclear'
        }
        default {
            # The delete may have worked and still reported an error, so this does not say the lock remains.
            Write-Warning -WarningAction Continue "Deleting $What reported an error ($failure), and the release could not confirm whether it worked or who holds the file at $Path now. It may be another session's live lock, so check its text before doing anything with it."
            return 'unclear'
        }
    }
}

function Exit-CoordLock {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$LockPath)
    # Best-effort: a failure to release must never mask the real error from the critical section,
    # which is usually why we are unwinding in the first place. So it warns, never throws: a missing or
    # unusable record (a child script that inherited these functions has none in its own scope) only
    # means one attempt and no retry, whatever the caller's error or verbose preference.
    $key = $null
    $expected = $null
    try {
        $key = ConvertTo-CoordLockKey $LockPath
        $null = $script:CoordLockHeldText.TryGetValue($key, [ref]$expected)
    } catch {
        $expected = $null
        Write-CoordLockNote "lock record lookup failed: $_"
    }
    $outcome = $null
    try { $outcome = Remove-CoordLockFile $LockPath "the lock" $expected }
    catch {
        # The lock may still exist, so the record stays: a later release can then still prove it.
        $err = $_
        $outcome = 'threw'
        $kept = if ($null -ne $expected) { ' This session keeps its record of the text it wrote.' } else { '' }
        try { Write-Warning -WarningAction Continue "Releasing the lock at $LockPath failed ($err), and the release could not confirm whether the file is gone or who holds it now. It may be another session's live lock, so check its text before doing anything with it.$kept" }
        catch { Write-CoordLockNote "lock release failed: $err" }
    }
    # The record is kept only when the outcome is 'owned' or the release threw, so a later release can
    # still prove the lock. Every other outcome drops it, 'unclear' included, although the lock may then
    # still be this session's (for example when the ownership read failed); no checked retry follows then.
    if ($outcome -notin 'owned', 'threw' -and $null -ne $key) {
        try { $null = $script:CoordLockHeldText.Remove($key) }
        catch { Write-CoordLockNote "lock record not removed: $_" }
    }
}
