# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
<#
.SYNOPSIS
    Stop hook: when this turn opened a pull request that names a runbook batch and ran no
    read_batch.py --done for it, block the Stop once with the --done command as the reason.

.DESCRIPTION
    WHY IT EXISTS. Owner instruction 2026-11-28, in a Manager's chat: nothing reminded a session to
    run `read_batch.py --done NN --state "PR OPEN"` when it opened a batch's pull request, so the
    owner's runbook dashboard went stale. Owner decision 2026-11-28, same chat, "Stop, block once":
    one check per turn; block once if this turn opened a batch PR and did not run --done; never block
    a turn that ran --done or opened no PR. The work is done by runbook_done_prompt.py beside it,
    whose header says what counts as opening a PR, when it blocks, and where it keeps what it said.

    HOW IT MAKES THE MODEL ACT. It prints the Stop-hook block form, {"decision":"block","reason":...},
    as wiki-write-prompt.ps1 does, and Claude Code continues the turn with the reason as the
    instruction. Each batch blocks at most once per session.

    ATTENDED SESSIONS ONLY, AND NEVER WHILE stop_hook_active IS SET. A block makes the reminder the
    session's last exchange, so a headless run, a spawned Builder or a scheduled job is never
    blocked; the test is wiki-write-prompt.ps1's Test-AttendedSession, whose header gives the reading
    it rests on. stop_hook_active is the loop guard: the turn a block forces ends in a Stop that
    carries it, and that Stop is let through.

    CHEAP ON A TURN THAT OPENED NO PR. It reads at most $GateBytes of the transcript's end and starts
    Python only when a tool call's command there holds "pr create", "pr new" or "/pulls". So a turn
    whose create sits more than $GateBytes from the transcript's end is not checked. The helper
    reads at most its own TRANSCRIPT_CAP_BYTES, parses only back to this turn's prompt, and is
    stopped at $HelperTimeoutMs, well inside the row's timeout.

    FAIL OPEN. Any error, a missing transcript, a helper that runs past its bound, or helper output
    that is not the one {"reason": ...} object: exit 0 with no stdout. A reason goes to stderr, which
    Claude Code keeps in its debug log at exit 0.

    WHICH WORKTREE. The session's own, as _hookinput.ps1 resolves it. When it refuses the `cwd`, the
    helper reads no body file and no claims, since it cannot tell whose worktree they are in.

    IT READS NO WORKBOOK, MAKES NO gh CALL AND SENDS NOTHING TO GITHUB. The helper's header lists the
    one file it writes and what coord_root.py may do on the claims path.

    OVERRIDES: MEFOR_RUNBOOK_PYTHON (the interpreter), MEFOR_RUNBOOK_READ_BATCH (the read_batch.py
    the printed command names). Opt out with MEFOR_RUNBOOK_PROMPT = 'off'. A separate take prompt
    proposed in engine PR 3405 (not merged when this was written) reads the same two names,
    MEFOR_RUNBOOK_PYTHON and MEFOR_RUNBOOK_PROMPT.
#>
[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'

$HelperTimeoutMs = 12000
$GateBytes = 1MB

function Write-Reason([string]$Text) {
    try { [Console]::Error.WriteLine("runbook-done-prompt: $Text") } catch { }
}

function Test-Truthy([string]$Value) {
    return @('1', 'true', 'yes', 'on') -contains $Value.Trim().ToLowerInvariant()
}

function Test-AttendedSession {
    # The same test as wiki-write-prompt.ps1's, whose header gives the reading of Claude Code it
    # rests on. Every doubtful case is false: a missed reminder costs a stale dashboard row, a wrong
    # block costs a headless run its report.
    $scheduled = ([string]$env:CLAUDE_CODE_HOST_SCHEDULED_RUN).Trim().ToLowerInvariant()
    if ($scheduled -and @('0', 'false', 'no', 'off') -notcontains $scheduled) { return $false }
    if ($null -ne $env:CLAUDE_CODE_SESSION_ATTENDED) { return (Test-Truthy $env:CLAUDE_CODE_SESSION_ATTENDED) }
    if (@('bg', 'daemon', 'daemon-worker') -contains [string]$env:CLAUDE_CODE_SESSION_KIND) { return $false }
    return ([string]$env:CLAUDE_CODE_ENTRYPOINT -eq 'cli')
}

function Read-Tail([string]$Path, [long]$Cap) {
    $fs = [System.IO.File]::Open($Path, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read,
        [System.IO.FileShare]::ReadWrite -bor [System.IO.FileShare]::Delete)
    try {
        $offset = [Math]::Max([long]0, $fs.Length - $Cap)
        $want = [int]($fs.Length - $offset)
        $buf = [byte[]]::new($want)
        $null = $fs.Seek($offset, [System.IO.SeekOrigin]::Begin)
        $fs.ReadExactly($buf, 0, $want)
    }
    finally { $fs.Dispose() }
    return [System.Text.Encoding]::UTF8.GetString($buf)
}

try {
    # The workbook and read_batch.py live on the owner's machine; a cloud session has neither.
    if ($env:CLAUDE_CODE_REMOTE -eq 'true') { exit 0 }
    if (([string]$env:MEFOR_RUNBOOK_PROMPT).Trim().ToLowerInvariant() -eq 'off') { exit 0 }
    . (Join-Path $PSScriptRoot '_hookinput.ps1')
    $raw = Read-CcxHookInput
    # After stdin is drained, so the writer never meets a closed pipe.
    if (-not (Test-AttendedSession)) { exit 0 }
    if (-not $raw.Trim()) { exit 0 }
    # One parse of the input, by the shared reader, which names the fault in input it refuses.
    $session = Resolve-CcxHookSession -Text $raw -ReadOnly
    $hook = $session.Payload
    if (-not $hook) { Write-Reason "no input to read: $($session.Reason)"; exit 0 }
    # The loop guard, before anything else can go wrong.
    if ($hook.stop_hook_active -eq $true) { exit 0 }
    $transcript = [string]$hook.transcript_path
    if (-not $transcript -or -not (Test-Path -LiteralPath $transcript -PathType Leaf)) { exit 0 }
    # Only a tool call's command counts, so a PR quoted in a prompt or an output does not open the
    # gate on every later turn.
    if ((Read-Tail $transcript $GateBytes) -notmatch '(?i)"command"\s*:\s*"(?:[^"\\]|\\.)*?(?:pr\s+(?:create|new)|/pulls)') { exit 0 }

    $root = ''
    if ($session.Reason) { Write-Reason "reading no body file or claims: $($session.Reason)" }
    elseif ($session.Root) { $root = [string]$session.Root }

    $home_ = [Environment]::GetFolderPath('UserProfile')
    $py = [string]$env:MEFOR_RUNBOOK_PYTHON
    if (-not $py) { $py = Join-Path $home_ '.claude-tools\py\Scripts\python.exe' }
    # The helper needs only the standard library, so any python runs it; the printed command needs
    # read_batch.py's openpyxl interpreter, so a stand-in from PATH is not named there.
    $runPy = $py
    if (-not (Test-Path -LiteralPath $py -PathType Leaf)) {
        $cmd = Get-Command python -CommandType Application -EA SilentlyContinue | Select-Object -First 1
        if (-not $cmd) { Write-Reason "no interpreter at $py and none on PATH"; exit 0 }
        $runPy = [string]$cmd.Source
        $py = '<the openpyxl interpreter>'
    }

    $readBatch = [string]$env:MEFOR_RUNBOOK_READ_BATCH
    if (-not $readBatch) {
        $cfg = [string]$env:CLAUDE_CONFIG_DIR
        if (-not $cfg) { $cfg = Join-Path $home_ '.claude' }
        $readBatch = Join-Path $cfg 'skills\batch\read_batch.py'
        if (-not (Test-Path -LiteralPath $readBatch -PathType Leaf)) { $readBatch = '<account skills dir>\batch\read_batch.py' }
    }

    # git resolved from PATH here, absolute, so the helper's own git calls never run a git.exe from
    # the session's worktree, which Windows would search before PATH.
    $git = Get-Command git -CommandType Application -EA SilentlyContinue | Select-Object -First 1
    $gitPath = if ($git) { [string]$git.Source } else { '' }

    $psi = [System.Diagnostics.ProcessStartInfo]::new($runPy)
    $psi.WorkingDirectory = $PSScriptRoot
    foreach ($a in @(
            '-I', (Join-Path $PSScriptRoot 'runbook_done_prompt.py'),
            '--worktree', $root, '--python', $py, '--read-batch', $readBatch,
            '--temp-dir', [System.IO.Path]::GetTempPath(), '--git', $gitPath)) {
        $psi.ArgumentList.Add([string]$a)
    }
    if ($env:MEFOR_RUNBOOK_DONE_STATE_DIR) {
        # A test seam: state elsewhere than under the clone's coordination directory.
        $psi.ArgumentList.Add('--state-dir'); $psi.ArgumentList.Add([string]$env:MEFOR_RUNBOOK_DONE_STATE_DIR)
    }
    $psi.UseShellExecute = $false
    $psi.CreateNoWindow = $true
    $psi.RedirectStandardInput = $true
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $psi.StandardOutputEncoding = [System.Text.UTF8Encoding]::new($false)
    $psi.StandardErrorEncoding = [System.Text.UTF8Encoding]::new($false)
    $proc = [System.Diagnostics.Process]::Start($psi)
    $outTask = $proc.StandardOutput.ReadToEndAsync()
    $errTask = $proc.StandardError.ReadToEndAsync()
    # Written asynchronously, so a helper that never reads stdin cannot hold the hook past its bound.
    $bytes = [System.Text.UTF8Encoding]::new($false).GetBytes($raw)
    $started = [Diagnostics.Stopwatch]::StartNew()
    $write = $proc.StandardInput.BaseStream.WriteAsync($bytes, 0, $bytes.Length)
    $wrote = $false
    try { $wrote = $write.Wait($HelperTimeoutMs) } catch { Write-Reason "the helper's stdin failed: $($_.Exception.Message)" }
    if ($wrote) { try { $proc.StandardInput.Close() } catch { Write-Reason "closing the helper's stdin failed: $($_.Exception.Message)" } }
    $left = [Math]::Max(0, $HelperTimeoutMs - [int]$started.ElapsedMilliseconds)
    if (-not $proc.WaitForExit($left)) {
        try { $proc.Kill($true); Write-Reason "the helper ran past $HelperTimeoutMs ms and was stopped" }
        catch { Write-Reason "the helper ran past $HelperTimeoutMs ms and could not be stopped: $($_.Exception.Message)" }
        exit 0
    }
    $err = [string]$errTask.Result
    if ($err.Trim()) { try { [Console]::Error.WriteLine($err.Trim()) } catch { } }
    $out = [string]$outTask.Result
    if (-not $out.Trim()) { exit 0 }

    # Relay only the one object the helper is allowed to print.
    $obj = $out | ConvertFrom-Json -AsHashtable
    if ($obj -isnot [hashtable] -or $obj.Count -ne 1 -or $obj['reason'] -isnot [string] -or -not $obj['reason']) {
        Write-Reason 'the helper printed something other than one reason object'
        exit 0
    }
    $json = [ordered]@{ decision = 'block'; reason = $obj['reason'] } |
        ConvertTo-Json -Compress -EscapeHandling EscapeNonAscii
    [Console]::Out.Write($json)
}
catch {
    Write-Reason "nothing printed: $($_.Exception.Message)"
    exit 0
}
exit 0
