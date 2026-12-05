# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
#Requires -Version 7
<#
.SYNOPSIS
    One background console writer for progress lines. Dot-source it; it defines four functions.

.DESCRIPTION
    run-daily-prune.ps1 and finished-worktree-removal.ps1 print console progress, and the daily task's
    console is visible: a QuickEdit selection there blocks every console write until it is cleared.
    A progress write on the main thread could then hold the deadline kill or the run's last log lines.
    So the main thread never writes progress to the console. It only enqueues (Write-QueuedProgress),
    and one writer thread drains the queue to stderr. At exit the writer gets at most -WaitMs to drain
    (Stop-ProgressWriter) and is then abandoned.

    THE WRITER IS A PLAIN .NET BACKGROUND THREAD, NOT A RUNSPACE. Measured 2026-12-04 on pwsh 7: a
    runspace whose pipeline is still running holds the pwsh process open at exit, even with its thread
    marked background, so a writer blocked on the console, or one whose queue nobody closed (a run
    stopped before Exit-Run), would hang the process. A background thread running no PowerShell does
    not hold it open.

    If the writer cannot be compiled, Add-Type's failure is swallowed, no writer starts, and progress
    is dropped: the run never fails because of progress output.

    Dot-sourcing it twice in one scope (the runner, then the helper it loads) keeps the writer already
    running. Start-ProgressWriter says whether this call made the writer, so only its owner stops it.
    Every function here is display only and never throws.
#>

# A compile that fails or is refused leaves the type absent: the functions below then do nothing and
# progress is dropped. The run must never fail because of progress output.
if (-not ('MessageFoundryWorktree.ProgressWriter' -as [type])) {
    try {
    Add-Type -ErrorAction Stop -TypeDefinition @'
using System;
using System.Collections.Concurrent;
using System.Threading;

namespace MessageFoundryWorktree
{
    public sealed class ProgressWriter
    {
        private readonly BlockingCollection<string> _queue = new BlockingCollection<string>();
        private readonly Thread _thread;

        public ProgressWriter()
        {
            _thread = new Thread(Run) { IsBackground = true, Name = "worktree-progress-writer" };
        }

        public BlockingCollection<string> Queue { get { return _queue; } }

        public void Start() { _thread.Start(); }

        // Display only: a line the queue refuses (closed) is dropped.
        public void Add(string line)
        {
            try { _queue.TryAdd(line); }
            catch (InvalidOperationException) { }
        }

        // Closes the queue and waits at most waitMs for the thread to drain it.
        public bool Stop(int waitMs)
        {
            try { _queue.CompleteAdding(); }
            catch (ObjectDisposedException) { }
            return _thread.Join(waitMs);
        }

        private void Run()
        {
            foreach (string line in _queue.GetConsumingEnumerable())
            {
                // A failed console write is display only and never ends the writer.
                try { Console.Error.WriteLine(line); }
                catch (Exception) { }
            }
        }
    }
}
'@
    }
    catch { $null = $_ }
}

if (-not (Get-Variable -Name ProgressWriter -Scope Script -ErrorAction Ignore)) { $script:ProgressWriter = $null }

# Starts the writer. $true when this call made it, $false when one already exists or none could be made.
function Start-ProgressWriter {
    if ($null -ne $script:ProgressWriter) { return $false }
    # Not compiled: no writer, and every progress line is dropped.
    if (-not ('MessageFoundryWorktree.ProgressWriter' -as [type])) { return $false }
    try {
        # Recorded before the thread starts, so Stop-ProgressWriter can find it even if Start throws.
        $script:ProgressWriter = [MessageFoundryWorktree.ProgressWriter]::new()
        $script:ProgressWriter.Start()
        return $true
    }
    catch { $null = $_; return $false }
}

# Enqueues one line for the writer, starting it if none exists. Never writes to the console itself.
function Write-QueuedProgress([string]$Line) {
    try {
        if ($null -eq $script:ProgressWriter) { $null = Start-ProgressWriter }
        if ($null -ne $script:ProgressWriter) { $script:ProgressWriter.Add($Line) }
    }
    catch { $null = $_ }
}

# The queue itself, for a runspace of the caller's (the child-progress echo) to enqueue into.
function Get-ProgressQueue {
    try {
        if ($null -eq $script:ProgressWriter) { $null = Start-ProgressWriter }
        if ($null -ne $script:ProgressWriter) { return , $script:ProgressWriter.Queue }
    }
    catch { $null = $_ }
    $null
}

# Closes the queue and waits at most -WaitMs for the writer to drain it. A writer still running then (a
# blocked console write) is abandoned and left in place, so no second writer starts behind it.
function Stop-ProgressWriter([int]$WaitMs = 2000) {
    $w = $script:ProgressWriter
    if ($null -eq $w) { return }
    try { if ($w.Stop($WaitMs)) { $script:ProgressWriter = $null } }
    catch { $null = $_ }
}
