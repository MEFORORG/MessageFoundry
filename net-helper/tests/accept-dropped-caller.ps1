# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
#
# Regression test for BACKLOG #5974: a caller that connects and closes before the helper's accept runs must not
# stop the helper, and the same pipe instance must then accept the next caller.
#
# PipeServer.Accept explains the failure. This script makes it happen on purpose rather than by racing the
# binary for it: it compiles the helper's own sources
# with Add-Type, so no SDK and no administrator token are needed, and drives PipeServer.Accept, then
# PipeServer.ServeOne (one whole turn of Run's loop), each on a pipe of its own under a name no helper uses.
# Both are reflected by name, so renaming either fails this script. The net-helper workflow runs it on Windows.
#
# Usage: pwsh -NoProfile -File net-helper/tests/accept-dropped-caller.ps1

$ErrorActionPreference = 'Stop'

$sources = Get-ChildItem -LiteralPath (Split-Path -Parent $PSScriptRoot) -Filter *.cs | ForEach-Object FullName
$assembly = (Add-Type -Path $sources -PassThru)[0].Assembly
$server = $assembly.GetType('MessageFoundry.NetHelper.PipeServer', $true)
$accept = $server.GetMethod('Accept', [System.Reflection.BindingFlags]'NonPublic, Static')
if (-not $accept) { throw 'PipeServer.Accept was not found' }
$serveOne = $server.GetMethod('ServeOne', [System.Reflection.BindingFlags]'NonPublic, Static')
if (-not $serveOne) { throw 'PipeServer.ServeOne was not found' }

# Accept runs on the thread pool, bound to the pipe, so that a regression fails bounded instead of blocking.
function Invoke-Accept($pipe) {
    $accepting = [System.Threading.Tasks.Task]::Run([Delegate]::CreateDelegate([Func[bool]], $pipe, $accept))
    if (-not $accepting.Wait(10000)) { throw 'Accept did not return within 10 seconds' }
    return $accepting.Result
}

# Log writes to Console.Out, so capture it to check the drop is logged.
$logged = [System.IO.StringWriter]::new()
$stdout = [Console]::Out

$name = 'mefor-net-helper-test-' + [guid]::NewGuid().ToString('N')
$pipe = [System.IO.Pipes.NamedPipeServerStream]::new($name, [System.IO.Pipes.PipeDirection]::InOut, 1,
    [System.IO.Pipes.PipeTransmissionMode]::Byte, [System.IO.Pipes.PipeOptions]'Asynchronous, FirstPipeInstance')
try {
    $early = [System.IO.Pipes.NamedPipeClientStream]::new('.', $name, [System.IO.Pipes.PipeDirection]::InOut)
    $early.Connect(5000)
    $early.Dispose()

    # Without the fix, the WaitForConnection here threw "The pipe is being closed."
    [Console]::SetOut($logged)
    try { $first = Invoke-Accept $pipe } finally { [Console]::SetOut($stdout) }
    if ($first -ne $false) { throw "the accept after an early close returned '$first', not False" }
    if ($logged.ToString() -notmatch 'WARN outcome=dropped reason="caller closed before it was accepted') {
        throw "the early close was not logged: '$logged'"
    }

    # Without a disconnect the instance stays closing and every later accept fails the same way.
    $next = [System.IO.Pipes.NamedPipeClientStream]::new('.', $name, [System.IO.Pipes.PipeDirection]::InOut)
    try {
        $connecting = $next.ConnectAsync(5000)
        $second = Invoke-Accept $pipe
        if ($second -ne $true -or -not $pipe.IsConnected) {
            throw "the next caller was not accepted: Accept returned '$second', IsConnected is $($pipe.IsConnected)"
        }
        if (-not $connecting.Wait(5000)) { throw 'the next caller did not finish connecting' }
    } finally {
        $next.Dispose()
    }
} finally {
    $pipe.Dispose()
}

# A whole turn of Run's loop, which is where the unfixed helper stopped: it accepted before its try, so the
# early close escaped Run. ServeOne runs on the thread pool, bounded as Accept is, through a compiled delegate,
# since a script block has no runspace there. A null config is enough, since a turn that accepts nobody never
# reads it.
$configType = $assembly.GetType('MessageFoundry.NetHelper.HelperConfig', $true)
function Start-ServeOne($pipe) {
    $call = [System.Linq.Expressions.Expression]::Call($serveOne,
        [System.Linq.Expressions.Expression]::Constant($pipe, [System.IO.Pipes.NamedPipeServerStream]),
        [System.Linq.Expressions.Expression]::Constant($null, $configType))
    $turn = [System.Linq.Expressions.Expression]::Lambda([Action], $call).Compile()
    return [System.Threading.Tasks.Task]::Run($turn)
}
$pipe = [System.IO.Pipes.NamedPipeServerStream]::new($name + '-turn', [System.IO.Pipes.PipeDirection]::InOut, 1,
    [System.IO.Pipes.PipeTransmissionMode]::Byte, [System.IO.Pipes.PipeOptions]'Asynchronous, FirstPipeInstance')
try {
    $early = [System.IO.Pipes.NamedPipeClientStream]::new('.', $name + '-turn', [System.IO.Pipes.PipeDirection]::InOut)
    $early.Connect(5000)
    $early.Dispose()

    $logged = [System.IO.StringWriter]::new()
    [Console]::SetOut($logged)
    try {
        $serving = Start-ServeOne $pipe
        try {
            $returned = $serving.Wait(10000)
        } catch {
            # Unwrap only the invocation and task wrappers, so the cause ServeOne threw is reported, not its
            # innermost inner exception.
            $cause = $_.Exception
            while (($cause -is [System.Management.Automation.MethodInvocationException] -or
                    $cause -is [System.AggregateException]) -and $cause.InnerException) {
                $cause = $cause.InnerException
            }
            throw "a turn of Run's loop threw after an early close, which would stop the helper: $($cause.GetType().FullName): $($cause.Message)"
        }
        if (-not $returned) { throw 'a turn of the loop hung after an early close: it did not return within 10 seconds' }
    } finally {
        [Console]::SetOut($stdout)
    }
    if ($logged.ToString() -notmatch 'WARN outcome=dropped reason="caller closed before it was accepted') {
        throw "the turn did not log the early close: '$logged'"
    }

    $next = [System.IO.Pipes.NamedPipeClientStream]::new('.', $name + '-turn', [System.IO.Pipes.PipeDirection]::InOut)
    try {
        $connecting = $next.ConnectAsync(5000)
        $accepted = Invoke-Accept $pipe
        if ($accepted -ne $true -or -not $pipe.IsConnected) {
            throw "after the turn, the same instance did not accept the next caller: Accept returned '$accepted', IsConnected is $($pipe.IsConnected)"
        }
        if (-not $connecting.Wait(5000)) { throw 'the next caller did not finish connecting' }
    } finally {
        $next.Dispose()
    }
} finally {
    $pipe.Dispose()
}

# Run itself serves a fixed pipe name forever, so it is not driven. This pins, as text with comments removed,
# that Run's loop is one ServeOne call, that ServeOne starts with Accept, and that Accept holds the source's
# only accept call.
$code = (Get-Content -Raw -LiteralPath (Join-Path (Split-Path -Parent $PSScriptRoot) 'PipeServer.cs')) -replace '//[^\r\n]*', ''
if ($code -notmatch 'while \(true\)\s*\{\s*ServeOne\(pipe, config\);\s*\}') { throw 'PipeServer.Run no longer loops on ServeOne alone' }
if ($code -notmatch 'static void ServeOne\(NamedPipeServerStream pipe, HelperConfig config\)\s*\{\s*if \(!Accept\(pipe\)\)\s*\{\s*return;\s*\}') {
    throw 'PipeServer.ServeOne no longer starts with Accept'
}
if (([regex]::Matches($code, 'WaitForConnection|ConnectNamedPipe')).Count -ne 1 -or
    $code -notmatch 'static bool Accept\(NamedPipeServerStream pipe\)\s*\{\s*try\s*\{\s*pipe\.WaitForConnection\(\);') {
    throw 'the pipe is accepted somewhere other than the start of PipeServer.Accept'
}

Write-Host 'an early close was logged and dropped, by Accept and by a whole turn of the loop, and the same instance accepted the next caller'
