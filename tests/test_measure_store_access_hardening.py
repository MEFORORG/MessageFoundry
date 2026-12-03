# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""``measure-store-access.ps1`` hardening: argv quoting, a pre-existing service, the probe's opener.

BACKLOG #6185, #6186 and #7216. NOTHING HERE RUNS THE SCRIPT: it installs a service, deletes its
``-DataDir`` and must run elevated, which only the hosted windows-service-smoke leg does. The
PowerShell cases lift single functions or the ``param()`` block out of the script's AST, or read
the AST itself; the probe cases import the embedded Python probe and point it at loopback servers
this test starts. Each PowerShell case needs its own host and skips where it is missing.

- #6185: every child the script starts through ``Invoke-ChildProcess`` (the probe and protect-key;
  not nssm, gen-key or the CA helper, which go through the host's own ``&`` argument passing) gets
  its command line from ``Join-ProcessArguments``, which
  quotes by the rules the child's C runtime parses with, so an argument holding a quote, a space or
  a trailing backslash reaches the child as one argument. ``-ServiceName`` is pinned to a pattern
  with no quote, since it is interpolated into WQL filters.
- #7216: a service already registered under ``-ServiceName`` stops the run before ``-DataDir`` is
  deleted and before anything is installed. It is checked at the start and again right before the
  delete, so neither refusal comes after it, and the second refusal does not send the operator to
  uninstall a service a concurrent run may own. The cleanup uninstalls only a service this run
  installed.
- #6186: the probe's HTTP calls ignore any configured proxy, follow no redirect, and cap each read.
"""

from __future__ import annotations

import importlib.util
import json
import re
import shutil
import socket
import sys
import threading
import uuid
from collections.abc import Iterator
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from types import ModuleType

import pytest

from tests._spawn_lock import run_single

_ROOT = Path(__file__).resolve().parent.parent
_SCRIPT = _ROOT / "scripts" / "service" / "measure-store-access.ps1"
_PROBE = re.compile(r"^\$ProbeSource = @'\r?\n(.*?)\r?\n'@", re.MULTILINE | re.DOTALL)

pytestmark = pytest.mark.timeout(180)


def _psq(value: str) -> str:
    return "'" + value.replace("'", "''") + "'"


def _run(host: str, tmp_path: Path, script: str) -> dict[str, object]:
    if shutil.which(host) is None:
        pytest.skip(f"SKIP (nothing run): {host} not on PATH")
    f = tmp_path / f"harden-{uuid.uuid4().hex}.ps1"
    # With a BOM, which Windows PowerShell 5.1 needs to read a non-ASCII path as UTF-8.
    f.write_text(script, encoding="utf-8-sig")
    # Windows PowerShell's default policy can refuse an unsigned -File; pwsh's does not.
    policy = ["-ExecutionPolicy", "Bypass"] if host == "powershell" else []
    proc = run_single(
        [host, "-NoProfile", "-NonInteractive", *policy, "-File", str(f)],
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )
    assert proc.returncode == 0, f"harness failed: {proc.stdout}\n{proc.stderr}"
    lines = proc.stdout.strip().splitlines()
    assert lines, f"harness printed nothing; stderr: {proc.stderr}"
    result: dict[str, object] = json.loads(lines[-1])
    return result


_PARSE = f"""
$ErrorActionPreference = 'Stop'
$errs = $null
$ast = [System.Management.Automation.Language.Parser]::ParseFile({_psq(str(_SCRIPT))}, [ref]$null, [ref]$errs)
if (@($errs).Count) {{ throw "the script does not parse: $($errs[0])" }}
"""


def _lift(functions: list[str]) -> str:
    """PowerShell that dot-sources the named functions out of the script's AST."""
    names = ", ".join(_psq(f) for f in functions)
    return (
        _PARSE
        + f"""
foreach ($name in @({names})) {{
  $def = $ast.Find({{ $args[0] -is [System.Management.Automation.Language.FunctionDefinitionAst] -and
      $args[0].Name -eq $name }}, $true)
  if (-not $def) {{ throw "missing function $name" }}
  . ([scriptblock]::Create($def.Extent.Text))
}}
"""
    )


# --- #6185: argv quoting ---------------------------------------------------------------------------

#: Arguments a naive ``"..."`` wrap breaks: a trailing backslash escapes the closing quote and merges
#: the next argument in, and an embedded quote ends the argument early.
_ARGS = [
    "plain",
    "with space",
    "C:\\data dir\\",
    "C:\\data\\",
    'a"b',
    'back\\\\"quote',
    "tab\there",
    # A backslash run before a final newline: no quote follows it, so it must not be doubled.
    "nl\\\n",
    "",
    "last",
]


@pytest.mark.parametrize("host", ["pwsh", "powershell"])
def test_the_operator_cli_hands_every_argument_through_whole(tmp_path: Path, host: str) -> None:
    child = tmp_path / "argv.py"
    child.write_text("import json, sys\nprint(json.dumps(sys.argv[1:]))\n", encoding="ascii")
    script = _lift(["Join-ProcessArguments", "Invoke-ChildProcess", "Invoke-OperatorCli"]) + (
        f"""
$Python = {_psq(sys.executable)}
$Probe = {_psq(str(child))}
$RepoRoot = {_psq(str(tmp_path))}
# Cast, since Windows PowerShell 5.1's ConvertFrom-Json emits the array as one object.
$argv = [string[]]({_psq(json.dumps(_ARGS))} | ConvertFrom-Json)
$r = Invoke-OperatorCli -Arguments $argv -Secrets @{{}}
ConvertTo-Json -Compress -InputObject @{{ code = $r.Code; text = $r.Text }}
"""
    )
    result = _run(host, tmp_path, script)
    assert result["code"] == 0, result
    assert json.loads(str(result["text"]).strip().splitlines()[-1]) == _ARGS, result


def test_every_child_command_line_is_built_by_join_process_arguments(tmp_path: Path) -> None:
    """Both children, the probe and protect-key, so neither keeps a hand-quoted command line."""
    script = (
        _PARSE
        + """
$calls = @($ast.FindAll({ $args[0] -is [System.Management.Automation.Language.CommandAst] -and
    $args[0].GetCommandName() -eq 'Invoke-ChildProcess' }, $true))
$built = 0
foreach ($c in $calls) {
    $els = $c.CommandElements
    for ($i = 0; $i -lt $els.Count - 1; $i++) {
        if ($els[$i] -is [System.Management.Automation.Language.CommandParameterAst] -and
            $els[$i].ParameterName -eq 'Arguments') {
            $v = $els[$i + 1]
            if ($v -is [System.Management.Automation.Language.ParenExpressionAst]) {
                $first = $v.Pipeline.PipelineElements[0]
                if ($first -is [System.Management.Automation.Language.CommandAst] -and
                    $first.GetCommandName() -eq 'Join-ProcessArguments') { $built++ }
            }
        }
    }
}
ConvertTo-Json -Compress -InputObject @{ calls = $calls.Count; built = $built }
"""
    )
    result = _run("pwsh", tmp_path, script)
    assert result["calls"] == 2, result
    assert result["built"] == result["calls"], result


@pytest.mark.parametrize(
    ("name", "bound"),
    [
        ("MessageFoundry", True),
        ("MessageFoundry-w0 test_2", True),
        ("Mefor'X", False),
        ('Mefor"X', False),
        ("Mefor\\X", False),
        ("'", False),
    ],
)
def test_a_service_name_that_could_break_a_wql_filter_is_refused(
    tmp_path: Path, name: str, bound: bool
) -> None:
    """Only the ``param()`` block runs, so a name that binds starts nothing."""
    script = (
        _PARSE
        + f"""
$block = [scriptblock]::Create($ast.ParamBlock.Extent.Text + "`n'bound'")
$ok = $true
try {{ $null = & $block -Order ProvisionFirst -DataDir 'C:\\unused' -ServiceName {_psq(name)} }}
catch [System.Management.Automation.ParameterBindingException] {{ $ok = $false }}
ConvertTo-Json -Compress -InputObject @{{ bound = $ok }}
"""
    )
    assert _run("pwsh", tmp_path, script)["bound"] is bound


# --- #7216: a pre-existing service ------------------------------------------------------------------


def test_a_registered_service_stops_the_run_before_data_dir_is_deleted(tmp_path: Path) -> None:
    script = (
        _PARSE
        + r"""
function Find-Calls([string]$Name) {
    @($ast.FindAll({ $args[0] -is [System.Management.Automation.Language.CommandAst] -and
        $args[0].GetCommandName() -eq $Name }, $true))
}
$assert = @(Find-Calls 'Assert-ServiceAbsent')
$remove = @(Find-Calls 'Remove-Item' | Where-Object { $_.Extent.Text -match '\$DataDir\b' -and $_.Extent.Text -match '-Recurse' })
# The & invocations only, not the Join-Path inside each that names the script.
function Find-Run([string]$Pattern) {
    @($ast.FindAll({ $args[0] -is [System.Management.Automation.Language.CommandAst] -and
        $args[0].InvocationOperator -eq 'Ampersand' -and
        $args[0].CommandElements[0].Extent.Text -match $Pattern }, $true))
}
$install = @(Find-Run '[^n]install-service\.ps1')
$uninstall = @(Find-Run 'uninstall-service\.ps1')
$sets = @($ast.FindAll({ $args[0] -is [System.Management.Automation.Language.AssignmentStatementAst] -and
    $args[0].Left.Extent.Text -eq '$ServiceInstalledByThisRun' }, $true))
$setTrue = @($sets | Where-Object { $_.Right.Extent.Text -eq '$true' })
$guards = @()
foreach ($u in $uninstall) {
    $p = $u.Parent
    $g = $false
    while ($p) {
        if ($p -is [System.Management.Automation.Language.IfStatementAst] -and
            $p.Clauses[0].Item1.Extent.Text -match '^\$ServiceInstalledByThisRun -and ') { $g = $true; break }
        $p = $p.Parent
    }
    $guards += $g
}
function First($xs) { if ($xs.Count) { $xs[0].Extent.StartOffset } else { -1 } }
# A statement of the script's own body, not inside an if, a loop or a function, so it always runs.
$top = @($assert | Where-Object { $_.Parent.Parent -is [System.Management.Automation.Language.NamedBlockAst] -and
    $_.Parent.Parent.Parent -eq $ast -and $_.CommandElements.Count -eq 2 -and
    $_.CommandElements[1].Extent.Text -eq '$ServiceName' }).Count
$firstTop = @($assert | Select-Object -First 1 | Where-Object { $_.Parent.Parent.Parent -eq $ast }).Count
# The re-check right before the delete: the one call that passes -Recheck, with $ServiceName.
$again = @($assert | Where-Object { $_.CommandElements.Count -eq 3 -and
    $_.CommandElements[1].Extent.Text -eq '$ServiceName' -and
    $_.CommandElements[2] -is [System.Management.Automation.Language.CommandParameterAst] -and
    $_.CommandElements[2].ParameterName -eq 'Recheck' })
ConvertTo-Json -Compress -InputObject @{
    assert_top = $top; first_top = $firstTop
    again_count = $again.Count; again = (First $again)
    assert = (First $assert); remove = (First $remove); remove_count = $remove.Count
    install = (First $install); set_true = (First $setTrue); set_count = $sets.Count
    uninstall_count = $uninstall.Count; guards = @($guards) }
"""
    )
    r = _run("pwsh", tmp_path, script)
    keys = ("assert", "remove", "install", "set_true", "set_count", "again", "again_count")
    at = {k: int(str(r[k])) for k in keys}
    assert r["remove_count"] == 1, r
    # Once at the top level, at the start, and once again (-Recheck) right before the delete, so
    # neither refusal comes after -DataDir is gone. Then the flag, then the installer.
    assert r["first_top"] == 1, r
    assert int(str(r["assert_top"])) >= 1, r
    assert at["again_count"] == 1, r
    assert 0 <= at["assert"] < at["again"] < at["remove"] < at["set_true"] < at["install"], r
    assert at["set_count"] >= 2, r  # cleared before the try, set before the install
    assert r["uninstall_count"] == 1 and r["guards"] == [True], r


@pytest.mark.parametrize("host", ["pwsh", "powershell"])
def test_assert_service_absent_refuses_a_registered_name(tmp_path: Path, host: str) -> None:
    # A stand-in Get-Service, so no real service on this machine is read.
    script = _lift(["Get-RegisteredService", "Assert-ServiceAbsent"]) + (
        """
function Get-Service {
    [CmdletBinding()] param([string]$Name)
    switch ($Name) {
        'Present' { New-Object PSObject -Property @{ Name = $Name } }
        # Matched by DISPLAY name, as Get-Service -Name does. Names and display names share one SCM
        # namespace, so the install would fail after -DataDir was gone: it refuses too.
        'Windows Time' { New-Object PSObject -Property @{ Name = 'W32Time' } }
        'Unreadable' { Write-Error -Message 'access denied' -ErrorId 'CouldNotGetServiceInfo' }
        default { Write-Error -Message 'no such service' -ErrorId 'NoServiceFoundForGivenName' }
    }
}
function Probe([string]$Name, [switch]$Recheck) {
    try { Assert-ServiceAbsent $Name -Recheck:$Recheck; 'absent' } catch { $_.Exception.Message }
}
ConvertTo-Json -Compress -InputObject @{
    missing = (Probe 'Missing'); display = (Probe 'Windows Time')
    present = (Probe 'Present'); unreadable = (Probe 'Unreadable')
    recheck = (Probe 'Present' -Recheck) }
"""
    )
    r = _run(host, tmp_path, script)
    assert r["missing"] == "absent", r
    assert "'Windows Time' (W32Time) is already registered" in str(r["display"]), r
    # Both calls come before the delete and the install, so both say so.
    untouched = "-DataDir was not deleted, and no service was installed or uninstalled."
    present = str(r["present"])
    assert "'Present' (Present) is already registered" in present, r
    assert untouched in present, r
    assert "uninstall-service.ps1 -ServiceName 'Present'" in present, r
    assert "-ServiceName" in present, r  # the remedy names the knob
    # The re-check found what the first check did not, so it may belong to a concurrent run: the
    # remedy must not send the operator to uninstall it.
    recheck = str(r["recheck"])
    assert "'Present' (Present) is already registered" in recheck, r
    assert untouched in recheck, r
    assert "uninstall-service" not in recheck, r
    assert "pass a -ServiceName no registered service uses, or stop that other run" in recheck, r
    # Any other SCM read failure is not "absent": the run stops rather than deleting -DataDir.
    assert "could not read 'Unreadable'" in str(r["unreadable"]), r


@pytest.mark.parametrize("host", ["pwsh", "powershell"])
def test_a_data_dir_holding_the_work_or_config_folder_is_refused(tmp_path: Path, host: str) -> None:
    """-DataDir is deleted right before the install, so it must not hold what setup wrote."""
    work = "C:\\T\\w0-store-access-ProvisionFirst"
    config = "C:\\T\\w0-store-access-config"
    cases = {
        "equal_work": work,
        "equal_config": config + "\\",
        "parent": "C:\\T",
        "parent_case": "c:\\t\\",
        "root": "C:\\",
        "sibling_prefix": "C:\\T\\w0",
        "unrelated": "C:\\ProgramData\\MessageFoundry-w0",
    }
    script = _lift(["Assert-DataDirClear"]) + (
        f"""
$cases = {_psq(json.dumps(cases))} | ConvertFrom-Json
$out = @{{}}
foreach ($n in $cases.PSObject.Properties.Name) {{
    try {{ Assert-DataDirClear $cases.$n @({_psq(work)}, {_psq(config)}); $out[$n] = 'ok' }}
    catch {{ $out[$n] = $_.Exception.Message }}
}}
ConvertTo-Json -Compress -InputObject $out
"""
    )
    r = _run(host, tmp_path, script)
    for name in ("equal_work", "equal_config", "parent", "parent_case", "root"):
        message = str(r[name])
        assert "equals or contains" in message, r
        assert work in message and config in message, r  # both paths named
        assert "Pick a -DataDir outside both." in message, r
    assert r["sibling_prefix"] == "ok", r
    assert r["unrelated"] == "ok", r


@pytest.mark.parametrize("host", ["pwsh", "powershell"])
def test_the_data_dir_check_sees_through_another_spelling(tmp_path: Path, host: str) -> None:
    """An 8.3 short name or a junction names the same folder, so it is refused the same way.

    Real folders under tmp_path: the check reads each folder's file ID, not its spelling.
    """
    if sys.platform != "win32":
        pytest.skip("SKIP (nothing run): junctions and 8.3 names are Windows features")
    base = tmp_path / "Data Folder With A Long Name"
    config = base / "w0-store-access-config"
    config.mkdir(parents=True)
    work = base / "w0-store-access-ProvisionFirst"  # not created yet, as at preflight
    other = tmp_path / "unrelated"
    other.mkdir()
    junction = tmp_path / "jn"
    script = _lift(["Assert-DataDirClear"]) + (
        f"""
$base = {_psq(str(base))}
$junction = {_psq(str(junction))}
New-Item -ItemType Junction -Path $junction -Target $base | Out-Null
# Empty where the volume makes no 8.3 names; that case then reports 'skipped'.
$short = (New-Object -ComObject Scripting.FileSystemObject).GetFolder($base).ShortPath
$keep = @({_psq(str(work))}, {_psq(str(config))})
function Try-Clear([string]$d, [string[]]$k) {{
    try {{ Assert-DataDirClear $d $k; 'ok' }} catch {{ $_.Exception.Message }}
}}
$out = @{{
    junction_data = (Try-Clear $junction $keep)
    junction_keep = (Try-Clear $base @((Join-Path $junction 'w0-store-access-ProvisionFirst'), (Join-Path $junction 'w0-store-access-config')))
    unrelated = (Try-Clear {_psq(str(other))} $keep)
    not_yet = (Try-Clear (Join-Path $base 'w0-store-access-ProvisionFirst') $keep)
    sibling = (Try-Clear (Join-Path $base 'w0-store') $keep)
    unresolvable = 'skipped'
    short = 'skipped'
}}
# A drive letter this runner does not have, found here rather than assumed.
$free = @([char[]](90..68) | Where-Object {{ -not (Test-Path -LiteralPath ($_ + ':\\')) }}) | Select-Object -First 1
if ($free) {{ $out.unresolvable = (Try-Clear ($free + ':\\no\\such\\drive') $keep) }}
if ($short -and $short -ne $base) {{ $out.short = (Try-Clear $short $keep) }}
ConvertTo-Json -Compress -InputObject $out
"""
    )
    r = _run(host, tmp_path, script)
    for name in ("junction_data", "junction_keep", "not_yet"):
        message = str(r[name])
        assert "equals or contains" in message, (name, r)
        assert "Pick a -DataDir outside both." in message, (name, r)
    if r["short"] != "skipped":
        assert "equals or contains" in str(r["short"]), r
    if r["unresolvable"] != "skipped":
        # A path that cannot be resolved says so and why, not that it holds a kept folder.
        message = str(r["unresolvable"])
        assert "could not be resolved" in message, r
        assert "no existing folder" in message, r
        assert "equals or contains" not in message, r
    assert r["unrelated"] == "ok", r
    assert r["sibling"] == "ok", r


@pytest.mark.parametrize("host", ["pwsh", "powershell"])
def test_a_junction_inside_data_dir_that_points_out_is_refused(tmp_path: Path, host: str) -> None:
    """The kept folder's path as written runs through -DataDir, by a junction that leads outside.

    Its real parents never include -DataDir, so only the parents as written show that deleting
    -DataDir would cut the path the probe and config are reached by.
    """
    if sys.platform != "win32":
        pytest.skip("SKIP (nothing run): junctions are a Windows feature")
    data = tmp_path / "data"
    data.mkdir()
    elsewhere = tmp_path / "elsewhere"
    (elsewhere / "w0-store-access-config").mkdir(parents=True)
    other = tmp_path / "other"
    other.mkdir()
    via = data / "tmp"
    script = _lift(["Assert-DataDirClear"]) + (
        f"""
New-Item -ItemType Junction -Path {_psq(str(via))} -Target {_psq(str(elsewhere))} | Out-Null
$keep = @((Join-Path {_psq(str(via))} 'w0-store-access-ProvisionFirst'),
    (Join-Path {_psq(str(via))} 'w0-store-access-config'))
function Try-Clear([string]$d, [string[]]$k) {{
    try {{ Assert-DataDirClear $d $k; 'ok' }} catch {{ $_.Exception.Message }}
}}
ConvertTo-Json -Compress -InputObject @{{
    through = (Try-Clear {_psq(str(data))} $keep)
    other = (Try-Clear {_psq(str(other))} $keep) }}
"""
    )
    r = _run(host, tmp_path, script)
    assert "equals or contains" in str(r["through"]), r
    assert "Pick a -DataDir outside both." in str(r["through"]), r
    assert r["other"] == "ok", r


@pytest.mark.parametrize("host", ["pwsh", "powershell"])
def test_an_alias_that_leads_into_data_dir_is_refused(tmp_path: Path, host: str) -> None:
    """The kept folder's path runs through a junction whose TARGET lies inside -DataDir.

    Its parents as written never include -DataDir, so only a compare along the real parents of
    the folder the alias points to sees that deleting -DataDir would delete the config.
    """
    if sys.platform != "win32":
        pytest.skip("SKIP (nothing run): junctions are a Windows feature")
    data = tmp_path / "data"
    real_tmp = data / "tmp"
    (real_tmp / "w0-store-access-config").mkdir(parents=True)
    alias = tmp_path / "temp-alias"
    other = tmp_path / "other"
    other.mkdir()
    script = _lift(["Assert-DataDirClear"]) + (
        f"""
New-Item -ItemType Junction -Path {_psq(str(alias))} -Target {_psq(str(real_tmp))} | Out-Null
$keep = @((Join-Path {_psq(str(alias))} 'w0-store-access-ProvisionFirst'),
    (Join-Path {_psq(str(alias))} 'w0-store-access-config'))
function Try-Clear([string]$d, [string[]]$k) {{
    try {{ Assert-DataDirClear $d $k; 'ok' }} catch {{ $_.Exception.Message }}
}}
ConvertTo-Json -Compress -InputObject @{{
    into = (Try-Clear {_psq(str(data))} $keep)
    other = (Try-Clear {_psq(str(other))} $keep) }}
"""
    )
    r = _run(host, tmp_path, script)
    assert "equals or contains" in str(r["into"]), r
    assert "Pick a -DataDir outside both." in str(r["into"]), r
    assert r["other"] == "ok", r


@pytest.mark.parametrize("host", ["pwsh", "powershell"])
def test_a_folder_whose_id_cannot_be_read_is_refused(tmp_path: Path, host: str) -> None:
    """A -DataDir whose file ID cannot be read is refused, never compared as text.

    The folder's read-attributes right is denied to this user for the case, then restored. Where
    this host still reads the ID (an implicit grant, or a backup privilege), the case skips with
    that reading rather than asserting on a folder that was readable.
    """
    if sys.platform != "win32":
        pytest.skip("SKIP (nothing run): folder ACLs are a Windows feature")
    locked = tmp_path / "locked"
    locked.mkdir()
    other = tmp_path / "other"
    other.mkdir()
    script = _lift(["Assert-DataDirClear"]) + (
        f"""
$locked = {_psq(str(locked))}
$me = [Security.Principal.WindowsIdentity]::GetCurrent().Name
# Lifting defines the ID helper on the first call, so make one call that passes first.
try {{ Assert-DataDirClear {_psq(str(other))} @({_psq(str(tmp_path / "w0"))}) }} catch {{ }}
$null = & icacls $locked /deny ($me + ':(RA)')
try {{
    $id = [MeforStoreAccessDirId]::Get($locked)
    $result = try {{ Assert-DataDirClear $locked @({_psq(str(other / "w0"))}); 'ok' }} catch {{ $_.Exception.Message }}
}} finally {{
    $null = & icacls $locked /remove:d $me
}}
ConvertTo-Json -Compress -InputObject @{{ id = $id; result = $result }}
"""
    )
    r = _run(host, tmp_path, script)
    if r["id"]:
        pytest.skip(f"SKIP (read, not asserted): the denied folder's ID was still readable: {r}")
    assert "could not be resolved" in str(r["result"]), r


def test_the_data_dir_check_runs_before_anything_is_deleted(tmp_path: Path) -> None:
    script = (
        _PARSE
        + r"""
$cmds = @($ast.FindAll({ $args[0] -is [System.Management.Automation.Language.CommandAst] }, $true))
$check = @($cmds | Where-Object { $_.GetCommandName() -eq 'Assert-DataDirClear' -and
    $_.Parent.Parent.Parent -eq $ast -and $_.CommandElements[1].Extent.Text -eq '$DataDir' -and
    $_.CommandElements[2].Extent.Text -match '\$Work\b' -and $_.CommandElements[2].Extent.Text -match '\$ConfigDir\b' })
# Every top-level-script delete outside a function definition.
$deletes = @($cmds | Where-Object { $_.GetCommandName() -eq 'Remove-Item' -and
    -not ($_.Extent.Text -match '\$Probe\b') } | Where-Object {
        $p = $_.Parent; $inFn = $false
        while ($p) { if ($p -is [System.Management.Automation.Language.FunctionDefinitionAst]) { $inFn = $true; break }; $p = $p.Parent }
        -not $inFn })
ConvertTo-Json -Compress -InputObject @{
    count = $check.Count
    check = $(if ($check.Count) { $check[0].Extent.StartOffset } else { -1 })
    first_delete = ($deletes | ForEach-Object { $_.Extent.StartOffset } | Measure-Object -Minimum).Minimum }
"""
    )
    r = _run("pwsh", tmp_path, script)
    assert r["count"] == 1, r
    # Measure-Object reports the minimum as a double.
    assert 0 <= int(str(r["check"])) < int(float(str(r["first_delete"]))), r


# --- #6186: the probe's opener ---------------------------------------------------------------------


def _load_probe(tmp_path: Path) -> ModuleType:
    match = _PROBE.search(_SCRIPT.read_text(encoding="utf-8"))
    assert match, "the $ProbeSource here-string was not found in measure-store-access.ps1"
    path = tmp_path / f"probe_{uuid.uuid4().hex}.py"
    path.write_text(match.group(1), encoding="ascii")
    spec = importlib.util.spec_from_file_location(path.stem, path)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class _Server:
    """A loopback HTTP server that records each request line and answers per ``routes``."""

    def __init__(self, routes: dict[str, tuple[int, dict[str, str], bytes]]) -> None:
        self.seen: list[str] = []
        seen = self.seen

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self) -> None:
                seen.append(self.path)
                status, headers, body = routes.get(self.path, (200, {}, b"{}"))
                self.send_response(status)
                for k, v in headers.items():
                    self.send_header(k, v)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, format: str, *args: object) -> None:
                pass

        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port = self.httpd.server_address[1]
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.thread.start()

    def close(self) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()


@pytest.fixture
def no_proxy_env(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    for k in ("no_proxy", "NO_PROXY", "http_proxy", "HTTP_PROXY", "https_proxy", "HTTPS_PROXY"):
        monkeypatch.delenv(k, raising=False)
    yield


def test_the_probe_ignores_a_configured_proxy(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, no_proxy_env: None
) -> None:
    probe = _load_probe(tmp_path)
    target = _Server({})
    proxy = _Server({})
    try:
        monkeypatch.setenv("http_proxy", f"http://127.0.0.1:{proxy.port}")
        status, _ = probe._call("GET", f"http://127.0.0.1:{target.port}/health", None)
    finally:
        target.close()
        proxy.close()
    assert status == 200
    assert proxy.seen == []
    assert target.seen == ["/health"]


class _Listener:
    """A loopback TCP listener that counts connections and closes each at once."""

    def __init__(self) -> None:
        self.count = 0
        self.sock = socket.socket()
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen()
        self.sock.settimeout(0.2)
        self.port = self.sock.getsockname()[1]
        self._stop = threading.Event()
        self.thread = threading.Thread(target=self._serve, daemon=True)
        self.thread.start()

    def _serve(self) -> None:
        while not self._stop.is_set():
            try:
                conn, _ = self.sock.accept()
            except TimeoutError:
                continue
            except OSError:
                return
            self.count += 1
            conn.close()

    def close(self) -> None:
        self._stop.set()
        self.thread.join(timeout=5)
        self.sock.close()


def test_the_probe_ignores_a_configured_https_proxy(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, no_proxy_env: None
) -> None:
    """The scheme the probe really speaks: an https_proxy would get a CONNECT for the sign-in.

    The target closes every connection, so the call fails; what matters is where it went.
    """
    probe = _load_probe(tmp_path)
    target = _Listener()
    proxy = _Listener()
    try:
        monkeypatch.setenv("https_proxy", f"http://127.0.0.1:{proxy.port}")
        with pytest.raises(OSError):
            probe._call("POST", f"https://127.0.0.1:{target.port}/auth/login", None, {"a": 1})
    finally:
        target.close()
        proxy.close()
    assert proxy.count == 0
    assert target.count >= 1


def test_the_probe_follows_no_redirect(tmp_path: Path, no_proxy_env: None) -> None:
    probe = _load_probe(tmp_path)
    target = _Server({"/auth/me": (302, {"Location": "/elsewhere"}, b"moved")})
    try:
        status, _ = probe._call("GET", f"http://127.0.0.1:{target.port}/auth/me", None)
    finally:
        target.close()
    assert status == 302
    assert target.seen == ["/auth/me"]


@pytest.mark.parametrize("status", [200, 401])
def test_the_probe_caps_each_read(tmp_path: Path, no_proxy_env: None, status: int) -> None:
    probe = _load_probe(tmp_path)
    big = b"x" * (2 * 1024 * 1024)
    target = _Server({"/big": (status, {}, big)})
    try:
        got, text = probe._call("GET", f"http://127.0.0.1:{target.port}/big", None)
    finally:
        target.close()
    assert got == status
    assert 0 < len(text) <= 64 * 1024
