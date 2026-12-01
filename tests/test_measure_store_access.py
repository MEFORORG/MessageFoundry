# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""``measure-store-access.ps1`` refuses a host that already holds what it would take over, and its probe stays on loopback.

What it still touches that it did not make: the installer it runs re-owns and locks this checkout's
existing environments folder, and the script deletes its temp work folder w0-store-access-<Order>
whoever made it. A folder created between its checks and its creates can still be adopted.

NOTHING HERE RUNS THE SCRIPT: it installs a service and must run elevated, which only the hosted
windows-service-smoke leg does. The PowerShell cases lift the functions and assignments they need
out of the script's AST and call them with stand-ins for the SCM and the uninstaller; the probe
cases extract the embedded Python probe and run it against loopback servers started here.

What is pinned, by row:

- BACKLOG #7216. The preflight refuses a registered service, one only marked for deletion (and does
  not call it registered), an existing -DataDir or settings folder, and a volume-root -DataDir. It
  runs before any top-level statement that deletes or writes, and no statement deletes -DataDir.
  The cleanup uninstalls nothing for a run that stopped before its install, waits out a removal that is
  still finishing, and reds the run on one still there at its deadline.
- BACKLOG #8198 item 12 (this script's half). The secrets directory the installer named is read
  back from the registered list, exactly one entry naming a folder that is there, and the arm's
  settings are merged over that list rather than replacing it, which keeps every entry the
  installer registered. Whether the engine then starts with it is read only on the hosted leg.
- BACKLOG #6185. Each value reaches a child as one argument, with the old quoting as the control.
- BACKLOG #6186. The probe follows no redirect and takes no proxy from the environment, each with a
  stock opener as the control that the server or proxy would have been reached. A reply longer than
  the probe reads is refused as its own failure (exit 4), not reported as unreachable. The registry
  proxy on Windows is not exercised: the empty ProxyHandler replaces the one that reads both.
"""

from __future__ import annotations

import http.server
import importlib.util
import json
import re
import shutil
import sys
import threading
import urllib.request
import uuid
from collections.abc import Iterator
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest

from tests._spawn_lock import run_single

_ROOT = Path(__file__).resolve().parent.parent
_SCRIPT = _ROOT / "scripts" / "service" / "measure-store-access.ps1"
_HOSTS = ("pwsh", "powershell")


def _psq(value: str) -> str:
    return "'" + value.replace("'", "''") + "'"


def _run(host: str, tmp_path: Path, script: str) -> dict[str, Any]:
    if shutil.which(host) is None:
        pytest.skip(f"SKIP (nothing run): {host} not on PATH")
    f = tmp_path / f"measure-{uuid.uuid4().hex}.ps1"
    # With a BOM, which Windows PowerShell 5.1 needs to read a non-ASCII path as UTF-8.
    f.write_text(script, encoding="utf-8-sig")
    policy = ["-ExecutionPolicy", "Bypass"] if host == "powershell" else []
    proc = run_single(
        [host, "-NoProfile", "-NonInteractive", *policy, "-File", str(f)],
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )
    assert proc.returncode == 0, f"harness failed: {proc.stdout}\n{proc.stderr}"
    result: dict[str, Any] = json.loads(proc.stdout.strip().splitlines()[-1])
    return result


def _lift(functions: list[str]) -> str:
    """PowerShell that parses the script and dot-sources the named functions out of its AST."""
    names = ", ".join(_psq(f) for f in functions)
    return f"""
$ErrorActionPreference = 'Stop'
$errs = $null
$ast = [System.Management.Automation.Language.Parser]::ParseFile({_psq(str(_SCRIPT))}, [ref]$null, [ref]$errs)
if (@($errs).Count) {{ throw "the script does not parse: $($errs[0])" }}
foreach ($name in @({names})) {{
  $def = $ast.Find({{ $args[0] -is [System.Management.Automation.Language.FunctionDefinitionAst] -and
      $args[0].Name -eq $name }}, $true)
  if (-not $def) {{ throw "missing function $name" }}
  . ([scriptblock]::Create($def.Extent.Text))
}}
$ServiceName = 'MefW0Test'
$Order = 'ProvisionFirst'
"""


# --- BACKLOG #7216: the preflight -----------------------------------------------------------------


@pytest.mark.parametrize("host", _HOSTS)
def test_the_preflight_refuses_what_the_run_would_take_over(host: str, tmp_path: Path) -> None:
    data = tmp_path / "data"
    settings = tmp_path / "data-settings"
    secrets = tmp_path / "data-secrets"
    script = (
        _lift(["Get-PreflightRefusal"])
        + f"""
$data = {_psq(str(data))}
$settings = {_psq(str(settings))}
$secrets = {_psq(str(secrets))}
$ServicesKey = 'HKLM:\\SYSTEM\\CurrentControlSet\\Services'
$sib = @($settings, $secrets)
$res = [ordered]@{{}}
$res['clean'] = Get-PreflightRefusal -Path $data -Folders $sib -Registration 'absent'
$res['registered'] = Get-PreflightRefusal -Path $data -Folders $sib -Registration 'registered'
$res['marked'] = Get-PreflightRefusal -Path $data -Folders $sib -Registration 'marked for deletion'
$res['unreadable'] = Get-PreflightRefusal -Path $data -Folders $sib -Registration 'unreadable'
$root = [System.IO.Path]::GetPathRoot((Get-Location -PSProvider FileSystem).ProviderPath)
$res['root'] = Get-PreflightRefusal -Path $root -Folders @(($settings + '-unused')) -Registration 'absent'
New-Item -ItemType Directory -Path $data | Out-Null
Set-Content -LiteralPath (Join-Path $data 'keep.txt') -Value 'keep'
$res['data'] = Get-PreflightRefusal -Path $data -Folders $sib -Registration 'absent'
$res['data_kept'] = Test-Path -LiteralPath (Join-Path $data 'keep.txt')
Remove-Item -LiteralPath $data -Recurse -Force
New-Item -ItemType Directory -Path $settings | Out-Null
$res['settings'] = Get-PreflightRefusal -Path $data -Folders $sib -Registration 'absent'
Remove-Item -LiteralPath $settings -Recurse -Force
New-Item -ItemType Directory -Path $secrets | Out-Null
$res['secrets'] = Get-PreflightRefusal -Path $data -Folders $sib -Registration 'absent'
$res | ConvertTo-Json -Compress
"""
    )
    res = _run(host, tmp_path, script)
    assert res["clean"] == ""
    registered = str(res["registered"])
    assert "already registered" in registered and "MefW0Test" in registered
    # The remedy names the service: uninstall-service.ps1's own default is another name.
    assert "uninstall-service.ps1 -ServiceName 'MefW0Test'" in registered
    # A registration only marked for deletion is not a live service, and the text must not say so.
    marked = str(res["marked"])
    assert "marked for deletion" in marked
    assert "registered" not in marked and "running" not in marked
    # A key whose values cannot be read is said to be that, and is called neither.
    unreadable = str(res["unreadable"])
    assert "could not be read" in unreadable and "is unknown" in unreadable, unreadable
    assert "already registered" not in unreadable
    assert "volume root" in str(res["root"])
    assert "already exists" in str(res["data"]) and str(data) in str(res["data"])
    assert res["data_kept"] is True
    assert "already exists" in str(res["settings"]) and str(settings) in str(res["settings"])
    assert "already exists" in str(res["secrets"]) and str(secrets) in str(res["secrets"])


@pytest.mark.parametrize("host", _HOSTS)
def test_the_preflight_refuses_a_display_name_another_service_holds(
    host: str, tmp_path: Path
) -> None:
    installer = _ROOT / "scripts" / "service" / "install-service.ps1"
    none = tmp_path / "no-display-name.ps1"
    none.write_text("Invoke-Nssm set $ServiceName Start SERVICE_AUTO_START\n", encoding="ascii")
    script = (
        _lift(["Get-PreflightRefusal", "Get-InstallerDisplayName", "Get-DisplayNameHolders"])
        + f"""
$ServicesKey = 'HKLM:\\SYSTEM\\CurrentControlSet\\Services'
function Get-Service {{
  @([pscustomobject]@{{ Name = 'MessageFoundry'; DisplayName = 'MessageFoundry Engine' }},
    [pscustomobject]@{{ Name = 'MefW0Test'; DisplayName = 'MessageFoundry Engine' }},
    [pscustomobject]@{{ Name = 'Other'; DisplayName = 'Something Else' }})
}}
$data = {_psq(str(tmp_path / "data"))}
$res = [ordered]@{{}}
$res['name'] = Get-InstallerDisplayName {_psq(str(installer))}
try {{ $res['none'] = 'OK ' + (Get-InstallerDisplayName {_psq(str(none))}) }} catch {{ $res['none'] = 'THROW ' + $_.Exception.Message }}
$res['holders'] = @(Get-DisplayNameHolders 'MessageFoundry Engine')
$res['held'] = Get-PreflightRefusal -Path $data -Folders @() -Registration 'absent' `
  -DisplayName 'MessageFoundry Engine' -DisplayNameHolders $res['holders']
$res['free'] = Get-PreflightRefusal -Path $data -Folders @() -Registration 'absent' `
  -DisplayName 'MessageFoundry Engine' -DisplayNameHolders @()
$res | ConvertTo-Json -Compress
"""
    )
    res = _run(host, tmp_path, script)
    # Read from the installer's own DisplayName line, not copied.
    assert res["name"] == "MessageFoundry Engine"
    assert res["none"].startswith("THROW ") and "on 0 lines" in res["none"], res
    # The run's own -ServiceName is not counted as a holder; any other service is.
    assert res["holders"] == ["MessageFoundry"], res
    held = str(res["held"])
    assert "'MessageFoundry Engine'" in held and "'MessageFoundry'" in held, held
    assert "whatever -ServiceName is" in held and "another -ServiceName" not in held, held
    assert res["free"] == ""


def test_the_preflight_call_passes_the_display_name_check() -> None:
    text = _SCRIPT.read_text(encoding="utf-8")
    call = text[text.index("$preflight = try {") : text.index("if ($preflight) {")]
    assert 'Get-InstallerDisplayName "$PSScriptRoot\\install-service.ps1"' in call
    assert "-DisplayNameHolders (Get-DisplayNameHolders $InstallerDisplayName)" in call
    # A preflight that cannot run is reported as a refusal, not a bare exception.
    assert "} catch {" in call and "the preflight could not run" in call


@pytest.mark.parametrize("host", _HOSTS)
def test_a_folder_that_appeared_after_the_preflight_is_not_adopted(
    host: str, tmp_path: Path
) -> None:
    fresh = tmp_path / "w0-store-access-config-ProvisionFirst"
    taken = tmp_path / "data-settings"
    taken.mkdir()
    (taken / "keep.py").write_text("x = 1\n", encoding="ascii")
    script = (
        _lift(["New-OwnDirectory"])
        + f"""
function Invoke-Make([string]$Path) {{ try {{ New-OwnDirectory $Path; 'OK' }} catch {{ 'THROW ' + $_.Exception.Message }} }}
[ordered]@{{ fresh = Invoke-Make {_psq(str(fresh))}; taken = Invoke-Make {_psq(str(taken))} }} | ConvertTo-Json -Compress
"""
    )
    res = _run(host, tmp_path, script)
    assert res["fresh"] == "OK" and fresh.is_dir()
    assert res["taken"].startswith("THROW ") and "appeared after the preflight" in res["taken"]
    assert sorted(p.name for p in taken.iterdir()) == ["keep.py"]
    # Each folder the installer re-owns is made this way, never with -Force.
    text = _SCRIPT.read_text(encoding="utf-8")
    assert "New-OwnDirectory $ConfigDir" in text and "New-OwnDirectory $SettingsDir" in text
    assert "-Force -Path $ConfigDir" not in text
    assert "-Force -Path (Split-Path -Parent $ServiceConfig)" not in text


@pytest.mark.parametrize("host", ["pwsh"])
def test_the_preflight_runs_before_anything_is_deleted_or_written(
    host: str, tmp_path: Path
) -> None:
    script = f"""
$ErrorActionPreference = 'Stop'
$ast = [System.Management.Automation.Language.Parser]::ParseFile({_psq(str(_SCRIPT))}, [ref]$null, [ref]$null)
$top = @($ast.EndBlock.Statements | Where-Object {{
    $_ -isnot [System.Management.Automation.Language.FunctionDefinitionAst] }})
# Read-only commands the statements ahead of the preflight may run. Any other command, any native
# call (& or a bare executable), and any .NET call whose name writes, counts as a writer.
$readers = 'Join-Path', 'Resolve-Path', 'Get-Command', 'Test-Path', 'Get-Location', 'Split-Path',
  'Get-Acl', 'Get-ItemProperty', 'Get-RegistrationState', 'Get-PreflightRefusal', 'New-Object',
  'Select-Object', 'Get-InstallerDisplayName', 'Get-DisplayNameHolders'
$dotnetWrite = '^(Write|Append|Delete|Create|Move|Copy|Replace|Set)'
$res = [ordered]@{{ statements = $top.Count; preflight = -1; first_writer = -1; datadir_removals = @(); preflight_text = '' }}
# The controls: a line of each kind the search below must count as a writer or a removal.
$res.control = 'Remove-Item -LiteralPath $DataDir -Recurse -Force' -match '\\$DataDir\\b'
$probe = [System.Management.Automation.Language.Parser]::ParseInput(
  "Add-Content x y`n& icacls x`n[IO.Directory]::Delete(`$DataDir, `$true)", [ref]$null, [ref]$null)
function Test-Writer($node) {{
  $cmds = @($node.FindAll({{ $args[0] -is [System.Management.Automation.Language.CommandAst] }}, $true))
  if (@($cmds | Where-Object {{ $_.InvocationOperator -ne 'Unknown' -or $readers -notcontains $_.GetCommandName() }}).Count) {{ return $true }}
  $calls = @($node.FindAll({{ $args[0] -is [System.Management.Automation.Language.InvokeMemberExpressionAst] }}, $true))
  return (@($calls | Where-Object {{ $_.Member.Extent.Text -match $dotnetWrite }}).Count -gt 0)
}}
$res.control_writers = @($probe.EndBlock.Statements | Where-Object {{ Test-Writer $_ }}).Count
for ($i = 0; $i -lt $top.Count; $i++) {{
  if ($res.preflight -lt 0 -and $top[$i].Extent.Text -match 'Get-PreflightRefusal') {{
    $res.preflight = $i; $res.preflight_text = $top[$i].Extent.Text }}
  if ($res.first_writer -lt 0 -and (Test-Writer $top[$i])) {{ $res.first_writer = $i }}
}}
# Each removing command or .NET Delete call, whole, however many lines it spans.
$removers = 'Remove-Item', 'rd', 'rmdir', 'del', 'erase', 'ri', 'rm'
function Get-DataDirRemovals($tree) {{
  @($tree.FindAll({{ ($args[0] -is [System.Management.Automation.Language.CommandAst] -and
        $removers -contains $args[0].GetCommandName()) -or
      ($args[0] -is [System.Management.Automation.Language.InvokeMemberExpressionAst] -and
        $args[0].Member.Extent.Text -match '^Delete$') }}, $true) |
    Where-Object {{ $_.Extent.Text -match '\\$DataDir\\b' }} | ForEach-Object {{ $_.Extent.Text }})
}}
$res.datadir_removals = @(Get-DataDirRemovals $ast)
$control = [System.Management.Automation.Language.Parser]::ParseInput(
  "Remove-Item -LiteralPath `$DataDir ``" + [char]10 + "  -Recurse -Force`n[IO.Directory]::Delete(`$DataDir, `$true)",
  [ref]$null, [ref]$null)
$res.control_removal = @(Get-DataDirRemovals $control).Count -eq 2
$res | ConvertTo-Json -Compress
"""
    res = _run(host, tmp_path, script)
    assert res["statements"] > 10, res
    assert res["control"] is True and res["control_removal"] is True, res
    assert res["control_writers"] == 3, res
    assert res["preflight"] >= 0, "the script no longer calls Get-PreflightRefusal"
    assert res["first_writer"] > res["preflight"], res
    # Each folder that the run or the installer writes and re-owns is checked.
    for folder in ("$SettingsDir", "-secrets", "$ConfigDir"):
        assert folder in res["preflight_text"], res
    assert res["datadir_removals"] in ([], None), res


# --- BACKLOG #7216: the cleanup -------------------------------------------------------------------


_CLEANUP_STUBS = """
$script:failures = New-Object System.Collections.ArrayList
$script:uninstalls = 0
$script:reads = 0
$script:after = @('absent')
$script:throwOnUninstall = $false
function Add-Failure([string]$Message) { [void]$script:failures.Add($Message) }
function Format-Annotation([string]$Text) { return $Text }
function Write-Host { }
function Get-RegistrationState {
  if ($script:uninstalls -eq 0) { return 'registered' }
  $i = [Math]::Min($script:reads, $script:after.Count - 1)
  $script:reads++
  return $script:after[$i]
}
function Invoke-UninstallService {
  $script:uninstalls++
  if ($script:throwOnUninstall) { throw 'sc.exe delete failed (exit 1072)' }
}
function Invoke-Case([bool]$Attempted, [string[]]$After, [bool]$Throw, [int]$Seconds) {
  $script:failures.Clear(); $script:uninstalls = 0; $script:reads = 0
  $script:after = $After; $script:throwOnUninstall = $Throw
  $t = [Diagnostics.Stopwatch]::StartNew()
  Remove-RunRegistration -InstallAttempted $Attempted -Seconds $Seconds
  return [ordered]@{ uninstalls = $script:uninstalls; reads = $script:reads;
    failures = @($script:failures); ms = $t.ElapsedMilliseconds }
}
"""


@pytest.mark.parametrize("host", _HOSTS)
def test_the_cleanup_removes_only_its_own_registration_and_reds_one_left_behind(
    host: str, tmp_path: Path
) -> None:
    script = (
        _lift(["Wait-RegistrationGone", "Remove-RunRegistration", "Format-RegistrationState"])
        + _CLEANUP_STUBS
        + """
$res = [ordered]@{}
# A run that stopped before its install found a registration: it is not this run's to remove.
$res['not_attempted'] = Invoke-Case $false @('absent') $false 2
$res['gone'] = Invoke-Case $true @('absent') $false 2
# A removal still finishing: marked for deletion on three reads, then gone. Not a red.
$res['grace'] = Invoke-Case $true @('marked for deletion', 'marked for deletion', 'marked for deletion', 'absent') $false 10
# Still marked for deletion at the deadline: a red in THIS run, naming the state as it is.
$res['pending'] = Invoke-Case $true @('marked for deletion') $false 1
# The uninstall failed and the service stayed registered.
$res['failed'] = Invoke-Case $true @('registered') $true 1
# A key left whose values cannot be read.
$res['unreadable'] = Invoke-Case $true @('unreadable') $false 1
$res | ConvertTo-Json -Compress -Depth 4
"""
    )
    case: dict[str, Any] = _run(host, tmp_path, script)
    assert len(case) == 6, case
    assert case["not_attempted"]["uninstalls"] == 0
    assert case["not_attempted"]["failures"] in ([], None)
    assert case["gone"]["uninstalls"] == 1
    assert case["gone"]["failures"] in ([], None)
    assert case["grace"]["uninstalls"] == 1
    assert case["grace"]["reads"] == 4, case["grace"]
    assert case["grace"]["failures"] in ([], None)
    pending = [str(f) for f in case["pending"]["failures"] or []]
    assert len(pending) == 1, case["pending"]
    assert "still marked for deletion" in pending[0] and "MefW0Test" in pending[0]
    assert "registered" not in pending[0]
    # The poll waited out its deadline rather than reading once.
    assert case["pending"]["ms"] >= 900, case["pending"]
    # A failed uninstall that left the service registered reds at once, with the uninstall's error.
    failed = [str(f) for f in case["failed"]["failures"] or []]
    assert len(failed) == 1 and "still registered" in failed[0], case["failed"]
    assert "exit 1072" in failed[0], failed[0]
    assert case["failed"]["ms"] < 900, case["failed"]
    unreadable = [str(f) for f in case["unreadable"]["failures"] or []]
    assert len(unreadable) == 1 and "could not be read" in unreadable[0], case["unreadable"]


# --- BACKLOG #8198 item 12: the secrets directory survives the environment rewrite ---------------


@pytest.mark.parametrize("host", _HOSTS)
def test_the_secrets_directory_is_read_back_from_the_registered_list(
    host: str, tmp_path: Path
) -> None:
    secrets = tmp_path / "data-secrets"
    secrets.mkdir()
    missing = tmp_path / "gone-secrets"
    script = (
        _lift(["Get-NamedSecretsDirectory"])
        + f"""
function Invoke-Read([string[]]$List) {{
  try {{ return 'OK ' + (Get-NamedSecretsDirectory -List $List) }} catch {{ return 'THROW ' + $_.Exception.Message }}
}}
$other = 'MEFOR_STORE_KEY_PROVIDER=dpapi'
$named = {_psq("MEFOR_SECRETS_DIRECTORY=" + str(secrets))}
$res = [ordered]@{{}}
$res['one'] = Invoke-Read @($other, $named)
$res['none'] = Invoke-Read @($other)
$res['two'] = Invoke-Read @($named, $named)
$res['missing'] = Invoke-Read @({_psq("MEFOR_SECRETS_DIRECTORY=" + str(missing))})
$res['empty'] = Invoke-Read @('MEFOR_SECRETS_DIRECTORY=')
$res | ConvertTo-Json -Compress
"""
    )
    res = _run(host, tmp_path, script)
    assert res["one"] == f"OK {secrets}"
    assert res["none"].startswith("THROW ") and "named 0 secrets" in res["none"]
    assert res["two"].startswith("THROW ") and "named 2 secrets" in res["two"]
    assert res["missing"].startswith("THROW ") and "is not there" in res["missing"]
    assert res["empty"].startswith("THROW "), res["empty"]


@pytest.mark.parametrize("host", ["pwsh"])
def test_the_environment_rewrite_names_the_secrets_directory_it_read(
    host: str, tmp_path: Path
) -> None:
    script = f"""
$ErrorActionPreference = 'Stop'
$ast = [System.Management.Automation.Language.Parser]::ParseFile({_psq(str(_SCRIPT))}, [ref]$null, [ref]$null)
$cmds = @($ast.FindAll({{ $args[0] -is [System.Management.Automation.Language.CommandAst] }}, $true))
# Every write of the list, by nssm or to the registry.
$sets = @($cmds | Where-Object {{ $_.Extent.Text -match 'AppEnvironmentExtra' -and
    ($_.CommandElements[0].Extent.Text -eq '$Nssm' -or $_.GetCommandName() -eq 'Set-ItemProperty') }})
$reads = @($cmds | Where-Object {{ $_.GetCommandName() -eq 'Get-NamedSecretsDirectory' }})
$merges = @($ast.FindAll({{ $args[0] -is [System.Management.Automation.Language.AssignmentStatementAst] -and
    $args[0].Left.Extent.Text -eq '$serviceEnvironment' }}, $true))
$res = [ordered]@{{
  sets = $sets.Count
  set_text = @($sets | ForEach-Object {{ $_.Extent.Text }}) -join ' '
  readback = ($ast.Extent.Text -match '-cne \\(@\\(\\$serviceEnvironment\\) -join')
  reads = $reads.Count
  merges = $merges.Count
  in_order = ($reads.Count -eq 1 -and $merges.Count -eq 1 -and $sets.Count -eq 1 -and
    $reads[0].Extent.StartOffset -lt $merges[0].Extent.StartOffset -and
    $merges[0].Extent.StartOffset -lt $sets[0].Extent.StartOffset -and
    $reads[0].Extent.Text -match 'Get-NamedSecretsDirectory' -and
    $merges[0].Extent.Text -match 'Merge-EnvironmentList -Registered @\\(\\$registered\\)')
}}
$res | ConvertTo-Json -Compress
"""
    res = _run(host, tmp_path, script)
    assert res["sets"] == 1, res
    # The one write passes the merged list and nothing else, straight to the registry, so no entry
    # is added past the merge or goes through a native command line; it is read back after.
    assert res["set_text"].split() == [
        "Set-ItemProperty",
        "-LiteralPath",
        "$parametersKey",
        "-Name",
        "AppEnvironmentExtra",
        "-Type",
        "MultiString",
        "`",
        "-Value",
        "([string[]]$serviceEnvironment)",
    ], res
    assert res["readback"] is True, res
    assert res["reads"] == 1 and res["merges"] == 1 and res["in_order"] is True, res


def test_the_install_reads_the_registration_again_first() -> None:
    text = _SCRIPT.read_text(encoding="utf-8")
    at = text.index("$InstallAttempted = $true")
    before = text[max(0, at - 900) : at]
    assert "$late = Get-RegistrationState" in before
    assert 'if ($late -ne "absent")' in before and "throw" in before
    # -DataDir is created as this run's own after that re-read and before the installer, which
    # would otherwise adopt one that appeared since the preflight (create it with -Force).
    claim = text.index("New-OwnDirectory $DataDir")
    install = text.index('& (Join-Path $PSScriptRoot "install-service.ps1")')
    assert text.index("$late = Get-RegistrationState") < claim < at < install


@pytest.mark.parametrize("host", ["pwsh"])
def test_a_preflight_refusal_is_reported_like_every_other_red(host: str, tmp_path: Path) -> None:
    script = f"""
$ErrorActionPreference = 'Stop'
$ast = [System.Management.Automation.Language.Parser]::ParseFile({_psq(str(_SCRIPT))}, [ref]$null, [ref]$null)
$if = @($ast.EndBlock.Statements | Where-Object {{
    $_ -is [System.Management.Automation.Language.IfStatementAst] -and
    $_.Clauses[0].Item1.Extent.Text -eq '$preflight' }})
$script:failures = New-Object System.Collections.ArrayList
$script:hosted = New-Object System.Collections.ArrayList
$Failures = $script:failures
$Order = 'ProvisionFirst'
$preflight = 'a stand-in refusal'
function Add-Failure([string]$Message) {{ [void]$script:failures.Add($Message) }}
function Write-Host([string]$Object) {{ [void]$script:hosted.Add($Object) }}
$thrown = ''
if ($if.Count -eq 1) {{
  try {{ . ([scriptblock]::Create($if[0].Extent.Text)) }} catch {{ $thrown = $_.Exception.Message }}
}}
[ordered]@{{ ifs = $if.Count; failures = @($script:failures); hosted = @($script:hosted); thrown = $thrown }} | ConvertTo-Json -Compress
"""
    res = _run(host, tmp_path, script)
    assert res["ifs"] == 1, res
    failures = [str(f) for f in res["failures"] or []]
    assert len(failures) == 1 and "a stand-in refusal" in failures[0], res
    assert any(str(h).startswith("RED: ") for h in res["hosted"] or []), res
    assert res["thrown"].startswith("RED [ProvisionFirst]: "), res


@pytest.mark.parametrize("host", _HOSTS)
def test_the_merge_keeps_what_the_installer_registered(host: str, tmp_path: Path) -> None:
    script = (
        _lift(["Merge-EnvironmentList"])
        + """
$registered = @('MEFOR_SECRETS_DIRECTORY=C:\\d-secrets', 'mefor_security_require_mfa=true', 'MEFOR_CUSTODY_DIRECTORY=C:\\d-custody')
$settings = @('MEFOR_SECURITY_REQUIRE_MFA=false', 'MEFOR_RETENTION_DEAD_LETTER_DAYS=30')
[ordered]@{ merged = @(Merge-EnvironmentList -Registered $registered -Settings $settings);
  none = @(Merge-EnvironmentList -Registered @() -Settings $settings) } | ConvertTo-Json -Compress
"""
    )
    res = _run(host, tmp_path, script)
    assert res["merged"] == [
        "MEFOR_SECRETS_DIRECTORY=C:\\d-secrets",
        "MEFOR_CUSTODY_DIRECTORY=C:\\d-custody",
        "MEFOR_SECURITY_REQUIRE_MFA=false",
        "MEFOR_RETENTION_DEAD_LETTER_DAYS=30",
    ]
    assert res["none"] == [
        "MEFOR_SECURITY_REQUIRE_MFA=false",
        "MEFOR_RETENTION_DEAD_LETTER_DAYS=30",
    ]


# --- BACKLOG #6185: one value per argument ----------------------------------------------------


#: Values a naive "$_" quote would merge or split: a quote, a trailing backslash (a folder such as
#: 'C:\data\'), backslashes before a quote, a UNC prefix, a space, an empty value, and a backslash
#: before a final newline, which a `$` anchor would wrongly treat as trailing.
_ARGV_VALUES = [
    "plain",
    "has space",
    'has"quote',
    "C:\\data\\",
    'x\\"y',
    "\\\\server\\share\\",
    "",
    "tail\\\n",
    "last",
]


@pytest.mark.parametrize("host", _HOSTS)
def test_each_value_reaches_the_child_as_one_argument(host: str, tmp_path: Path) -> None:
    echo = tmp_path / "echo_argv.py"
    echo.write_text("import json, sys\nprint(json.dumps(sys.argv[1:]))\n", encoding="ascii")
    # A newline is built with [char]10: written into the .ps1 text, it would become CRLF on Windows.
    values = ", ".join(
        "(" + " + [char]10 + ".join(_psq(part) for part in v.split("\n")) + ")"
        for v in _ARGV_VALUES
    )
    script = (
        _lift(["ConvertTo-ArgvString", "Invoke-ChildProcess"])
        + f"""
$py = {_psq(sys.executable)}
$vals = @({values})
$fixed = Invoke-ChildProcess -FilePath $py -Arguments (ConvertTo-ArgvString (@({_psq(str(echo))}) + $vals))
# The control: the quoting this row replaced, on the same values.
$naive = (@({_psq(str(echo))}) + $vals | ForEach-Object {{ "`"$_`"" }}) -join " "
$old = Invoke-ChildProcess -FilePath $py -Arguments $naive
[ordered]@{{ fixed = $fixed.Out.Trim(); fixed_code = $fixed.Code; old = $old.Out.Trim() }} | ConvertTo-Json -Compress
"""
    )
    res = _run(host, tmp_path, script)
    assert res["fixed_code"] == 0, res
    assert json.loads(res["fixed"]) == _ARGV_VALUES
    # The control shows the values are ones the old quoting got wrong.
    assert json.loads(res["old"]) != _ARGV_VALUES, res["old"]


@pytest.mark.parametrize("host", ["pwsh"])
def test_no_child_command_line_is_quoted_by_hand(host: str, tmp_path: Path) -> None:
    script = f"""
$ErrorActionPreference = 'Stop'
$ast = [System.Management.Automation.Language.Parser]::ParseFile({_psq(str(_SCRIPT))}, [ref]$null, [ref]$null)
$calls = @($ast.FindAll({{ $args[0] -is [System.Management.Automation.Language.CommandAst] -and
    $args[0].GetCommandName() -eq 'Invoke-ChildProcess' }}, $true))
$res = [ordered]@{{
  calls = $calls.Count
  built = @($calls | Where-Object {{ $_.Extent.Text -match 'ConvertTo-ArgvString' }}).Count
}}
$res | ConvertTo-Json -Compress
"""
    res = _run(host, tmp_path, script)
    # Invoke-OperatorCli's call and protect-key's.
    assert res["calls"] >= 2, res
    assert res["built"] + 1 == res["calls"], (
        "an Invoke-ChildProcess call builds its command line without ConvertTo-ArgvString; "
        "only Invoke-OperatorCli's may pass the string it built: "
        f"{res}"
    )


def test_invoke_operator_cli_builds_its_command_line_with_the_quoter() -> None:
    text = _SCRIPT.read_text(encoding="utf-8")
    start = text.index("function Invoke-OperatorCli {")
    body = text[start : text.index("\nfunction ", start + 1)]
    assert "ConvertTo-ArgvString" in body
    assert '"`"$_`""' not in body


# --- BACKLOG #6186: the probe uses no proxy, follows no redirect, and caps its reads -------------


_PROBE = re.compile(r"^\$ProbeSource = @'\r?\n(.*?)\r?\n'@", re.MULTILINE | re.DOTALL)


@pytest.fixture(scope="module")
def probe(tmp_path_factory: pytest.TempPathFactory) -> ModuleType:
    match = _PROBE.search(_SCRIPT.read_text(encoding="utf-8"))
    assert match, "the $ProbeSource here-string was not found in measure-store-access.ps1"
    path = tmp_path_factory.mktemp("probe") / "w0_probe.py"
    path.write_text(match.group(1), encoding="ascii")
    spec = importlib.util.spec_from_file_location("w0_probe", path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class _Server:
    """A loopback HTTP server whose replies the test sets per path, counting each path's hits."""

    def __init__(self) -> None:
        self.routes: dict[str, tuple[int, dict[str, str], bytes]] = {}
        self.hits: dict[str, int] = {}
        server = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def _answer(self) -> None:
                length = int(self.headers.get("Content-Length") or 0)
                if length:
                    self.rfile.read(length)
                server.hits[self.path] = server.hits.get(self.path, 0) + 1
                status, headers, body = server.routes.get(self.path, (200, {}, b"ok"))
                self.send_response(status)
                for name, value in headers.items():
                    self.send_header(name, value)
                if "Content-Length" not in headers:
                    self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            do_GET = _answer
            do_POST = _answer

            def log_message(self, format: str, *args: object) -> None:
                pass

        self.httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.base = f"http://127.0.0.1:{self.httpd.server_address[1]}"
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.thread.start()

    def total(self) -> int:
        return sum(self.hits.values())

    def close(self) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()


@pytest.fixture
def server() -> Iterator[_Server]:
    s = _Server()
    try:
        yield s
    finally:
        s.close()


@pytest.fixture
def proxy() -> Iterator[_Server]:
    s = _Server()
    try:
        yield s
    finally:
        s.close()


def test_the_probe_does_not_follow_a_redirect(probe: ModuleType, server: _Server) -> None:
    server.routes["/auth/login"] = (302, {"Location": server.base + "/elsewhere"}, b"")
    status, _ = probe._call("POST", server.base + "/auth/login", None, {"username": "u"})
    assert status == 302
    assert server.hits.get("/auth/login") == 1
    assert server.hits.get("/elsewhere", 0) == 0
    # The control: a stock opener follows this same redirect, so the server does send one.
    with urllib.request.build_opener(urllib.request.ProxyHandler({})).open(
        urllib.request.Request(server.base + "/auth/login", data=b"{}", method="POST"), timeout=10
    ) as resp:
        resp.read()
    assert server.hits.get("/elsewhere", 0) == 1
    # A GET carrying the session token is not followed either.
    server.routes["/auth/me"] = (302, {"Location": server.base + "/token-sink"}, b"")
    assert probe._call("GET", server.base + "/auth/me", None, token="synthetic")[0] == 302
    assert server.hits.get("/token-sink", 0) == 0


def test_the_probe_ignores_a_proxy_in_the_environment(
    probe: ModuleType, server: _Server, proxy: _Server, monkeypatch: pytest.MonkeyPatch
) -> None:
    for name in ("no_proxy", "NO_PROXY"):
        monkeypatch.delenv(name, raising=False)
    for name in ("http_proxy", "HTTP_PROXY", "https_proxy", "HTTPS_PROXY"):
        monkeypatch.setenv(name, proxy.base)
    status, _ = probe._call("GET", server.base + "/health", None)
    assert status == 200
    assert server.hits.get("/health") == 1
    assert proxy.total() == 0, proxy.hits
    # The control: a stock opener, built now, sends the same request to the proxy.
    with urllib.request.build_opener().open(server.base + "/health", timeout=10) as resp:
        resp.read()
    assert proxy.total() == 1, proxy.hits
    assert server.hits.get("/health") == 1


@pytest.mark.parametrize("host", _HOSTS)
def test_the_script_reports_an_oversized_health_reply_as_itself(host: str, tmp_path: Path) -> None:
    script = (
        _lift(["Test-ServiceServes"])
        + """
$script:failures = New-Object System.Collections.ArrayList
$script:attributions = 0
$script:code = 4
$BaseUrl = 'https://127.0.0.1:8765'; $CertPath = 'c.pem'; $WaitSeconds = 120; $DbPath = 'x.db'
$ServiceIdentity = 'NT SERVICE\\MefW0Test'; $EngineImages = @('python.exe'); $Username = 'w0admin'
function Add-Failure([string]$Message) { [void]$script:failures.Add($Message) }
function Add-Reading([string]$Message) { }
function Invoke-OperatorCli { New-Object PSObject -Property @{ Code = $script:code; Text = 'health reply refused' } }
function Update-OwnerSample { }
function Start-Sleep { }
function Show-LogTail { }
function Get-ServiceSids { @() }
function Test-EngineSampled { $true }
function Get-Excerpt([string]$Text) { $Text }
function Get-Attribution { $script:attributions++; 'ATTRIBUTION' }
Test-ServiceServes 'the start' 'w0 provisioned'
$big = [ordered]@{ failures = @($script:failures); attributions = $script:attributions }
$script:failures.Clear(); $script:code = 1
Test-ServiceServes 'the start' 'w0 provisioned'
$miss = [ordered]@{ failures = @($script:failures); attributions = $script:attributions }
[ordered]@{ big = $big; miss = $miss } | ConvertTo-Json -Compress -Depth 4
"""
    )
    res = _run(host, tmp_path, script)
    big = [str(f) for f in res["big"]["failures"] or []]
    assert len(big) == 1, res
    assert "longer than the probe reads" in big[0] and "within" not in big[0], big[0]
    assert res["big"]["attributions"] == 0, res
    # The control: an ordinary miss still reads as a timeout with the store-access attribution.
    miss = [str(f) for f in res["miss"]["failures"] or []]
    assert len(miss) == 1 and "did not answer /health within" in miss[0], res
    assert res["miss"]["attributions"] == 1, res


def test_a_reply_cut_short_of_its_length_is_not_accepted(
    probe: ModuleType, server: _Server
) -> None:
    server.routes["/health"] = (200, {"Content-Length": "100"}, b"short")
    with pytest.raises(ConnectionError, match="short of its Content-Length"):
        probe._call("GET", server.base + "/health", None)
    # The control: the same body with its true length is read.
    server.routes["/whole"] = (200, {}, b"short")
    assert probe._call("GET", server.base + "/whole", None) == (200, "short")


def test_the_probe_caps_its_reads(probe: ModuleType, server: _Server) -> None:
    cap = probe._MAX_REPLY
    assert cap > 0
    server.routes["/edge"] = (200, {}, b"a" * cap)
    server.routes["/big"] = (200, {}, b"a" * (cap + 1))
    server.routes["/big-error"] = (500, {}, b"a" * (cap + 1))
    status, text = probe._call("GET", server.base + "/edge", None)
    assert status == 200 and len(text) == cap
    for path in ("/big", "/big-error"):
        with pytest.raises(probe._ReplyTooLarge):
            probe._call("GET", server.base + path, None)
    # Not an OSError, so no caller can read it as a network failure.
    assert not issubclass(probe._ReplyTooLarge, OSError)


def test_an_oversized_reply_is_its_own_failure_not_unreachable(
    probe: ModuleType,
    server: _Server,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    big: tuple[int, dict[str, str], bytes] = (200, {}, b"a" * (probe._MAX_REPLY + 1))
    server.routes["/health"] = big
    assert probe._health(server.base, None, "20") == 4
    out = capsys.readouterr().out
    assert "health reply refused" in out and "unreachable" not in out
    # One read, then a stop: an oversized reply is not retried as a miss would be.
    assert server.hits.get("/health") == 1
    server.routes["/auth/login"] = big
    monkeypatch.setenv("MEFOR_W0_ADMIN_PASSWORD", "synthetic-not-a-secret")
    assert probe._login(server.base, None, "w0admin") == 4
    assert "login reply refused" in capsys.readouterr().out
