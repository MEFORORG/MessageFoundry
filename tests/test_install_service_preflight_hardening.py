# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""install-service.ps1's preflight and lockdown gaps (BACKLOG #5997, #6309, #6310, #7215, #4594,
#4597).

Each arm runs the script's own functions, extracted by AST (``_extract``), through ``pwsh``, or
reads the script's syntax tree. Nothing here runs the installer itself: it needs an elevated
session and registers a service.
"""

from __future__ import annotations

import json
import re
import subprocess
import uuid
from pathlib import Path

import pytest

import messagefoundry.service as svc
import messagefoundry.service_status as svc_status
from tests.test_service_install_manifest import _extract, _ok, _psq, _script_text, _windows_only

_SCRIPT = svc.install_script_path()

pytestmark = pytest.mark.skipif(
    _SCRIPT is None,
    reason="install-service.ps1 not locatable (off-repo / non-editable install)",
)


def _json(fns: list[str], body: str, tmp_path: Path) -> dict:
    assert _SCRIPT is not None
    out = _ok(_extract(_SCRIPT, fns, body), tmp_path)
    got: dict = json.loads(out.strip().splitlines()[-1])
    return got


# --- #5997: the service name has a length bound --------------------------------------------------


def test_the_service_name_guard_bounds_the_length() -> None:
    """A registry key name holds at most 255 characters, and the service's key is named for it, so
    a longer name could be registered nowhere the tray, the CLI and the scripts then read."""
    assert svc_status.is_safe_service_name("A" * 255) is True
    assert svc_status.is_safe_service_name("A" * 256) is False
    # The control: the bound did not cost an ordinary name.
    assert svc_status.is_safe_service_name("MessageFoundry Prod") is True


# --- #7215: a native exit code reaches its check -------------------------------------------------


def test_native_commands_do_not_throw_under_the_stop_preference(tmp_path: Path) -> None:
    """With $ErrorActionPreference = 'Stop', PowerShell 7.4+ throws on a non-zero native exit when
    $PSNativeCommandUseErrorActionPreference is on, before the $LASTEXITCODE checks and the
    disable-on-refusal steps run. A caller's session can turn it on, so the script turns it off,
    at script scope, before any statement that runs a command."""
    assert _SCRIPT is not None
    body = rf"""
  $ast = [System.Management.Automation.Language.Parser]::ParseFile(
    {_psq(str(_SCRIPT))}, [ref]$null, [ref]$null)
  $top = @($ast.EndBlock.Statements)
  $assign = -1
  $value = ''
  $firstCommand = -1
  for ($i = 0; $i -lt $top.Count; $i++) {{
    $s = $top[$i]
    if ($s -is [System.Management.Automation.Language.AssignmentStatementAst] -and
        $s.Left.Extent.Text -eq '$PSNativeCommandUseErrorActionPreference' -and $assign -lt 0) {{
      $assign = $i
      $value = $s.Right.Extent.Text
    }}
    if ($firstCommand -lt 0 -and
        -not ($s -is [System.Management.Automation.Language.FunctionDefinitionAst]) -and
        $s.Find({{ $args[0] -is [System.Management.Automation.Language.CommandAst] }}, $true)) {{
      $firstCommand = $i
    }}
  }}
  [pscustomobject]@{{ assign = $assign; value = $value; first = $firstCommand }} | ConvertTo-Json -Compress
"""
    got = _json([], body, tmp_path)
    assert got["first"] >= 0, f"CONTROL FAILED: no top-level command found: {got}"
    assert got["assign"] >= 0, (
        "install-service.ps1 never sets $PSNativeCommandUseErrorActionPreference at script scope"
    )
    assert got["value"].lower() == "$false", got
    assert got["assign"] < got["first"], (
        f"the preference is set after the first top-level command runs: {got}"
    )


# --- #6309: a residue read that failed is not a clean one ----------------------------------------


@_windows_only
def test_an_unreadable_acl_is_residue_not_a_clean_result(tmp_path: Path) -> None:
    missing = tmp_path / f"gone[{uuid.uuid4().hex[:6]}]"
    body = rf"""
  [pscustomobject]@{{
    plain = @(Get-BroadAclResidue -Path {_psq(str(missing))})
    sid = @(Get-BroadAclResidue -Path {_psq(str(missing))} -Sid)
  }} | ConvertTo-Json -Compress
"""
    got = _json(["Get-BroadAclResidue", "Get-DaclEntry"], body, tmp_path)
    plain = got["plain"] if isinstance(got["plain"], list) else [got["plain"]]
    assert [p for p in plain if p], (
        "Get-BroadAclResidue read nothing and returned nothing, which every caller reads as a "
        "locked-down directory"
    )
    assert any("could not be read" in p for p in plain if p), plain


_DATA_FNS = [
    "ConvertTo-NormalPath",
    "ConvertTo-ComparablePath",
    "Test-PathAtOrInside",
    "Get-ReparsePointAncestor",
    "Get-DataDirProblem",
]


def _data_problem(tmp_path: Path, path: str, keep: list[str]) -> str:
    keep_ps = ", ".join(_psq(k) for k in keep)
    body = rf"""
  [pscustomobject]@{{ got = (Get-DataDirProblem -Path {_psq(path)} -Keep @({keep_ps})) }} |
    ConvertTo-Json -Compress
"""
    return str(_json(_DATA_FNS, body, tmp_path)["got"] or "")


@_windows_only
def test_a_data_dir_under_a_junction_or_on_one_is_refused(tmp_path: Path) -> None:
    target = tmp_path / "target"
    target.mkdir()
    link = tmp_path / "link"
    made = subprocess.run(
        ["cmd", "/c", "mklink", "/J", str(link), str(target)], capture_output=True, text=True
    )
    assert made.returncode == 0, made.stderr
    under = _data_problem(tmp_path, str(link / "MessageFoundry"), [])
    on = _data_problem(tmp_path, str(link), [])
    plain = _data_problem(tmp_path, str(tmp_path / "plain" / "MessageFoundry"), [])
    assert "junction" in under and str(link) in under, under
    assert "junction" in on, on
    assert plain == "", f"CONTROL FAILED: a plain data directory was refused: {plain}"
    # A logs folder that is a junction would carry the engine's output wherever it points.
    data = tmp_path / "data"
    data.mkdir()
    made = subprocess.run(
        ["cmd", "/c", "mklink", "/J", str(data / "logs"), str(target)],
        capture_output=True,
        text=True,
    )
    assert made.returncode == 0, made.stderr
    logs = _data_problem(tmp_path, str(data), [])
    assert "logs folder" in logs and "junction" in logs, logs
    root = _data_problem(tmp_path, str(tmp_path)[:3], [])
    assert "root of a volume" in root, root


@_windows_only
def test_a_hard_linked_service_log_is_refused(tmp_path: Path) -> None:
    data = tmp_path / "data"
    (data / "logs").mkdir(parents=True)
    elsewhere = tmp_path / "elsewhere.log"
    elsewhere.write_text("x", encoding="utf-8")
    made = subprocess.run(
        ["cmd", "/c", "mklink", "/H", str(data / "logs" / "service.out.log"), str(elsewhere)],
        capture_output=True,
        text=True,
    )
    assert made.returncode == 0, made.stderr
    got = _data_problem(tmp_path, str(data), [])
    assert "service.out.log" in got and "hard-linked" in got, got
    plain = tmp_path / "plain"
    (plain / "logs").mkdir(parents=True)
    (plain / "logs" / "service.out.log").write_text("x", encoding="utf-8")
    control = _data_problem(tmp_path, str(plain), [])
    assert control == "", f"CONTROL FAILED: a plain log file was refused: {control}"


@_windows_only
def test_a_provider_qualified_path_reads_as_its_folder(tmp_path: Path) -> None:
    body = r"""
  [pscustomobject]@{
    got = (ConvertTo-ComparablePath -Path 'Microsoft.PowerShell.Core\FileSystem::\\server\share\MessageFoundry')
  } | ConvertTo-Json -Compress
"""
    got = _json(_DATA_FNS, body, tmp_path)
    assert got["got"] == r"\\server\share\MessageFoundry", got


def test_the_data_dir_is_read_again_just_before_the_lock() -> None:
    text = _script_text()
    calls = [m.start() for m in re.finditer(r"Get-DataDirProblem -Path \$DataDir", text)]
    lock = text.index("Set-SecureDataDirAcl -Path $DataDir -Account $ServiceAccount")
    registered = text.index("Invoke-Nssm install $ServiceName $PythonExe")
    assert len(calls) == 2, f"expected a preflight read and a pre-lock read, found {len(calls)}"
    assert calls[0] < registered < calls[1] < lock, (
        "-DataDir is not read both before anything acts and again just before the lock"
    )
    between = text[calls[1] : lock]
    assert "Disable-RefusedService" in between and "throw" in between, between


@_windows_only
def test_a_volume_guid_spelling_is_unread_and_so_inside(tmp_path: Path) -> None:
    body = r"""
  [pscustomobject]@{
    guid = (Test-PathAtOrInside -Path '\\?\Volume{00000000-0000-0000-0000-000000000000}\Program Files\MessageFoundry\engine\data' -Root 'C:\Program Files\MessageFoundry\engine')
    beside = (Test-PathAtOrInside -Path 'C:\ProgramData\MessageFoundry' -Root 'C:\Program Files\MessageFoundry\engine')
  } | ConvertTo-Json -Compress
"""
    got = _json(_DATA_FNS, body, tmp_path)
    assert got["guid"] is True, f"a volume-GUID spelling passed the containment check: {got}"
    assert got["beside"] is False, f"CONTROL FAILED: {got}"


@_windows_only
@pytest.mark.parametrize(
    "spelling",
    ["plain", "inside", "trailing-dot", "extended-prefix", "above"],
)
def test_a_data_dir_at_inside_or_above_the_install_root_is_refused(
    tmp_path: Path, spelling: str
) -> None:
    root = tmp_path / "Program Files" / "MessageFoundry" / "engine"
    root.mkdir(parents=True)
    path = {
        "plain": str(root),
        "inside": str(root / "data"),
        "trailing-dot": str(tmp_path / "Program Files" / "MessageFoundry.") + "\\engine.",
        "extended-prefix": "\\\\?\\" + str(root / "data"),
        "above": str(tmp_path / "Program Files"),
    }[spelling]
    got = _data_problem(tmp_path, path, [str(root)])
    assert got, f"-DataDir '{path}' was taken although the install root is '{root}'"
    control = _data_problem(tmp_path, str(tmp_path / "ProgramData" / "MessageFoundry"), [str(root)])
    assert control == "", f"CONTROL FAILED: a data directory beside the root was refused: {control}"


@_windows_only
def test_a_short_name_spelling_of_the_root_is_the_root(tmp_path: Path) -> None:
    long_root = r"C:\Program Files\MessageFoundry\engine"
    body = r"""
  [pscustomobject]@{
    expands = ([System.IO.Path]::GetFullPath('C:\PROGRA~1') -eq 'C:\Program Files')
    inside = (Test-PathAtOrInside -Path 'C:\PROGRA~1\MessageFoundry\engine\data' -Root 'C:\Program Files\MessageFoundry\engine')
    beside = (Test-PathAtOrInside -Path 'C:\ProgramData\MessageFoundry' -Root 'C:\Program Files\MessageFoundry\engine')
  } | ConvertTo-Json -Compress
"""
    got = _json(_DATA_FNS, body, tmp_path)
    if not got["expands"]:
        pytest.skip("SKIP (nothing judged): C: has no 8.3 name for Program Files on this host")
    assert got["inside"] is True, f"a short-name spelling of a path inside '{long_root}' passed"
    assert got["beside"] is False, f"CONTROL FAILED: {got}"


@_windows_only
@pytest.mark.parametrize("spelling", ["extended-prefix", "trailing-dot"])
def test_the_lock_path_rule_reads_other_spellings_of_a_folder(
    tmp_path: Path, spelling: str
) -> None:
    outer = tmp_path / "outer"
    outer.mkdir()
    path = {
        "extended-prefix": "\\\\?\\" + str(outer / "secrets"),
        "trailing-dot": str(outer) + ".\\secrets",
    }[spelling]
    body = rf"""
  [pscustomobject]@{{
    got = (Get-LockPathProblem -Path {_psq(path)} -NotWithin @({_psq(str(outer))}) -AllowMissing)
    control = (Get-LockPathProblem -Path {_psq(str(tmp_path / "beside" / "secrets"))} -NotWithin @({_psq(str(outer))}) -AllowMissing)
  }} | ConvertTo-Json -Compress
"""
    got = _json(
        [
            "ConvertTo-NormalPath",
            "ConvertTo-ComparablePath",
            "Test-PathAtOrInside",
            "Get-LockPathProblem",
        ],
        body,
        tmp_path,
    )
    assert "inside" in str(got["got"]), f"'{path}' was not read as inside '{outer}': {got}"
    assert not got["control"], f"CONTROL FAILED: {got}"


def test_every_root_containment_check_uses_the_one_helper() -> None:
    text = _script_text()
    assert re.search(r"(?m)^function Test-PathAtOrInside\b", text), "the helper is not defined"
    # The text compare this replaced, at least at the three callers the row names.
    assert "TrimEnd('\\') + '\\').StartsWith(" not in text, (
        "a TrimEnd + StartsWith path-text containment compare is still in the script"
    )
    nssm = re.search(r"(?ms)^if \(\$BuildsInstall -and .*?^\}", text)
    assert nssm is not None and "Test-PathAtOrInside" in nssm.group(0), (
        "the -NssmDir-inside-the-root guard does not use the helper"
    )
    assert re.search(r"Get-DataDirProblem -Path \$DataDir", text), (
        "the preflight never judges -DataDir with Get-DataDirProblem"
    )


# --- #6309: the logs and the files already in the data directory are locked too ------------------


_LOCK_FNS = [
    "Set-SecureDataDirAcl",
    "Get-WellKnownBroadSids",
    "Get-BroadAclResidue",
    "Get-DaclEntry",
    "Lock-LogDirTree",
]


@_windows_only
def test_the_logs_and_files_already_there_lose_their_broad_grants(tmp_path: Path) -> None:
    data = tmp_path / f"dd-{uuid.uuid4().hex[:8]}" / "MessageFoundry"
    logs = data / "logs"
    logs.mkdir(parents=True)
    old = logs / "old.log"
    old.write_text("x", encoding="utf-8")
    kept = logs / "kept.log"
    kept.write_text("x", encoding="utf-8")
    # The engine grants local users read on its generated certificate, beside the store, on
    # purpose; a lockdown of the logs must leave it.
    cert = data / "api-generated-cert.pem"
    cert.write_text("x", encoding="utf-8")
    target = tmp_path / f"outside-{uuid.uuid4().hex[:8]}"
    target.mkdir()
    link = logs / "link"
    made = subprocess.run(
        ["cmd", "/c", "mklink", "/J", str(link), str(target)], capture_output=True, text=True
    )
    assert made.returncode == 0, made.stderr
    body = rf"""
  $me = [Security.Principal.WindowsIdentity]::GetCurrent().Name
  $data = {_psq(str(data))}
  $logs = {_psq(str(logs))}
  $old = {_psq(str(old))}
  $kept = {_psq(str(kept))}
  $target = {_psq(str(target))}
  $cert = {_psq(str(cert))}
  function Sids($p) {{ @((Get-Acl -LiteralPath $p).Access | ForEach-Object {{
    try {{ $_.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value }}
    catch {{ "$($_.IdentityReference)" }} }}) }}
  try {{
    & icacls $logs /inheritance:d | Out-Null
    # The run-as account's own grant, as the service account's is: unelevated, this test reaches the
    # folder only through it once OWNER RIGHTS is removed.
    & icacls $logs /grant "${{me}}:(OI)(CI)F" | Out-Null
    & icacls $logs /grant '*S-1-5-32-545:(OI)(CI)RX' | Out-Null
    & icacls $old /grant '*S-1-5-32-545:R' | Out-Null
    & icacls $kept /grant '*S-1-5-32-547:R' | Out-Null
    & icacls $target /grant '*S-1-5-32-545:(OI)(CI)RX' | Out-Null
    & icacls $cert /grant '*S-1-5-32-545:R' | Out-Null
    $before = [pscustomobject]@{{ logs = @(Sids $logs); old = @(Sids $old); target = @(Sids $target) }}
    $warnings = @()
    $emitted = & {{ Set-SecureDataDirAcl -Path $data -Account $me }} 3>&1
    foreach ($o in @($emitted)) {{
      if ($o -is [System.Management.Automation.WarningRecord]) {{ $warnings += "$o" }}
    }}
    [pscustomobject]@{{
      before = $before
      logs = @(Sids $logs); old = @(Sids $old); target = @(Sids $target); cert = @(Sids $cert)
      warnings = @($warnings)
    }} | ConvertTo-Json -Depth 4 -Compress
  }} finally {{
    foreach ($p in @($data, $logs, $old, $kept, $cert)) {{
      & icacls $p /inheritance:e /grant "${{me}}:(OI)(CI)F" | Out-Null
    }}
  }}
"""
    got = _json(_LOCK_FNS, body, tmp_path)
    users = "S-1-5-32-545"
    assert users in got["before"]["logs"] and users in got["before"]["old"], (
        f"CONTROL FAILED: the planted Users grants were not there before the lockdown: {got}"
    )
    assert users not in got["logs"], f"Users still reads the log directory: {got['logs']}"
    assert users not in got["old"], f"Users still reads a log file that was already there: {got}"
    warned = " ".join(got["warnings"])
    assert "kept.log" in warned and ("Power Users" in warned or "S-1-5-32-547" in warned), (
        f"a grant outside the removal set on a file already there was not named: {got['warnings']}"
    )
    assert "link" in warned, f"a junction in the data directory was not named: {got['warnings']}"
    assert users in got["target"], (
        "the lockdown followed a junction out of the data directory and changed its target"
    )
    assert users in got["cert"], (
        "the lockdown removed the read the engine grants local users on its certificate"
    )


# --- #6310: a reinstall names the environment it keeps -------------------------------------------


@_windows_only
def test_a_reinstall_names_the_environment_it_keeps_never_the_values(tmp_path: Path) -> None:
    root = f"HKCU:\\Software\\MeforTest-{uuid.uuid4().hex[:8]}"
    secret = f"value-{uuid.uuid4().hex}"
    body = rf"""
  $root = {_psq(root)}
  $svc = "$root\MessageFoundry"
  try {{
    New-Item -Path "$svc\Parameters" -Force | Out-Null
    Set-ItemProperty -LiteralPath "$svc\Parameters" -Name AppEnvironmentExtra -Type MultiString `
      -Value @('MEFOR_SECRETS_DIRECTORY=C:\s', 'MEFOR_TLS_REVOCATION_ATTESTED={secret}', 'NOEQUALS{secret}')
    Set-ItemProperty -LiteralPath "$svc\Parameters" -Name AppEnvironment -Type MultiString `
      -Value @('PATH={secret}', 'MEFOR_SECRETS_DIRECTORY={secret}')
    Set-ItemProperty -LiteralPath $svc -Name Environment -Type MultiString -Value @('MEFOR_DEBUG={secret}')
    $got = @(Get-KeptEnvironmentName -ServiceName 'MessageFoundry' -KeyRoot $root `
      -Managed @('MEFOR_SECRETS_DIRECTORY', 'MEFOR_CUSTODY_DIRECTORY'))
    $none = @(Get-KeptEnvironmentName -ServiceName 'Absent' -KeyRoot $root -Managed @())
    [pscustomobject]@{{ got = $got; none = $none }} | ConvertTo-Json -Compress
  }} finally {{
    Remove-Item -LiteralPath $root -Recurse -Force -ErrorAction SilentlyContinue
  }}
"""
    got = _json(["Get-KeptEnvironmentName"], body, tmp_path)
    kept = got["got"] if isinstance(got["got"], list) else [got["got"]]
    text = " ".join(kept)
    assert "MEFOR_TLS_REVOCATION_ATTESTED" in text and "AppEnvironmentExtra" in text, kept
    assert "PATH" in text and "AppEnvironment)" in text, kept
    assert "MEFOR_DEBUG" in text and "Environment" in text, kept
    assert "MEFOR_SECRETS_DIRECTORY (AppEnvironmentExtra)" not in text, (
        f"an entry the installer writes was named: {kept}"
    )
    # The installer writes only AppEnvironmentExtra, so the same name elsewhere is kept, and named.
    assert "MEFOR_SECRETS_DIRECTORY (AppEnvironment)" in text, kept
    assert secret not in json.dumps(got), "a value from the service's environment was printed"
    assert not got["none"], f"CONTROL FAILED: a service with no key named entries: {got}"


def test_the_reconfigure_path_reads_the_kept_environment() -> None:
    text = _script_text()
    branch = re.search(r"(?ms)^if \(\$ServiceExisted\) \{.*?^\} else \{", text)
    assert branch is not None, "CONTROL FAILED: the reconfigure branch was not found"
    assert "Get-KeptEnvironmentName" in branch.group(0), (
        "a reinstall over an existing service does not read the environment it keeps"
    )


# --- #4597: an offline route for the dependencies ------------------------------------------------


@_windows_only
def test_a_wheelhouse_must_be_a_folder_holding_wheels(tmp_path: Path) -> None:
    empty = tmp_path / "empty"
    empty.mkdir()
    house = tmp_path / "house"
    house.mkdir()
    (house / "a-1.0-py3-none-any.whl").write_bytes(b"x")
    body = rf"""
  [pscustomobject]@{{
    missing = (Get-WheelhouseProblem -Path {_psq(str(tmp_path / "nope"))})
    empty = (Get-WheelhouseProblem -Path {_psq(str(empty))})
    good = (Get-WheelhouseProblem -Path {_psq(str(house))})
  }} | ConvertTo-Json -Compress
"""
    got = _json(["Get-WheelhouseProblem"], body, tmp_path)
    assert got["missing"] and got["empty"], got
    assert not got["good"], f"CONTROL FAILED: a folder of wheels was refused: {got}"


def test_the_build_installs_from_the_wheelhouse_with_no_index() -> None:
    text = _script_text()
    build = re.search(r"(?ms)^function Build-EngineInstall \{.*?^\}", text)
    assert build is not None
    assert '"--no-index", "--find-links", $stagedDeps' in build.group(0), (
        "Build-EngineInstall has no route that installs, with no index, from the wheelhouse copy "
        "in the root rather than the operator's folder"
    )
    assert "-Wheelhouse" in text and "[string]$Wheelhouse" in text
