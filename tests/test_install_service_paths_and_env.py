# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""install-service.ps1: the service name's length, native exits, the data-directory read-back and
setup, path containment, and the environment a reinstall keeps.

BACKLOG #5997, #6309, #6310, #7215 and #4594. What is behaviour runs the script's own functions,
extracted by AST through ``pwsh`` as ``tests/test_service_install_manifest.py`` does, so nothing here
installs, registers or touches a service. What is static reads the script body, which no test runs.
"""

from __future__ import annotations

import json
import subprocess
import sys
import uuid
from pathlib import Path
from typing import Any

import pytest

import messagefoundry.service as svc
from tests.test_service_install_manifest import _ACL_FNS, _extract, _ok, _psq, _sharer_hits

_SCRIPT = svc.install_script_path()

pytestmark = pytest.mark.skipif(
    _SCRIPT is None,
    reason="install-service.ps1 not locatable (off-repo / non-editable install)",
)

_windows_only = pytest.mark.skipif(
    not sys.platform.startswith("win"), reason="Windows paths, junctions and DACLs"
)


_DATA_ACL_FNS = _ACL_FNS


def _text() -> str:
    assert _SCRIPT is not None
    return _SCRIPT.read_text(encoding="utf-8")


def _json(names: list[str], body: str, tmp_path: Path) -> dict[str, Any]:
    assert _SCRIPT is not None
    got: dict[str, Any] = json.loads(
        _ok(_extract(_SCRIPT, names, body), tmp_path).strip().splitlines()[-1]
    )
    return got


# --- BACKLOG #5997: the service name's length ------------------------------------------------------


def test_a_service_name_longer_than_a_registry_key_name_is_refused(tmp_path: Path) -> None:
    """A registry key name holds at most 255 characters, and the service's registration is the key
    HKLM\\...\\Services\\<name>. The real -ServiceName declaration is bound, lifted from the param
    block: 255 characters bind, 256 do not."""
    body = r"""
  $p = @($ast.ParamBlock.Parameters | Where-Object { $_.Name.VariablePath.UserPath -eq 'ServiceName' })
  if ($p.Count -ne 1) { throw "CONTROL FAILED: no single -ServiceName parameter" }
  $sb = [scriptblock]::Create("param($($p[0].Extent.Text))`n`$ServiceName")
  $res = [ordered]@{}
  foreach ($n in 255, 256) {
    try { $null = & $sb -ServiceName ('A' * $n); $res["n$n"] = $true } catch { $res["n$n"] = $false }
  }
  $res | ConvertTo-Json -Compress
"""
    got = _json([], body, tmp_path)
    assert got["n255"] is True, f"CONTROL FAILED: a 255-character name is refused: {got}"
    assert got["n256"] is False, f"a 256-character service name binds: {got}"


# --- BACKLOG #7215: a caller's native-error preference ----------------------------------------------


def test_native_exit_codes_are_read_whatever_the_callers_preference() -> None:
    """Every native call checks $LASTEXITCODE itself. A caller whose session turns
    $PSNativeCommandUseErrorActionPreference on would make a non-zero exit terminating under the
    script's Stop preference, before those checks and the rollbacks they lead to. The script sets it
    off at top level, right after its Stop preference and before anything else runs."""
    text = _text()
    line = "\n$PSNativeCommandUseErrorActionPreference = $false\n"
    assert text.count(line) == 1, "the script does not set the preference off at top level, once"
    stop = text.index('\n$ErrorActionPreference = "Stop"\n')
    first = text.index("\n$NssmUrl = ")
    assert stop < text.index(line) < first


# --- BACKLOG #6309: the read-back never reports an unread list as clean ----------------------------


def test_an_access_list_that_reads_as_nothing_is_not_a_clean_residue(tmp_path: Path) -> None:
    """Get-BroadAclResidue throws when the list cannot be read or reads as nothing. It used to warn
    and return no residue, which every caller read as a directory locked down."""
    missing = tmp_path / f"absent-{uuid.uuid4().hex[:8]}" / "x[1]"
    body = rf"""
  $res = [ordered]@{{}}
  try {{ $out = @(Get-BroadAclResidue -Path {_psq(str(missing))}); $res.missing = "returned $($out.Count)" }}
  catch {{ $res.missing = "threw: $($_.Exception.Message)" }}
  function Get-Acl {{ $null }}
  try {{ $out = @(Get-BroadAclResidue -Path {_psq(str(tmp_path))}); $res.empty = "returned $($out.Count)" }}
  catch {{ $res.empty = "threw: $($_.Exception.Message)" }}
  $res | ConvertTo-Json -Compress
"""
    got = _json(["Get-BroadAclResidue"], body, tmp_path)
    for case in ("missing", "empty"):
        assert got[case].startswith("threw:"), f"{case}: {got}"
        assert "could not be read" in got[case], f"{case}: {got}"


@_windows_only
def test_the_data_dir_lockdown_names_a_read_back_it_could_not_make(tmp_path: Path) -> None:
    """Set-SecureDataDirAcl warns that nothing established the lockdown when the read-back reads
    nothing. It used to stay silent, as over a clean directory."""
    data = tmp_path / f"dd-{uuid.uuid4().hex[:8]}"
    data.mkdir()
    body = rf"""
  $me = [Security.Principal.WindowsIdentity]::GetCurrent().Name
  $data = {_psq(str(data))}
  try {{
    function Get-Acl {{ $null }}
    $warnings = @()
    $emitted = & {{ Set-SecureDataDirAcl -Path $data -Account $me }} 3>&1
    foreach ($o in @($emitted)) {{
      if ($o -is [System.Management.Automation.WarningRecord]) {{ $warnings += "$o" }}
    }}
    [pscustomobject]@{{ warnings = @($warnings) }} | ConvertTo-Json -Compress
  }} finally {{
    & icacls $data /inheritance:e /grant "${{me}}:(OI)(CI)F" | Out-Null
  }}
"""
    got = _json(_DATA_ACL_FNS, body, tmp_path)
    warnings = [w for w in (got.get("warnings") or []) if w]
    assert any("could not be read" in w for w in warnings), warnings


@_windows_only
def test_the_log_dir_and_old_logs_lose_their_broad_entries_and_a_link_is_not_followed(
    tmp_path: Path,
) -> None:
    """The data directory's lockdown reaches the log directory and what was already in it. A log
    file with an explicit BUILTIN\\Users entry, and a log directory whose inheritance was turned
    off with one, kept it through the lockdown of the directory above them. A junction in the log
    directory to a folder outside it is named and not followed, so that folder keeps its entry,
    and so does a file elsewhere in the data directory, whose entries the engine may set on
    purpose. The control read is taken before."""
    data = tmp_path / f"dd-{uuid.uuid4().hex[:8]}"
    logs = data / "logs"
    logs.mkdir(parents=True)
    old = logs / "service.out.log"
    old.write_text("x", encoding="utf-8")
    cert = data / "api-generated-cert.pem"
    cert.write_text("x", encoding="utf-8")
    outside = tmp_path / f"outside-{uuid.uuid4().hex[:8]}"
    outside.mkdir()
    link = logs / "elsewhere"
    made = subprocess.run(
        ["cmd", "/c", "mklink", "/J", str(link), str(outside)], capture_output=True, text=True
    )
    assert made.returncode == 0, made.stderr
    body = rf"""
  $me = [Security.Principal.WindowsIdentity]::GetCurrent().Name
  $data = {_psq(str(data))}
  $logs = {_psq(str(logs))}
  $items = [ordered]@{{
    old = {_psq(str(old))}; logs = $logs; cert = {_psq(str(cert))}; outside = {_psq(str(outside))}
  }}
  $users = {{ param($p) [bool]@((Get-Acl -LiteralPath $p).Access | Where-Object {{
    -not $_.IsInherited -and $(try {{ $_.IdentityReference.Translate(
      [Security.Principal.SecurityIdentifier]).Value -eq 'S-1-5-32-545' }} catch {{ $false }}) }}).Count }}
  $read = {{ $r = [ordered]@{{}}; foreach ($k in $items.Keys) {{ $r[$k] = (& $users $items[$k]) }}; $r }}
  try {{
    & icacls $items.old /grant '*S-1-5-32-545:RX' | Out-Null
    & icacls $items.cert /grant '*S-1-5-32-545:R' | Out-Null
    & icacls $items.outside /grant '*S-1-5-32-545:(OI)(CI)RX' | Out-Null
    & icacls $logs /inheritance:d | Out-Null
    # This account's own entry, as Administrators and the service account hold one on a real log
    # directory: an unelevated run may otherwise reach it only through a broad principal.
    & icacls $logs /grant "${{me}}:(OI)(CI)F" '*S-1-5-32-545:(OI)(CI)RX' | Out-Null
    $before = & $read
    $warnings = @()
    $emitted = & {{ Set-SecureDataDirAcl -Path $data -Account $me }} 3>&1
    foreach ($o in @($emitted)) {{
      if ($o -is [System.Management.Automation.WarningRecord]) {{ $warnings += "$o" }}
    }}
    $after = & $read
    [pscustomobject]@{{ before = $before; after = $after; warnings = @($warnings) }} |
      ConvertTo-Json -Compress -Depth 4
  }} finally {{
    & icacls $data /inheritance:e /grant "${{me}}:(OI)(CI)F" | Out-Null
    & icacls $logs /inheritance:e /grant "${{me}}:(OI)(CI)F" | Out-Null
    & icacls $items.old /inheritance:e /grant "${{me}}:F" | Out-Null
  }}
"""
    got = _json(_DATA_ACL_FNS, body, tmp_path)
    assert all(got["before"].values()), f"CONTROL FAILED: {got}"
    assert not got["after"]["old"], f"the old log file kept its explicit Users entry: {got}"
    assert not got["after"]["logs"], f"the log directory kept its explicit Users entry: {got}"
    assert got["after"]["outside"], f"the walk followed a junction out of the log directory: {got}"
    assert got["after"]["cert"], f"a file outside the log directory was changed: {got}"
    warnings = " ".join(w for w in (got.get("warnings") or []) if w)
    assert str(link) in warnings and "junction" in warnings, warnings


_HAS_ENTRY = r"""
  $entry = { param($p, $sid) @((Get-Acl -LiteralPath $p).Access | Where-Object {
    -not $_.IsInherited -and $(try { $_.IdentityReference.Translate(
      [Security.Principal.SecurityIdentifier]).Value -eq $sid } catch { $false }) }) }
  $anyEntry = { param($p, $sid) @((Get-Acl -LiteralPath $p).Access | Where-Object {
    $(try { $_.IdentityReference.Translate(
      [Security.Principal.SecurityIdentifier]).Value -eq $sid } catch { $false }) }) }
"""


@_windows_only
def test_a_protected_folder_losing_an_inheritable_broad_entry_keeps_the_accounts_write_below(
    tmp_path: Path,
) -> None:
    """A log folder with inheritance off whose files reach the account's write only through an
    inheritable BUILTIN\\Users entry: when that entry is removed, the account is granted Modify
    on the folder, inherited by what it holds, so a file inside that carries no entry of its own
    keeps a write for the account. The control read is taken before: the file inherits Users and
    holds no entry for the account."""
    logs = tmp_path / f"logs-{uuid.uuid4().hex[:8]}"
    shut = logs / "archive"
    shut.mkdir(parents=True)
    inner = shut / "service.out.log"
    inner.write_text("x", encoding="utf-8")
    body = rf"""
  $me = [Security.Principal.WindowsIdentity]::GetCurrent().Name
{_HAS_ENTRY}
  $shut = {_psq(str(shut))}
  $inner = {_psq(str(inner))}
  $write = {{ param($p) [bool]@(& $anyEntry $p 'S-1-5-20' | Where-Object {{
    ($_.FileSystemRights -band [Security.AccessControl.FileSystemRights]::WriteData) -and
    $_.AccessControlType -eq 'Allow' }}).Count }}
  try {{
    & icacls $shut /inheritance:r /grant "${{me}}:(OI)(CI)F" '*S-1-5-32-545:(OI)(CI)M' | Out-Null
    $before = [ordered]@{{
      users = [bool]@(& $anyEntry $inner 'S-1-5-32-545').Count; account = (& $write $inner)
    }}
    $problems = @(Set-DataDirTreeAcl -Path {_psq(str(logs))} -Account 'NT AUTHORITY\NETWORK SERVICE')
    [pscustomobject]@{{
      before = $before; users = [bool]@(& $anyEntry $inner 'S-1-5-32-545').Count
      account = (& $write $inner); problems = @($problems)
    }} | ConvertTo-Json -Compress -Depth 4
  }} finally {{
    & icacls $shut /inheritance:e /grant "${{me}}:(OI)(CI)F" | Out-Null
  }}
"""
    got = _json(_DATA_ACL_FNS, body, tmp_path)
    assert got["before"]["users"] is True and got["before"]["account"] is False, (
        f"CONTROL FAILED: {got}"
    )
    assert got["users"] is False, f"the inherited broad entry was not removed: {got}"
    assert got["account"] is True, f"a file inside the folder lost the account's write: {got}"


@_windows_only
def test_the_account_grant_is_per_item_and_only_where_a_broad_entry_goes(tmp_path: Path) -> None:
    """Where the broad entry removed from a folder is not inheritable, the account's grant is on
    that folder only, with no inherit flags, so it does not spread to a child. A file in that
    folder, hard-linked to a name outside the log directory, gains no entry for the account. A
    folder with entries of its own but no broad entry gets no grant. The skip text for the linked
    file does not claim that entries it inherits were left unchanged. The control read is taken
    before."""
    logs = tmp_path / f"logs-{uuid.uuid4().hex[:8]}"
    shut = logs / "archive"
    plain = logs / "kept"
    shut.mkdir(parents=True)
    plain.mkdir()
    outside = tmp_path / "outside.txt"
    outside.write_text("x", encoding="utf-8")
    linked = shut / "x.log"
    made = subprocess.run(
        ["cmd", "/c", "mklink", "/H", str(linked), str(outside)], capture_output=True, text=True
    )
    assert made.returncode == 0, made.stderr
    body = rf"""
  $me = [Security.Principal.WindowsIdentity]::GetCurrent().Name
{_HAS_ENTRY}
  $shut = {_psq(str(shut))}
  $plain = {_psq(str(plain))}
  $outside = {_psq(str(outside))}
  try {{
    & icacls $shut /inheritance:r /grant "${{me}}:(OI)(CI)F" '*S-1-5-32-545:RX' | Out-Null
    & icacls $plain /inheritance:r /grant "${{me}}:(OI)(CI)F" | Out-Null
    $before = [ordered]@{{
      shutUsers = [bool]@(& $entry $shut 'S-1-5-32-545').Count
      outside = [bool]@(& $anyEntry $outside 'S-1-5-20').Count
    }}
    $problems = @(Set-DataDirTreeAcl -Path {_psq(str(logs))} -Account 'NT AUTHORITY\NETWORK SERVICE')
    $own = @(& $entry $shut 'S-1-5-20')
    [pscustomobject]@{{
      before = $before
      shutUsers = [bool]@(& $entry $shut 'S-1-5-32-545').Count
      shutGrant = $own.Count
      shutFlags = @($own | ForEach-Object {{ "$($_.InheritanceFlags)" }})
      outside = [bool]@(& $anyEntry $outside 'S-1-5-20').Count
      plain = [bool]@(& $anyEntry $plain 'S-1-5-20').Count
      problems = @($problems)
    }} | ConvertTo-Json -Compress -Depth 4
  }} finally {{
    & icacls $shut /inheritance:e /grant "${{me}}:(OI)(CI)F" | Out-Null
    & icacls $plain /inheritance:e | Out-Null
  }}
"""
    got = _json(_DATA_ACL_FNS, body, tmp_path)
    assert got["before"]["shutUsers"] is True and got["before"]["outside"] is False, (
        f"CONTROL FAILED: {got}"
    )
    assert got["shutUsers"] is False, f"the broad entry was not removed: {got}"
    assert got["shutGrant"] >= 1 and got["shutFlags"] == ["None"] * got["shutGrant"], (
        f"the account's grant on the folder is missing or inherits: {got}"
    )
    assert got["outside"] is False, f"the grant reached a hard-linked file outside: {got}"
    assert got["plain"] is False, f"a folder with no broad entry was granted: {got}"
    problems = " ".join(got["problems"] or [])
    assert str(linked) in problems, problems
    assert "which every name of it shares, were not changed" not in problems, problems


@_windows_only
@pytest.mark.parametrize("failure", ["throws", "exits"])
def test_a_failed_link_count_skips_the_file_and_never_throws(tmp_path: Path, failure: str) -> None:
    """When fsutil cannot be run (blocked or missing, which throws) or fails (a non-zero exit),
    the walk cannot tell how many names a log file has. It skips the file with a problem naming
    it, keeps its broad entry, and does not throw. The control read is taken before."""
    logs = tmp_path / f"logs-{uuid.uuid4().hex[:8]}"
    logs.mkdir()
    log = logs / "service.out.log"
    log.write_text("x", encoding="utf-8")
    stub = {
        "throws": "function fsutil { throw 'fsutil is blocked by policy' }",
        "exits": "function fsutil { 'Error 50: The request is not supported.'; $global:LASTEXITCODE = 1 }",
    }[failure]
    body = rf"""
  $me = [Security.Principal.WindowsIdentity]::GetCurrent().Name
{_HAS_ENTRY}
  {stub}
  $log = {_psq(str(log))}
  & icacls $log /grant '*S-1-5-32-545:RX' | Out-Null
  $before = [bool]@(& $entry $log 'S-1-5-32-545').Count
  $res = [ordered]@{{ before = $before; error = '' }}
  try {{ $res.problems = @(Set-DataDirTreeAcl -Path {_psq(str(logs))} -Account $me) }}
  catch {{ $res.error = $_.Exception.Message }}
  $res.after = [bool]@(& $entry $log 'S-1-5-32-545').Count
  [pscustomobject]$res | ConvertTo-Json -Compress -Depth 4
"""
    got = _json(_DATA_ACL_FNS, body, tmp_path)
    assert got["before"] is True, f"CONTROL FAILED: {got}"
    assert got["error"] == "", f"the walk threw: {got}"
    assert got["after"] is True, f"a file whose names could not be counted was changed: {got}"
    problems = " ".join(got.get("problems") or [])
    assert str(log) in problems, problems


@_windows_only
def test_the_log_walk_grants_the_account_its_own_write_before_removing_broad_entries(
    tmp_path: Path,
) -> None:
    """A log file whose inheritance is off, which the service account could write only through an
    explicit BUILTIN\\Users entry, keeps the account's write: Set-DataDirTreeAcl grants the account
    Modify on the item before it removes the broad entry. Without that grant, removing the Users
    entry took the account's only write and the engine's log capture would fail. The control read
    is taken before: Users is there and the account has no entry of its own."""
    logs = tmp_path / f"logs-{uuid.uuid4().hex[:8]}"
    logs.mkdir()
    log = logs / "service.out.log"
    log.write_text("x", encoding="utf-8")
    body = rf"""
  $me = [Security.Principal.WindowsIdentity]::GetCurrent().Name
  $log = {_psq(str(log))}
{_HAS_ENTRY}
  try {{
    & icacls $log /inheritance:r /grant "${{me}}:F" '*S-1-5-32-545:M' | Out-Null
    $before = [ordered]@{{
      users = [bool]@(& $entry $log 'S-1-5-32-545').Count
      account = [bool]@(& $entry $log 'S-1-5-20').Count
    }}
    $problems = @(Set-DataDirTreeAcl -Path {_psq(str(logs))} -Account 'NT AUTHORITY\NETWORK SERVICE')
    $own = @(& $entry $log 'S-1-5-20')
    $write = [bool]@($own | Where-Object {{
      ($_.FileSystemRights -band [Security.AccessControl.FileSystemRights]::WriteData) -and
      $_.AccessControlType -eq 'Allow' }}).Count
    [pscustomobject]@{{
      before = $before; users = [bool]@(& $entry $log 'S-1-5-32-545').Count; write = $write
      problems = @($problems)
    }} | ConvertTo-Json -Compress -Depth 4
  }} finally {{
    & icacls $log /inheritance:e /grant "${{me}}:F" | Out-Null
  }}
"""
    got = _json(_DATA_ACL_FNS, body, tmp_path)
    assert got["before"]["users"] is True and got["before"]["account"] is False, (
        f"CONTROL FAILED: {got}"
    )
    assert got["users"] is False, f"the broad entry was not removed: {got}"
    assert got["write"] is True, f"the service account lost its only write on the log: {got}"


@_windows_only
def test_a_hard_linked_log_is_skipped_even_when_its_link_type_reads_empty(tmp_path: Path) -> None:
    """A log file with a second name outside the log directory is skipped and named, by its link
    count, even when LinkType reads empty, so the entries every name of it shares are not changed.
    The control: LinkType does read empty through the stub, and a log file with one name loses its
    broad entry."""
    logs = tmp_path / f"logs-{uuid.uuid4().hex[:8]}"
    logs.mkdir()
    outside = tmp_path / "outside.log"
    outside.write_text("x", encoding="utf-8")
    linked = logs / "linked.log"
    made = subprocess.run(
        ["cmd", "/c", "mklink", "/H", str(linked), str(outside)], capture_output=True, text=True
    )
    assert made.returncode == 0, made.stderr
    single = logs / "single.log"
    single.write_text("x", encoding="utf-8")
    body = rf"""
  $me = [Security.Principal.WindowsIdentity]::GetCurrent().Name
{_HAS_ENTRY}
  # LinkType is a type-level member an instance cannot override, so each item is a stand-in that
  # carries what the walk reads, with LinkType empty.
  function Get-ChildItem {{
    [CmdletBinding()] param([string]$LiteralPath, [switch]$Force)
    Microsoft.PowerShell.Management\Get-ChildItem -LiteralPath $LiteralPath -Force -ErrorAction Stop |
      ForEach-Object {{ [pscustomobject]@{{ FullName = $_.FullName; Attributes = $_.Attributes
        PSIsContainer = $_.PSIsContainer; LinkType = '' }} }}
  }}
  $outside = {_psq(str(outside))}
  $single = {_psq(str(single))}
  & icacls $outside /grant '*S-1-5-32-545:RX' | Out-Null
  & icacls $single /grant '*S-1-5-32-545:RX' | Out-Null
  $types = @(Get-ChildItem -LiteralPath {_psq(str(logs))} -Force | ForEach-Object {{ "$($_.LinkType)" }})
  $problems = @(Set-DataDirTreeAcl -Path {_psq(str(logs))} -Account $me)
  [pscustomobject]@{{
    types = @($types)
    outside = [bool]@(& $entry $outside 'S-1-5-32-545').Count
    single = [bool]@(& $entry $single 'S-1-5-32-545').Count
    problems = @($problems)
  }} | ConvertTo-Json -Compress -Depth 4
"""
    got = _json(_DATA_ACL_FNS, body, tmp_path)
    assert got["types"] == ["", ""], f"CONTROL FAILED: LinkType did not read empty: {got}"
    assert got["single"] is False, f"CONTROL FAILED: a one-name log kept its entry: {got}"
    assert got["outside"] is True, f"a hard-linked log's shared entries were changed: {got}"
    problems = " ".join(got["problems"] or [])
    assert str(linked) in problems and "hard link" in problems, problems


@_windows_only
def test_a_data_dir_that_became_a_junction_is_not_locked(tmp_path: Path) -> None:
    """Set-SecureDataDirAcl reads the path again before it grants anything. A data directory that
    is now a junction is named in a warning, and the folder it points at keeps its entries."""
    target = tmp_path / f"target-{uuid.uuid4().hex[:8]}"
    target.mkdir()
    link = tmp_path / "data"
    made = subprocess.run(
        ["cmd", "/c", "mklink", "/J", str(link), str(target)], capture_output=True, text=True
    )
    assert made.returncode == 0, made.stderr
    body = rf"""
  $me = [Security.Principal.WindowsIdentity]::GetCurrent().Name
  $target = {_psq(str(target))}
  & icacls $target /grant '*S-1-5-32-545:(OI)(CI)RX' | Out-Null
  $users = {{ [bool]@((Get-Acl -LiteralPath $target).Access | Where-Object {{
    -not $_.IsInherited -and $(try {{ $_.IdentityReference.Translate(
      [Security.Principal.SecurityIdentifier]).Value -eq 'S-1-5-32-545' }} catch {{ $false }}) }}).Count }}
  $before = & $users
  $warnings = @()
  $emitted = & {{ Set-SecureDataDirAcl -Path {_psq(str(link))} -Account $me }} 3>&1
  foreach ($o in @($emitted)) {{
    if ($o -is [System.Management.Automation.WarningRecord]) {{ $warnings += "$o" }}
  }}
  [pscustomobject]@{{ before = $before; after = (& $users); warnings = @($warnings) }} |
    ConvertTo-Json -Compress
"""
    got = _json(_DATA_ACL_FNS, body, tmp_path)
    assert got["before"] is True, f"CONTROL FAILED: {got}"
    assert got["after"] is True, f"the lockdown went through the junction: {got}"
    warnings = " ".join(w for w in (got.get("warnings") or []) if w)
    assert "was not locked down" in warnings, warnings


# --- BACKLOG #6309 and #4594: what -DataDir may be -------------------------------------------------


@_windows_only
def test_a_data_dir_through_a_junction_or_in_the_install_root_is_refused(tmp_path: Path) -> None:
    """Get-DataDirProblem names a junction at or above -DataDir, and a -DataDir at, above or inside
    the engine's install root, which the service account's Modify grant would otherwise reach. The
    controls: a plain folder, and a sibling whose name only starts like the root's."""
    target = tmp_path / "target"
    target.mkdir()
    link = tmp_path / "link"
    made = subprocess.run(
        ["cmd", "/c", "mklink", "/J", str(link), str(target)], capture_output=True, text=True
    )
    assert made.returncode == 0, made.stderr
    pf = tmp_path / "pf"
    root = pf / "engine"
    root.mkdir(parents=True)
    cases = {
        "under_link": link / "data",
        "is_link": link,
        "root": root,
        "above_root": pf,
        "in_root": root / "data",
        "plain": tmp_path / "data",
        "sibling": pf / "engine2",
        "holds_nssm": tmp_path / "pd",
        "holds_config": tmp_path / "hl7",
    }
    rows = "\n".join(
        f"  $res[{_psq(k)}] = [string](Get-DataDirProblem -Path {_psq(str(v))} -InstallRoot $root"
        " -NssmDir $nssm -Config $config)"
        for k, v in cases.items()
    )
    body = f"""
  $root = {_psq(str(root))}
  $nssm = {_psq(str(tmp_path / "pd" / "bin"))}
  $config = {_psq(str(tmp_path / "hl7" / "config"))}
  $res = [ordered]@{{}}
{rows}
  $res | ConvertTo-Json -Compress
"""
    got = _json(
        ["Get-DataDirProblem", "Get-ReparsePointAncestor", "Test-PathAtOrInside"], body, tmp_path
    )
    for case in ("under_link", "is_link"):
        assert "junction" in got[case], f"{case}: {got}"
    for case in ("root", "above_root", "in_root"):
        assert "install root" in got[case], f"{case}: {got}"
    assert "-NssmDir" in got["holds_nssm"], got
    assert "-Config" in got["holds_config"], got
    assert got["plain"] == "" and got["sibling"] == "", f"CONTROL FAILED: {got}"


def test_the_data_dir_is_judged_before_anything_acts() -> None:
    text = _text()
    check = text.index(
        "$dataDirProblem = Get-DataDirProblem -Path $DataDir -InstallRoot $AppDirectory "
        "-NssmDir $NssmDir -Config $Config"
    )
    assert text.index("$Config = Resolve-AbsolutePath $Config") < check
    assert text.index("$AppDirectory = Get-EngineInstallRoot") < check
    assert "throw" in text[check : check + 400]
    assert check < text.index("$NssmPath = Resolve-Nssm")
    assert check < text.index("New-Item -ItemType Directory -Force -Path $DataDir")


# --- BACKLOG #4594: one at-or-inside test, on resolved paths ----------------------------------------


_SHORT = r"""
  $fso = New-Object -ComObject Scripting.FileSystemObject
  $short = $fso.GetFolder($root).ShortPath
"""


@_windows_only
def test_a_path_inside_the_root_is_found_however_it_is_spelled(tmp_path: Path) -> None:
    """Test-PathAtOrInside resolves a \\\\?\\ prefix, a trailing period and an 8.3 short name
    before it compares, and ignores case and a trailing backslash. The controls: a sibling whose
    name only starts like the root's, and the folder above it."""
    root = tmp_path / "Root Folder With A Long Name"
    root.mkdir()
    body = rf"""
  $root = {_psq(str(root))}
{_SHORT}
  $res = [ordered]@{{
    inside = (Test-PathAtOrInside -Path "$root\nssm" -Root $root)
    same = (Test-PathAtOrInside -Path "$root\" -Root $root)
    case = (Test-PathAtOrInside -Path ("$root\nssm".ToUpperInvariant()) -Root $root)
    qmark = (Test-PathAtOrInside -Path "\\?\$root\nssm" -Root $root)
    dot = (Test-PathAtOrInside -Path "$root.\nssm" -Root $root)
    short = $(if ($short -ne $root) {{ Test-PathAtOrInside -Path "$short\nssm" -Root $root }} else {{ 'no short name' }})
    shortRoot = $(if ($short -ne $root) {{ Test-PathAtOrInside -Path "$root\nssm" -Root $short }} else {{ 'no short name' }})
    sibling = (Test-PathAtOrInside -Path "${{root}}2\nssm" -Root $root)
    above = (Test-PathAtOrInside -Path (Split-Path -Parent $root) -Root $root)
    volume = (Test-PathAtOrInside -Path '\\?\Volume{{00000000-0000-0000-0000-000000000000}}\x' -Root $root)
  }}
  $res | ConvertTo-Json -Compress
"""
    got = _json(["Test-PathAtOrInside"], body, tmp_path)
    assert got["sibling"] is False and got["above"] is False, f"CONTROL FAILED: {got}"
    assert got["volume"] is None, f"a volume path was compared rather than refused: {got}"
    for case in ("inside", "same", "case", "qmark", "dot"):
        assert got[case] is True, f"{case}: {got}"
    if got["short"] == "no short name":
        pytest.skip("8.3 names are off on this volume; the other spellings were checked")
    assert got["short"] is True and got["shortRoot"] is True, got


@_windows_only
@pytest.mark.parametrize("spelling", ["qmark", "dot", "plain", "uncompared"])
def test_the_nssm_dir_guard_catches_the_root_however_it_is_spelled(
    tmp_path: Path, spelling: str
) -> None:
    """The installer's own -NssmDir guard, lifted by AST: an -NssmDir inside the root -EngineWheel
    builds is refused whether it is written with a \\\\?\\ prefix or a trailing period. One it
    cannot compare, a volume GUID path, is refused with its own message naming it, never as one
    inside the root. The control is an -NssmDir beside the root."""
    pf = tmp_path / "pf"
    pf.mkdir()
    root = pf / "engine"
    nssm = {
        "qmark": f"\\\\?\\{root}\\nssm",
        "dot": f"{root}.\\nssm",
        "plain": str(pf / "nssm"),
        "uncompared": "\\\\?\\Volume{00000000-0000-0000-0000-000000000000}\\nssm",
    }[spelling]
    body = rf"""
  $BuildsInstall = $true
  $DefaultInstallRoot = {_psq(str(root))}
  $NssmDir = {_psq(nssm)}
  $guard = $ast.Find({{ $args[0] -is [System.Management.Automation.Language.IfStatementAst] -and
    $args[0].Extent.Text.Contains('is inside the install root') }}, $true)
  if (-not $guard) {{ throw "CONTROL FAILED: the -NssmDir guard was not found" }}
  $res = [ordered]@{{ error = '' }}
  try {{ . ([scriptblock]::Create($guard.Extent.Text)) }} catch {{ $res.error = $_.Exception.Message }}
  $res | ConvertTo-Json -Compress
"""
    got = _json(["Test-PathAtOrInside"], body, tmp_path)
    if spelling == "plain":
        assert got["error"] == "", f"CONTROL FAILED: an -NssmDir beside the root is refused: {got}"
    elif spelling == "uncompared":
        assert "could not be compared" in got["error"] and nssm in got["error"], got
        assert "is inside the install root" not in got["error"], got
    else:
        assert "is inside the install root" in got["error"], got


@_windows_only
def test_the_lock_rule_sees_a_held_folder_written_as_a_short_name(tmp_path: Path) -> None:
    """Get-LockPathProblem's -Holds and -NotWithin go through the same resolution, so a data
    directory written as an 8.3 short name is still a folder the lock must not reach."""
    root = tmp_path / "Config Folder With A Long Name"
    (root / "data").mkdir(parents=True)
    body = rf"""
  $root = {_psq(str(root))}
{_SHORT}
  $res = [ordered]@{{ short = $short }}
  $res.holds = [string](Get-LockPathProblem -Path $root -Holds @("$short\data"))
  $res.within = [string](Get-LockPathProblem -Path "$root\data" -NotWithin @($short))
  $res.apart = [string](Get-LockPathProblem -Path "$root\data" -Holds @("$short\other") -NotWithin @("$short\other"))
  $res | ConvertTo-Json -Compress
"""
    got = _json(["Get-LockPathProblem", "Test-PathAtOrInside"], body, tmp_path)
    assert got["apart"] == "", (
        f"CONTROL FAILED: a folder apart from the data folder is refused: {got}"
    )
    if got["short"] == str(root):
        pytest.skip("8.3 names are off on this volume")
    assert "it holds" in got["holds"], got
    assert "it is inside" in got["within"], got


def _missing_drive() -> str:
    for letter in "ZYXWVUTSRQPONMLKJIHGFED":
        if not Path(f"{letter}:\\").exists():
            return letter
    pytest.skip("SKIP (nothing measured): every drive letter is in use")


@_windows_only
def test_a_sharer_on_a_missing_drive_is_marked_as_not_compared(tmp_path: Path) -> None:
    """Get-OtherServiceNamingPath returns a service whose secrets directory is on a missing drive,
    which cannot be compared, marked as not compared, so the refusal names its path rather than
    saying the two overlap. The controls: a service naming the same folder is returned as
    compared, and one naming another folder is not returned."""
    drive = _missing_drive()
    got = _sharer_hits(
        tmp_path,
        [
            ("Gone", f"{drive}:\\PD\\MF-secrets"),
            ("First", "C:\\PD\\MF-secrets"),
            ("Other", "C:\\PD\\elsewhere"),
        ],
    )
    assert sorted(got["hits"]) == ["First", "Gone"], got
    assert got["unread"] == ["Gone"], got


_STUB_SHARERS = r"""
  function Get-OtherServiceNamingPath {
    param($ServiceName, $Name, $Path)
    if ($Name -eq 'MEFOR_CUSTODY_DIRECTORY') { $global:stubSharers }
  }
"""


def _stub_case(compared: bool | None) -> str:
    rows = []
    if compared in (True, None):
        rows.append("[pscustomobject]@{ Service = 'Near'; Value = 'C:\\PD\\c'; Compared = $true }")
    if compared in (False, None):
        rows.append(
            "[pscustomobject]@{ Service = 'Far'; Value = 'Q:\\gone\\c'; Compared = $false }"
        )
    return "@(" + ", ".join(rows) + ")"


def _assert_sharer_texts(got: dict[str, str]) -> None:
    assert "name it" in got["overlap"] and "could not compare" not in got["overlap"], got
    assert "could not compare" in got["unread"] and "Q:\\gone\\c" in got["unread"], got
    assert "Far" in got["unread"] and "name it" not in got["unread"], got
    assert "name it" in got["both"] and "Q:\\gone\\c" in got["both"], got


@_windows_only
def test_the_custody_refusal_names_a_sharer_path_it_could_not_compare(tmp_path: Path) -> None:
    """Get-CustodyDirProblem, with Get-OtherServiceNamingPath stubbed: a sharer that could not be
    compared gets its own text, naming the service and the path, and never the text for one that
    overlaps. The control is a sharer that overlaps, and both together give both texts."""
    path = tmp_path / "custody"
    cases = {"overlap": True, "unread": False, "both": None}
    rows = "\n".join(
        f"  $global:stubSharers = {_stub_case(v)}\n"
        f"  $res[{_psq(k)}] = [string](Get-CustodyDirProblem -Path {_psq(str(path))} "
        "-ServiceName 'NoSuchSvc-w7' -Named)"
        for k, v in cases.items()
    )
    body = f"""
{_STUB_SHARERS}
  $res = [ordered]@{{}}
{rows}
  $res | ConvertTo-Json -Compress
"""
    names = [
        "Get-CustodyDirProblem",
        "Get-LockPathProblem",
        "Get-ReparsePointAncestor",
        "Test-PathAtOrInside",
        "ConvertTo-NormalPath",
    ]
    _assert_sharer_texts(_json(names, body, tmp_path))


@_windows_only
def test_the_secrets_refusal_names_a_sharer_path_it_could_not_compare(tmp_path: Path) -> None:
    """The installer's own secrets-directory sharer check, lifted by AST, with
    Get-OtherServiceNamingPath stubbed: the same texts as the custody directory's."""
    cases = {"overlap": True, "unread": False, "both": None}
    rows = "\n".join(
        f"  $global:stubSharers = {_stub_case(v)}\n"
        "  $secretsProblem = $null\n"
        "  . ([scriptblock]::Create($block.Extent.Text))\n"
        f"  $res[{_psq(k)}] = [string]$secretsProblem"
        for k, v in cases.items()
    )
    body = f"""
{_STUB_SHARERS}
  $ServiceName = 'Mine'
  $SecretsDir = {_psq(str(tmp_path / "secrets"))}
  $block = $ast.Find({{ $args[0] -is [System.Management.Automation.Language.IfStatementAst] -and
    $args[0].Extent.Text.StartsWith('if (-not $secretsProblem)') -and
    $args[0].Extent.Text.Contains('Get-OtherServiceNamingPath') }}, $true)
  if (-not $block) {{ throw "CONTROL FAILED: the secrets sharer check was not found" }}
  $res = [ordered]@{{}}
{rows}
  $res | ConvertTo-Json -Compress
"""
    _assert_sharer_texts(_json([], body, tmp_path))


# --- BACKLOG #6310: a reinstall over a service with an environment of its own ---------------------


@_windows_only
def test_the_environment_a_reinstall_would_keep_is_named_without_its_values(
    tmp_path: Path,
) -> None:
    """Get-ServiceEnvironmentNames reads the three places a service's environment is kept: NSSM's
    AppEnvironment and AppEnvironmentExtra under Parameters, and the SCM's Environment on the
    service's key. It names each variable but the ones the installer writes itself, and never a
    value. A service that is not registered has none."""
    root = f"HKCU:\\Software\\MeforTest-{uuid.uuid4().hex[:8]}"
    body = rf"""
  $root = {_psq(root)}
  try {{
    $svc = New-Item -Path (Join-Path $root 'Mine') -Force
    $params = New-Item -Path (Join-Path $root 'Mine\Parameters') -Force
    Set-ItemProperty -LiteralPath $svc.PSPath -Name Environment -Type MultiString -Value @('SCM_VAR=scm-secret-1')
    Set-ItemProperty -LiteralPath $params.PSPath -Name AppEnvironment -Type MultiString -Value @('APP_VAR=app-secret-2')
    Set-ItemProperty -LiteralPath $params.PSPath -Name AppEnvironmentExtra -Type MultiString -Value @(
      'MEFOR_SECRETS_DIRECTORY=C:\PD\s', 'mefor_custody_directory=C:\PD\c',
      'MEFOR_STORE_KEY_PROVIDER=host', 'MEFOR_X=extra-secret-3', 'novalue-secret-4')
    $res = [ordered]@{{
      names = @(Get-ServiceEnvironmentNames -ServiceName 'Mine' -ServicesKey $root `
        -Managed @('MEFOR_SECRETS_DIRECTORY', 'MEFOR_CUSTODY_DIRECTORY', 'MEFOR_STORE_KEY_PROVIDER'))
      none = @(Get-ServiceEnvironmentNames -ServiceName 'Absent' -ServicesKey $root -Managed @())
    }}
    $res | ConvertTo-Json -Compress
  }} finally {{ Remove-Item -LiteralPath $root -Recurse -Force -ErrorAction SilentlyContinue }}
"""
    got = _json(["Get-ServiceEnvironmentNames", "Test-EnvironmentEntryNames"], body, tmp_path)
    names = got["names"] if isinstance(got["names"], list) else [got["names"]]
    joined = " | ".join(names)
    assert "Environment: SCM_VAR" in names, joined
    assert "AppEnvironment: APP_VAR" in names, joined
    assert "AppEnvironmentExtra: MEFOR_X" in names, joined
    assert not any("DIRECTORY" in n.upper() or "PROVIDER" in n for n in names), joined
    assert "secret" not in joined, f"a value was named: {joined}"
    assert len(names) == 4, joined
    assert not got["none"], got


def test_a_reinstall_refuses_a_kept_environment_before_anything_acts() -> None:
    text = _text()
    assert "[switch]$KeepServiceEnvironment" in text
    read = text.index("$KeptEnvironment = @(Get-ServiceEnvironmentNames -ServiceName $ServiceName")
    refusal = text.index("if ($KeptEnvironment -and -not $KeepServiceEnvironment) {")
    assert read < refusal
    assert "throw" in text[refusal : refusal + 300]
    assert refusal < text.index("$NssmPath = Resolve-Nssm")
    assert refusal < text.index("New-Item -ItemType Directory -Force -Path $DataDir")
