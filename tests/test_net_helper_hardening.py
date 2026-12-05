# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""install-net-helper.ps1's folder check, path handling and nssm arguments (BACKLOG #6184, #6308).

The helper installer copies two binaries and a .conf into a folder and has the SCM start them as
LocalSystem, so who can write there, and what reaches nssm, decide what runs as SYSTEM.

1. **An administrator RID counts only inside a machine or domain SID (#6184).** The owner arm of
   the shared ``Get-BroadWriteHolders`` took any owner whose last group was 500, 512, 518 or 519,
   whatever came before it: an AppContainer SID, a cloud SID, a malformed one, or the owner's
   untranslated NAME when ``GetOwner`` threw. ``messagefoundry/config/wiring.py``'s
   ``_is_well_known_admin_sid`` takes the RID only under ``S-1-5-21-<three sub-authorities>``, and so does the
   script now. The function is lifted out by AST and run against a stubbed ``Get-Acl``.
2. **A file the install overwrites is checked as the folder is (#6308).** Copying over a file keeps
   the file's own DACL, so a stale binary or .conf that others can write stays writable after a
   reinstall, under an administrator-only folder.
3. **Every path the installer hands to a cmdlet goes as a literal path (#6308).** A '[' or ']' in a
   -Path argument is a wildcard, so a bracketed folder named a different file or none. Read from the
   AST: every path cmdlet call carries ``-LiteralPath``, and ``New-Item``, which has none, is gone.
4. **What reaches nssm is what was checked (#6308).** A '%' in the install folder is refused before
   anything acts, since nssm and the SCM expand ``%NAME%``; and each argument is escaped for a
   legacy host, as install-service.ps1's ``Invoke-Nssm`` does, so a trailing backslash cannot eat
   the closing quote on Windows PowerShell 5.1.

Every refusal has a positive control beside it.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import uuid
from pathlib import Path
from typing import Any

import pytest

import messagefoundry.service as svc

_INSTALL_SERVICE = svc.install_script_path()
_DIR = _INSTALL_SERVICE.parent if _INSTALL_SERVICE is not None else None

pytestmark = pytest.mark.skipif(
    _DIR is None,
    reason="scripts/service not locatable (off-repo / non-editable install)",
)

_FUNCTIONS = (
    "Get-BroadWriteHolders",
    "Get-NssmHomeProblem",
    "Get-InstallWriteHolders",
    "Assert-NoNssmExpansion",
    "Test-LegacyNativeArgumentPassing",
    "ConvertTo-NativeArgument",
    "Invoke-HelperNssm",
)

# (case, owner SID GetOwner returns or None when it throws, the owner's text, refused?)
_OWNER_CASES: tuple[tuple[str, str | None, str, bool], ...] = (
    ("rid-500", "S-1-5-21-1111-2222-3333-500", "HOST\\Administrator", False),
    ("rid-512", "S-1-5-21-1111-2222-3333-512", "DOM\\Domain Admins", False),
    ("rid-518", "S-1-5-21-1111-2222-3333-518", "DOM\\Schema Admins", False),
    ("rid-519", "S-1-5-21-1111-2222-3333-519", "DOM\\Enterprise Admins", False),
    ("administrators", "S-1-5-32-544", "BUILTIN\\Administrators", False),
    ("system", "S-1-5-18", "NT AUTHORITY\\SYSTEM", False),
    ("untranslated-domain-sid", None, "S-1-5-21-1111-2222-3333-500", False),
    ("user", "S-1-5-21-1111-2222-3333-1001", "HOST\\op", True),
    ("appcontainer-500", "S-1-15-2-1-2-3-4-5-6-500", "APPLICATION PACKAGE\\x", True),
    ("cloud-512", "S-1-12-1-1111-2222-3333-512", "AzureAD\\x", True),
    ("short-domain-500", "S-1-5-21-1111-2222-500", "?", True),
    ("long-domain-519", "S-1-5-21-1-2-3-4-519", "?", True),
    ("untranslated-name-500", None, "CONTOSO\\svc-500", True),
    ("untranslated-other-518", None, "S-1-15-2-518", True),
)

# The files the install overwrites, in the order the file cases below index them.
_TARGETS = ("mefor-net-helper.exe", "nssm.exe", "mefor-net-helper.conf")

# Cmdlets that read or write a path and have a -LiteralPath form. Every call of one in the installer
# must use it. Join-Path and Split-Path are left out: they only compute a string and touch no file.
_PATH_CMDLETS = (
    "Test-Path",
    "Copy-Item",
    "Get-Item",
    "Remove-Item",
    "Move-Item",
    "Get-Acl",
    "Set-Acl",
    "Get-AuthenticodeSignature",
    "Resolve-Path",
    "Get-ChildItem",
    "Get-Content",
    "Set-Content",
    "Get-FileHash",
    "Get-ItemProperty",
)


def _path(name: str) -> Path:
    assert _DIR is not None  # narrowed by the module-level skipif
    return _DIR / name


def _psq(value: str) -> str:
    """One PowerShell single-quoted literal. Backslashes are literal inside single quotes."""
    return "'" + value.replace("'", "''") + "'"


def _lift() -> list[str]:
    """PowerShell lines that define each of _FUNCTIONS from install-net-helper.ps1, as written.

    A function the script does not define is recorded in $res['missing'] rather than thrown, so each
    test reports its own property.
    """
    names = ", ".join(_psq(n) for n in _FUNCTIONS)
    return [
        "  $res = @{ missing = @() }",
        "  $parseErrors = $null",
        "  $tree = [System.Management.Automation.Language.Parser]::ParseFile("
        f"{_psq(str(_path('install-net-helper.ps1')))}, [ref]$null, [ref]$parseErrors)",
        # A partial tree can miss a function or a call the parser dropped, and pass.
        '  if ($parseErrors) { throw "install-net-helper.ps1 does not parse: $($parseErrors[0].Message)" }',
        f"  foreach ($n in @({names})) {{",
        "    $fn = $tree.Find({ $args[0] -is "
        "[System.Management.Automation.Language.FunctionDefinitionAst] -and "
        "$args[0].Name -eq $n }, $true)",
        "    if ($fn) { . ([scriptblock]::Create($fn.Extent.Text)) } else { $res['missing'] += $n }",
        "  }",
    ]


def _run(host: str, lines: list[str], tmp_path: Path) -> dict[str, Any]:
    script = tmp_path / f"harness-{uuid.uuid4().hex}.ps1"
    # A BOM, so Windows PowerShell 5.1 reads the file as UTF-8 and not as the ANSI code page.
    script.write_text("\n".join(lines), encoding="utf-8-sig")
    env = dict(os.environ)
    if host == "powershell":
        # A module path inherited from PowerShell 7 points 5.1 at 7's modules, and its built-in
        # modules then fail to load; test_service_install_manifest._run drops it for the same reason.
        env.pop("PSModulePath", None)
    proc = subprocess.run(
        [host, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", str(script)],
        capture_output=True,
        text=True,
        timeout=180,
        env=env,
    )
    assert proc.returncode == 0, f"harness failed:\n{(proc.stderr + proc.stdout)[:3000]}"
    parsed = json.loads(proc.stdout.strip().splitlines()[-1])
    assert isinstance(parsed, dict)
    return parsed


@pytest.fixture(scope="module")
def report(tmp_path_factory: pytest.TempPathFactory) -> dict[str, Any]:
    """Every owner case, every file case and the AST facts, in ONE pwsh process."""
    if shutil.which("pwsh") is None:
        pytest.skip("SKIP (nothing run): pwsh not on PATH")
    root = tmp_path_factory.mktemp("nethelper")
    folder = root / "install"
    folder.mkdir()
    targets = [folder / name for name in _TARGETS]
    for target in targets:
        target.write_bytes(b"stand-in\n")
    # Left by an earlier install: not a file this install writes, but one the helper would load.
    dll = folder / "version.dll"
    dll.write_bytes(b"stand-in\n")
    absent = folder / "absent.exe"

    owner_rows = "\n".join(
        f"    @{{ key = {_psq(key)}; sid = {'$null' if sid is None else _psq(sid)}; "
        f"text = {_psq(text)} }},"
        for key, sid, text, _ in _OWNER_CASES
    ).rstrip(",")
    cmdlets = ", ".join(_psq(c) for c in _PATH_CMDLETS)
    lines = ["& {", "  $ErrorActionPreference = 'Stop'", *_lift()]
    lines += [
        # --- #6184: the real Get-BroadWriteHolders over a stubbed Get-Acl. The owner is all it sees:
        # the DACL is empty, so whatever comes back is the owner arm's answer.
        "  $aclFor = @{}",
        "  function Get-Acl {",
        "    param($LiteralPath, $ErrorAction)",
        '    $case = $aclFor["$LiteralPath"]',
        "    $o = [pscustomobject]@{ Owner = $case.text; Access = @(); OwnerSid = $case.sid }",
        "    $o | Add-Member -MemberType ScriptMethod -Name GetOwner -Value {",
        "      param($type)",
        "      if ($null -eq $this.OwnerSid) { throw 'the owner SID could not be read' }",
        "      [pscustomobject]@{ Value = $this.OwnerSid } }",
        "    $o",
        "  }",
        "  $res['owner'] = @{}",
        "  foreach ($row in @(",
        owner_rows,
        "  )) {",
        "    $p = 'C:\\stub\\' + $row.key",
        "    $aclFor[$p] = $row",
        "    $res['owner'][$row.key] = try { @(Get-BroadWriteHolders -Path $p) -join '; ' }",
        "      catch { 'THREW: ' + $_.Exception.Message }",
        "  }",
        # --- #6308: a file the install overwrites. The ACL reading is set per path from here on.
        "  $broadFor = @{}",
        "  function Get-BroadWriteHolders {",
        '    param($Path) if ($broadFor.ContainsKey("$Path")) { $broadFor["$Path"] } }',
        f"  $folder = {_psq(str(folder))}",
        "  $files = @(" + ", ".join(_psq(str(t)) for t in targets) + ")",
        f"  $absent = {_psq(str(absent))}",
        f"  $dll = {_psq(str(dll))}",
        f"  $parent = {_psq(str(root))}",
        "  function Invoke-FileCase([string]$Key, [hashtable]$Broad) {",
        "    $broadFor = $Broad",
        "    $res['files'][$Key] = try {",
        "      @(Get-InstallWriteHolders -Folder $folder -Files (@($files) + @($absent))) -join '; '",
        "    } catch { 'THREW: ' + $_.Exception.Message }",
        "  }",
        "  $res['files'] = @{}",
        "  Invoke-FileCase 'clean' @{}",
        "  Invoke-FileCase 'folder' @{ $folder = @('BUILTIN\\Users (Write)') }",
        "  Invoke-FileCase 'exe' @{ $files[0] = @('BUILTIN\\Users (Modify)') }",
        "  Invoke-FileCase 'nssm' @{ $files[1] = @('DOMAIN\\op (FullControl)') }",
        "  Invoke-FileCase 'conf' @{ $files[2] = @('Everyone (Write)') }",
        "  Invoke-FileCase 'absent' @{ $absent = @('Everyone (Write)') }",
        "  Invoke-FileCase 'dll' @{ $dll = @('BUILTIN\\Users (Modify)') }",
        "  Invoke-FileCase 'parent' @{ $parent = @('BUILTIN\\Users (DeleteSubdirectoriesAndFiles)') }",
        # A folder whose contents cannot be listed: the listing is stubbed to fail, and the folder's
        # own finding must still be reported beside it.
        "  $listMode = 'real'",
        "  function Get-ChildItem {",
        "    param($LiteralPath, [switch]$Recurse, [switch]$Force, $ErrorAction)",
        "    if ($listMode -eq 'throw') { throw 'listing denied' }",
        "    if ($listMode -eq 'empty') { return }",
        "    Microsoft.PowerShell.Management\\Get-ChildItem -LiteralPath $LiteralPath "
        "-Recurse:$Recurse -Force:$Force -ErrorAction Stop",
        "  }",
        "  $listMode = 'throw'",
        "  Invoke-FileCase 'unlisted' @{ $folder = @('BUILTIN\\Users (Write)') }",
        # A drive root as the install folder: its own ACL is read, though the walk stops below it.
        "  $listMode = 'empty'",
        "  $root = [IO.Path]::GetPathRoot($folder)",
        "  $res['root'] = $root",
        "  $broadFor = @{ $root = @('NT AUTHORITY\\Authenticated Users (AppendData)') }",
        "  $res['files']['root'] = try {",
        "    Get-InstallWriteHolders -Folder $root -Files @((Join-Path $root 'nssm.exe'))",
        "  } catch { 'THREW: ' + $_.Exception.Message }",
        "  $listMode = 'real'",
        # --- the top level, read from the AST; the same reading of a snippet is the control.
        "  $readCommands = { param($t) @($t.FindAll({",
        "      $args[0] -is [System.Management.Automation.Language.CommandAst] }, $true) |",
        "    Where-Object { $_.CommandElements.Count -gt 0 } |",
        "    ForEach-Object {",
        "      $params = @($_.CommandElements | Where-Object {",
        "        $_ -is [System.Management.Automation.Language.CommandParameterAst] } |",
        "        ForEach-Object { $_.ParameterName })",
        "      @{ name = $_.GetCommandName(); text = $_.Extent.Text; offset = $_.Extent.StartOffset;",
        "         params = $params; line = $_.Extent.StartLineNumber } }) }",
        "  $commands = & $readCommands $tree",
        "  $snippet = [System.Management.Automation.Language.Parser]::ParseInput(",
        "    'Test-Path $a; Copy-Item $a $b; Get-Item -Path $a; Test-Path -LiteralPath $a',",
        "    [ref]$null, [ref]$null)",
        "  $res['control'] = & $readCommands $snippet",
        "  $functions = @($tree.FindAll({",
        "      $args[0] -is [System.Management.Automation.Language.FunctionDefinitionAst] }, $true) |",
        "    ForEach-Object { @{ start = $_.Extent.StartOffset; end = $_.Extent.EndOffset } })",
        "  $res['commands'] = $commands",
        "  $res['functions'] = $functions",
        f"  $res['path_cmdlets'] = @({cmdlets})",
        "  $res | ConvertTo-Json -Depth 8 -Compress",
        "}",
    ]
    out = _run("pwsh", lines, root)
    out["_files"] = [str(t) for t in targets]
    out["_dll"] = str(dll)
    out["_parent"] = str(root)
    return out


def _missing(report: dict[str, Any], *names: str) -> None:
    missing = [n for n in names if n in report["missing"]]
    assert not missing, f"install-net-helper.ps1 does not define {missing}"


# ------------------------------------------------------------------ #6184: the owner arm


# Windows only: the real Get-BroadWriteHolders evaluates [Security.AccessControl.FileSystemRights],
# and the repository's other real-ACL tests are limited to win32 too.
@pytest.mark.skipif(sys.platform != "win32", reason="the folder check runs on Windows only")
@pytest.mark.parametrize(("key", "sid", "text", "refused"), _OWNER_CASES)
def test_an_admin_rid_counts_only_inside_a_machine_or_domain_sid(
    report: dict[str, Any], key: str, sid: str | None, text: str, refused: bool
) -> None:
    _missing(report, "Get-BroadWriteHolders")
    got = str(report["owner"][key])
    assert not got.startswith("THREW"), f"{key}: {got}"
    if refused:
        assert "(owner, so implicitly WRITE_DAC)" in got, (
            f"{key}: an owner {sid or text!r} was taken as an administrator. Only S-1-5-21 with "
            "three sub-authorities, then 500, 512, 518 or 519, is one (wiring.py "
            "_is_well_known_admin_sid)."
        )
        assert text in got, f"{key}: the refusal does not name the owner: {got}"
    else:
        assert got == "", f"positive control {key}: an administrator owner was refused: {got}"


# ------------------------------------------------------- #6308: files the install overwrites


def test_a_file_the_install_overwrites_is_checked_as_the_folder_is(
    report: dict[str, Any],
) -> None:
    _missing(report, "Get-InstallWriteHolders")
    files = report["files"]
    assert files["clean"] == "", f"positive control: a clean folder was refused: {files['clean']}"
    assert "BUILTIN\\Users (Write)" in str(files["folder"]), files["folder"]
    for key, index, who in (
        ("exe", 0, "BUILTIN\\Users (Modify)"),
        ("nssm", 1, "DOMAIN\\op (FullControl)"),
        ("conf", 2, "Everyone (Write)"),
    ):
        got = str(files[key])
        assert who in got, f"{key}: a file others can write was not reported: {got!r}"
        assert report["_files"][index] in got, f"{key}: the report does not name the file: {got}"
    # A file that is not there yet is not read before the copy. What the copy creates is not read
    # after it either; that is an open limit of this check, not a property it pins.
    assert files["absent"] == "", f"a file that does not exist was reported: {files['absent']}"
    # Every existing item counts, not only the three this install writes.
    assert "BUILTIN\\Users (Modify)" in str(files["dll"]), files["dll"]
    assert report["_dll"] in str(files["dll"]), files["dll"]
    # And every folder above: whoever can rename one can swap the install folder whole.
    assert "DeleteSubdirectoriesAndFiles" in str(files["parent"]), files["parent"]
    assert report["_parent"] in str(files["parent"]), files["parent"]


def test_a_folder_that_cannot_be_listed_is_a_finding_and_the_rest_is_still_read(
    report: dict[str, Any],
) -> None:
    got = str(report["files"]["unlisted"])
    assert "could not be listed" in got, f"a listing failure passed as a clean folder: {got!r}"
    assert "BUILTIN\\Users (Write)" in got, (
        f"the listing failure hid the folder's own finding: {got!r}"
    )


# Windows only: the installer runs on Windows alone, and a drive root is a Windows path. On Linux the
# root is '/', and the read threw an invalid "path" argument there (ubuntu runner, 2026-12-03). That
# is not a path the installer can be given.
@pytest.mark.skipif(sys.platform != "win32", reason="a drive root is a Windows path")
def test_a_drive_root_install_folder_is_read_itself(report: dict[str, Any]) -> None:
    """Get-NssmHomeProblem's walk stops below a drive root, so the root is read on its own."""
    got = str(report["files"]["root"])
    assert "Authenticated Users (AppendData)" in got, f"the drive root was not read: {got!r}"
    assert str(report["root"]) in got, got


def _top(report: dict[str, Any]) -> list[dict[str, Any]]:
    spans = [(int(f["start"]), int(f["end"])) for f in report["functions"]]
    return [c for c in report["commands"] if not any(s <= int(c["offset"]) < e for s, e in spans)]


def _first(commands: list[dict[str, Any]], name: str, *needles: str) -> int:
    hits = [
        int(c["offset"])
        for c in commands
        if c.get("name") == name and all(n in str(c["text"]) for n in needles)
    ]
    assert hits, f"no top-level call of {name} naming {needles}"
    return min(hits)


def test_the_file_check_runs_before_anything_is_stopped(report: dict[str, Any]) -> None:
    top = _top(report)
    check = _first(
        top, "Get-InstallWriteHolders", "$InstallDir", "$TargetExe", "$TargetNssm", "$ConfPath"
    )
    assert check < _first(top, "Stop-Service"), (
        "the files are checked only after the running helper is stopped"
    )
    assert check < _first(top, "Copy-Item"), "the files are checked after they are overwritten"


# ---------------------------------------------------------------- #6308: literal paths


def test_every_path_cmdlet_takes_a_literal_path(report: dict[str, Any]) -> None:
    cmdlets = set(report["path_cmdlets"])
    # THE CONTROL FIRST: the same reading of a snippet must flag a positional path and a -Path,
    # and pass a -LiteralPath, or a clean result below proves nothing.
    control = [(c["name"], "LiteralPath" in c["params"]) for c in report["control"]]
    assert control == [
        ("Test-Path", False),
        ("Copy-Item", False),
        ("Get-Item", False),
        ("Test-Path", True),
    ], f"CONTROL FAILED: the parameter reading cannot tell the forms apart: {control}"
    calls = [c for c in report["commands"] if c.get("name") in cmdlets]
    assert calls, "CONTROL FAILED: no path cmdlet found in install-net-helper.ps1"
    loose = [f"line {c['line']}: {c['text']}" for c in calls if "LiteralPath" not in c["params"]]
    assert not loose, (
        "these calls take a -Path, where '[' and ']' are wildcards, so a bracketed folder names a "
        "different file or none:\n" + "\n".join(loose)
    )
    assert report["commands"], "CONTROL FAILED: no command read from install-net-helper.ps1"
    new_item = [
        f"line {c['line']}: {c['text']}" for c in report["commands"] if c.get("name") == "New-Item"
    ]
    assert not new_item, f"New-Item has no -LiteralPath: {new_item}"


# --------------------------------------------------------------- #6308: what reaches nssm


def test_a_percent_in_the_install_folder_is_refused_before_anything_acts(
    report: dict[str, Any],
) -> None:
    _missing(report, "Assert-NoNssmExpansion")
    top = _top(report)
    guard = _first(top, "Assert-NoNssmExpansion", "$InstallDir")
    assert guard < _first(top, "Stop-Service"), "a '%' is refused only after the helper is stopped"
    assert guard < _first(top, "Invoke-HelperNssm"), "a '%' reaches nssm before it is refused"
    # The folder is made by a .NET member call, which is not a command, so it is found in the text.
    # PowerShell's extent offsets count characters as read, CRLF included, so the file is read
    # with newline="" to keep the two counts the same.
    text = _path("install-net-helper.ps1").read_text(encoding="utf-8", newline="")
    make = text.index("[IO.Directory]::CreateDirectory($InstallDir)")
    assert guard < make, "the folder is made before a '%' in its path is refused"


@pytest.mark.skipif(sys.platform != "win32", reason="the legacy host is Windows PowerShell")
@pytest.mark.parametrize("host", ["pwsh", "powershell"])
def test_each_nssm_argument_reaches_nssm_whole(host: str, tmp_path: Path) -> None:
    """Invoke-HelperNssm runs an echo in nssm's place. Windows PowerShell 5.1 quotes an argument
    with a space and leaves its trailing backslash in front of the closing quote, which the
    program's parser reads as an escaped quote."""
    if shutil.which(host) is None:
        pytest.skip(f"SKIP (nothing run): {host} not on PATH")
    echo = tmp_path / "echo.py"
    echo.write_text("import sys, json; print(json.dumps(sys.argv[1:]))\n", encoding="utf-8")
    values = ["C:\\Mefor Helper\\", "D:\\", "C:\\Program Files\\x\\net-helper.log"]
    args = _psq(str(echo)) + " set Svc " + " ".join(_psq(v) for v in values)
    lines = ["& {", "  $ErrorActionPreference = 'Stop'", *_lift()]
    lines += [
        f"  $NssmPath = {_psq(sys.executable)}",
        "  $res['legacy'] = Test-LegacyNativeArgumentPassing",
        f"  $res['sent'] = @(Invoke-HelperNssm {args}) -join ''",
        # The raw arm: the same arguments handed over unescaped, as the script used to.
        f"  $res['raw'] = @(& $NssmPath {args}) -join ''",
        "  $res | ConvertTo-Json -Depth 4 -Compress",
        "}",
    ]
    got = _run(host, lines, tmp_path)
    _missing(got, "Invoke-HelperNssm", "Test-LegacyNativeArgumentPassing")
    assert json.loads(str(got["sent"])) == ["set", "Svc", *values], got
    if host == "powershell":
        # The positive control: on 5.1 the unescaped arguments do NOT arrive whole, so this
        # instrument can see the defect the escape removes.
        assert got["legacy"] is True, got
        assert json.loads(str(got["raw"])) != ["set", "Svc", *values], got
