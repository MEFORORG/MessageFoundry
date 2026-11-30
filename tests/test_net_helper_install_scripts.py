# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""Static guards on the two mefor-net-helper service scripts (BACKLOG #1523, ADR 0056), and on the
service-name parameter they share with install-service.ps1 (BACKLOG #1680).

NOTHING IN CI RUNS THESE SCRIPTS. They need an elevated Windows session, a published helper binary
and an nssm.exe, so the first thing that reads them end to end is an operator on a cluster node. That
makes a few properties worth pinning from here, because the alternative to a guard is not a later
test -- it is nobody.

Three of the four are decisions that a later edit would flip without anything noticing:

1. **The installer downloads nothing and carries no copy of the ARCHIVE pin.** install-service.ps1
   owns the archive URL and its SHA-256, and ``test_service_install_manifest.py`` guards that one.
   The one 64-hex literal it may hold is the pin of the ``nssm.exe`` binary, in the shared block
   ``tests/test_nssm_pin.py`` keeps identical in the two installers (BACKLOG #2364).
2. **The installer reads [cluster.vip] through the engine, not by parsing TOML.** That is the whole
   of #1523's constraint: the helper refuses any request naming values other than its .conf's, so
   the installer's three values and the engine's three values must be the same three values, and a
   parser here would be a second DEFINITION of the block rather than a second reader of it.
3. **The uninstaller does not release the address unless asked.** On the node holding the VIP, an
   unasked release drops a live address during an uninstall, and nothing takes it over.

The fourth is a plain syntax check, which is worth its line precisely because no CI leg runs them.
"""

from __future__ import annotations

import json
import re
import shutil
import subprocess
import uuid
from pathlib import Path
from typing import Any

import pytest

import messagefoundry.service as svc
import messagefoundry.service_status as svc_status

_INSTALL_SERVICE = svc.install_script_path()
_DIR = _INSTALL_SERVICE.parent if _INSTALL_SERVICE is not None else None
_INSTALL = _DIR / "install-net-helper.ps1" if _DIR is not None else None
_UNINSTALL = _DIR / "uninstall-net-helper.ps1" if _DIR is not None else None

pytestmark = pytest.mark.skipif(
    _DIR is None,
    reason="scripts/service not locatable (off-repo / non-editable install)",
)


def _text(path: Path | None) -> str:
    assert path is not None  # narrowed by the module-level skipif
    return path.read_text(encoding="utf-8")


def _psq(value: str) -> str:
    """One PowerShell single-quoted literal. Backslashes are literal inside single quotes."""
    return "'" + value.replace("'", "''") + "'"


#: The scripts the harness parses and whose service-name parameters it binds.
_SCRIPTS = (
    "install-net-helper.ps1",
    "uninstall-net-helper.ps1",
    "install-service.ps1",
    "uninstall-service.ps1",
    "measure-store-access.ps1",
)
_SCRIPTS_PS = ", ".join(_psq(name) for name in _SCRIPTS)


# ONE pwsh PROCESS FOR THE WHOLE FILE. This test imports the engine, so tests/tooling_manifest.txt
# correctly leaves it off the path-gated tooling tier and it runs on every engine leg of every code
# PR. Measured on this box: three spawns cost 1.16s of a 1.83s file, and ci.yml records a ~2.4x
# process-spawn tax on the Windows leg. Every check here is the same operation -- Parser::ParseFile
# over a file in scripts/service/ -- so one session-scoped run answers all of them at once, and each
# test still asserts its own property with its own message.
@pytest.fixture(scope="session")
def ast_report(tmp_path_factory: pytest.TempPathFactory) -> dict[str, object]:
    if shutil.which("pwsh") is None:
        pytest.skip("SKIP (nothing run): pwsh not on PATH")
    assert _DIR is not None and _UNINSTALL is not None
    script = f"""
$ErrorActionPreference = 'Stop'
$report = @{{}}

# ParseFile parses; it never runs the file.
$parse = @{{}}
foreach ($name in @({_SCRIPTS_PS})) {{
  $path = Join-Path {_psq(str(_DIR))} $name
  $errs = $null
  $null = [System.Management.Automation.Language.Parser]::ParseFile($path, [ref]$null, [ref]$errs)
  $parse[$name] = @($errs | ForEach-Object {{ "$($_.Extent.StartLineNumber): $($_.Message)" }})
}}
$report['parse'] = $parse

# Every service-name parameter: the ValidatePattern literal it declares, and what its declaration
# ACTUALLY binds. The two are asked separately on purpose -- matching text is not a matching
# decision, and `param(...)` is the only thing that can answer the second question.
$names = @{{}}
foreach ($name in @({_SCRIPTS_PS})) {{
  $path = Join-Path {_psq(str(_DIR))} $name
  $ast = [System.Management.Automation.Language.Parser]::ParseFile($path, [ref]$null, [ref]$null)
  foreach ($p in $ast.ParamBlock.Parameters) {{
    $pname = $p.Name.VariablePath.UserPath
    if ($pname -notmatch 'ServiceName$') {{ continue }}
    $attr = @($p.Attributes | Where-Object {{ $_.TypeName.Name -eq 'ValidatePattern' }})
    $row = @{{ pattern = $null }}
    if ($attr.Count -eq 1) {{ $row['pattern'] = $attr[0].PositionalArguments[0].Value }}
    # Bind the REAL declaration, lifted verbatim out of the script's own param block.
    foreach ($probe in @(
        @{{ key = 'spaced'; value = 'MessageFoundry Prod' }},
        @{{ key = 'quoted'; value = "MessageFoundry'" }},
        @{{ key = 'trailing_lf'; value = "MessageFoundry`n" }},
        @{{ key = 'kelvin'; value = "MessageFoundr$([char]0x212A)" }},
        @{{ key = 'wildcard'; value = 'Message*' }},
        @{{ key = 'bracket'; value = 'MessageFoundr[a-z]' }})) {{
      $sb = [scriptblock]::Create("param($($p.Extent.Text))`n`$$pname")
      $splat = @{{ $pname = $probe.value }}
      try {{ $null = & $sb @splat; $row[$probe.key] = $true }}
      catch {{ $row[$probe.key] = $false }}
    }}
    $names["$name::$pname"] = $row
  }}
}}
$report['service_names'] = $names

$ast = [System.Management.Automation.Language.Parser]::ParseFile(
    {_psq(str(_UNINSTALL))}, [ref]$null, [ref]$null)
$defined = [bool]$ast.Find({{ $args[0] -is
    [System.Management.Automation.Language.FunctionDefinitionAst] -and
    $args[0].Name -eq 'Invoke-HelperRelease' }}, $true)
$calls = @($ast.FindAll({{ $args[0] -is
    [System.Management.Automation.Language.CommandAst] -and
    $args[0].CommandElements.Count -gt 0 -and
    $args[0].CommandElements[0].Extent.Text -eq 'Invoke-HelperRelease' }}, $true))
$guarded = 0
foreach ($call in $calls) {{
  $node = $call
  $ok = $false
  while ($node) {{
    if ($node -is [System.Management.Automation.Language.IfStatementAst]) {{
      foreach ($clause in $node.Clauses) {{
        # THE CONDITION MUST BE THE BARE VARIABLE. A substring match would also accept
        # `if (-not $ReleaseAddress)`, which is the inverted form of the very default this pins.
        if ($clause.Item1.PipelineElements.Count -eq 1) {{
          $expr = $clause.Item1.PipelineElements[0].Expression
          if ($expr -is [System.Management.Automation.Language.VariableExpressionAst] -and
              $expr.VariablePath.UserPath -eq 'ReleaseAddress') {{ $ok = $true }}
        }}
      }}
    }}
    $node = $node.Parent
  }}
  if ($ok) {{ $guarded++ }}
}}
$report['release'] = @{{ defined = $defined; calls = $calls.Count; guarded = $guarded }}
$report | ConvertTo-Json -Depth 5 -Compress
"""
    f = tmp_path_factory.mktemp("netguard") / f"guard-{uuid.uuid4().hex}.ps1"
    f.write_text(script, encoding="utf-8")
    proc = subprocess.run(
        ["pwsh", "-NoProfile", "-NonInteractive", "-File", str(f)],
        capture_output=True,
        text=True,
        timeout=180,
    )
    assert proc.returncode == 0, f"harness failed: {proc.stdout}\n{proc.stderr}"
    parsed = json.loads(proc.stdout.strip().splitlines()[-1])
    assert isinstance(parsed, dict)
    return parsed


# A pinned hash is 64 hex characters in a quoted literal. Matched case-insensitively so a re-pin
# written in lower case is still found.
_SHA256 = re.compile(r"""["']([0-9a-fA-F]{64})["']""")


def test_the_installer_carries_no_copy_of_the_archive_pin() -> None:
    install_service = _text(_INSTALL_SERVICE)
    # THE CONTROL FIRST. install-service.ps1 holds both, so a search that cannot find them there
    # proves nothing by finding none in the new script.
    assert "nssm.cc/release" in install_service, (
        "CONTROL FAILED: install-service.ps1 no longer holds the NSSM archive URL, so the search "
        "below is aimed at nothing -- re-aim this guard at wherever the pin moved"
    )
    archive = re.search(r'\$NssmSha256\s*=\s*"([0-9a-fA-F]{64})"', install_service)
    assert archive is not None, (
        "CONTROL FAILED: install-service.ps1 no longer holds the $NssmSha256 archive pin; re-aim"
    )
    binary = re.search(r'\$NssmExeSha256\s*=\s*"([0-9a-fA-F]{64})"', install_service)
    assert binary is not None, "CONTROL FAILED: install-service.ps1 no longer pins nssm.exe"

    helper_installer = _text(_INSTALL)
    assert "nssm.cc/release" not in helper_installer, (
        "install-net-helper.ps1 names an NSSM download URL. The archive pin belongs in "
        "install-service.ps1 alone; take -NssmPath, or find nssm on PATH."
    )
    # Every 64-hex literal here must be the binary pin, which test_nssm_pin.py keeps equal to
    # install-service.ps1's. Anything else is an unguarded second pin.
    hashes = _SHA256.findall(helper_installer)
    assert len(hashes) >= 1, (
        "CONTROL FAILED: install-net-helper.ps1 holds no 64-hex literal, not even the nssm.exe pin, "
        "so the stray-pin search below is aimed at nothing"
    )
    stray = {h.upper() for h in hashes if h.upper() != binary.group(1).upper()}
    assert not stray, (
        f"install-net-helper.ps1 carries hash literals other than the nssm.exe pin: {sorted(stray)}. "
        "The archive pin lives in install-service.ps1 only, and the helper binary's hash is "
        "-HelperSha256, supplied per build."
    )
    assert archive.group(1).upper() not in helper_installer.upper()


def test_the_installer_reads_cluster_vip_through_the_engine() -> None:
    text = _text(_INSTALL)
    assert "cluster-vip" in text, (
        "install-net-helper.ps1 no longer runs `messagefoundry cluster-vip`. That subcommand exists "
        "for this one caller (BACKLOG #1523); if the read moved, move this guard with it."
    )
    # A TOML parse would need one of these. `messagefoundry.toml` appears only as the *name* of what
    # -ServiceConfig points at, which the CLI opens -- so the file name alone is not the tell; the
    # tell is a parser.
    for parser in ("ConvertFrom-Toml", "tomlkit", "tomllib", "Import-Toml", "[Toml]"):
        assert parser not in text, (
            f"install-net-helper.ps1 parses TOML ({parser}). The helper refuses any request naming "
            "values other than its .conf's, so the installer's address/interface/mask and the "
            "engine's must be the same values -- a parser here is a second definition of "
            "[cluster.vip], not a second reader of it (BACKLOG #1523)."
        )


def test_the_uninstaller_releases_the_address_only_when_asked(
    ast_report: dict[str, object],
) -> None:
    """The release call site must sit under an ``if ($ReleaseAddress)``, un-negated.

    READ THE AST, NOT THE TEXT. The script's own prose explains the decision and names both the
    switch and the function, so a string scan would find the explanation and report compliance. The
    harness walks up from each call to its enclosing ``if`` statements and requires the condition to
    be the BARE variable -- a substring test would also pass ``if (-not $ReleaseAddress)``, which is
    the inverted form of the very default this exists to pin.
    """
    release = ast_report["release"]
    assert isinstance(release, dict)
    assert release["defined"], (
        "CONTROL FAILED: Invoke-HelperRelease is not defined in uninstall-net-helper.ps1, so a "
        "zero call count below would mean nothing -- re-aim this guard"
    )
    calls, guarded = int(release["calls"]), int(release["guarded"])
    assert calls >= 1, (
        "CONTROL FAILED: no call to Invoke-HelperRelease was found, so 'all of them are guarded' "
        "would be vacuously true -- re-aim this guard"
    )
    assert guarded == calls, (
        f"{calls - guarded} of {calls} calls to Invoke-HelperRelease are not under a bare "
        "`if ($ReleaseAddress)`. Releasing by default drops a live address during an uninstall on "
        "the node that holds the VIP, and nothing takes it over -- the helper that would have "
        "re-bound it elsewhere is what is being removed."
    )


def test_every_script_takes_the_same_service_names(ast_report: dict[str, object]) -> None:
    """Whatever one script accepts as a service name, the others must accept too.

    ONE DEFINITION, ``messagefoundry/service_status.py``'s ``_SAFE_SERVICE_NAME``, and literal copies
    of it in ``param()`` blocks, ``install-service.ps1``'s ``-ServiceName`` among them (BACKLOG #1680)
    and ``uninstall-service.ps1``'s and ``measure-store-access.ps1``'s (BACKLOG #5402),
    so the engine installer cannot register a name the helper scripts, the tray or the CLI refuse.
    The copies cannot be dot-sourced away: a PowerShell attribute argument must be a compile-time
    constant, and ``[ValidatePattern($pattern)]`` is refused at parse with
    *"Attribute argument must be a constant or a script block"*. So the copies are pinned here
    instead, which is what makes them one definition rather than six.

    The pattern is there because the helper names are interpolated into a WQL filter, where a single
    quote ends the literal. A space cannot, and a space is legal in a Windows service name -- so an
    engine installed as ``MessageFoundry Prod`` is a name the node really can carry. A tighter
    pattern on one side makes that helper installable and not removable, and it fails at parameter
    binding, before the script can explain itself.

    BOTH HALVES ARE ASKED. Equal text is not an equal decision, so the harness also BINDS each
    declaration verbatim; and "it accepts a space" would be equally true of a parameter with no
    validation at all, so the quote must still be refused.
    """
    rows = ast_report["service_names"]
    assert isinstance(rows, dict)
    expected = svc_status._SAFE_SERVICE_NAME.pattern
    assert set(rows) == {
        "install-net-helper.ps1::ServiceName",
        "install-net-helper.ps1::EngineServiceName",
        "uninstall-net-helper.ps1::ServiceName",
        "install-service.ps1::ServiceName",
        "uninstall-service.ps1::ServiceName",
        "measure-store-access.ps1::ServiceName",
    }, (
        "CONTROL FAILED: the harness found a different set of service-name parameters than this "
        f"guard was aimed at ({sorted(rows)}) -- re-aim it, do not relax it"
    )
    for key, row in sorted(rows.items()):
        assert isinstance(row, dict)
        assert row["pattern"] == expected, (
            f"{key} validates against {row['pattern']!r}, not messagefoundry/service_status.py's "
            f"_SAFE_SERVICE_NAME ({expected!r}). Every script must take the same names: a helper "
            "installed under a name one of them rejects cannot be removed by the other."
        )
        assert row["spaced"] is True, (
            f"{key} refuses 'MessageFoundry Prod' at parameter binding, and a space is legal in a "
            "Windows service name."
        )
        assert row["quoted"] is False, (
            f"CONTROL FAILED: {key} accepts a single quote. The name is interpolated into a WQL "
            "filter, where a quote ends the literal -- and an unvalidated parameter would pass the "
            "space assertion above for the wrong reason."
        )
        assert row["trailing_lf"] is False, (
            f"{key} accepts a name ending in a line feed. `$` matches before a final line feed in "
            ".NET as in Python, so the pattern must end in `\\z` (BACKLOG #1680)."
        )
        assert row["kelvin"] is False, (
            f"{key} accepts a name ending in the Kelvin sign. ValidatePattern ignores case unless "
            "Options = 'None', and a case-insensitive [A-Za-z] matches U+212A (BACKLOG #1680)."
        )
        assert row["wildcard"] is False and row["bracket"] is False, (
            f"{key} accepts a PowerShell wildcard. Get-Service expands one in -Name, so the "
            "exact-name filter would be the only guard left against another service (BACKLOG #5402)."
        )


@pytest.mark.parametrize("name", _SCRIPTS)
def test_the_script_parses(ast_report: dict[str, object], name: str) -> None:
    # No CI leg runs these scripts, so a syntax error would first show up on an operator's node
    # mid-install. Parsing is not running: ParseFile never executes the file.
    parse = ast_report["parse"]
    assert isinstance(parse, dict)
    assert name in parse, f"CONTROL FAILED: the harness did not parse {name} -- re-aim this guard"
    assert parse[name] == [], f"{name} has parse errors:\n" + "\n".join(parse[name])


# ----------------------------------------------------- BACKLOG #6308: paths, overwritten files, nssm

#: The path cmdlets the helper installer may call, each only with -LiteralPath. -Path and a
#: positional path read '[' and ']' as a wildcard. New-Item has no -LiteralPath, so it is refused.
_PATH_CMDLETS = (
    "Test-Path",
    "Copy-Item",
    "Get-Item",
    "Remove-Item",
    "Resolve-Path",
    "Get-ChildItem",
    "Get-Content",
    "Set-Content",
    "Get-Acl",
    "Set-Acl",
    "Move-Item",
    "Get-FileHash",
    "Get-AuthenticodeSignature",
)
_HELPER_LIFTED = (
    "Test-LegacyNativeArgumentPassing",
    "ConvertTo-NativeArgument",
    "Invoke-HelperNssm",
    "Get-OverwrittenFileHolders",
)
_SHARED_WITH_ENGINE = ("Test-LegacyNativeArgumentPassing", "ConvertTo-NativeArgument")


@pytest.fixture(scope="module")
def helper_report(tmp_path_factory: pytest.TempPathFactory) -> dict[str, Any]:
    """Run the helper installer's own functions over stubs, and read its top level, in one pwsh."""
    if shutil.which("pwsh") is None:
        pytest.skip("SKIP (nothing run): pwsh not on PATH")
    assert _DIR is not None and _INSTALL is not None
    root = tmp_path_factory.mktemp("helper6308")
    (root / "broad.exe").write_bytes(b"stand-in\n")
    (root / "clean.exe").write_bytes(b"stand-in\n")
    lifted = ", ".join(_psq(n) for n in _HELPER_LIFTED)
    shared = ", ".join(_psq(n) for n in _SHARED_WITH_ENGINE)
    cmdlets = ", ".join(_psq(n) for n in _PATH_CMDLETS)
    script = f"""
$ErrorActionPreference = 'Stop'
$res = @{{}}
$helper = [System.Management.Automation.Language.Parser]::ParseFile(
    {_psq(str(_INSTALL))}, [ref]$null, [ref]$null)
$engine = [System.Management.Automation.Language.Parser]::ParseFile(
    {_psq(str(_DIR / "install-service.ps1"))}, [ref]$null, [ref]$null)
function Get-Fn($tree, [string]$name) {{
  $tree.Find({{ $args[0] -is [System.Management.Automation.Language.FunctionDefinitionAst] -and
    $args[0].Name -eq $name }}, $true)
}}
$res['missing'] = @()
foreach ($n in @({lifted})) {{
  $fn = Get-Fn $helper $n
  if (-not $fn) {{ $res['missing'] += $n; continue }}
  . ([scriptblock]::Create($fn.Extent.Text))
}}
$res['shared'] = @{{}}
foreach ($n in @({shared})) {{
  $a = Get-Fn $helper $n; $b = Get-Fn $engine $n
  $res['shared'][$n] = [bool]($a -and $b -and ($a.Extent.Text -ceq $b.Extent.Text))
}}

# Stubs, defined after the lift so they win.
$calls = [Collections.Generic.List[string]]::new()
function nssm-stub {{ $calls.Add(($args -join '|')); $global:LASTEXITCODE = 0 }}
$NssmPath = 'nssm-stub'
$broadFor = @{{}}
function Get-BroadWriteHolders {{ param($Path) if ($broadFor.ContainsKey("$Path")) {{ $broadFor["$Path"] }} }}

function Invoke-Case([string]$Key, [scriptblock]$Body) {{
  $calls.Clear()
  $row = @{{ threw = $false; error = ''; value = '' }}
  try {{ $row['value'] = (@(& $Body) | ForEach-Object {{ "$_" }}) -join '||' }}
  catch {{ $row['threw'] = $true; $row['error'] = $_.Exception.Message }}
  $row['calls'] = @($calls)
  $res[$Key] = $row
}}

if ($res['missing'].Count -eq 0) {{
  $PSNativeCommandArgumentPassing = 'Standard'
  Invoke-Case 'percent' {{ Invoke-HelperNssm set Svc AppDirectory 'C:\\x\\%TEMP%\\y' }}
  Invoke-Case 'plain' {{ Invoke-HelperNssm set Svc AppDirectory 'C:\\Program Files\\X\\' }}
  $PSNativeCommandArgumentPassing = 'Legacy'
  Invoke-Case 'legacy-trailing' {{ Invoke-HelperNssm set Svc AppDirectory 'C:\\Program Files\\X\\' }}
  Invoke-Case 'legacy-root' {{ Invoke-HelperNssm set Svc AppDirectory 'D:\\' }}
  $PSNativeCommandArgumentPassing = 'Standard'
  $broadExe = Join-Path {_psq(str(root))} 'broad.exe'
  $cleanExe = Join-Path {_psq(str(root))} 'clean.exe'
  $absent = Join-Path {_psq(str(root))} 'absent.conf'
  $broadFor[$broadExe] = @('BUILTIN\\Users (Write)')
  $broadFor[$absent] = @('BUILTIN\\Users (Write)')
  Invoke-Case 'overwritten' {{ Get-OverwrittenFileHolders -Paths @($broadExe, $cleanExe, $absent) }}
  $broadFor = @{{}}
  Invoke-Case 'overwritten-clean' {{ Get-OverwrittenFileHolders -Paths @($broadExe, $cleanExe) }}
}}

# Every path cmdlet call in the script, and whether it names -LiteralPath.
$wanted = @({cmdlets})
$res['path_calls'] = @($helper.FindAll({{
    $args[0] -is [System.Management.Automation.Language.CommandAst] }}, $true) |
  Where-Object {{ $_.GetCommandName() -in ($wanted + @('New-Item')) }} |
  ForEach-Object {{
    $literal = [bool]($_.CommandElements | Where-Object {{
      $_ -is [System.Management.Automation.Language.CommandParameterAst] -and
      $_.ParameterName -eq 'LiteralPath' }})
    @{{ name = $_.GetCommandName(); literal = $literal; text = $_.Extent.Text }} }})
# Top-level order: the overwritten-file check, the stop, and the first write into the folder.
$top = @($helper.EndBlock.Statements)
function First-Offset([scriptblock]$Match) {{
  $hit = @($helper.FindAll($Match, $true) | Sort-Object {{ $_.Extent.StartOffset }})
  if ($hit.Count) {{ $hit[0].Extent.StartOffset }} else {{ -1 }}
}}
$res['order'] = @{{
  check = First-Offset {{ $args[0] -is [System.Management.Automation.Language.CommandAst] -and
    $args[0].GetCommandName() -eq 'Get-OverwrittenFileHolders' }}
  stop = First-Offset {{ $args[0] -is [System.Management.Automation.Language.CommandAst] -and
    $args[0].GetCommandName() -eq 'Stop-Service' }}
  copy = First-Offset {{ $args[0] -is [System.Management.Automation.Language.CommandAst] -and
    $args[0].GetCommandName() -eq 'Copy-Item' }}
  conf = First-Offset {{ $args[0] -is [System.Management.Automation.Language.InvokeMemberExpressionAst] -and
    $args[0].Member.Extent.Text -eq 'WriteAllLines' }}
}}
$res | ConvertTo-Json -Depth 6 -Compress
"""
    f = root / f"helper-{uuid.uuid4().hex}.ps1"
    f.write_text(script, encoding="utf-8")
    proc = subprocess.run(
        ["pwsh", "-NoProfile", "-NonInteractive", "-File", str(f)],
        capture_output=True,
        text=True,
        timeout=180,
    )
    assert proc.returncode == 0, f"harness failed: {proc.stdout}\n{proc.stderr}"
    parsed = json.loads(proc.stdout.strip().splitlines()[-1])
    assert isinstance(parsed, dict)
    return parsed


def _helper_case(report: dict[str, Any], key: str) -> dict[str, Any]:
    assert not report["missing"], f"install-net-helper.ps1 does not define {report['missing']}"
    assert key in report, f"CONTROL FAILED: the harness did not run case {key!r}"
    case = report[key]
    assert isinstance(case, dict)
    return case


def _list(value: object) -> list[str]:
    """A JSON value pwsh may have collapsed: one item comes back bare, none as null."""
    if value is None:
        return []
    if isinstance(value, str):
        return [value]
    assert isinstance(value, list), value
    return [str(v) for v in value]


def test_every_helper_path_cmdlet_takes_literal_path(helper_report: dict[str, Any]) -> None:
    calls = helper_report["path_calls"]
    calls = [calls] if isinstance(calls, dict) else list(calls or [])
    assert any(c["name"] == "Test-Path" for c in calls), (
        "CONTROL FAILED: no Test-Path call was seen"
    )
    bad = [c["text"] for c in calls if c["name"] == "New-Item" or not c["literal"]]
    assert bad == [], (
        "install-net-helper.ps1 calls a path cmdlet without -LiteralPath, which reads '[' and ']' "
        f"as a wildcard (BACKLOG #6308): {bad}"
    )


def test_helper_nssm_refuses_a_percent_before_running_nssm(helper_report: dict[str, Any]) -> None:
    plain = _helper_case(helper_report, "plain")
    assert not plain["threw"] and _list(plain["calls"]) == [
        "set|Svc|AppDirectory|C:\\Program Files\\X\\"
    ], f"positive control: a plain value must reach nssm as it is: {plain}"
    case = _helper_case(helper_report, "percent")
    assert case["threw"], "a value holding '%' reached nssm, which expands it at start"
    assert "%" in case["error"], case["error"]
    assert _list(case["calls"]) == [], f"nssm ran before the refusal: {case['calls']}"


def test_helper_nssm_escapes_for_a_legacy_host(helper_report: dict[str, Any]) -> None:
    trailing = _helper_case(helper_report, "legacy-trailing")
    assert _list(trailing["calls"]) == ["set|Svc|AppDirectory|C:\\Program Files\\X\\\\"], (
        "on a legacy host a quoted value's trailing backslash must be doubled, or nssm reads it as "
        f"escaping the closing quote: {trailing}"
    )
    root = _helper_case(helper_report, "legacy-root")
    assert _list(root["calls"]) == ["set|Svc|AppDirectory|D:\\"], root


@pytest.mark.parametrize("name", _SHARED_WITH_ENGINE)
def test_helper_escaping_is_the_engine_installers(helper_report: dict[str, Any], name: str) -> None:
    shared = helper_report["shared"]
    assert name in shared, f"CONTROL FAILED: the harness did not compare {name}"
    assert shared[name] is True, (
        f"{name} in install-net-helper.ps1 differs from install-service.ps1's. The two are one "
        "definition kept in two places; change both in the same commit."
    )


def test_an_overwritten_file_others_can_write_is_named(helper_report: dict[str, Any]) -> None:
    clean = _helper_case(helper_report, "overwritten-clean")
    assert not clean["threw"] and clean["value"] == "", f"positive control failed: {clean}"
    case = _helper_case(helper_report, "overwritten")
    assert not case["threw"], case
    lines = case["value"].split("||") if case["value"] else []
    assert len(lines) == 1, f"exactly the existing broad file must be named: {lines}"
    assert "broad.exe" in lines[0] and "BUILTIN\\Users (Write)" in lines[0], lines
    assert "absent.conf" not in case["value"], "a file that does not exist was reported"


def test_overwritten_files_are_checked_before_the_stop_and_the_writes(
    helper_report: dict[str, Any],
) -> None:
    order = helper_report["order"]
    assert min(order.values()) >= 0, f"CONTROL FAILED: a call was not found: {order}"
    assert order["check"] < order["stop"] < order["copy"] < order["conf"], (
        "the overwritten-file check must run before the helper is stopped and before any file in "
        f"the folder is written: {order}"
    )
