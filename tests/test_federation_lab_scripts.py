# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""The federation lab scripts' pure logic (BACKLOG #274, the ADR 0142 lab cells L6a, L9, L18).

``scripts/research/federation-lab/Set-FederationLab.ps1`` runs once, by hand, on MEFORHV01, and
``Run-274-LabCells.ps1`` inside the engine VM. A defect in their pure parts would show only on that
run, so these cases lift those functions out by the PowerShell AST, as
``tests/test_dpapi_reboot_spike_judge.py`` does, and run them as written: the service config the
lab engine is given (its key names checked against the settings models), the AD FS endpoint and
farm readings, the redirect URI that must follow the chosen port, the marker test that keeps
-Undo off pre-existing objects, and the three cell verdicts.

They need pwsh, and nothing of Windows or Hyper-V.
"""

from __future__ import annotations

import json
import shutil
import subprocess
import tomllib
from pathlib import Path

import pytest
from pydantic import BaseModel

from messagefoundry.config.settings import (
    ApiSettings,
    AuthSettings,
    SecuritySettings,
    StoreSettings,
    load_settings,
)
from messagefoundry.config.wiring import load_config
from messagefoundry.store.keyprovider import provider_reads_a_configured_key

_REPO = Path(__file__).resolve().parents[1]
_DIR = _REPO / "scripts" / "research" / "federation-lab"
_SETUP = _DIR / "Set-FederationLab.ps1"
_RUNNER = _DIR / "Run-274-LabCells.ps1"
_PWSH = shutil.which("pwsh")

pytestmark = pytest.mark.skipif(_PWSH is None, reason="pwsh not on PATH")

# Lifts the named top-level functions out of a script without running its top level, which is a
# circuit breaker. A parse error anywhere in the script fails here, since no CI leg runs it.
_LIFT = r"""
param([string]$Script)
$ErrorActionPreference = 'Stop'
$errors = $null
$tree = [System.Management.Automation.Language.Parser]::ParseFile($Script, [ref]$null, [ref]$errors)
if ($errors.Count -ne 0) { throw "the script does not parse: $($errors[0].Message)" }
$top = @($tree.EndBlock.Statements)
foreach ($n in FUNCTIONS) {
    $f = @($top | Where-Object { $_ -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $_.Name -eq $n })
    if ($f.Count -ne 1) { throw "the script defines $n $($f.Count) times at top level" }
    . ([scriptblock]::Create($f[0].Extent.Text))
}
"""


def _run(script: Path, functions: tuple[str, ...], body: str, tmp_path: Path) -> str:
    assert _PWSH is not None
    driver = tmp_path / "driver.ps1"
    names = "@(" + ", ".join(f"'{f}'" for f in functions) + ")"
    driver.write_text(_LIFT.replace("FUNCTIONS", names) + body, encoding="utf-8")
    proc = subprocess.run(
        [_PWSH, "-NoProfile", "-NonInteractive", "-File", str(driver), "-Script", str(script)],
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    return proc.stdout


_SETUP_FUNCS = (
    "Get-RedirectUri",
    "Get-AdfsEndpoints",
    "Get-AdfsPrimaryVerdict",
    "ConvertFrom-AdfsDiscovery",
    "ConvertTo-TomlString",
    "ConvertTo-TomlList",
    "ConvertTo-LabServiceToml",
    "ConvertTo-LabConnectionsToml",
)

_TOML_BODY = r"""
$e = Get-AdfsEndpoints 'FS.lab.mefor.internal.'
ConvertTo-LabServiceToml @{
    StorePath = 'C:/mefor-274lab/data/messagefoundry.db'; Port = 8775
    DcFqdn = 'dc01.lab.mefor.internal'; Domain = 'lab.mefor.internal'; DomainDn = 'DC=lab,DC=mefor,DC=internal'
    BindDn = 'CN=svc-fedlab-bind,OU=MEFOR-FEDLAB-274,DC=lab,DC=mefor,DC=internal'; Endpoints = $e
    ClientId = '00000000-0000-4000-8000-000000000000'
    AmrAsMfa = 'http://schemas.microsoft.com/ws/2008/06/identity/authenticationmethod/password'
}
"""


def test_service_config_keys_are_real_settings(tmp_path: Path) -> None:
    doc = tomllib.loads(_run(_SETUP, _SETUP_FUNCS, _TOML_BODY, tmp_path))
    models: dict[str, type[BaseModel]] = {
        "store": StoreSettings,
        "api": ApiSettings,
        "security": SecuritySettings,
        "auth": AuthSettings,
    }
    assert set(doc) == set(models)
    for section, model in models.items():
        unknown = set(doc[section]) - set(model.model_fields)
        assert not unknown, (section, unknown)
    auth = doc["auth"]
    # The redirect origin follows the chosen port, never a default 8765.
    assert doc["security"]["web_console_public_address"] == "https://localhost:8775"
    assert doc["api"]["port"] == 8775
    assert auth["oidc_issuer"] == "https://fs.lab.mefor.internal/adfs"
    assert auth["oidc_allowed_endpoints"] == ["fs.lab.mefor.internal"]
    assert auth["oidc_allowed_username_domains"] == ["lab.mefor.internal"]
    assert auth["ad_server"] == "ldaps://dc01.lab.mefor.internal:636"
    # No secret is written into the file; both come from the environment.
    assert "oidc_client_secret" not in auth
    assert "ad_bind_password" not in auth


def test_service_config_loads_with_the_secrets_start_engine_sets(tmp_path: Path) -> None:
    # The engine's own loader, with the two variables start-engine.ps1 sets (synthetic values), so
    # a settings cross-field refusal shows here rather than at the lab's first start. Refusals
    # outside the settings load (serve's other start gates) are not covered.
    config = tmp_path / "messagefoundry.toml"
    config.write_text(_run(_SETUP, _SETUP_FUNCS, _TOML_BODY, tmp_path), encoding="utf-8")
    env = {
        "MEFOR_AUTH_AD_BIND_PASSWORD": "synthetic-not-a-secret",
        "MEFOR_AUTH_OIDC_CLIENT_SECRET": "synthetic-not-a-secret",
    }
    settings = load_settings(config_path=config, environ=env, default_file=False)
    assert settings.auth.oidc_enabled
    assert settings.api.public_origin == "https://localhost:8775"
    # serve and provision-admin also run the keyless at-rest gate, which load_settings does not;
    # this is that gate's own test for "keyed".
    assert provider_reads_a_configured_key(settings.store)


def test_lab_config_graph_loads(tmp_path: Path) -> None:
    # serve refuses a graph with no connection; the one placeholder outbound must load.
    outbox = (tmp_path / "outbox").as_posix()
    config = tmp_path / "config"
    config.mkdir()
    text = _run(_SETUP, _SETUP_FUNCS, f"ConvertTo-LabConnectionsToml '{outbox}'\n", tmp_path)
    (config / "connections.toml").write_text(text, encoding="utf-8")
    registry = load_config(config)
    assert not registry.declares_no_connections


def test_redirect_uri_follows_the_port(tmp_path: Path) -> None:
    out = _run(_SETUP, _SETUP_FUNCS, "Get-RedirectUri 8775\n", tmp_path).split()
    assert out == ["https://localhost:8775/ui/oidc/callback"]


def test_adfs_primary_verdict(tmp_path: Path) -> None:
    out = _run(
        _SETUP,
        _SETUP_FUNCS,
        r"""
$cases = @(
    @{ Role = 'PrimaryComputer'; PrimaryComputerName = '' },
    @{ Role = ''; PrimaryComputerName = '' },
    @{ Role = 'SecondaryComputer'; PrimaryComputerName = 'ADFS02.lab.mefor.internal' },
    @{ Role = 'SecondaryComputer'; PrimaryComputerName = '' },
    @{ Role = 'Odd'; PrimaryComputerName = '' }
)
foreach ($c in $cases) { '[' + (Get-AdfsPrimaryVerdict ([pscustomobject]$c) 'ADFS01') + ']' }
""",
        tmp_path,
    ).splitlines()
    assert out[0] == "[]"
    assert out[1] == "[]"
    assert out[2].startswith("[STOP") and "-AdfsVm ADFS02;" in out[2]
    assert out[3].startswith("[STOP") and "names no primary" in out[3]
    assert out[4].startswith("[STOP") and "'Odd'" in out[4]


def test_discovery_must_stay_https_on_the_service_host(tmp_path: Path) -> None:
    out = _run(
        _SETUP,
        _SETUP_FUNCS,
        r"""
function Doc($iss, $auth, $tok, $jwks) { [pscustomobject]@{ issuer = $iss; authorization_endpoint = $auth; token_endpoint = $tok; jwks_uri = $jwks } }
$h = 'https://fs.lab.mefor.internal/adfs'
$good = Doc $h "$h/oauth2/authorize/" "$h/oauth2/token/" "$h/discovery/keys"
(ConvertFrom-AdfsDiscovery $good 'fs.lab.mefor.internal') | ConvertTo-Json -Compress
foreach ($bad in @(
    (Doc 'http://fs.lab.mefor.internal/adfs' "$h/oauth2/authorize/" "$h/oauth2/token/" "$h/discovery/keys"),
    (Doc $h "$h/oauth2/authorize/" 'https://other.example/adfs/oauth2/token/' "$h/discovery/keys"),
    (Doc $h "$h/oauth2/authorize/" "$h/oauth2/token/" '')
)) {
    try { ConvertFrom-AdfsDiscovery $bad 'fs.lab.mefor.internal' | Out-Null; 'ACCEPTED' } catch { 'REFUSED ' + $_.Exception.Message }
}
try { Get-AdfsEndpoints 'not a host' | Out-Null; 'ACCEPTED' } catch { 'REFUSED' }
""",
        tmp_path,
    ).splitlines()
    good = json.loads(out[0])
    assert good["Issuer"] == "https://fs.lab.mefor.internal/adfs"
    assert good["Host"] == "fs.lab.mefor.internal"
    assert out[1].startswith("REFUSED") and "Issuer" in out[1]
    assert out[2].startswith("REFUSED") and "Token" in out[2]
    assert out[3].startswith("REFUSED") and "Jwks" in out[3]
    assert out[4] == "REFUSED"


def test_cell_verdicts(tmp_path: Path) -> None:
    out = _run(
        _RUNNER,
        ("Get-L6aVerdict", "Get-L9Verdict", "Get-L18Verdict"),
        r"""
Get-L6aVerdict $true $true $true
Get-L6aVerdict $true $true $false
Get-L9Verdict $false $false $true $true $true $true 'idp'
Get-L9Verdict $true $true $false $false $false $false 'not-reached'
Get-L9Verdict $true $true $true $true $true $true 'idp'
Get-L9Verdict $true $true $true $true $true $false 'permanent-403'
Get-L18Verdict $false $true $true
Get-L18Verdict $true $true $true
Get-L18Verdict $false $false $true
Get-L18Verdict $false $true $false
Get-L9Verdict $false $true $true $true $true $true 'idp'
Get-L9Verdict $true $true $true $false $false $false 'not-reached'
Get-L9Verdict $true $true $true $true $false $true 'none'
""",
        tmp_path,
    ).splitlines()
    assert out[0] == "PASS"
    assert out[1].startswith("FAIL")
    assert out[2] == "FAIL - jdoe could not step up"
    # psmith never signing in at the IdP is not a step-up result either way.
    assert out[3].startswith("INCONCLUSIVE")
    assert out[4] == "REPORTED - psmith CAN step up (via idp)"
    assert out[5].startswith("REPORTED - psmith CANNOT step up")
    assert out[6] == "PASS"
    # A minted session wins over every other reading.
    assert "ARCHITECTURE-INVALIDATING" in out[7]
    assert out[8] == "FAIL - see the detail lines"
    assert out[9] == "FAIL - see the detail lines"
    # A write that went through with no prompt is a missing gate, not a failed step-up.
    assert "no step-up gate" in out[10]
    # psmith refused by the engine at sign-in never reached a step-up.
    assert out[11].startswith("INCONCLUSIVE") and "no session" in out[11]
    # psmith's write going through with no prompt is a missing gate too, never "CAN step up".
    assert "no step-up gate" in out[12] and "psmith" in out[12]


_GUEST_BODIES = (
    "ReadDirectory",
    "DirectoryBody",
    "AdfsFarmBody",
    "AdfsAppBody",
    "EngineReadBody",
    "EngineFolderBody",
    "EngineBody",
)

_PARSE_BODIES = r"""
param([string]$Script)
$ErrorActionPreference = 'Stop'
$errors = $null
$tree = [System.Management.Automation.Language.Parser]::ParseFile($Script, [ref]$null, [ref]$errors)
if ($errors.Count -ne 0) { throw "the script does not parse: $($errors[0].Message)" }
$top = @($tree.EndBlock.Statements)
function Text([string]$n) {
    $a = @($top | Where-Object { $_ -is [System.Management.Automation.Language.AssignmentStatementAst] -and $_.Left.Extent.Text -eq "`$$n" })
    if ($a.Count -ne 1) { throw "the script assigns `$$n $($a.Count) times at top level" }
    $a[0].Right.Expression.Value
}
$prelude = Text 'GuestPrelude'
foreach ($n in @(NAMES)) {
    $e = $null
    [void][System.Management.Automation.Language.Parser]::ParseInput($prelude + "`n" + (Text $n), [ref]$null, [ref]$e)
    "$n $($e.Count)"
}
$e = $null
[void][System.Management.Automation.Language.Parser]::ParseInput((Text 'StartEngineScript'), [ref]$null, [ref]$e)
"StartEngineScript $($e.Count)"
"""


def test_guest_bodies_parse_under_the_guest_powershell(tmp_path: Path) -> None:
    # PowerShell Direct opens Windows PowerShell 5.1 in the guest, so its parser is the one that
    # matters; pwsh stands in where 5.1 is absent (it misses 7-only syntax).
    shell = shutil.which("powershell.exe") or _PWSH
    assert shell is not None
    driver = tmp_path / "parse.ps1"
    names = ", ".join(f"'{n}'" for n in _GUEST_BODIES)
    driver.write_text(_PARSE_BODIES.replace("NAMES", names), encoding="utf-8-sig")
    proc = subprocess.run(
        [shell, "-NoProfile", "-NonInteractive", "-File", str(driver), "-Script", str(_SETUP)],
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    lines = proc.stdout.split("\n")
    seen = dict(line.split() for line in lines if line.strip())
    assert seen == dict.fromkeys((*_GUEST_BODIES, "StartEngineScript"), "0")


@pytest.mark.parametrize("script", [_SETUP, _RUNNER])
def test_breaker_is_the_first_statement_after_param(script: Path, tmp_path: Path) -> None:
    out = _run(
        script,
        (),
        r"""
$first = @($tree.EndBlock.Statements)[0].Extent.Text
$first
""",
        tmp_path,
    )
    assert out.startswith("if ([Environment]::MachineName -ne ")
    assert "& { $ErrorActionPreference = 'Stop'; throw \"STOP " in out
    # 8765 is the existing engine's port on APP01; neither script may default to or name it.
    assert "8765" not in script.read_text(encoding="utf-8")
