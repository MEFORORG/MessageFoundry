# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""The federation lab scripts (BACKLOG #274) for cells L6a, L9 and L18 run once, by hand, on the
Hyper-V host MEFORHV01 and its lab VMs, so a defect in them would show only there. These cases test
what can run here.

``scripts/research/federation-lab/`` holds the host setup (``Setup-274Lab.ps1``), the engine start
(``Start-274LabEngine.ps1``), the cell runner (``Run-274-LabCells.ps1``) and a small API helper
(``lab274_api.py``). The pure functions are lifted out of the scripts by the PowerShell AST and run
as written, as ``tests/test_dpapi_reboot_spike_judge.py`` does: the scripts' own top level is a
circuit breaker and a run, which must not execute here.

THE ACCEPTANCE CASE starts the real engine. It writes the engine config the setup generates, the
graph module and a DPAPI store key, then runs ``serve`` with the argument list the start script
uses, and passes only once ``GET /health`` answers over TLS verified against the certificate the
engine minted. Its negative control starts the same config without the client secret and expects
the refusal, so a run that cannot see a refusal fails. It needs Windows (DPAPI) and pwsh.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import socket
import subprocess
import sys
import time
from pathlib import Path

import pytest

_REPO = Path(__file__).resolve().parents[1]
_LAB = _REPO / "scripts" / "research" / "federation-lab"
_SETUP = _LAB / "Setup-274Lab.ps1"
_START = _LAB / "Start-274LabEngine.ps1"
_CELLS = _LAB / "Run-274-LabCells.ps1"
_API = _LAB / "lab274_api.py"
_SCRIPTS = (_SETUP, _START, _CELLS)
_ENGINE = (sys.executable, "-I", "-m", "messagefoundry")
_PWSH = shutil.which("pwsh")
# Windows PowerShell 5.1: PowerShell Direct opens it in every guest, and the host may run it too.
_WINPS = shutil.which("powershell.exe") if sys.platform == "win32" else None

pytestmark = pytest.mark.skipif(_PWSH is None, reason="pwsh not on PATH")

# Lifts the named top-level assignments and functions out of a script and runs nothing else of it,
# then runs BODY. A parse error anywhere in the script fails here.
_LIFT = r"""
param([string]$Rig, [string]$Arg)
$ErrorActionPreference = 'Stop'
$errors = $null
$tree = [System.Management.Automation.Language.Parser]::ParseFile($Rig, [ref]$null, [ref]$errors)
if ($errors.Count -ne 0) { throw "the script does not parse: $($errors[0].Message)" }
$top = @($tree.EndBlock.Statements)
foreach ($n in @(VARIABLES)) {
    $a = @($top | Where-Object { $_ -is [System.Management.Automation.Language.AssignmentStatementAst] -and $_.Left.Extent.Text -eq "`$$n" })
    if ($a.Count -ne 1) { throw "the script assigns `$$n $($a.Count) times at top level" }
    . ([scriptblock]::Create($a[0].Extent.Text))
}
foreach ($n in @(FUNCTIONS)) {
    $f = @($top | Where-Object { $_ -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $_.Name -eq $n })
    if ($f.Count -ne 1) { throw "the script defines $n $($f.Count) times at top level" }
    . ([scriptblock]::Create($f[0].Extent.Text))
}
"""

_SETUP_VARIABLES = (
    "Marker",
    "AppGroupId",
    "ForeignSuffix",
    "AttackerSam",
    "BindSam",
    "LabUsers",
    "LabGroups",
)


def _ps(
    script: Path,
    body: str,
    tmp: Path,
    *,
    functions: tuple[str, ...] = (),
    variables: tuple[str, ...] = (),
    arg: str = "",
    shell: str | None = _PWSH,
) -> str:
    """Runs ``body`` after lifting ``functions`` and ``variables`` from ``script``; returns stdout and
    fails on a non-zero exit."""
    assert shell is not None
    text = (
        _LIFT.replace("VARIABLES", ", ".join(f"'{v}'" for v in variables)).replace(
            "FUNCTIONS", ", ".join(f"'{f}'" for f in functions)
        )
        + body
    )
    driver = tmp / f"driver-{time.monotonic_ns()}.ps1"
    driver.write_text(text, encoding="utf-8-sig")
    proc = _run_driver(shell, driver, script, arg)
    assert proc.returncode == 0, proc.stderr + proc.stdout
    return proc.stdout


def _run_driver(
    shell: str, driver: Path, script: Path, arg: str
) -> subprocess.CompletedProcess[str]:
    argv = [shell, "-NoProfile", "-NonInteractive", "-File", str(driver)]
    return subprocess.run(
        [*argv, "-Rig", str(script), "-Arg", arg],
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )


# --- the scripts parse, and each starts with its circuit breaker ----------------------------------

_PARSE = r"""
param([string]$Rig, [string]$Arg)
$errors = $null
$tree = [System.Management.Automation.Language.Parser]::ParseFile($Rig, [ref]$null, [ref]$errors)
"errors=$($errors.Count)"
foreach ($e in $errors) { "error: $($e.Message) at $($e.Extent.StartLineNumber)" }
$first = @($tree.EndBlock.Statements)[0].Extent.Text
"first=$($first -replace '\s+', ' ')"
"""


@pytest.mark.parametrize("script", _SCRIPTS, ids=lambda p: p.name)
@pytest.mark.parametrize(
    "shell",
    [
        _PWSH,
        pytest.param(
            _WINPS,
            marks=pytest.mark.skipif(_WINPS is None, reason="Windows PowerShell 5.1 not on PATH"),
        ),
    ],
    ids=["pwsh", "winps51"],
)
def test_script_parses_and_its_first_statement_is_the_machine_name_breaker(
    script: Path, shell: str | None, tmp_path: Path
) -> None:
    assert shell is not None
    driver = tmp_path / "parse.ps1"
    driver.write_text(_PARSE, encoding="utf-8-sig")
    proc = _run_driver(shell, driver, script, "")
    assert proc.returncode == 0, proc.stderr
    lines = proc.stdout.splitlines()
    assert "errors=0" in lines, proc.stdout
    first = next(line for line in lines if line.startswith("first="))
    assert "[Environment]::MachineName -ne" in first, first
    # CLAUDE.md section 5's form: a scoped Stop throw, never exit or return.
    assert "& { $ErrorActionPreference = 'Stop'; throw \"STOP" in first, first
    assert " exit" not in first and "return" not in first, first


@pytest.mark.parametrize("script", _SCRIPTS, ids=lambda p: p.name)
def test_every_script_checks_the_hyper_v_data_exchange_values(script: Path) -> None:
    text = script.read_text(encoding="utf-8")
    # Before the first function: the top-level checks, not a helper that merely names the key.
    head = text[: text.index("\nfunction ")]
    assert "Virtual Machine\\Guest\\Parameters" in head
    assert "VirtualMachineName" in head and "PhysicalHostName" in head


def test_no_ip_address_literal_in_the_lab_files() -> None:
    seen = 0
    for path in _LAB.iterdir():
        text = path.read_text(encoding="utf-8")
        # Four dotted numbers that are not part of a longer dotted run (an OID such as the
        # Server Authentication EKU is one).
        for m in re.finditer(r"(?<![\d.])\d{1,3}(?:\.\d{1,3}){3}(?![\d.])", text):
            literal = m.group(0)
            seen += 1
            # RFC 5737 documentation addresses, and the loopback the engine binds, only.
            assert literal.startswith(("192.0.2.", "198.51.100.", "203.0.113.", "127.0.0.1")), (
                f"{path.name}: {literal}"
            )
    # CONTROL: the files do carry 127.0.0.1 and the 192.0.2.10 example, so a scan that matched
    # nothing has gone blind rather than found the files clean.
    assert seen >= 2, seen


@pytest.mark.skipif(_WINPS is None, reason="Windows PowerShell 5.1 not on PATH")
def test_tcp_probe_reads_an_ipv6_literal_under_windows_powershell(tmp_path: Path) -> None:
    """On .NET Framework the default TcpClient is IPv4-only and throws on '::1', which aborted the
    engine probe in every 5.1 guest. A closed port must read as False, not throw."""
    port = _free_port()
    body = f"Test-TcpAnswers '::1' {port}\nTest-TcpAnswers '127.0.0.1' {port}\n"
    out = _ps(_SETUP, body, tmp_path, functions=("Test-TcpAnswers",), shell=_WINPS)
    assert out.split() == ["False", "False"], out


# --- the setup's pure helpers ---------------------------------------------------------------------

_DISCOVERY = {
    "issuer": "https://fs.lab.mefor.internal/adfs",
    "authorization_endpoint": "https://fs.lab.mefor.internal/adfs/oauth2/authorize/",
    "token_endpoint": "https://fs.lab.mefor.internal/adfs/oauth2/token/",
    "jwks_uri": "https://fs.lab.mefor.internal/adfs/discovery/keys",
}


def _endpoints(doc: dict[str, str], tmp: Path) -> str:
    arg = tmp / f"disc-{time.monotonic_ns()}.json"
    arg.write_text(json.dumps(doc), encoding="utf-8")
    body = r"""
try { $e = Get-LabEndpoints ([IO.File]::ReadAllText($Arg)) 'fs.lab.mefor.internal'; "OK $($e.issuer) $($e.allowed_hosts -join ',')" }
catch { "REFUSED $($_.Exception.Message)" }
"""
    return _ps(_SETUP, body, tmp, functions=("Get-LabEndpoints",), arg=str(arg)).strip()


def test_endpoints_are_read_from_the_farm_document(tmp_path: Path) -> None:
    assert _endpoints(_DISCOVERY, tmp_path) == (
        "OK https://fs.lab.mefor.internal/adfs fs.lab.mefor.internal"
    )


def test_a_mixed_case_federation_host_is_written_lower_case(tmp_path: Path) -> None:
    """The engine lower-cases each endpoint's host and looks it up in oidc_allowed_endpoints as
    written, so a mixed-case allow-list entry makes serve refuse the config."""
    arg = tmp_path / "disc.json"
    arg.write_text(json.dumps(_DISCOVERY), encoding="utf-8")
    body = r"""
$e = Get-LabEndpoints ([IO.File]::ReadAllText($Arg)) 'FS.Lab.Mefor.Internal'
$e.allowed_hosts -join ','
"""
    out = _ps(_SETUP, body, tmp_path, functions=("Get-LabEndpoints",), arg=str(arg))
    assert out.strip() == "fs.lab.mefor.internal"


@pytest.mark.parametrize(
    ("key", "value", "why"),
    [
        ("issuer", "http://fs.lab.mefor.internal/adfs", "not https"),
        ("token_endpoint", "https://other.example/adfs/oauth2/token/", "is on other.example"),
        ("jwks_uri", "https://fs.lab.mefor.internal/keys?x=1", "query or fragment"),
        ("authorization_endpoint", "", "has no authorization_endpoint"),
        ("issuer", "fs.lab.mefor.internal", "not an absolute URL"),
    ],
)
def test_endpoints_refuse_a_bad_farm_document(
    key: str, value: str, why: str, tmp_path: Path
) -> None:
    got = _endpoints({**_DISCOVERY, key: value}, tmp_path)
    assert got.startswith("REFUSED") and why in got, got


def test_toml_string_refuses_what_a_literal_string_cannot_hold(tmp_path: Path) -> None:
    body = r"""
foreach ($v in @('C:\mefor-274lab\store.key', "a'b", "a`nb", "a`tb")) {
    try { "OK $(ConvertTo-TomlString $v)" } catch { 'REFUSED' }
}
"""
    out = _ps(_SETUP, body, tmp_path, functions=("ConvertTo-TomlString",)).splitlines()
    assert out == ["OK 'C:\\mefor-274lab\\store.key'", "REFUSED", "REFUSED", "REFUSED"]


@pytest.mark.parametrize(
    ("answered", "listeners", "proxy", "port", "expect"),
    [
        ("$false", "@()", "", 18443, []),
        ("$true", "@()", "", 18443, ["answers on localhost"]),
        ("$false", "@('0.0.0.0:18443 pid 4')", "", 18443, ["1 listener row"]),
        (
            "$false",
            "@()",
            "Listen on ipv4:  Connect to ipv4:\n0.0.0.0  18443  192.0.2.9  443",
            18443,
            ["portproxy names port 18443"],
        ),
        # A port that only appears inside another number is not named.
        ("$false", "@()", "0.0.0.0  184430  192.0.2.9  443", 18443, []),
        ("$false", "@()", "", 8765, ["existing MessageFoundry service"]),
    ],
)
def test_port_refusals(
    answered: str, listeners: str, proxy: str, port: int, expect: list[str], tmp_path: Path
) -> None:
    arg = tmp_path / "proxy.txt"
    arg.write_text(proxy, encoding="utf-8")
    body = (
        f"$r = @(Get-PortRefusals {port} {answered} {listeners} ([IO.File]::ReadAllText($Arg)))\n"
        "ConvertTo-Json -InputObject $r -Compress\n"
    )
    got = json.loads(_ps(_SETUP, body, tmp_path, functions=("Get-PortRefusals",), arg=str(arg)))
    assert len(got) == len(expect), got
    for want, line in zip(expect, got, strict=True):
        assert want in line, line


def test_recorded_port_reads_the_marker_then_the_config(tmp_path: Path) -> None:
    body = r"""
Get-RecordedPort @('marker=x', 'port=18443', 'root=AB') "[api]`nport = 19443`n"
Get-RecordedPort @('marker=x') "[store]`nport = 1`n[api]`nport = 19443 # lab`n"
Get-RecordedPort @('marker=x') ''
"""
    out = _ps(_SETUP, body, tmp_path, functions=("Get-RecordedPort",)).split()
    assert out == ["18443", "19443", "0"]


@pytest.mark.parametrize(
    ("args", "expect"),
    [
        # The engine answers on the recorded port while the operator typed the same port.
        ("18443 18443 $true @()", "the lab engine answers on port 18443"),
        ("18443 18443 $false @('pid 7')", "something listens on port 18443 (pid 7)"),
        # A typed port that is not the recorded one refuses, even with nothing listening on either.
        ("18444 18443 $false @()", "-EnginePort 18444 is not the port this lab install recorded"),
        # Nothing recorded: the typed port is the one checked.
        ("18443 0 $true @()", "the lab engine answers on port 18443"),
        ("18443 18443 $false @()", ""),
        ("18443 0 $false @()", ""),
    ],
)
def test_undo_port_refusal(args: str, expect: str, tmp_path: Path) -> None:
    body = f"'[' + (Get-UndoPortRefusal {args}) + ']'\n"
    out = _ps(_SETUP, body, tmp_path, functions=("Get-UndoPortRefusal",)).strip()
    assert out.startswith("[" + expect), out
    if not expect:
        assert out == "[]", out


def test_undo_engine_checks_the_recorded_port_and_prepare_records_it() -> None:
    text = _SETUP.read_text(encoding="utf-8")
    undo = text[text.index("function Step-UndoEngine") : text.index("function Invoke-GuestStep")]
    assert "Get-RecordedPort" in undo and "Get-UndoPortRefusal" in undo
    assert "Test-TcpAnswers '127.0.0.1' $port" in undo
    prepare = text[
        text.index("function Step-PrepareEngine") : text.index("function Step-InstallEngine")
    ]
    assert "port=$([int]$Data.Port)" in prepare
    assert "'PrepareEngine' @{ Root = $EngineRoot; Port = $EnginePort;" in text


def test_wheelhouse_refusals(tmp_path: Path) -> None:
    body = r"""
$ok = [pscustomobject]@{ DepsExit = 0; DepsText = 'Would install a'; OwnExit = 0; OwnText = 'Would install b' }
$bad = [pscustomobject]@{ DepsExit = 1; DepsText = "x`nERROR: No matching distribution found for cffi==2.1.1"; OwnExit = 0; OwnText = '' }
$own = [pscustomobject]@{ DepsExit = 0; DepsText = ''; OwnExit = 1; OwnText = 'ERROR: wheel is not supported' }
ConvertTo-Json -Compress -InputObject @(Get-WheelhouseRefusals $ok 'APP01')
ConvertTo-Json -Compress -InputObject @(Get-WheelhouseRefusals $bad 'APP01')
ConvertTo-Json -Compress -InputObject @(Get-WheelhouseRefusals $own 'APP01')
ConvertTo-Json -Compress -InputObject @(Get-WheelhouseRefusals $null 'APP01')
"""
    out = _ps(_SETUP, body, tmp_path, functions=("Get-WheelhouseRefusals",)).splitlines()
    got = [json.loads(line) for line in out]
    assert got[0] == []
    assert len(got[1]) == 1 and "cannot install requirements.lock offline on APP01" in got[1][0]
    assert "No matching distribution found for cffi" in got[1][0]
    assert len(got[2]) == 1 and "messagefoundry-webconsole wheels" in got[2][0]
    assert got[3] == ["the offline install check of the wheelhouse did not run on APP01"]


def test_the_wheelhouse_dry_run_runs_before_the_apply_prompt() -> None:
    text = _SETUP.read_text(encoding="utf-8")
    host = text[text.index("function Invoke-HostAction") :]
    assert host.index("Test-WheelhouseOffline $cred") < host.index("Type APPLY")
    check = text[
        text.index("function Step-CheckWheelhouse") : text.index("function Step-UndoEngine")
    ]
    for flag in ("'--dry-run'", "'--no-index'", "'--find-links'", "'--require-hashes'"):
        assert flag in check, flag


def test_the_wheelhouse_readme_command_parses_and_stops_on_a_pip_failure(tmp_path: Path) -> None:
    readme = (_LAB / "README.md").read_text(encoding="utf-8")
    section = readme[readme.index("### 1. Build the wheelhouse") : readme.index("### 2.")]
    command = section.split("```powershell\n", 1)[1].split("```", 1)[0]
    assert "$dl = $LASTEXITCODE" in command and "pip failed" in command
    arg = tmp_path / "cmd.ps1"
    arg.write_text(command, encoding="utf-8")
    body = r"""
$errors = $null
$null = [System.Management.Automation.Language.Parser]::ParseFile($Arg, [ref]$null, [ref]$errors)
"errors=$($errors.Count)"
"""
    out = _ps(_SETUP, body, tmp_path, arg=str(arg))
    assert out.strip() == "errors=0", out


def test_the_readme_describes_the_client_secret_block_setup_prints() -> None:
    setup = _SETUP.read_text(encoding="utf-8")
    readme = (_LAB / "README.md").read_text(encoding="utf-8")
    for line in ("OIDC CLIENT SECRET", "COPY THIS NOW; SHOWN ONCE."):
        assert line in setup, line
    flat = " ".join(readme.split())
    assert "`OIDC CLIENT SECRET`" in flat and "`COPY THIS NOW; SHOWN ONCE.`" in flat
    assert "APPLY DONE. Client id: <guid> (the secret was printed above)" in flat
    # The secret goes to the console only: the one line that names it is a Write-Host.
    named = [line.strip() for line in setup.splitlines() if "$ac.ClientSecret" in line]
    assert named == ['Write-Host "CLIENT SECRET: $($ac.ClientSecret)"'], named


_FACTS = r"""
function New-Facts([scriptblock]$Override) {
    $users = @{}; foreach ($u in $LabUsers) { $users[$u.Sam] = [pscustomobject]@{ Exists = $false; Marked = $false; Upn = '' } }
    $groups = @{}; foreach ($g in $LabGroups) { $groups[$g] = [pscustomobject]@{ Exists = $false; Marked = $false } }
    $dc = [pscustomobject]@{ Fqdn = 'dc01.lab.mefor.internal'; UpnSuffixes = @(); Users = $users; Groups = $groups; LdapsCertificate = $true }
    $adfs = [pscustomobject]@{ AppGroupExists = $false; CurrentFarmBehavior = '4' }
    $engine = [pscustomobject]@{ PortAnswered = $false; Listeners = @(); PortProxy = ''; RootExists = $false; RootMarked = $false
        FederationAnswers = $true; AdfsChainTrusted = $true; LdapsAnswers = $true; PythonOk = $true; PythonVersion = '3.14.1' }
    $want = @{ Action = 'Apply'; Port = 18443; Root = 'C:\mefor-274lab'; EngineVM = 'APP01'; FederationHost = 'fs.lab.mefor.internal'
        FederationAddress = ''; GuestPython = 'C:\Python314\python.exe'; WheelhouseOk = $true }
    & $Override $dc $adfs $engine $want
    Get-LabPlan $dc $adfs $engine $want | ConvertTo-Json -Depth 3 -Compress
}
"""


def _plan(override: str, tmp: Path) -> dict[str, list[str]]:
    body = _FACTS + f"New-Facts {{ param($dc, $adfs, $engine, $want) {override} }}\n"
    out = _ps(
        _SETUP,
        body,
        tmp,
        functions=("Get-LabPlan", "Get-PortRefusals", "Get-LabCallback"),
        variables=_SETUP_VARIABLES,
    )
    got = json.loads(out)
    assert isinstance(got, dict)
    return {k: list(got[k] or []) for k in ("Changes", "Refusals", "Notes")}


def test_plan_on_a_clean_lab_adds_everything_and_refuses_nothing(tmp_path: Path) -> None:
    plan = _plan("", tmp_path)
    assert plan["Refusals"] == []
    changes = "\n".join(plan["Changes"])
    for want in (
        "add AD user jdoe",
        "add AD user asmith",
        "add AD user psmith (smartcard required",
        "add AD user l18attacker with UPN administrator@foreign.example",
        "add AD user svc274lab",
        "add AD group mefor-ops",
        "add AD group mefor-admins",
        "add UPN suffix foreign.example",
        "redirect URI https://localhost:18443/ui/oidc/callback",
        r"add C:\mefor-274lab on APP01",
    ):
        assert want in changes, (want, changes)


def test_plan_reuses_existing_groups_and_says_so(tmp_path: Path) -> None:
    plan = _plan(
        "foreach ($g in @($dc.Groups.Keys)) { $dc.Groups[$g].Exists = $true }; "
        "$dc.UpnSuffixes = @('foreign.example')",
        tmp_path,
    )
    assert plan["Refusals"] == []
    assert not any("add AD group" in c for c in plan["Changes"])
    assert not any("UPN suffix" in c for c in plan["Changes"])
    assert sum("REUSED" in n for n in plan["Notes"]) == 2


@pytest.mark.parametrize(
    ("override", "refusal"),
    [
        ("$dc.Users['jdoe'].Exists = $true", "jdoe already exists without this script's mark"),
        ("$engine.PortAnswered = $true", "port 18443 answers on localhost"),
        ("$engine.RootExists = $true", "exists and is not this script's"),
        ("$adfs.AppGroupExists = $true", "application group mefor-274lab already exists"),
        ("$engine.FederationAnswers = $false", "pass -FederationAddress"),
        ("$want.GuestPython = ''", "Apply needs -GuestPython"),
        ("$want.WheelhouseOk = $false", "Apply needs -Wheelhouse"),
        ("$dc.LdapsCertificate = $false", "no Server Authentication certificate"),
        ("$engine.LdapsAnswers = $false", "does not answer on 636"),
    ],
)
def test_plan_refuses(override: str, refusal: str, tmp_path: Path) -> None:
    plan = _plan(override, tmp_path)
    assert any(refusal in r for r in plan["Refusals"]), plan["Refusals"]


def test_plan_keeps_a_marked_user_and_does_not_refuse(tmp_path: Path) -> None:
    plan = _plan("$dc.Users['jdoe'].Exists = $true; $dc.Users['jdoe'].Marked = $true", tmp_path)
    assert plan["Refusals"] == []
    assert not any(c == "add AD user jdoe" for c in plan["Changes"])


# --- the cell runner's verdicts -------------------------------------------------------------------


def test_cell_verdicts(tmp_path: Path) -> None:
    body = r"""
Get-L6aVerdict $true $true $true
Get-L6aVerdict $true $true $false
Get-L18Verdict $false $true $true
Get-L18Verdict $true $true $true
Get-L18Verdict $false $false $true
Get-L18Verdict $false $true $false
"""
    out = _ps(_CELLS, body, tmp_path, functions=("Get-L6aVerdict", "Get-L18Verdict")).splitlines()
    assert out == [
        "PASS",
        "FAIL - apply the fallback rig before L7",
        "PASS",
        "FAIL - ARCHITECTURE-INVALIDATING: the foreign-suffix principal got a session",
        "FAIL - see the detail lines",
        "FAIL - see the detail lines",
    ]


_CANNOT = (
    "REPORTED - psmith CANNOT step up: step-up advantage void per the runbook, re-argue before "
    "ADR 0142 flips"
)


# Arguments: jdoe prompt, jdoe done, psmith landed in section B, psmith prompt, psmith done, how.
@pytest.mark.parametrize(
    ("args", "expect"),
    [
        ("$false $true $true $true $true 'idp'", "FAIL - jdoe's admin write went through"),
        ("$true $false $true $true $true 'idp'", "FAIL - jdoe could not step up"),
        ("$true $true $true $false $true 'other'", "FAIL - psmith's admin write went through"),
        ("$true $true $true $false $true 'no-sign-in'", "FAIL - psmith's admin write went through"),
        (
            "$true $true $false $true $true 'no-sign-in'",
            "INCONCLUSIVE - L9 (b) records no psmith sign-in, yet the write succeeded",
        ),
        (
            "$true $true $true $false $false 'no-sign-in'",
            "INCONCLUSIVE - psmith landed in section B but L9 (b) records no sign-in",
        ),
        (
            "$true $true $false $false $false 'no-sign-in'",
            "REPORTED - psmith never signed in at the IdP, so its step-up was not observed",
        ),
        (
            "$true $true $false $true $false 'idp'",
            "INCONCLUSIVE - psmith did not land in section B, yet L9 (b) records a sign-in",
        ),
        ("$true $true $true $true $true 'idp'", "REPORTED - psmith CAN step up (via idp)"),
        ("$true $true $true $true $false 'code'", _CANNOT),
        ("$true $true $true $true $false 'password'", _CANNOT),
    ],
)
def test_l9_verdict_each_branch(args: str, expect: str, tmp_path: Path) -> None:
    body = f"Get-L9Verdict {args}\n"
    out = _ps(_CELLS, body, tmp_path, functions=("Get-L9Verdict",), variables=("L9HowChoices",))
    assert out.strip().startswith(expect), out


def test_l9_verdict_refuses_free_text(tmp_path: Path) -> None:
    """The old free-text prompt let any wording other than 'no-sign-in' fall through to CANNOT."""
    body = r"""
try { Get-L9Verdict $true $true $false $false $false 'never got in'; 'ACCEPTED' } catch { 'REFUSED' }
$L9HowChoices -join ','
"""
    out = _ps(
        _CELLS, body, tmp_path, functions=("Get-L9Verdict",), variables=("L9HowChoices",)
    ).splitlines()
    assert out == ["REFUSED", "idp,code,password,other,no-sign-in"]


def test_the_l9_how_prompt_is_a_fixed_choice_and_feeds_the_section_b_answer() -> None:
    text = _CELLS.read_text(encoding="utf-8")
    assert "$l9bHow = Ask-Choice " in text
    assert "$bPsmith = Ask-YesNo " in text
    assert "Get-L9Verdict $l9aPrompt $l9aDone $bPsmith $l9bPrompt $l9bDone $l9bHow" in text


# --- the start script's helpers -------------------------------------------------------------------


def test_username_domains_join_once_and_refuse_a_non_suffix(tmp_path: Path) -> None:
    body = r"""
Get-LabUsernameDomains 'lab.mefor.internal' @()
Get-LabUsernameDomains 'lab.mefor.internal' @('Foreign.Example', 'lab.mefor.internal')
try { Get-LabUsernameDomains 'lab.mefor.internal' @('foreign.example,evil.example') } catch { 'REFUSED' }
"""
    out = _ps(_START, body, tmp_path, functions=("Get-LabUsernameDomains",)).splitlines()
    assert out == [
        "lab.mefor.internal",
        "lab.mefor.internal,foreign.example",
        "REFUSED",
    ]


@pytest.mark.parametrize(
    "shell",
    [
        _PWSH,
        pytest.param(
            _WINPS,
            marks=pytest.mark.skipif(_WINPS is None, reason="Windows PowerShell 5.1 not on PATH"),
        ),
    ],
    ids=["pwsh", "winps51"],
)
def test_a_stray_mefor_variable_does_not_reach_the_child(shell: str | None, tmp_path: Path) -> None:
    """Serve, provision-admin and verify inherited every MEFOR_* variable of the caller's window, so
    a stray MEFOR_AUTH_OIDC_ALLOWED_USERNAME_DOMAINS could silently widen L18's allow-list."""
    body = r"""
$env:MEFOR_AUTH_OIDC_ALLOWED_USERNAME_DOMAINS = 'stray-value-domains.example'
$env:MEFOR_ZZ_STRAY = 'stray-value-zz'
$env:MEFOR_AUTH_AD_BIND_PASSWORD = 'stray-value-caller-bind'
$code = "import os; print('CHILD ' + ' '.join(sorted(k.upper() + '=' + v for k, v in os.environ.items() if k.upper().startswith('MEFOR_'))))"
Invoke-WithLabEnvironment ([ordered]@{ MEFOR_AUTH_AD_BIND_PASSWORD = 'synthetic-set' }) { & $Arg -I -c $code }
"AFTER $env:MEFOR_AUTH_OIDC_ALLOWED_USERNAME_DOMAINS $env:MEFOR_ZZ_STRAY $env:MEFOR_AUTH_AD_BIND_PASSWORD"
"""
    out = _ps(
        _START,
        body,
        tmp_path,
        functions=("Invoke-WithLabEnvironment",),
        arg=sys.executable,
        shell=shell,
    )
    lines = out.splitlines()
    child = next(line for line in lines if line.startswith("CHILD"))
    assert child == "CHILD MEFOR_AUTH_AD_BIND_PASSWORD=synthetic-set", out
    cleared = next(line for line in lines if "cleared for this run" in line)
    # Names only: the two strays, never the variable the script sets itself, and never a value.
    assert "MEFOR_AUTH_OIDC_ALLOWED_USERNAME_DOMAINS" in cleared and "MEFOR_ZZ_STRAY" in cleared
    assert "MEFOR_AUTH_AD_BIND_PASSWORD" not in cleared
    assert "stray-value" not in cleared
    # The caller's window gets its own values back.
    assert "AFTER stray-value-domains.example stray-value-zz stray-value-caller-bind" in lines, out


# --- acceptance: serve starts on the generated config ---------------------------------------------


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _write_lab(root: Path, port: int, tmp: Path) -> list[str]:
    """Writes the config, graph and environments file the setup writes, by the setup's own
    functions; returns the serve argument list the start script builds, checked for the port."""
    spec = {"root": str(root), "port": port}
    arg = tmp / "spec.json"
    arg.write_text(json.dumps(spec), encoding="utf-8")
    body = r"""
$s = [IO.File]::ReadAllText($Arg) | ConvertFrom-Json
$root = [string]$s.root
$toml = New-LabEngineConfig @{
    Root = $root; Port = [int]$s.port; DcFqdn = 'dc01.lab.mefor.internal'; LabDomain = 'lab.mefor.internal'
    DomainDn = 'DC=lab,DC=mefor,DC=internal'; BindDn = 'CN=svc274lab,CN=Users,DC=lab,DC=mefor,DC=internal'
    Issuer = 'https://fs.lab.mefor.internal/adfs'; ClientId = '00000000-0000-4000-8000-000000000274'
    AuthorizationEndpoint = 'https://fs.lab.mefor.internal/adfs/oauth2/authorize/'
    TokenEndpoint = 'https://fs.lab.mefor.internal/adfs/oauth2/token/'
    JwksUri = 'https://fs.lab.mefor.internal/adfs/discovery/keys'; AllowedHosts = @('fs.lab.mefor.internal')
}
$enc = New-Object Text.UTF8Encoding($false)
[IO.File]::WriteAllText((Join-Path $root 'messagefoundry.toml'), $toml, $enc)
[IO.File]::WriteAllText((Join-Path $root 'config\lab274.py'), (New-LabGraphModule "$root\outbound"), $enc)
"""
    _ps(
        _SETUP,
        body,
        tmp,
        functions=(
            "New-LabEngineConfig",
            "New-LabGraphModule",
            "ConvertTo-TomlString",
            "ConvertTo-TomlList",
        ),
        arg=str(arg),
    )
    body = r"""
$s = [IO.File]::ReadAllText($Arg) | ConvertFrom-Json
"port=$(Get-ConfiguredPort ([IO.File]::ReadAllText((Join-Path $s.root 'messagefoundry.toml'))))"
Get-LabServeArguments ([string]$s.root) | ConvertTo-Json -Compress
"""
    out = _ps(
        _START,
        body,
        tmp,
        functions=("Get-LabServeArguments", "Get-ConfiguredPort"),
        arg=str(arg),
    ).splitlines()
    assert out[0] == f"port={port}", out
    argv = json.loads(out[1])
    assert isinstance(argv, list)
    return [str(a) for a in argv]


def _engine_env(*, secret: bool) -> dict[str, str]:
    env = {k: v for k, v in os.environ.items() if not k.upper().startswith("MEFOR_")}
    env["MEFOR_AUTH_AD_BIND_PASSWORD"] = "synthetic-lab-bind-password"
    if secret:
        env["MEFOR_AUTH_OIDC_CLIENT_SECRET"] = "synthetic-lab-client-secret"
    return env


@pytest.fixture
def lab_root(tmp_path: Path) -> Path:
    root = tmp_path / "mefor-274lab"
    for d in ("config", "outbound", "environments"):
        (root / d).mkdir(parents=True)
    (root / "environments" / "lab.toml").write_text("# lab: no env() values\n", encoding="utf-8")
    key = subprocess.run(
        [*_ENGINE, "protect-key", "--generate", "--out", str(root / "store.key")],
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )
    assert key.returncode == 0, "protect-key failed"
    return root


def _health(port: int, ca: Path) -> bool:
    """The lab helper's own health call, TLS verified against the engine's minted certificate."""
    base = f"https://127.0.0.1:{port}"
    argv = [str(_API), "--base", base, "--ca", str(ca), "health"]
    probe = subprocess.run(
        [sys.executable, "-I", *argv], capture_output=True, text=True, timeout=60, check=False
    )
    return probe.returncode == 0


_WINDOWS_ONLY = pytest.mark.skipif(sys.platform != "win32", reason="the store key is DPAPI")


@_WINDOWS_ONLY
def test_serve_starts_on_the_generated_lab_config(lab_root: Path, tmp_path: Path) -> None:
    port = _free_port()
    argv = _write_lab(lab_root, port, tmp_path)
    log = tmp_path / "serve.log"
    with log.open("w", encoding="utf-8") as sink:
        proc = subprocess.Popen(
            [sys.executable, *argv],
            cwd=lab_root,
            env=_engine_env(secret=True),
            stdout=sink,
            stderr=subprocess.STDOUT,
        )
        try:
            ca = lab_root / "api-generated-cert.pem"
            answered = False
            deadline = time.monotonic() + 90
            while time.monotonic() < deadline and proc.poll() is None:
                if ca.exists() and _health(port, ca):
                    answered = True
                    break
                time.sleep(1)
        finally:
            proc.terminate()
            proc.wait(timeout=60)
    text = log.read_text(encoding="utf-8", errors="replace")
    assert answered, f"serve did not answer /health; its output:\n{text[-6000:]}"
    refused = [line for line in text.splitlines() if line.startswith("error:")]
    assert not refused, refused
    assert "Federated sign-in (OIDC) is ENABLED" in text
    assert "Application startup complete." in text


@_WINDOWS_ONLY
def test_serve_refuses_the_lab_config_without_the_client_secret(
    lab_root: Path, tmp_path: Path
) -> None:
    """CONTROL: the start above passes only because the gates passed, not because the test cannot
    see a refusal."""
    argv = _write_lab(lab_root, _free_port(), tmp_path)
    proc = subprocess.run(
        [sys.executable, *argv],
        cwd=lab_root,
        env=_engine_env(secret=False),
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )
    assert proc.returncode != 0
    assert "client secret" in (proc.stdout + proc.stderr)


@_WINDOWS_ONLY
def test_the_extra_username_domain_reaches_the_settings(lab_root: Path, tmp_path: Path) -> None:
    from messagefoundry.config.settings import load_settings

    _write_lab(lab_root, _free_port(), tmp_path)
    env = _engine_env(secret=True)
    env["MEFOR_AUTH_OIDC_ALLOWED_USERNAME_DOMAINS"] = "lab.mefor.internal,foreign.example"
    settings = load_settings(
        config_path=lab_root / "messagefoundry.toml", environ=env, default_file=False
    )
    assert settings.auth.effective_oidc_username_domains == (
        "lab.mefor.internal",
        "foreign.example",
    )
    assert settings.auth.oidc_require_mfa_claim is False
    assert settings.auth.require_mfa is True
