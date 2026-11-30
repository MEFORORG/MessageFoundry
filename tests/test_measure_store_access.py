# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""``measure-store-access.ps1`` touches only what its own run made, and its probe stays on loopback.

NOTHING HERE RUNS THE WHOLE SCRIPT: it installs a service and must run elevated, which only the
hosted windows-service-smoke leg does. The PowerShell cases lift the functions they need out of the
script's AST (as ``tests/test_measure_store_access_gate_refusal.py`` does) and call them; each needs
its host, ``pwsh`` or ``powershell``, and skips where that host is missing or the case needs Windows.
The source-text cases need neither.

BACKLOG #7216: on a host that already had a service named ``-ServiceName`` or an existing
``-DataDir``, the script would have deleted ``-DataDir`` first and uninstalled that service at the
end. It now refuses before it creates, changes or deletes anything, and its cleanup uninstalls only
a registration this run made.
"""

from __future__ import annotations

import json
import re
import shutil
import sys
import uuid
from pathlib import Path

import pytest

from tests._spawn_lock import run_single

_ROOT = Path(__file__).resolve().parent.parent
_SCRIPT = _ROOT / "scripts" / "service" / "measure-store-access.ps1"

_windows_only = pytest.mark.skipif(
    sys.platform != "win32", reason="SKIP (nothing run): the case reads the Windows SCM"
)


def _psq(value: str) -> str:
    return "'" + value.replace("'", "''") + "'"


def _source() -> str:
    return _SCRIPT.read_text(encoding="utf-8")


def _run(host: str, tmp_path: Path, script: str) -> dict[str, object]:
    if shutil.which(host) is None:
        pytest.skip(f"SKIP (nothing run): {host} not on PATH")
    f = tmp_path / f"msa-{uuid.uuid4().hex}.ps1"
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
    result: dict[str, object] = json.loads(proc.stdout.strip().splitlines()[-1])
    return result


def _lift(functions: list[str]) -> str:
    """PowerShell that dot-sources the named functions out of the script's AST."""
    funcs = ", ".join(_psq(f) for f in functions)
    return f"""
$ErrorActionPreference = 'Stop'
$errs = $null
$ast = [System.Management.Automation.Language.Parser]::ParseFile({_psq(str(_SCRIPT))}, [ref]$null, [ref]$errs)
if (@($errs).Count) {{ throw "the script does not parse: $($errs[0])" }}
foreach ($name in @({funcs})) {{
  $def = $ast.Find({{ $args[0] -is [System.Management.Automation.Language.FunctionDefinitionAst] -and
      $args[0].Name -eq $name }}, $true)
  if (-not $def) {{ throw "missing function $name" }}
  . ([scriptblock]::Create($def.Extent.Text))
}}
"""


# --- BACKLOG #7216 -------------------------------------------------------------------------------


def _preflight(host: str, tmp_path: Path, service: str, data_dir: Path) -> str:
    settings = Path(f"{data_dir}-settings")
    script = _lift(["Get-PreexistingRefusal"]) + (
        f"""
$r = Get-PreexistingRefusal -ServiceName {_psq(service)} -DataDir {_psq(str(data_dir))} -SettingsDir {_psq(str(settings))}
ConvertTo-Json -Compress -InputObject @{{ refusal = "$r" }}
"""
    )
    return str(_run(host, tmp_path, script)["refusal"])


def _unused_service_name() -> str:
    return f"MeforW0Absent{uuid.uuid4().hex[:12]}"


@_windows_only
@pytest.mark.parametrize("host", ["pwsh", "powershell"])
def test_a_registered_service_is_refused_by_name(tmp_path: Path, host: str) -> None:
    # EventLog is registered on every Windows host; nothing here changes it.
    refusal = _preflight(host, tmp_path, "EventLog", tmp_path / "absent-data")
    assert "refuses to run and changed nothing" in refusal
    assert "a service named 'EventLog' is already registered" in refusal
    # The remedy is named.
    assert "Pass a -ServiceName no service uses" in refusal


@_windows_only
@pytest.mark.parametrize("host", ["pwsh", "powershell"])
@pytest.mark.parametrize("which", ["data", "settings"])
def test_an_existing_directory_is_refused_and_left_alone(
    tmp_path: Path, host: str, which: str
) -> None:
    data_dir = tmp_path / "data"
    target = data_dir if which == "data" else Path(f"{data_dir}-settings")
    target.mkdir()
    keep = target / "keep.txt"
    keep.write_text("not this run's", encoding="ascii")
    refusal = _preflight(host, tmp_path, _unused_service_name(), data_dir)
    assert f"'{target}' already exists" in refusal
    assert "delete" in refusal and "yourself" in refusal
    assert keep.read_text(encoding="ascii") == "not this run's"


@_windows_only
@pytest.mark.parametrize("host", ["pwsh", "powershell"])
def test_a_clean_host_passes_the_preflight(tmp_path: Path, host: str) -> None:
    assert _preflight(host, tmp_path, _unused_service_name(), tmp_path / "data") == ""


def test_the_preflight_runs_before_anything_is_created_or_deleted() -> None:
    src = _source()
    call = src.index("$preexisting = Get-PreexistingRefusal")
    assert "if ($preexisting) { throw $preexisting }" in src[call : call + 300]
    # Every create, delete and install in the setup comes after the preflight.
    for act in ("Remove-Item", "New-Item", "Set-Content", "install-service.ps1", "gen-key"):
        first = src.find(act, src.index("# --- setup"))
        assert first > call, f"{act} runs before the preflight"
    assert "Remove-Item -LiteralPath $DataDir" not in src
    assert "Remove-Item -LiteralPath $SettingsDir" not in src


def test_the_cleanup_uninstalls_only_a_service_this_run_registered() -> None:
    src = _source()
    # Flipped only just before the installer runs.
    set_at = src.index("$UninstallAtEnd = $true")
    install = src.index('& (Join-Path $PSScriptRoot "install-service.ps1")')
    assert set_at < install
    assert set_at > src.index("$preexisting = Get-PreexistingRefusal")
    assert src.count("$UninstallAtEnd = $true") == 1
    finally_block = src[src.rindex("} finally {") :]
    uninstall = finally_block.index("uninstall-service.ps1")
    guard = finally_block.rindex("if (", 0, uninstall)
    assert re.match(r"if \(\$UninstallAtEnd -and ", finally_block[guard:]), finally_block[
        guard:uninstall
    ]
