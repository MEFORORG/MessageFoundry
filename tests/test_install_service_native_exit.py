# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""install-service.ps1 reads each native exit code itself, whatever the caller's session sets
(BACKLOG #7215).

The script sets ``$ErrorActionPreference = "Stop"`` and then checks ``$LASTEXITCODE`` after each
native call, such as icacls. On PowerShell 7.4 and later, a caller's session that sets
``$PSNativeCommandUseErrorActionPreference = $true`` makes a non-zero native exit an error, which
"Stop" turns into a throw before the script's own check runs, so a warning or a rollback written
after that check never happens. The script runs in a child scope of the caller's session, so it
inherits that preference unless it sets its own.

The two top-level assignments are lifted out of the script by AST and run as the script runs them;
no other line of the installer runs.
"""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
import uuid
from pathlib import Path

import pytest

import messagefoundry.service as svc
from tests.test_service_install_manifest import _psq

_SCRIPT = svc.install_script_path()

pytestmark = pytest.mark.skipif(
    _SCRIPT is None,
    reason="install-service.ps1 not locatable (off-repo / non-editable install)",
)

_PREFERENCES = ("ErrorActionPreference", "PSNativeCommandUseErrorActionPreference")


def _run(script: str, tmp_path: Path) -> dict[str, object]:
    if shutil.which("pwsh") is None:
        pytest.skip("SKIP (nothing run): pwsh not on PATH")
    f = tmp_path / f"native-{uuid.uuid4().hex}.ps1"
    f.write_text(script, encoding="utf-8")
    proc = subprocess.run(
        ["pwsh", "-NoProfile", "-NonInteractive", "-File", str(f)],
        capture_output=True,
        text=True,
        timeout=120,
    )
    assert proc.returncode == 0, f"harness failed:\n{proc.stderr}{proc.stdout}"
    result: dict[str, object] = json.loads(proc.stdout.strip().splitlines()[-1])
    return result


def _lifted(tmp_path: Path) -> dict[str, object]:
    """The script's top-level preference assignments, in order, and what a native exit of 3 does
    after them when the caller has set PSNativeCommandUseErrorActionPreference to $true."""
    assert _SCRIPT is not None
    names = ", ".join(_psq(n) for n in _PREFERENCES)
    script = f"""
$ErrorActionPreference = 'Stop'
$errs = $null
$ast = [System.Management.Automation.Language.Parser]::ParseFile({_psq(str(_SCRIPT))}, [ref]$null, [ref]$errs)
if ($errs) {{ throw "the script does not parse" }}
$top = @($ast.EndBlock.Statements)
$firstFunction = -1
for ($i = 0; $i -lt $top.Count; $i++) {{
  if ($top[$i] -is [System.Management.Automation.Language.FunctionDefinitionAst]) {{ $firstFunction = $i; break }}
}}
$found = @()
$text = @()
for ($i = 0; $i -lt $top.Count; $i++) {{
  $s = $top[$i]
  if ($s -is [System.Management.Automation.Language.AssignmentStatementAst] -and
      $s.Left -is [System.Management.Automation.Language.VariableExpressionAst] -and
      @({names}) -contains $s.Left.VariablePath.UserPath) {{
    $found += [pscustomobject]@{{ name = $s.Left.VariablePath.UserPath; index = $i }}
    $text += $s.Extent.Text
  }}
}}
$res = [ordered]@{{ found = @($found); firstFunction = $firstFunction; threw = ''; exit = $null }}
# The caller's session asks for native exits to be errors.
$PSNativeCommandUseErrorActionPreference = $true
$ErrorActionPreference = 'Continue'
$res.threw = & {{
  foreach ($t in $text) {{ . ([scriptblock]::Create($t)) }}
  try {{ & cmd.exe /c exit 3; $script:nativeExit = $LASTEXITCODE; '' }}
  catch {{ "$($_.Exception.GetType().Name)" }}
}}
$res.exit = $script:nativeExit
$res | ConvertTo-Json -Depth 4 -Compress
"""
    return _run(script, tmp_path)


@pytest.mark.skipif(sys.platform != "win32", reason="runs cmd.exe")
def test_a_native_exit_is_read_whatever_the_callers_preference(tmp_path: Path) -> None:
    got = _lifted(tmp_path)
    found = got["found"]
    assert isinstance(found, list)
    names = [str(row["name"]) for row in found]
    assert "ErrorActionPreference" in names, (
        f"CONTROL FAILED: the script's ErrorActionPreference assignment was not found ({got})"
    )
    assert "PSNativeCommandUseErrorActionPreference" in names, (
        "install-service.ps1 does not set $PSNativeCommandUseErrorActionPreference, so a caller "
        "whose session sets it to $true turns every non-zero native exit into a throw under "
        "ErrorActionPreference 'Stop', before the script reads $LASTEXITCODE (BACKLOG #7215)"
    )
    assert got["threw"] == "", got
    assert got["exit"] == 3, got


def test_the_native_preference_is_set_before_any_function_runs(tmp_path: Path) -> None:
    """Right after ErrorActionPreference, and above the first function, so no native call in the
    script can run before it."""
    got = _lifted(tmp_path)
    found = got["found"]
    assert isinstance(found, list)
    index = {str(row["name"]): int(row["index"]) for row in found}
    assert set(index) == set(_PREFERENCES), got
    assert index["PSNativeCommandUseErrorActionPreference"] == index["ErrorActionPreference"] + 1
    first_function = got["firstFunction"]
    assert (
        isinstance(first_function, int)
        and first_function > index["PSNativeCommandUseErrorActionPreference"]
    ), got
    assert _SCRIPT is not None
    assert "$PSNativeCommandUseErrorActionPreference = $false" in _SCRIPT.read_text(
        encoding="utf-8"
    )
