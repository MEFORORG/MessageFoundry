# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""The windows-service-smoke MLLP check fails a failed send and an unprocessed message (BACKLOG #5473).

The step used to run ``samples/send_mllp.py`` with no exit check and count ``/messages`` total,
whatever the disposition. A pwsh step does not stop on a native command's non-zero exit unless
``$PSNativeCommandUseErrorActionPreference`` is on, and ``$LASTEXITCODE`` was then overwritten by
the read, so a refused connection passed on any recorded message, and so did a NAKed or stuck one.

The check now lives in ``scripts/ci/windows_smoke_mllp.ps1``, whose header says what it accepts
and why. The job runs only on hosted Windows, in the merge queue, nightly and on dispatch, so this
module EXECUTES that script's text under pwsh, wrapped the way GitHub wraps a ``shell: pwsh`` step,
with a ``python`` function standing in for the two programs it calls: a pwsh function wins over an
application of the same name. The stand-in ends each call with a real native exit, so
``$PSNativeCommandUseErrorActionPreference`` acts on it as it would on the real programs. It
honours ``--field`` and ``--at-least`` and records them with ``--timeout``. Each bad
case is also run against the pre-fix body, frozen below as the control, to show it is one the old
step passed. Each bad case leaves the other guards satisfied, so it fails only if its own guard
fires.

The wrapper reaches pwsh as ``-EncodedCommand`` and runs the script's text as a script block, so a
machine whose execution policy refuses script files still runs these tests.

The row's unadjudicated item S31-27 (the smoke installs with uv, not the docs' hash-locked
``requirements.lock``) is settled by tests/test_windows_lock_install.py, which pins the Windows
hash-locked install on every pull request; it is not restated here.
"""

from __future__ import annotations

import base64
import functools
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from tests._workflow_contexts import SMOKE_MLLP_SCRIPT, ps1_code, step_script

_STEP = "Send an MLLP message and confirm it was recorded"
_PREFERENCE_LINE = "$PSNativeCommandUseErrorActionPreference = $false"

#: The step body before BACKLOG #5473, comment lines removed: the control.
_OLD_BODY = r"""
$cert = "C:\ProgramData\MessageFoundry\api-generated-cert.pem"
python samples\send_mllp.py samples\messages\adt_a01.hl7
$total = & python -m harness.load.rigadmin get --engine https://127.0.0.1:8765 --cacert $cert --field total --at-least 1 --timeout 10 /messages
if ($LASTEXITCODE -eq 4) { throw "the rig could not sign in to the service, or the service answered /messages with no session" }
if ($LASTEXITCODE -ne 0) { throw "message was not recorded by the engine (messages.total = '$total')" }
"messages.total = $total"
"""

#: The stand-in for `python`. A scenario names the send's exit and ACK code, the rig's exit, and
#: the count per status. The rig answers `--at-least N` the way rigadmin does: with `--field` it
#: prints the count, and it exits 0 when the count reaches N, else 1; `api_refused` prints nothing
#: and exits 1, as a non-200 does. A read with no `--field` prints the listing and exits 0. Every
#: rig call is appended to $env:RIG_LOG as one JSON line. Each call ends with a real native exit.
_STUB = r"""
$scenario = Get-Content -Raw -LiteralPath $env:SCENARIO | ConvertFrom-Json
function python {
  $code = 0
  if ($args[0] -like '*send_mllp.py') {
    "--- ACK ---"
    "MSH|^~\&|RECEIVINGAPP|RECEIVINGFAC|SENDINGAPP|SENDINGFAC|20260101000000||ACK|MSG00001|P|2.5.1"
    "MSA|$($scenario.ack)|MSG00001"
    $code = [int]$scenario.send_exit
  } else {
    $opts = @{}
    for ($i = 0; $i -lt $args.Count - 1; $i++) {
      if ("$($args[$i])" -like '--*') { $opts["$($args[$i])"] = "$($args[$i + 1])" }
    }
    $path = [string]$args[-1]
    @{ path = $path; field = $opts['--field']; at_least = $opts['--at-least']; timeout = $opts['--timeout'] } |
      ConvertTo-Json -Compress | Add-Content -LiteralPath $env:RIG_LOG
    if ([int]$scenario.rig_exit -ne 0) { $code = [int]$scenario.rig_exit }
    elseif ($scenario.api_refused) { $code = 1 }
    elseif (-not $opts.ContainsKey('--field')) { "LISTING $path" }
    else {
      $status = if ($path -match 'status=(\w+)') { $Matches[1] } else { 'total' }
      $count = [int]$scenario.counts.$status
      $count
      $need = if ($opts.ContainsKey('--at-least')) { [int]$opts['--at-least'] } else { 0 }
      if ($count -lt $need) { $code = 1 }
    }
  }
  & $env:REAL_PYTHON -I -S -c "import sys; sys.exit($code)"
}
"""

_PWSH = shutil.which("pwsh")
_needs_pwsh = pytest.mark.skipif(_PWSH is None, reason="pwsh not on PATH")


_SCRIPT_TEXT = SMOKE_MLLP_SCRIPT.read_text(encoding="utf-8")
#: The script without its comments, for the text pins.
_SCRIPT_CODE = ps1_code(SMOKE_MLLP_SCRIPT)


def _run(
    body: str,
    scenario: dict[str, object],
    tmp_path: Path,
    *,
    native_errors: bool = False,
) -> subprocess.CompletedProcess[str]:
    """Run ``body`` as GitHub runs a ``shell: pwsh`` step: Stop preference, then exit on the code.

    ``body`` runs as a child script block, as the step's ``& .\\scripts\\ci\\...`` call runs the
    script. ``native_errors`` turns ``$PSNativeCommandUseErrorActionPreference`` on first, as a
    runner's pwsh may have it."""
    scenario_file = tmp_path / "scenario.json"
    scenario_file.write_text(json.dumps(scenario), encoding="utf-8")
    body_file = tmp_path / "body.ps1"
    body_file.write_text(body, encoding="utf-8")
    # The try/catch only prints the thrown message whole: pwsh's own error view word-wraps it
    # at the host width, which would split the phrases the tests look for.
    wrapper = (
        "$ErrorActionPreference = 'stop'\n"
        + f"$PSNativeCommandUseErrorActionPreference = ${str(native_errors).lower()}\n"
        + _STUB
        + "try {\n"
        + "& ([scriptblock]::Create((Get-Content -Raw -LiteralPath $env:SMOKE_BODY)))\n"
        + "} catch { [Console]::Out.WriteLine('THROWN: ' + $_.Exception.Message); exit 1 }\n"
        + "if ((Test-Path -LiteralPath variable:\\LASTEXITCODE)) { exit $LASTEXITCODE }\n"
    )
    encoded = base64.b64encode(wrapper.encode("utf-16-le")).decode("ascii")
    assert _PWSH is not None
    return subprocess.run(  # noqa: S603  # nosec B603 - resolved pwsh, fixed argv, tmp paths
        [_PWSH, "-NoProfile", "-NonInteractive", "-EncodedCommand", encoded],
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
        env={
            **os.environ,
            "SCENARIO": str(scenario_file),
            "SMOKE_BODY": str(body_file),
            "RIG_LOG": str(tmp_path / "rig.jsonl"),
            "REAL_PYTHON": sys.executable,
            "GITHUB_ACTIONS": "true",
            "RUNNER_ENVIRONMENT": "github-hosted",
        },
    )


def _rig_calls(tmp_path: Path) -> list[dict[str, object]]:
    log = tmp_path / "rig.jsonl"
    if not log.exists():
        return []
    return [json.loads(line) for line in log.read_text(encoding="utf-8-sig").splitlines() if line]


def _scenario(
    *,
    send_exit: int = 0,
    ack: str = "AA",
    rig_exit: int = 0,
    api_refused: bool = False,
    **counts: int,
) -> dict[str, object]:
    full = {"total": 0, "processed": 0, "routed": 0} | counts
    return {
        "send_exit": send_exit,
        "ack": ack,
        "rig_exit": rig_exit,
        "api_refused": api_refused,
        "counts": full,
    }


#: Cases the old step PASSED and the new one must FAIL. The first two leave a processed message
#: in the store, so only the send guard or the ACK guard can fail them.
_MISS = "no IB_Test_ADT message reached PROCESSED"
_BAD = [
    pytest.param(
        _scenario(send_exit=1, total=1, processed=1), "send_mllp.py exited 1", id="send-failed"
    ),
    pytest.param(_scenario(ack="AE", total=1, processed=1), "no MSA|AA in the ACK", id="nak"),
    pytest.param(_scenario(total=1), _MISS, id="stuck-at-received"),
    pytest.param(_scenario(total=1, routed=1), _MISS, id="routed-not-processed"),
    pytest.param(
        _scenario(total=1, api_refused=True), "with no count", id="api-refused-the-filtered-read"
    ),
]


def test_the_step_runs_the_script_and_nothing_else() -> None:
    """The step's only command is the script this module executes, so the tests below cover it."""
    _, body = step_script("ci.yml", "windows-service-smoke", _STEP)
    assert [line.strip() for line in body.splitlines() if line.strip()] == [
        r"& .\scripts\ci\windows_smoke_mllp.ps1"
    ]


@_needs_pwsh
@pytest.mark.parametrize(("scenario", "_says"), _BAD)
def test_the_old_step_passed_this_case(
    scenario: dict[str, object], _says: str, tmp_path: Path
) -> None:
    """The control: each bad case is one the pre-fix body reported green."""
    scenario = {**scenario, "api_refused": False}  # the old read was unfiltered
    proc = _run(_OLD_BODY, scenario, tmp_path)
    assert proc.returncode == 0, proc.stdout + proc.stderr


@_needs_pwsh
@pytest.mark.parametrize(("scenario", "says"), _BAD)
def test_the_step_fails_this_case(scenario: dict[str, object], says: str, tmp_path: Path) -> None:
    proc = _run(_SCRIPT_TEXT, scenario, tmp_path)
    assert proc.returncode != 0, f"the step passed a case it must refuse:\n{proc.stdout}"
    assert says in proc.stdout + proc.stderr, proc.stdout + proc.stderr


@_needs_pwsh
def test_a_processed_message_passes_after_one_30_second_read(tmp_path: Path) -> None:
    proc = _run(_SCRIPT_TEXT, _scenario(total=1, processed=1), tmp_path)
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert "IB_Test_ADT messages processed = 1" in proc.stdout
    assert _rig_calls(tmp_path) == [
        {
            "path": "/messages?channel_id=IB_Test_ADT&status=processed",
            "field": "total",
            "at_least": "1",
            "timeout": "30",
        }
    ]


@_needs_pwsh
def test_a_routed_message_fails_and_prints_the_listeners_messages(tmp_path: Path) -> None:
    """ROUTED cannot tell a pending transform from a pending delivery, so no leg accepts it; the
    script no longer reads which account the leg runs as."""
    proc = _run(_SCRIPT_TEXT, _scenario(total=1, routed=1), tmp_path)
    assert proc.returncode != 0, proc.stdout
    assert _MISS in proc.stdout, proc.stdout
    assert "LISTING /messages?channel_id=IB_Test_ADT" in proc.stdout, proc.stdout
    assert "SMOKE_ACCOUNT" not in _SCRIPT_CODE


@_needs_pwsh
def test_the_step_fails_when_the_rig_cannot_sign_in(tmp_path: Path) -> None:
    proc = _run(_SCRIPT_TEXT, _scenario(rig_exit=4, processed=1), tmp_path)
    assert proc.returncode != 0
    assert "could not sign in" in proc.stdout + proc.stderr


@functools.cache
def _honours_native_errors() -> bool:
    """Whether this pwsh acts on ``$PSNativeCommandUseErrorActionPreference`` (7.4 and later)."""
    assert _PWSH is not None
    out = subprocess.run(  # noqa: S603  # nosec B603 - resolved pwsh, fixed argv
        [
            _PWSH,
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            "$PSVersionTable.PSVersion.ToString()",
        ],
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    ).stdout.strip()
    major, minor = (int(part) for part in out.split(".")[:2])
    return (major, minor) >= (7, 4)


@_needs_pwsh
def test_the_script_turns_native_exit_errors_off(tmp_path: Path) -> None:
    """With the preference on, a native exit 1 would throw before the script reads it, so the miss
    would neither print the listing nor say why. The script sets it off; the control, the same
    script without that line, shows the case is one the preference changes."""
    if not _honours_native_errors():
        pytest.skip("this pwsh does not act on $PSNativeCommandUseErrorActionPreference")
    text = _SCRIPT_TEXT
    assert text.count(_PREFERENCE_LINE) == 1
    stuck = _scenario(total=1, routed=1)
    proc = _run(text, stuck, tmp_path, native_errors=True)
    assert proc.returncode != 0
    assert "no IB_Test_ADT message reached PROCESSED" in proc.stdout, proc.stdout
    assert "LISTING" in proc.stdout, proc.stdout
    control = tmp_path / "control"
    control.mkdir()
    without = _run(text.replace(_PREFERENCE_LINE, ""), stuck, control, native_errors=True)
    assert without.returncode != 0
    assert "reached PROCESSED" not in without.stdout, without.stdout
    assert "non-zero exit code" in without.stdout, without.stdout  # the native-exit throw


def test_every_counted_read_is_scoped_to_the_listener() -> None:
    """The stub ignores the listener in the query, so the scoping is pinned on the text: every read
    that takes a count goes through ``$base``, and ``$base`` names the one listener the send
    reaches."""
    body = _SCRIPT_CODE
    assert '$base = "/messages?channel_id=IB_Test_ADT"' in body
    counted = [line for line in body.splitlines() if "rigadmin get" in line and "--field" in line]
    assert counted, "the script takes no counted read"
    unscoped = [line.strip() for line in counted if '"$base&status=' not in line]
    assert not unscoped, f"a counted read does not go through $base: {unscoped}"


@_needs_pwsh
def test_the_script_refuses_to_run_off_a_github_runner(tmp_path: Path) -> None:
    """It sends an ADT to whatever listens on 2575, so off a runner it sends nothing."""
    body = "$env:RUNNER_ENVIRONMENT = 'self-hosted'\n" + _SCRIPT_TEXT
    proc = _run(body, _scenario(total=1, processed=1), tmp_path)
    assert proc.returncode != 0
    assert "nothing ran" in proc.stdout, proc.stdout
    assert "--- ACK ---" not in proc.stdout
