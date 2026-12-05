# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""install-service.ps1's defaults no longer point into the checkout (vault BACKLOG #2626 step 1).

The installer used to default the engine to ``<repo>\\.venv``, the config to ``<repo>\\samples\\config``
and the working directory to the repo, and registered no ``--service-config``. Now the engine
defaults to an admin-only install root it checks, ``-Config`` has no default, and the settings file
and project root are registered by absolute path.

What is static here reads the script body, which no test runs: it registers a service. What is
behaviour runs the script's own helper functions, extracted by AST, through ``pwsh``.
"""

from __future__ import annotations

import hashlib
import json
import re
import shutil
import subprocess
import sys
import uuid
from pathlib import Path
from typing import Any

import pytest

import messagefoundry.service as svc
from messagefoundry.tray.config import _split_command_line
from tests.test_service_install_manifest import _extract, _ok, _psq

_SCRIPT = svc.install_script_path()

pytestmark = pytest.mark.skipif(
    _SCRIPT is None,
    reason="install-service.ps1 not locatable (off-repo / non-editable install)",
)


def _text() -> str:
    assert _SCRIPT is not None
    return _SCRIPT.read_text(encoding="utf-8")


def test_no_default_points_into_the_checkout() -> None:
    text = _text()
    assert '".venv\\Scripts\\messagefoundry.exe"' not in text
    assert 'Join-Path $RepoRoot "samples\\config"' not in text
    assert "pip install -e" not in text
    assert "Invoke-Nssm set $ServiceName AppDirectory $AppDirectory" in text
    assert "AppDirectory $RepoRoot" not in text


def test_the_default_engine_is_the_admin_only_install_root() -> None:
    text = _text()
    assert re.search(
        r'^\$DefaultInstallRoot = Join-Path \$env:ProgramFiles "MessageFoundry\\engine"\r?$',
        text,
        re.M,
    )
    assert (
        "if ($UsesDefaultInstall) { $AppExe = Join-Path $DefaultInstallRoot "
        '"Scripts\\messagefoundry.exe" }'
    ) in text


def test_config_has_no_default_and_its_absence_is_refused() -> None:
    text = _text()
    refusal = text.index("if (-not $Config) {")
    assert "throw" in text[refusal : refusal + 300]
    # Before the first thing that acts: the NSSM copy.
    assert refusal < text.index("$NssmPath = Resolve-Nssm")
    # A missing folder is named as missing, before the lock check could call it unreadable.
    missing = text.index(
        'if (-not (Test-Path -LiteralPath $Config -PathType Container)) { throw "Config directory '
        'not found at: $Config" }'
    )
    assert missing < text.index("$configLockProblem = Get-LockPathProblem -Path $Config")
    assert missing < text.index("$NssmPath = Resolve-Nssm")


def test_every_install_is_checked_for_broad_write_before_anything_acts() -> None:
    """Vault BACKLOG #2626 step 1: a passed -AppExe or -PythonExe is checked as the default root
    is, so the one call sits under no condition, and it refuses before the NSSM copy."""
    text = _text()
    calls = [m.start() for m in re.finditer(r"= Get-EngineInstallProblem -InstallRoot ", text)]
    assert len(calls) == 1, calls
    line_start = text.rindex("\n", 0, calls[0]) + 1
    assert text[line_start : calls[0]] == "$installProblem ", (
        "the call is indented under a condition"
    )
    assert (
        "Get-EngineInstallProblem -InstallRoot $AppDirectory -PythonExe $PythonExe -AppExe $AppExe"
        in text
    )
    assert "throw" in text[calls[0] : calls[0] + 300]
    # Before NSSM acts on an install it does not build. One it builds resolves NSSM first, so a
    # refusal there leaves no root (test_building_the_install_root_is_opt_in_and_never_editable).
    default_nssm = "if (-not $BuildsInstall) { $NssmPath = Resolve-Nssm -Provided $NssmPath -NssmDir $NssmDir }"
    assert calls[0] < text.index(default_nssm)
    # The old check, under the default-install condition only, is gone.
    assert "$installFiles" not in text
    assert "or pass -AppExe." not in text


def test_the_working_directory_is_the_install_root_never_the_checkout() -> None:
    text = _text()
    assert "$AppDirectory = Get-EngineInstallRoot -PythonExe $PythonExe" in text
    assert "else { $RepoRoot }" not in text
    assert "Invoke-Nssm set $ServiceName AppDirectory $AppDirectory" in text
    # The interpreter is known, and refused when missing, before the root is worked out from it.
    assert text.index(
        "if (-not $PythonExe -or -not (Test-Path -LiteralPath $PythonExe"
    ) < text.index("$AppDirectory = Get-EngineInstallRoot")
    # A passed -AppExe gets the folder above -Config as its project root too, not the checkout.
    assert "else { $ProjectRoot = Split-Path -Parent $Config }" in text


# A test's temp folder is never administrator-only, so the ACL reading is set per path, as
# tests/test_nssm_pin.py sets it. Defined after the lifted functions, so it wins.
_BROAD_STUB = """
  $broadFor = @{}
  function Get-BroadWriteHolders { param($Path) if ($broadFor.ContainsKey("$Path")) { $broadFor["$Path"] } }
"""


def _venv(root: Path, *, package: bool = True) -> dict[str, Path]:
    scripts = root / "Scripts"
    scripts.mkdir(parents=True)
    (scripts / "python.exe").write_bytes(b"")
    (scripts / "messagefoundry.exe").write_bytes(b"")
    (root / "pyvenv.cfg").write_text("home = C:\\Python314\n", encoding="utf-8")
    site = root / "Lib" / "site-packages"
    site.mkdir(parents=True)
    init = site / "messagefoundry" / "__init__.py"
    if package:
        init.parent.mkdir()
        init.write_text("", encoding="utf-8")
    return {
        "root": root,
        "python": scripts / "python.exe",
        "app": scripts / "messagefoundry.exe",
        "init": init,
        "site": site,
        "cfg": root / "pyvenv.cfg",
    }


@pytest.mark.skipif(sys.platform != "win32", reason="Windows install layout and paths")
def test_a_user_writable_install_is_refused_and_an_admin_only_one_passes(tmp_path: Path) -> None:
    """Vault BACKLOG #2626 step 1. Each case is one venv with one place a broad principal can
    write: the root, a folder above it, the interpreter, the launcher, the package and
    pyvenv.cfg. The admin-only venv is the control that the check passes what it should."""
    assert _SCRIPT is not None
    names = ["root", "above", "python", "app", "init", "cfg"]
    venvs = {name: _venv(tmp_path / "chain" / name / "venv") for name in names + ["clean"]}
    no_package = _venv(tmp_path / "chain" / "nopkg" / "venv", package=False)
    editable = _venv(tmp_path / "chain" / "editable" / "venv")
    (editable["site"] / "__editable__.messagefoundry-0.5.1.pth").write_text("", encoding="utf-8")
    # The two markers integrity.py's _declares_editable also reads, each in a venv of its own.
    direct_url = _venv(tmp_path / "chain" / "directurl" / "venv")
    dist = direct_url["site"] / "messagefoundry-0.5.1.dist-info"
    dist.mkdir()
    (dist / "direct_url.json").write_text(
        '{"url": "file:///C:/src", "dir_info": {"editable": true}}', encoding="utf-8"
    )
    record = _venv(tmp_path / "chain" / "record" / "venv")
    dist = record["site"] / "messagefoundry-0.5.1.dist-info"
    dist.mkdir()
    (dist / "RECORD").write_text(
        "messagefoundry/__init__.py,sha256=x,1\n_messagefoundry.pth,sha256=y,2\n", encoding="utf-8"
    )
    # A wheel install's own dist-info: a RECORD of package rows and no direct_url.json.
    wheel = venvs["clean"]["site"] / "messagefoundry-0.5.1.dist-info"
    wheel.mkdir()
    (wheel / "RECORD").write_text("messagefoundry/__init__.py,sha256=x,1\n", encoding="utf-8")
    lines = []
    for name in names:
        v = venvs[name]
        where = v["root"].parent if name == "above" else v[name]
        lines.append(f"  $broadFor[{_psq(str(where))}] = 'BUILTIN\\Users'")

    def call(v: dict[str, Path], app: bool = True) -> str:
        return (
            f"Get-EngineInstallProblem -InstallRoot {_psq(str(v['root']))} "
            f"-PythonExe {_psq(str(v['python']))}"
            + (f" -AppExe {_psq(str(v['app']))}" if app else "")
        )

    cases = {name: call(venvs[name]) for name in names}
    cases["clean"] = call(venvs["clean"])
    cases["clean_no_app"] = call(venvs["clean"], app=False)
    cases["nopkg"] = call(no_package)
    cases["editable"] = call(editable)
    cases["directurl"] = call(direct_url)
    cases["record"] = call(record)
    cases["root_of_venv"] = (
        f"Get-EngineInstallRoot -PythonExe {_psq(str(venvs['clean']['python']))}"
    )
    cases["root_of_system"] = "Get-EngineInstallRoot -PythonExe 'C:\\Python314\\python.exe'"
    body = (
        "\n".join(lines)
        + "\n  $res = [ordered]@{}\n"
        + "".join(f"  $res[{_psq(k)}] = [string]({v})\n" for k, v in cases.items())
        + "  $res | ConvertTo-Json -Compress\n"
    )
    script = _extract(
        _SCRIPT, ["Get-NssmHomeProblem", "Get-EngineInstallRoot", "Get-EngineInstallProblem"], ""
    )
    # The stub goes after the lifted functions, inside the same scope, so it wins.
    script = script[: script.rindex("}")] + _BROAD_STUB + body + "}"
    got = json.loads(_ok(script, tmp_path).strip().splitlines()[-1])

    for name in names:
        assert "BUILTIN\\Users" in got[name], (name, got[name])
    assert "on '" + str(venvs["above"]["root"].parent) + "'" in got["above"]
    assert got["clean"] == ""
    assert got["clean_no_app"] == ""
    assert "is missing" in got["nopkg"] and "editable" in got["nopkg"]
    assert "__editable__.messagefoundry-0.5.1.pth" in got["editable"]
    assert "direct_url.json" in got["directurl"]
    assert "RECORD names _messagefoundry.pth" in got["record"]
    # A holder of the file itself is named with the file's path.
    assert "BUILTIN\\Users on '" + str(venvs["python"]["python"]) + "'" in got["python"]
    assert got["root_of_venv"] == str(venvs["clean"]["root"])
    assert got["root_of_system"] == "C:\\Python314"


@pytest.mark.skipif(sys.platform != "win32", reason="reads a real Windows access list")
def test_the_real_acl_reading_refuses_a_folder_in_the_users_profile(tmp_path: Path) -> None:
    """No stub: a venv under the user's temp folder, as a checkout's venv is under its profile,
    is refused by the real reading. Its owner is the user, who is not an administrator SID."""
    assert _SCRIPT is not None
    v = _venv(tmp_path / "venv")
    body = (
        f"  Get-EngineInstallProblem -InstallRoot {_psq(str(v['root']))} "
        f"-PythonExe {_psq(str(v['python']))} -AppExe {_psq(str(v['app']))}\n"
    )
    out = _ok(
        _extract(
            _SCRIPT,
            [
                "Get-BroadWriteHolders",
                "Get-NssmHomeProblem",
                "Get-EngineInstallRoot",
                "Get-EngineInstallProblem",
            ],
            body,
        ),
        tmp_path,
    )
    # A holder on a folder of the chain, not a missing package or an unread listing.
    assert " on '" in out, f"the real reading did not name a broad holder: {out!r}"


def test_python_exe_alone_needs_no_launcher() -> None:
    """With -PythonExe and no -AppExe there is no launcher to normalise, and an empty one would
    fail Resolve-AbsolutePath's mandatory parameter."""
    assert "elseif ($AppExe) { $AppExe = Resolve-AbsolutePath $AppExe }" in _text()


def test_a_drive_root_project_root_keeps_its_closing_quote(tmp_path: Path) -> None:
    """``D:\\`` quoted as is would end in ``\\"``, which the command-line parser reads as a quote."""
    assert _SCRIPT is not None
    assert (
        'if ($ProjectRoot) { $AppParams += " --project-root $(Format-QuotedPath $ProjectRoot)" }'
        in (_text())
    )
    body = (
        "  [pscustomobject]@{\n"
        "    root = (Format-QuotedPath 'D:\\')\n"
        "    folder = (Format-QuotedPath 'D:\\hl7')\n"
        "  } | ConvertTo-Json -Compress\n"
    )
    got = json.loads(
        _ok(_extract(_SCRIPT, ["Assert-NoNssmExpansion", "Format-QuotedPath"], body), tmp_path)
        .strip()
        .splitlines()[-1]
    )
    assert got == {"root": '"D:\\\\"', "folder": '"D:\\hl7"'}


def test_the_settings_file_and_project_root_are_registered_by_absolute_path() -> None:
    text = _text()
    params = text.index("$AppParams = ")
    service_config = text.index(
        'if ($ServiceConfig) { $AppParams += " --service-config $(Format-QuotedPath $ServiceConfig)" }'
    )
    project_root = text.index(
        'if ($ProjectRoot) { $AppParams += " --project-root $(Format-QuotedPath $ProjectRoot)" }'
    )
    assert params < service_config < project_root
    # Both are normalised with the other paths (tests/test_service_install_manifest.py holds when).
    assert "$ServiceConfig = Resolve-AbsolutePath $ServiceConfig" in text
    assert "$ProjectRoot = Resolve-AbsolutePath $ProjectRoot" in text


def test_the_install_refuses_when_there_is_no_settings_file_to_register() -> None:
    """Vault BACKLOG #2626 step 2: `serve` as the service refuses to start with no
    --service-config, so the installer refuses at install time instead of registering a service
    that cannot start. The refusal sits after the default is looked up and before the command line
    is built, so nothing has acted yet."""
    text = _text()
    default = text.index("else { $ServiceConfig = Get-DefaultServiceConfig -Anchor $ValuesAnchor }")
    refusal = text.index('if (-not $ServiceConfig) {\n    throw ("no settings file to register: ')
    params = text.index("$AppParams = ")
    assert default < refusal < params


def test_lock_config_dir_locks_each_start_folder_it_may() -> None:
    """``-LockConfigDir`` locks the value folder and the settings file's folder with the config
    directory, each only when Get-LockPathProblem clears it. The settings folder must also not sit
    in the checkout. Whatever stays unlocked is named in one warning, with both refusal criteria."""
    text = _text()
    folder = text.index('$ValueFolder = Join-Path $ValuesAnchor "environments"')
    settings = text.index(
        "Path = (Split-Path -Parent $ServiceConfig); NotWithin = @($RepoRoot); "
        "OnlyFolders = @($Config, $ValueFolder)"
    )
    block = text.index("if ($LockConfigDir) {\n    $LockPaths = @($Config)")
    check = text.index(
        "-NotWithin (@($folder.NotWithin) + $LockNotWithin) -OnlyFolders $folder.OnlyFolders"
    )
    cleared = text.index("else { $LockPaths += $folder.Path }")
    lock = text.index("Set-SecureConfigAcl -Path $LockPath -Account $ServiceAccount")
    warning = text.index('Write-Warning ("This installer did not lock "')
    assert folder < settings < block < check < cleared < lock < warning
    # The warning names the owner arm as well as a write grant, and a section that exists.
    said = text[warning : warning + 700]
    assert "owner is neither the run-as account nor an administrator" in said
    assert "'Lock down the config directory (CONFIG-2)'" in said
    assert "'Restrict the config directory'" not in text


def test_lock_config_dir_refuses_a_config_it_must_not_lock_before_anything_acts() -> None:
    text = _text()
    check = text.index(
        "$configLockProblem = Get-LockPathProblem -Path $Config -Holds $LockKeepOut "
        "-NotWithin $LockNotWithin"
    )
    assert "throw" in text[check : check + 300]
    assert check < text.index("$NssmPath = Resolve-Nssm")
    keep = text.index("$LockKeepOut = @(")
    listed = text[keep : text.index("$LockNotWithin = @($env:SystemRoot)", keep)]
    for name in (
        "$DataDir",
        "$NssmDir",
        "$RepoRoot",
        "$AppDirectory",
        "$DbPath",
        "$PythonExe",
        "$env:ProgramFiles",
        "${env:ProgramFiles(x86)}",
        "$env:ProgramData",
        "$env:ProgramW6432",
        "Split-Path -Parent $env:PUBLIC",
        "Split-Path -Parent $env:USERPROFILE",
    ):
        assert name in listed, name


def _lock_problems(tmp_path: Path, cases: dict[str, str]) -> dict[str, str]:
    assert _SCRIPT is not None
    body = (
        "  [pscustomobject]@{\n"
        + "".join(f"    {key} = ({call})\n" for key, call in cases.items())
        + "  } | ConvertTo-Json -Compress\n"
    )
    names = [
        "Get-LockPathProblem",
        "ConvertTo-NormalPath",
        "ConvertTo-ComparablePath",
        "Get-LongPathName",
        "Get-PathContainment",
    ]
    out = _ok(_extract(_SCRIPT, names, body), tmp_path)
    got: dict[str, str] = json.loads(out.strip().splitlines()[-1])
    return got


@pytest.mark.skipif(sys.platform != "win32", reason="Windows paths and junctions")
def test_get_lock_path_problem_refuses_a_root_a_junction_a_holder_and_the_checkout(
    tmp_path: Path,
) -> None:
    dedicated = tmp_path / "hl7"
    (dedicated / "config").mkdir(parents=True)
    data = tmp_path / "data"
    data.mkdir()
    repo = tmp_path / "repo"
    (repo / "settings").mkdir(parents=True)
    neighbour = tmp_path / "repo2"
    neighbour.mkdir()
    junction = tmp_path / "junction"
    made = subprocess.run(
        ["cmd", "/c", "mklink", "/J", str(junction), str(dedicated)], capture_output=True
    )
    assert made.returncode == 0, made
    q = _psq
    got = _lock_problems(
        tmp_path,
        {
            "drive": "Get-LockPathProblem -Path 'D:\\'",
            "system": "Get-LockPathProblem -Path 'C:\\'",
            "junction": f"Get-LockPathProblem -Path {q(str(junction))}",
            "holder": f"Get-LockPathProblem -Path {q(str(tmp_path))} -Holds @({q(str(data))})",
            "same": f"Get-LockPathProblem -Path {q(str(data))} -Holds @({q(str(data))})",
            "inside": (
                f"Get-LockPathProblem -Path {q(str(repo / 'settings'))} -NotWithin @({q(str(repo))})"
            ),
            "neighbour": (
                f"Get-LockPathProblem -Path {q(str(neighbour))} -Holds @({q(str(repo))}) "
                f"-NotWithin @({q(str(repo))})"
            ),
            "crowded": (
                f"Get-LockPathProblem -Path {q(str(dedicated))} "
                f"-OnlyFolders @({q(str(dedicated / 'other'))})"
            ),
            "own": (
                f"Get-LockPathProblem -Path {q(str(dedicated))} "
                f"-OnlyFolders @({q(str(dedicated / 'CONFIG'))})"
            ),
            "dedicated": (
                f"Get-LockPathProblem -Path {q(str(dedicated))} -Holds @({q(str(data))}, "
                f"{q(str(repo))}, '') -NotWithin @({q(str(repo))})"
            ),
            "missing": f"Get-LockPathProblem -Path {q(str(tmp_path / 'absent'))}",
        },
    )
    assert got["drive"] == got["system"] == "it is the root of a volume"
    assert got["junction"] == "it is a junction, a link or a mounted volume"
    assert got["holder"] == f"it holds '{data}'"
    assert got["same"] == f"it holds '{data}'"
    assert got["inside"] == f"it is inside '{repo}'"
    assert got["neighbour"] == ""
    assert got["dedicated"] == ""
    assert got["crowded"] == "it holds other folders: config"
    assert got["own"] == ""
    # Unread, a path cannot be shown not to be a junction, so it is not locked.
    assert got["missing"] == "it does not exist or could not be read"


def test_a_path_with_a_double_quote_and_a_bad_listen_host_are_refused_before_anything_acts(
    tmp_path: Path,
) -> None:
    """A double quote would end a quoted path early, and an unquoted host with a space would add
    arguments: either way a later ``--host 0.0.0.0`` could override the loopback default."""
    assert _SCRIPT is not None
    text = _text()
    first_act = text.index("$NssmPath = Resolve-Nssm")
    assert text.index("$AppParams = ") < first_act
    assert text.index("if (-not (Test-ListenHost $ListenHost)) {") < first_act
    body = (
        "  $quote = try { Format-QuotedPath 'D:\\x\" --host 0.0.0.0 \"' } catch { 'refused' }\n"
        "  $percent = try { Format-QuotedPath 'D:\\%TEMP%\\cfg' } catch { $_.Exception.Message }\n"
        "  [pscustomobject]@{\n"
        "    quote = $quote\n"
        "    percent = $percent\n"
        "    good = @('127.0.0.1', '::1', 'fe80::1', 'fe80::1%12', '0.0.0.0', 'localhost', "
        "'engine-1.example.org', '3par-mgmt', '10.0.0.1x', '1e5' |"
        " ForEach-Object { Test-ListenHost $_ })\n"
        "    bad = @('127.0.0.1 --host 0.0.0.0', '\"127.0.0.1\"', '', '-x', 'a..b', 'a_b', '0', "
        "'1.2', '0x0', '127.0.0.010', 'a.1', '::1%PATH%', 'fe80::1%TEMP%', 'host%1', "
        "'fe80::1%١٢', 'fe80::1%9999999999', 'Key' |"
        " ForEach-Object { Test-ListenHost $_ })\n"
        # Empty is the interpreter not found, which a later, clearer refusal names.
        "    empty = try { Assert-NoNssmExpansion ''; 'passed' } catch { $_.Exception.Message }\n"
        "  } | ConvertTo-Json -Compress\n"
    )
    got = json.loads(
        _ok(
            _extract(
                _SCRIPT, ["Assert-NoNssmExpansion", "Format-QuotedPath", "Test-ListenHost"], body
            ),
            tmp_path,
        )
        .strip()
        .splitlines()[-1]
    )
    assert got == {
        "quote": "refused",
        "percent": "A path the service is registered with cannot contain '%': D:\\%TEMP%\\cfg",
        # '10.0.0.1x' and '1e5' are host names: no resolver reads them as a number, so they do
        # not widen the bind, and a name that does not resolve fails at start.
        "good": [True] * 10,
        # nssm expands %NAME% at start, and PowerShell 7's IPAddress.TryParse takes a named zone.
        # Non-ASCII digits in a zone and the Kelvin sign in a name are refused: \d and a
        # case-insensitive [A-Za-z] would match them. So is a zone past a uint32, which
        # IPAddress.TryParse drops without a word.
        "bad": [False] * 17,
        "empty": "passed",
    }


def test_a_legacy_escape_doubles_trailing_backslashes_only_where_the_host_adds_quotes(
    tmp_path: Path,
) -> None:
    """A legacy host quotes an argument only when it holds white space. Doubling the trailing
    backslash of one it does not quote would change the path nssm stores."""
    assert _SCRIPT is not None
    body = (
        "  [pscustomobject]@{\n"
        "    bare = (ConvertTo-NativeArgument 'C:\\data\\' -Legacy)\n"
        "    spaced = (ConvertTo-NativeArgument 'C:\\my data\\' -Legacy)\n"
        "    quoted = (ConvertTo-NativeArgument 'a \"b\\\\\" c' -Legacy)\n"
        "    standard = (ConvertTo-NativeArgument 'a \"b\" c\\')\n"
        "  } | ConvertTo-Json -Compress\n"
    )
    got = json.loads(
        _ok(_extract(_SCRIPT, ["ConvertTo-NativeArgument"], body), tmp_path)
        .strip()
        .splitlines()[-1]
    )
    assert got == {
        "bare": "C:\\data\\",
        "spaced": "C:\\my data\\\\",
        "quoted": 'a \\"b\\\\\\\\\\" c',
        "standard": 'a "b" c\\',
    }


def _run_on(host: str, script: str, tmp_path: Path) -> str:
    f = tmp_path / f"harness-{uuid.uuid4().hex}.ps1"
    f.write_text(script, encoding="utf-8")
    r = subprocess.run(
        [host, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", str(f)],
        capture_output=True,
        text=True,
        timeout=180,
    )
    assert r.returncode == 0, f"{host} harness failed:\n{(r.stderr + r.stdout)[:2000]}"
    return r.stdout


def _app_params_lines() -> str:
    """The three lines that build $AppParams, as the script has them."""
    text = _text()
    lines = [
        line
        for line in text.splitlines()
        if line.startswith("$AppParams = ")
        or line.startswith("if ($ServiceConfig) { $AppParams += ")
        or line.startswith("if ($ProjectRoot) { $AppParams += ")
    ]
    assert len(lines) == 3, lines
    return "\n".join(lines)


@pytest.mark.skipif(
    sys.platform != "win32", reason="the service's command line is parsed on Windows"
)
@pytest.mark.parametrize("host", ["pwsh", "powershell"])
def test_each_path_reaches_the_service_whole_on_each_host(host: str, tmp_path: Path) -> None:
    """The registered AppParameters, handed to a native program the way the script hands it to
    nssm, then split as the service's command line is split. Windows PowerShell 5.1 strips the
    quotes from an argument unless they are escaped, so a path with a space came apart there.

    The raw arm is the positive control: on a legacy host the unescaped string does NOT arrive
    whole, so the instrument can see the defect the escape removes."""
    if not shutil.which(host):
        pytest.skip(f"SKIP (nothing run): {host} not on PATH")
    assert _SCRIPT is not None
    text = _text()
    assert "Invoke-Nssm set $ServiceName AppParameters $AppParams" in text
    invoke = text.index("function Invoke-Nssm {")
    assert "ConvertTo-NativeArgument" in text[invoke : text.index("\n}\n", invoke)]
    paths = {
        "--config": "D:\\hl7 cfg\\config",
        "--db": "C:\\Mefor Data\\messagefoundry.db",
        "--service-config": "D:\\hl7 cfg\\messagefoundry.toml",
        "--project-root": "D:\\",
    }
    echo = tmp_path / "echo.py"
    echo.write_text("import sys, json; print(json.dumps(sys.argv[1]))\n", encoding="utf-8")
    body = (
        "  $EngineInterpreterOptions = '-I -X disable-remote-debug'\n"
        f"  $Config = {_psq(paths['--config'])}\n"
        f"  $DbPath = {_psq(paths['--db'])}\n"
        f"  $ServiceConfig = {_psq(paths['--service-config'])}\n"
        f"  $ProjectRoot = {_psq(paths['--project-root'])}\n"
        "  $ListenHost = '127.0.0.1'; $Port = 8765; $LogLevel = 'INFO'; $Environment = 'prod'\n"
        + _app_params_lines()
        + "\n"
        # Invoke-Nssm runs $NssmPath, so the echo stands in for nssm.exe.
        f"  $NssmPath = {_psq(sys.executable)}\n"
        f"  $echo = {_psq(str(echo))}\n"
        "  $legacy = Test-LegacyNativeArgumentPassing\n"
        "  $sent = Invoke-Nssm $echo $AppParams\n"
        "  $raw = if ($legacy) { & $NssmPath $echo $AppParams | ConvertFrom-Json } else { $null }\n"
        "  [pscustomobject]@{ legacy = $legacy; built = $AppParams; sent = ($sent | ConvertFrom-Json);"
        " raw = $raw } | ConvertTo-Json -Compress\n"
    )
    script = _extract(
        _SCRIPT,
        [
            "Assert-NoNssmExpansion",
            "Format-QuotedPath",
            "Test-LegacyNativeArgumentPassing",
            "ConvertTo-NativeArgument",
            "Invoke-Nssm",
        ],
        body,
    )
    got = json.loads(_run_on(host, script, tmp_path).strip().splitlines()[-1])
    assert got["sent"] == got["built"], got
    if host == "powershell":
        assert got["legacy"] is True
        assert got["raw"] != got["built"], "the positive control: 5.1 strips unescaped quotes"
    # Split as CommandLineToArgvW splits the service's command line; tests/test_tray_config.py
    # checks this splitter against that call.
    argv = _split_command_line(got["sent"])
    for flag, path in paths.items():
        assert argv[argv.index(flag) + 1] == path, (flag, argv)
    assert argv[argv.index("--host") + 1] == "127.0.0.1"
    assert argv.count("--host") == 1


def test_the_default_settings_file_is_the_one_serve_would_read(tmp_path: Path) -> None:
    assert _SCRIPT is not None
    with_file = tmp_path / "with"
    with_file.mkdir()
    (with_file / "messagefoundry.toml").write_text("", encoding="utf-8")
    without = tmp_path / "without"
    without.mkdir()
    folder_named_so = tmp_path / "folder"
    (folder_named_so / "messagefoundry.toml").mkdir(parents=True)
    body = (
        "  [pscustomobject]@{\n"
        f"    with = (Get-DefaultServiceConfig -Anchor {_psq(str(with_file))})\n"
        f"    without = (Get-DefaultServiceConfig -Anchor {_psq(str(without))})\n"
        f"    folder = (Get-DefaultServiceConfig -Anchor {_psq(str(folder_named_so))})\n"
        "  } | ConvertTo-Json -Compress\n"
    )
    got = json.loads(
        _ok(_extract(_SCRIPT, ["Get-DefaultServiceConfig"], body), tmp_path)
        .strip()
        .splitlines()[-1]
    )
    assert got == {
        "with": str(with_file / "messagefoundry.toml"),
        "without": "",
        "folder": "",
    }


def test_the_settings_file_and_the_value_folder_share_one_anchor() -> None:
    """Both resolve under -ProjectRoot, else the working directory, as `serve` resolves them, and
    the installer works that anchor out once."""
    text = _text()
    anchor = text.index("$ValuesAnchor = if ($ProjectRoot) { $ProjectRoot } else { $AppDirectory }")
    assert anchor < text.index("Get-DefaultServiceConfig -Anchor $ValuesAnchor")
    assert anchor < text.index('$ValueFolder = Join-Path $ValuesAnchor "environments"')


def test_the_stored_arguments_are_read_back_unexpanded_and_a_mismatch_disables_the_service() -> (
    None
):
    """The escaping Invoke-Nssm applies is a guess about the host. The registry value nssm wrote
    is the answer, read without expanding %NAME%, and a mismatch leaves the service Disabled."""
    text = _text()
    stored = text.index("Invoke-Nssm set $ServiceName AppParameters $AppParams")
    read = text.index(
        '"HKLM:\\SYSTEM\\CurrentControlSet\\Services\\$ServiceName\\Parameters"', stored
    )
    assert (
        "GetValue('AppParameters', $null, 'DoNotExpandEnvironmentNames')" in text[read : read + 300]
    )
    compare = text.index("if ($storedParams -cne $AppParams) {", read)
    disable = text.index("Disable-RefusedService -ServiceName $ServiceName", compare)
    refusal = text.index("throw", compare)
    assert disable < refusal
    # The advice names a newer PowerShell only where this host is the legacy kind it would fix.
    assert text.index("if (Test-LegacyNativeArgumentPassing)", compare) < refusal
    # Before anything else is set on the service.
    assert compare < text.index("Invoke-Nssm set $ServiceName AppDirectory $AppDirectory")


def test_a_refusal_reports_whether_the_service_was_disabled(tmp_path: Path) -> None:
    """The refusal used to say the service "was set to Disabled" even when that call failed
    silently. Now it reports what happened, and a failure tells the operator to do it by hand."""
    assert _SCRIPT is not None
    # Get-Service -Name also matches a DISPLAY name, so 'Windows Time' resolves to W32Time
    # (BACKLOG #5402). A by-name Set-Service resolves the same way, so a call that takes the name
    # rather than the exact object shows up as W32Time in the calls.
    body = (
        "  $calls = [Collections.Generic.List[string]]::new()\n"
        "  $display = @{ W32Time = 'Windows Time' }\n"
        "  function Get-Service { param($Name, $ErrorAction)\n"
        # As the cmdlet does, an unreadable SCM throws only under -ErrorAction Stop; any other
        # preference returns nothing, which is what a silenced read looks like.
        "    if ($Name -eq 'Unreadable') { if ($ErrorAction -ne 'Stop') { return }\n"
        "      throw [System.Management.Automation.ErrorRecord]::new(\n"
        "      [Exception]::new('RPC server unavailable'), 'RpcError', 'NotSpecified', $Name) }\n"
        "    @(@('Svc', 'Locked', 'W32Time') | Where-Object { $_ -eq $Name -or $display[$_] -eq $Name } |\n"
        "      ForEach-Object { [pscustomobject]@{ Name = $_ } }) }\n"
        "  function Set-Service { param($Name, $InputObject, $StartupType, $ErrorAction)\n"
        "    $targets = if ($InputObject) { @($InputObject.Name) } else {\n"
        "      @(Get-Service -Name $Name | ForEach-Object { $_.Name }) }\n"
        "    foreach ($t in $targets) { $calls.Add($t) }\n"
        "    if ($targets -contains 'Locked') { throw 'access denied' } }\n"
        "  [pscustomobject]@{\n"
        "    done = (Disable-RefusedService -ServiceName 'Svc' -Consequence 'it cannot start')\n"
        "    failed = (Disable-RefusedService -ServiceName 'Locked' -Consequence 'it cannot start')\n"
        "    gone = (Disable-RefusedService -ServiceName 'Gone' -Consequence 'it cannot start')\n"
        "    display = (Disable-RefusedService -ServiceName 'Windows Time' -Consequence 'it cannot start')\n"
        "    unread = (Disable-RefusedService -ServiceName 'Unreadable' -Consequence 'it cannot start')\n"
        "    calls = @($calls)\n"
        "  } | ConvertTo-Json -Compress\n"
    )
    got = json.loads(
        _ok(_extract(_SCRIPT, ["Disable-RefusedService"], body), tmp_path).strip().splitlines()[-1]
    )
    assert got["done"] == "'Svc' was set to Disabled so it cannot start."
    assert got["failed"].startswith(
        "WARNING: 'Locked' could NOT be set to Disabled (access denied)"
    )
    assert got["gone"].startswith(
        "WARNING: 'Gone' could NOT be set to Disabled (no service is named exactly 'Gone')"
    )
    assert got["display"].startswith("WARNING: 'Windows Time' could NOT be set to Disabled"), got
    assert got["calls"] == ["Svc", "Locked"], (
        f"a service other than the exact name was disabled: {got['calls']}"
    )
    # A failed SCM read keeps its own reason, rather than reading as a missing service.
    assert got["unread"].startswith(
        "WARNING: 'Unreadable' could NOT be set to Disabled (RPC server unavailable)"
    ), got
    # The hand advice opens the service by its name only, never by a display name.
    assert 'sc.exe config "Gone" start= disabled' in got["gone"]
    assert "Set-Service -Name" not in got["gone"]


def test_a_path_nssm_expands_is_refused_with_percent_before_anything_acts() -> None:
    """nssm expands %NAME% at start in the interpreter path, the working directory and the log
    paths under -DataDir, as it does in the arguments, and the SCM expands the image path. The
    secrets directory's path goes into the service's environment, so it is held to the same rule."""
    text = _text()
    check = text.index(
        "foreach ($stored in @($PythonExe, $AppDirectory, $DataDir, $NssmDir, $SecretsDir)) "
        "{ Assert-NoNssmExpansion $stored }"
    )
    assert text.index("$NssmDir = Resolve-AbsolutePath $NssmDir") < check
    assert text.index("$normal = ConvertTo-NormalPath (Resolve-AbsolutePath $SecretsDir)") < check
    assert text.index("$PythonExe = Get-EngineInterpreter") < check
    assert check < text.index("$NssmPath = Resolve-Nssm")


# --- -EngineWheel builds the default root (vault BACKLOG #2626 step 1) -------------------------------


def test_building_the_install_root_is_opt_in_and_never_editable() -> None:
    """Only -EngineWheel builds, it builds only the default root, its companions are refused
    without it, and the build's own inputs are read before it acts. Nothing installs editable."""
    text = _text()
    assert "$BuildsInstall = [bool]$EngineWheel" in text
    assert 'throw ("-EngineWheel builds the default install root' in text
    assert (
        'throw ("-EngineWheelSha256, -RequirementsLock, -RequirementsLockSha256 and -BasePython '
        'go only " +'
    ) in text
    preflight = text.index(
        "$buildProblem = Get-EngineBuildProblem -InstallRoot $DefaultInstallRoot"
    )
    lock_check = text.index("$configLockProblem = Get-LockPathProblem -Path $Config")
    settings = text.index('throw "Service settings file not found at: $ServiceConfig"')
    block = text.index(
        "if ($BuildsInstall) {\n    # AFTER the normalization, as the call below says."
    )
    nssm_first = text.index("    $NssmPath = Resolve-Nssm -Provided $NssmPath -NssmDir $NssmDir\n")
    build = text.index("    Build-EngineInstall -InstallRoot $DefaultInstallRoot")
    check = text.index("$installProblem = Get-EngineInstallProblem")
    nssm_default = text.index("if (-not $BuildsInstall) { $NssmPath = Resolve-Nssm")
    # An -NssmDir inside the root would make the root before the build: refused before NSSM acts.
    inside = text.index("is inside the install root '$DefaultInstallRoot' that -EngineWheel builds")
    assert inside < nssm_first
    # Every refusal that reads an input, NSSM's included, sits before the build, and the build
    # before the check. Without a build, the check comes before NSSM acts.
    assert preflight < lock_check < settings < block < nssm_first < build < check < nssm_default
    assert "-LockSha256 $RequirementsLockSha256" in text[preflight:check]
    for editable in ("pip install -e", "--editable", '"-e"'):
        assert editable not in text


# Stubs for what Build-EngineInstall acts through, defined after the lifted functions so they
# win. $log records the order of the access-list and native steps, and each native step records
# the PIP_ variables it would see. The venv step writes the pyvenv.cfg a real one would, naming
# $venvHome when a case sets it. $failAt names a step that fails.
_BUILD_STUB = """
  $log = [System.Collections.Generic.List[string]]::new()
  $venvHome = ''
  $failAt = ''
  function Set-AdminOnlyAcl { param($Path) $log.Add("acl $Path") }
  function Invoke-EngineBuildStep {
    param($What, $Exe, $Arguments)
    $log.Add("run $Exe | $($Arguments -join ' | ')")
    $log.Add("env PIP_CONFIG_FILE=$env:PIP_CONFIG_FILE PIP_INDEX_URL=$env:PIP_INDEX_URL " +
      "TEMP=$env:TEMP TMPDIR=$env:TMPDIR")
    if ($Arguments -contains 'venv') {
      $h = if ($venvHome) { $venvHome } else { Split-Path -Parent $Exe }
      Set-Content -LiteralPath (Join-Path $Arguments[-1] 'pyvenv.cfg') -Value "home = $h"
    }
    if ($failAt -and $What -like "*$failAt*") { throw "$What failed (exit 1)" }
  }
  $env:PIP_INDEX_URL = 'https://index.invalid/simple'
  $env:TMPDIR = 'C:\\op\\tmp'
  Remove-Item -LiteralPath Env:PIP_CONFIG_FILE -ErrorAction SilentlyContinue
  $before = "$env:PIP_INDEX_URL|$env:TEMP|$env:TMPDIR"
"""


def _build(tmp_path: Path, body: str) -> dict[str, Any]:
    assert _SCRIPT is not None
    script = _extract(
        _SCRIPT,
        [
            "Get-FilePinProblem",
            "New-AdminOnlyFolder",
            "Get-NssmHomeProblem",
            "Get-EngineBuildProblem",
            "Build-EngineInstall",
            "Resolve-Nssm",
        ],
        "",
    )
    script = script[: script.rindex("}")] + _BROAD_STUB + _BUILD_STUB + body + "}"
    result: dict[str, Any] = json.loads(_ok(script, tmp_path).strip().splitlines()[-1])
    return result


def _sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest().upper()


def _wrong(sha: str) -> str:
    return ("0" if sha[0] != "0" else "1") + sha[1:]


def _wheel(folder: Path) -> tuple[Path, Path]:
    folder.mkdir(parents=True)
    wheel = folder / "messagefoundry-0.5.2-py3-none-any.whl"
    wheel.write_bytes(b"the engine wheel")
    lock = folder / "requirements.lock"
    lock.write_text("aiosqlite==0.22.1 --hash=sha256:00\n", encoding="utf-8")
    return wheel, lock


def _build_call(
    root: Path, wheel: Path, lock: Path, *, wheel_sha: str = "", lock_sha: str = "", setup: str = ""
) -> str:
    return (
        setup + "  $res = [ordered]@{ error = '' }\n"
        f"  try {{ Build-EngineInstall -InstallRoot {_psq(str(root))} -Wheel {_psq(str(wheel))} "
        f"-WheelSha256 {_psq(wheel_sha or _sha(wheel))} -RequirementsLock {_psq(str(lock))} "
        f"-LockSha256 {_psq(lock_sha or _sha(lock))} -BasePython 'C:\\Python314\\python.exe' }}\n"
        "  catch { $res.error = $_.Exception.Message }\n"
        "  $res.log = @($log)\n"
        f"  $res.root = Test-Path -LiteralPath {_psq(str(root))}\n"
        f"  $res.held = @(Get-ChildItem -LiteralPath {_psq(str(root))} -Force "
        "-ErrorAction SilentlyContinue).Count\n"
        # Set ones come back with their values, and an unset one stays unset, not defined empty.
        '  $res.restored = (("$env:PIP_INDEX_URL|$env:TEMP|$env:TMPDIR" -eq $before) -and '
        "-not (Test-Path -LiteralPath Env:PIP_CONFIG_FILE))\n"
        "  $res | ConvertTo-Json -Compress\n"
    )


def _runs(got: dict[str, Any]) -> list[str]:
    return [str(x) for x in got["log"] if str(x).startswith("run ")]


@pytest.mark.skipif(sys.platform != "win32", reason="Windows install layout and paths")
def test_the_build_sets_the_access_list_before_pip_and_pins_what_pip_installs(
    tmp_path: Path,
) -> None:
    """The clean build is the control for the refusals below. Each folder it makes gets its access
    list before the first native step; the lock goes in with --require-hashes and binary wheels
    only and the wheel with --no-deps, both from the copies in the root, with pip reading no
    configuration and a temp folder in the root, and the operator's variables come back after."""
    wheel, lock = _wheel(tmp_path / "release")
    (tmp_path / "pf").mkdir()
    root = tmp_path / "pf" / "MessageFoundry" / "engine"
    got = _build(tmp_path, _build_call(root, wheel, lock))
    assert got["error"] == "", got
    log = [str(x) for x in got["log"]]
    acls = [i for i, line in enumerate(log) if line.startswith("acl ")]
    runs = [i for i, line in enumerate(log) if line.startswith("run ")]
    assert [log[i] for i in acls] == [f"acl {root.parent}", f"acl {root}"], log
    assert max(acls) < min(runs), log
    assert len(runs) == 5, log
    # Every pip step; the owner reset runs after the variables are back.
    for i in runs[:-1]:
        assert log[i + 1] == (
            f"env PIP_CONFIG_FILE=nul PIP_INDEX_URL= TEMP={root / 'buildtemp'} TMPDIR="
        ), log
    venv, deps, engine, check, owner = (log[i] for i in runs)
    stage = root / "wheelhouse"
    assert venv == f"run C:\\Python314\\python.exe | -I | -m | venv | {root}"
    python = root / "Scripts" / "python.exe"
    assert deps.startswith(f"run {python} | -I | -m | pip | install | --isolated"), deps
    lock_args = f"| --require-hashes | --only-binary | :all: | -r | {stage / 'requirements.lock'}"
    assert deps.endswith(lock_args), deps
    assert "--no-deps" not in deps and str(lock) not in deps
    assert engine.startswith(f"run {python} | -I | -m | pip | install | --isolated"), engine
    assert engine.endswith(f"| --no-deps | {stage / wheel.name}"), engine
    assert "--require-hashes" not in engine and str(wheel) not in engine
    assert check.startswith(f"run {python} | -I | -m | pip | check"), check
    assert owner == f"run icacls | {root} | /setowner | *S-1-5-32-544 | /T | /C | /Q"
    # The root holds the venv's pyvenv.cfg, and no wheelhouse or temp folder.
    assert got["root"] is True and got["held"] == 1, got
    assert got["restored"] is True, got


@pytest.mark.skipif(sys.platform != "win32", reason="Windows install layout and paths")
@pytest.mark.parametrize("which", ["wheel", "lock"])
def test_the_build_refuses_a_copy_that_misses_its_pin(which: str, tmp_path: Path) -> None:
    """The copies pip would read are hashed. A mismatch on either runs no native step and removes
    the root the call made. The clean build above, with both pins right, is the control."""
    wheel, lock = _wheel(tmp_path / "release")
    (tmp_path / "pf").mkdir()
    root = tmp_path / "pf" / "engine"
    target = wheel if which == "wheel" else lock
    pins = {f"{which}_sha": _wrong(_sha(target))}
    got = _build(tmp_path, _build_call(root, wheel, lock, **pins))
    name = "engine wheel" if which == "wheel" else "dependency lock"
    assert f"Refusing the {name}" in got["error"], got
    assert _sha(target) in got["error"] and _wrong(_sha(target)) in got["error"]
    assert not _runs(got), got
    assert got["root"] is False
    # Refused before any variable was changed, so the operator's are as they were.
    assert got["restored"] is True, got


@pytest.mark.skipif(sys.platform != "win32", reason="Windows install layout and paths")
def test_the_build_refuses_a_root_others_can_write_before_pip_runs(tmp_path: Path) -> None:
    """A broad holder on the folder above the root, which already existed and so kept its own
    access list, stops the build before any native step. The clean build is the control."""
    wheel, lock = _wheel(tmp_path / "release")
    (tmp_path / "pf").mkdir()
    root = tmp_path / "pf" / "engine"
    planted = f"  $broadFor[{_psq(str(tmp_path / 'pf'))}] = 'BUILTIN\\Users'\n"
    got = _build(tmp_path, _build_call(root, wheel, lock, setup=planted))
    assert "is not administrator-only" in got["error"], got
    assert "BUILTIN\\Users" in got["error"]
    assert [str(x) for x in got["log"]] == [f"acl {root}"], got
    assert got["root"] is False


@pytest.mark.skipif(sys.platform != "win32", reason="Windows install layout and paths")
@pytest.mark.parametrize("nssm", ["off_pin", "on_pin"])
def test_a_refused_nssm_path_with_engine_wheel_leaves_no_root(nssm: str, tmp_path: Path) -> None:
    """The installer's own build block runs, lifted by AST, with the real Resolve-Nssm. A -NssmPath
    off the pin refuses before any native step, and no root is made. The control, a -NssmPath on
    the pin, runs the build."""
    wheel, lock = _wheel(tmp_path / "release")
    (tmp_path / "pf").mkdir()
    root = tmp_path / "pf" / "MessageFoundry" / "engine"
    nssm_exe = tmp_path / "dl" / "nssm.exe"
    nssm_exe.parent.mkdir()
    nssm_exe.write_bytes(b"an nssm.exe")
    pin = _sha(nssm_exe) if nssm == "on_pin" else _wrong(_sha(nssm_exe))
    body = (
        "  $res = [ordered]@{ error = '' }\n"
        f"  $NssmExeSha256 = {_psq(pin)}\n"
        f"  $NssmPath = {_psq(str(nssm_exe))}\n"
        f"  $NssmDir = {_psq(str(tmp_path / 'pf' / 'MessageFoundry' / 'nssm'))}\n"
        "  $BuildsInstall = $true\n"
        f"  $DefaultInstallRoot = {_psq(str(root))}\n"
        f"  $EngineWheel = {_psq(str(wheel))}\n"
        f"  $EngineWheelSha256 = {_psq(_sha(wheel))}\n"
        f"  $RequirementsLock = {_psq(str(lock))}\n"
        f"  $RequirementsLockSha256 = {_psq(_sha(lock))}\n"
        "  $BasePython = 'C:\\Python314\\python.exe'\n"
        # Files that exist, so the block's post-build check passes in the control.
        f"  $PythonExe = {_psq(str(wheel))}\n"
        f"  $AppExe = {_psq(str(lock))}\n"
        "  $block = $ast.Find({ $args[0] -is [System.Management.Automation.Language.IfStatementAst] "
        "-and $args[0].Extent.Text.StartsWith('if ($BuildsInstall) {') -and "
        "$args[0].Extent.Text.Contains('Build-EngineInstall') }, $true)\n"
        "  try { . ([scriptblock]::Create($block.Extent.Text)) } "
        "catch { $res.error = $_.Exception.Message }\n"
        "  $res.log = @($log)\n"
        f"  $res.root = Test-Path -LiteralPath {_psq(str(root))}\n"
        "  $res | ConvertTo-Json -Compress\n"
    )
    got = _build(tmp_path, body)
    if nssm == "off_pin":
        assert "Refusing -NssmPath" in got["error"], got
        assert not _runs(got), got
        assert got["root"] is False, got
    else:
        assert got["error"] == "", got
        assert len(_runs(got)) == 5, got
        assert got["root"] is True, got


@pytest.mark.skipif(sys.platform != "win32", reason="Windows install layout and paths")
def test_an_existing_root_is_refused_and_a_failed_build_leaves_no_root(tmp_path: Path) -> None:
    """A root that already exists, even empty, is not built into. A step that fails, and a venv
    whose home is not the base interpreter's folder, each leave no root and put the operator's
    variables back."""
    wheel, lock = _wheel(tmp_path / "release")
    (tmp_path / "pf").mkdir()
    root = tmp_path / "pf" / "engine"
    failed = _build(tmp_path, _build_call(root, wheel, lock, setup="  $failAt = 'engine wheel'\n"))
    assert "installing the engine wheel failed" in failed["error"], failed
    assert failed["root"] is False and failed["restored"] is True, failed
    other = _build(tmp_path, _build_call(root, wheel, lock, setup="  $venvHome = 'C:\\Shim'\n"))
    assert "names home 'C:\\Shim', not 'C:\\Python314'" in other["error"], other
    assert len(_runs(other)) == 1, other
    assert other["root"] is False and other["restored"] is True, other
    root.mkdir()
    existing = _build(tmp_path, _build_call(root, wheel, lock))
    assert "already exists" in existing["error"], existing
    assert existing["log"] == [] and existing["root"] is True, existing


@pytest.mark.skipif(sys.platform != "win32", reason="Windows install layout and paths")
def test_get_engine_build_problem_reads_every_input_before_anything_acts(tmp_path: Path) -> None:
    wheel, lock = _wheel(tmp_path / "release")
    wsha, lsha = _sha(wheel), _sha(lock)
    console = tmp_path / "release" / "messagefoundry_webconsole-0.5.0-py3-none-any.whl"
    console.write_bytes(b"the engine wheel")

    def interpreter(folder: str, dll: str = "python314.dll") -> str:
        exe = tmp_path / folder / "python.exe"
        exe.parent.mkdir(parents=True)
        exe.write_bytes(b"")
        if dll:
            (exe.parent / dll).write_bytes(b"")
        return str(exe)

    python = interpreter("py")
    shim = interpreter("shim", dll="")
    old = interpreter("old", dll="python312.dll")
    venv = interpreter("venv/Scripts")
    (tmp_path / "venv" / "pyvenv.cfg").write_text("home = C:\\Python314\n", encoding="utf-8")
    (Path(python).parent / "Lib").mkdir()
    empty = tmp_path / "empty"
    empty.mkdir()

    def call(
        root: Path = tmp_path / "missing",
        w: Path = wheel,
        s: str = wsha,
        lk: Path = lock,
        ls: str = lsha,
        py: str = python,
    ) -> str:
        return (
            f"Get-EngineBuildProblem -InstallRoot {_psq(str(root))} -Wheel {_psq(str(w))} "
            f"-WheelSha256 {_psq(s)} -RequirementsLock {_psq(str(lk))} -LockSha256 {_psq(ls)} "
            f"-BasePython {_psq(py)}"
        )

    cases = {
        "clean": call(),
        "clean_lower": call(s=wsha.lower(), ls=lsha.lower()),
        "empty_root": call(root=empty),
        "bad_sha": call(s="abc"),
        "bad_lock_sha": call(ls=""),
        "mismatch": call(s=_wrong(wsha)),
        "lock_mismatch": call(ls=_wrong(lsha)),
        "no_wheel": call(w=tmp_path / "release" / "messagefoundry-9.9.9-py3-none-any.whl"),
        "console": call(w=console),
        "no_lock": call(lk=tmp_path / "release" / "nope.lock"),
        "no_python": call(py=""),
        "shim": call(py=shim),
        "old": call(py=old),
        "venv": call(py=venv),
    }
    body = (
        "  $res = [ordered]@{}\n"
        + "".join(f"  $res[{_psq(k)}] = [string]({v})\n" for k, v in cases.items())
        # Planted last, each alone: a holder on the DLL, then on the standard library's folder.
        + f"  $broadFor[{_psq(str(Path(python).parent / 'python314.dll'))}] = 'BUILTIN\\Users'\n"
        + f"  $res['broad_dll'] = [string]({call()})\n"
        + "  $broadFor.Clear()\n"
        + f"  $broadFor[{_psq(str(Path(python).parent / 'Lib'))}] = 'BUILTIN\\Users'\n"
        + f"  $res['broad_lib'] = [string]({call()})\n"
        + "  $res | ConvertTo-Json -Compress\n"
    )
    got = _build(tmp_path, body)
    assert got["clean"] == "" and got["clean_lower"] == "", got
    assert "already exists" in got["empty_root"]
    assert "-EngineWheelSha256 must be a SHA-256" in got["bad_sha"]
    assert "-RequirementsLockSha256 must be a SHA-256" in got["bad_lock_sha"]
    assert "not the pinned" in got["mismatch"] and str(wheel) in got["mismatch"]
    assert "not the pinned" in got["lock_mismatch"] and str(lock) in got["lock_mismatch"]
    assert "does not exist" in got["no_wheel"]
    assert "is not an engine wheel" in got["console"]
    assert "-RequirementsLock" in got["no_lock"]
    assert "-BasePython" in got["no_python"]
    assert "launcher or a shim" in got["shim"]
    assert "is Python 3.12" in got["old"]
    assert "virtual environment's interpreter" in got["venv"]
    for case, held in (("broad_dll", "python314.dll"), ("broad_lib", "Lib")):
        assert "not administrator-only" in got[case], got[case]
        assert f"BUILTIN\\Users on '{Path(python).parent / held}'" in got[case], got[case]


# --- an operator-named wheelhouse (vault BACKLOG #4597 item 2) ----------------------------------------


def _wheelhouse(folder: Path) -> Path:
    folder.mkdir(parents=True)
    (folder / "aiosqlite-0.22.1-py3-none-any.whl").write_bytes(b"a dependency wheel")
    (folder / "notes.txt").write_text("not a wheel", encoding="utf-8")
    return folder


# Wraps the build stub so the step that names a --find-links folder records what it holds then.
_FIND_LINKS_PROBE = """
  $inner = ${function:Invoke-EngineBuildStep}
  function Invoke-EngineBuildStep {
    param($What, $Exe, $Arguments)
    $i = [array]::IndexOf(@($Arguments), '--find-links')
    if ($i -ge 0) { $log.Add("held " + (@(Get-ChildItem -LiteralPath $Arguments[$i + 1] -Name) -join ',')) }
    & $inner -What $What -Exe $Exe -Arguments $Arguments
  }
"""


@pytest.mark.skipif(sys.platform != "win32", reason="Windows install layout and paths")
def test_a_wheelhouse_build_installs_from_its_own_copy_with_no_index(tmp_path: Path) -> None:
    """The wheelhouse's wheels are copied into the root's admin-only stage, and pip reads that
    copy with --no-index, so no index is asked. The lock's --require-hashes still pins every
    dependency, so a wheel in the folder that the lock does not name by hash is not installed."""
    wheel, lock = _wheel(tmp_path / "release")
    house = _wheelhouse(tmp_path / "house")
    (tmp_path / "pf").mkdir()
    root = tmp_path / "pf" / "engine"
    call = _build_call(root, wheel, lock, setup=_FIND_LINKS_PROBE).replace(
        "-BasePython 'C:\\Python314\\python.exe' }",
        f"-BasePython 'C:\\Python314\\python.exe' -Wheelhouse {_psq(str(house))} }}",
    )
    assert "-Wheelhouse" in call
    got = _build(tmp_path, call)
    assert got["error"] == "", got
    log = [str(x) for x in got["log"]]
    runs = _runs(got)
    assert len(runs) == 5, log
    _, deps, engine, check, _ = runs
    stage = root / "wheelhouse"
    staged = stage / "deps"
    assert f"| --no-index | --find-links | {staged} |" in deps, deps
    assert deps.endswith(
        f"| --require-hashes | --only-binary | :all: | -r | {stage / 'requirements.lock'}"
    ), deps
    assert str(house) not in deps, deps
    assert "| --no-index |" in engine and engine.endswith(f"| --no-deps | {stage / wheel.name}")
    assert "held aiosqlite-0.22.1-py3-none-any.whl" in log, log
    # The stage, copies included, is removed once the build is done.
    assert got["root"] is True and got["held"] == 1, got


@pytest.mark.skipif(sys.platform != "win32", reason="Windows install layout and paths")
def test_a_build_without_a_wheelhouse_asks_no_index_flag(tmp_path: Path) -> None:
    """The control for the case above: with no -Wheelhouse, pip's index is not switched off."""
    wheel, lock = _wheel(tmp_path / "release")
    (tmp_path / "pf").mkdir()
    root = tmp_path / "pf" / "engine"
    got = _build(tmp_path, _build_call(root, wheel, lock))
    assert got["error"] == "", got
    assert not any("--no-index" in run or "--find-links" in run for run in _runs(got)), got


@pytest.mark.skipif(sys.platform != "win32", reason="Windows install layout and paths")
def test_get_engine_build_problem_reads_the_wheelhouse(tmp_path: Path) -> None:
    wheel, lock = _wheel(tmp_path / "release")
    python = tmp_path / "py" / "python.exe"
    python.parent.mkdir()
    python.write_bytes(b"")
    (python.parent / "python314.dll").write_bytes(b"")
    house = _wheelhouse(tmp_path / "house")
    empty = tmp_path / "empty"
    empty.mkdir()
    (empty / "notes.txt").write_text("not a wheel", encoding="utf-8")

    def call(folder: Path) -> str:
        return (
            f"Get-EngineBuildProblem -InstallRoot {_psq(str(tmp_path / 'missing'))} "
            f"-Wheel {_psq(str(wheel))} -WheelSha256 {_psq(_sha(wheel))} "
            f"-RequirementsLock {_psq(str(lock))} -LockSha256 {_psq(_sha(lock))} "
            f"-BasePython {_psq(str(python))} -Wheelhouse {_psq(str(folder))}"
        )

    body = (
        "  $res = [ordered]@{}\n"
        f"  $res['ok'] = [string]({call(house)})\n"
        f"  $res['missing'] = [string]({call(tmp_path / 'nowhere')})\n"
        f"  $res['empty'] = [string]({call(empty)})\n"
        "  $res | ConvertTo-Json -Compress\n"
    )
    got = _build(tmp_path, body)
    assert got["ok"] == "", got
    assert "-Wheelhouse" in got["missing"] and "is not a folder" in got["missing"], got
    assert "-Wheelhouse" in got["empty"] and "holds no wheel" in got["empty"], got


def test_the_wheelhouse_goes_only_with_engine_wheel_and_reaches_both_steps() -> None:
    text = _text()
    assert re.search(r"^\s*\[string\]\$Wheelhouse,?\s*$", text, re.M)
    assert (
        'if ($Wheelhouse -and -not $BuildsInstall) { throw "-Wheelhouse goes only with -EngineWheel." }'
        in text
    )
    assert "if ($Wheelhouse) { $Wheelhouse = Resolve-AbsolutePath $Wheelhouse }" in text
    preflight = text.index(
        "$buildProblem = Get-EngineBuildProblem -InstallRoot $DefaultInstallRoot"
    )
    assert "-Wheelhouse $Wheelhouse" in text[preflight : preflight + 400]
    build = text.index("    Build-EngineInstall -InstallRoot $DefaultInstallRoot")
    assert "-Wheelhouse $Wheelhouse" in text[build : build + 400]


def test_the_update_recipe_says_which_controls_it_skips() -> None:
    """Vault BACKLOG #4597 items 1 and 3: the manual update names what the build checks and it
    does not, and the runtime-only lock is named as the route to a root that matches the SBOM."""
    doc = (Path(__file__).resolve().parents[1] / "docs" / "SERVICE.md").read_text(encoding="utf-8")
    start = doc.index("## Update to a new build")
    section = doc[start : doc.index("\n## ", start + 1)]
    assert "This recipe skips" in section, section
    for control in ("-EngineWheelSha256", "--require-hashes", "pip check"):
        assert control in section, control
    install = doc.index("## Install the engine where only administrators can write")
    install_section = doc[install : doc.index("\n## ", install + 1)]
    assert "docker/locks/requirements-core.lock" in install_section
    assert "-Wheelhouse" in install_section


@pytest.mark.skipif(sys.platform != "win32", reason="runs a native program")
def test_a_build_step_that_exits_non_zero_is_a_failure(tmp_path: Path) -> None:
    """The exit code of each native step is read, and a zero one is the control."""
    assert _SCRIPT is not None
    body = (
        "  $res = [ordered]@{ ok = ''; bad = '' }\n"
        "  try { Invoke-EngineBuildStep -What 'step one' -Exe 'cmd.exe' "
        "-Arguments @('/c', 'exit 0') } catch { $res.ok = $_.Exception.Message }\n"
        "  try { Invoke-EngineBuildStep -What 'step two' -Exe 'cmd.exe' "
        "-Arguments @('/c', 'exit 3') } catch { $res.bad = $_.Exception.Message }\n"
        "  $res | ConvertTo-Json -Compress\n"
    )
    script = _extract(
        _SCRIPT,
        ["Test-LegacyNativeArgumentPassing", "ConvertTo-NativeArgument", "Invoke-EngineBuildStep"],
        body,
    )
    got = json.loads(_ok(script, tmp_path).strip().splitlines()[-1])
    assert got == {"ok": "", "bad": "step two failed (exit 3)"}
