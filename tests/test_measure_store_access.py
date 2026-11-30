# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""``measure-store-access.ps1`` touches only what its own run made, and its probe stays on loopback.

NOTHING HERE RUNS THE WHOLE SCRIPT: it installs a service and must run elevated, which only the
hosted windows-service-smoke leg does. The PowerShell cases lift the functions they need out of the
script's AST (as ``tests/test_measure_store_access_gate_refusal.py`` does) and call them; each needs
its host, ``pwsh`` or ``powershell``, and skips where that host is missing or the case needs Windows.
The source-text cases need neither.

BACKLOG #8198 item 12: the arm set the service's environment with ``nssm set ... AppEnvironmentExtra``,
which replaces the whole list, so the engine it measured would have started without the
``MEFOR_SECRETS_DIRECTORY`` the installer named. Its entries are now laid over the installer's list.

BACKLOG #6185: the probe's arguments were each wrapped in quotes and nothing more, so a value holding a
quote, or ending in a backslash, would have merged with the next argument. Each is now quoted by the
Windows command-line rules (``ConvertTo-ProcessArgument``), and the cases below read back what the
child actually received.

BACKLOG #6186: the embedded probe called ``urllib.request.urlopen``, so it would have honoured a proxy
named in the environment or the registry and followed a redirect with the sign-in body. Its opener now
has an empty ``ProxyHandler`` and a redirect handler that follows nothing; the cases below run the
probe's own ``_call`` against a loopback server.

BACKLOG #7216: on a host that already had a service named ``-ServiceName`` or an existing
``-DataDir``, the script would have deleted ``-DataDir`` first and uninstalled that service at the
end. It now refuses before it creates, changes or deletes anything, and its cleanup uninstalls only
a registration this run made.
"""

from __future__ import annotations

import importlib.util
import json
import re
import shutil
import socket
import sys
import threading
import urllib.error
import urllib.request
import uuid
from collections.abc import Iterator
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from types import ModuleType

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


_SIBLINGS = ("settings", "secrets", "custody")


def _preflight(host: str, tmp_path: Path, service: str, data_dir: Path) -> str:
    siblings = json.dumps([f"{data_dir}-{s}" for s in _SIBLINGS])
    script = _lift(["Test-ServiceRegistered", "Get-PreexistingRefusal"]) + (
        f"""
$siblings = [string[]](ConvertFrom-Json -InputObject {_psq(siblings)})
$r = Get-PreexistingRefusal -ServiceName {_psq(service)} -DataDir {_psq(str(data_dir))} -Siblings $siblings -GraceSeconds 0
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
    assert "a service named 'EventLog' is registered" in refusal
    # The remedy is named.
    assert "Pass a -ServiceName no service uses" in refusal


@_windows_only
@pytest.mark.parametrize("host", ["pwsh", "powershell"])
def test_a_display_name_is_not_taken_for_a_service_name(tmp_path: Path, host: str) -> None:
    """``Get-Service -Name`` also matches a display name; "Windows Event Log" is EventLog's."""
    refusal = _preflight(host, tmp_path, "Windows Event Log", tmp_path / "absent-data")
    assert refusal == ""


@_windows_only
@pytest.mark.parametrize("host", ["pwsh", "powershell"])
@pytest.mark.parametrize("which", ["data", *_SIBLINGS])
def test_an_existing_directory_is_refused_and_left_alone(
    tmp_path: Path, host: str, which: str
) -> None:
    data_dir = tmp_path / "data"
    target = data_dir if which == "data" else Path(f"{data_dir}-{which}")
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
    assert "throw $preexisting" in src[call : call + 400]
    # Nothing in the setup before the preflight creates, writes, deletes or installs.
    before = src[src.index("# --- setup") : call]
    # A floor: the slice holds the elevation check, so it cannot be empty.
    assert "IsInRole" in before
    for act in (
        "Remove-Item",
        "New-Item",
        "Set-Content",
        "WriteAllText",
        "Delete(",
        "Move-Item",
        "install-service.ps1",
        "gen-key",
        "icacls",
    ):
        assert act not in before, f"{act} runs before the preflight"
    # The data directory and its siblings are never deleted, in any spelling.
    assert not re.search(r"(Remove-Item|Delete\()[^\n]*\$(DataDir|SettingsDir|DataSiblings)\b", src)


def test_the_cleanup_uninstalls_only_a_service_this_run_registered() -> None:
    src = _source()
    # Flipped only just before the installer runs.
    set_at = src.index("$UninstallAtEnd = $true")
    install = src.index('& (Join-Path $PSScriptRoot "install-service.ps1")')
    assert set_at < install
    assert set_at > src.index("$preexisting = Get-PreexistingRefusal")
    assert src.count("$UninstallAtEnd = $true") == 1
    # Re-checked right before the flag, since the preflight ran a while earlier.
    assert "if (Test-ServiceRegistered $ServiceName)" in src[set_at - 700 : set_at]
    finally_block = src[src.rindex("} finally {") :]
    uninstall = finally_block.index("uninstall-service.ps1")
    guard = finally_block.rindex("if (", 0, uninstall)
    assert re.match(r"if \(\$UninstallAtEnd -and ", finally_block[guard:]), finally_block[
        guard:uninstall
    ]


# --- BACKLOG #8198 item 12 -----------------------------------------------------------------------


def _join(host: str, tmp_path: Path, existing: list[str] | None, entries: list[str]) -> object:
    # [string[]] of ConvertFrom-Json's output, since Windows PowerShell 5.1 emits a JSON array as ONE
    # object, which @() would wrap as a single element.
    existing_ps = (
        "$null"
        if existing is None
        else f"([string[]](ConvertFrom-Json -InputObject {_psq(json.dumps(existing))}))"
    )
    script = _lift(["Join-ServiceEnvironment"]) + (
        f"""
$set = [string[]](ConvertFrom-Json -InputObject {_psq(json.dumps(entries))})
try {{ $r = @(Join-ServiceEnvironment -Existing {existing_ps} -Set $set); $out = @{{ list = $r }} }}
catch {{ $out = @{{ error = "$($_.Exception.Message)" }} }}
ConvertTo-Json -Compress -InputObject $out
"""
    )
    return _run(host, tmp_path, script)


@pytest.mark.parametrize("host", ["pwsh", "powershell"])
def test_the_installers_entries_survive_the_arms_environment(tmp_path: Path, host: str) -> None:
    installed = [
        r"MEFOR_SECRETS_DIRECTORY=C:\ProgramData\MessageFoundry-w0-secrets",
        r"MEFOR_CUSTODY_DIRECTORY=C:\ProgramData\MessageFoundry-w0-custody",
        "mefor_security_require_mfa=true",
    ]
    arm = [
        r"MEFOR_STORE_ENCRYPTION_KEY_FILE=C:\d\store.key.dpapi",
        "MEFOR_SECURITY_REQUIRE_MFA=false",
    ]
    got = _join(host, tmp_path, installed, arm)
    assert got == {"list": [installed[0], installed[1], *arm]}, got


@pytest.mark.parametrize("host", ["pwsh", "powershell"])
def test_an_empty_installed_list_takes_the_arms_entries(tmp_path: Path, host: str) -> None:
    assert _join(host, tmp_path, None, ["A=1", "B=2"]) == {"list": ["A=1", "B=2"]}


@pytest.mark.parametrize("host", ["pwsh", "powershell"])
def test_an_entry_with_no_name_is_refused_rather_than_clearing_the_list(
    tmp_path: Path, host: str
) -> None:
    got = _join(host, tmp_path, ["MEFOR_SECRETS_DIRECTORY=C:\\s"], ["=x"])
    assert isinstance(got, dict)
    assert "is not a NAME=value environment entry" in str(got.get("error"))


def test_the_arm_no_longer_replaces_the_service_environment_wholesale() -> None:
    src = _source()
    assert not re.search(r"\$Nssm\s+set\s+\$ServiceName\s+AppEnvironmentExtra", src)
    assert "Join-ServiceEnvironment -Existing $installed -Set $armEnvironment" in src
    # The secrets directory the installer named must be there to start the engine with.
    assert 'Where-Object { $_ -like "MEFOR_SECRETS_DIRECTORY=*" }' in src


# --- BACKLOG #6185 -------------------------------------------------------------------------------

#: Values the old wrapping would have split or merged, and a control it handled.
_AWKWARD_ARGS = [
    "C:\\ProgramData\\MessageFoundry-w0\\",
    'say "hi"',
    'back\\"slash',
    "trailing\\\\",
    "",
    "two words",
    "plain",
]


@_windows_only
@pytest.mark.parametrize("host", ["pwsh", "powershell"])
def test_the_probe_receives_each_argument_unchanged(tmp_path: Path, host: str) -> None:
    """Run the script's own ``Invoke-OperatorCli`` against a stand-in probe that prints its argv."""
    probe = tmp_path / "argv probe.py"
    probe.write_text("import json, sys\nprint(json.dumps(sys.argv[1:]))\n", encoding="ascii")
    script = _lift(["ConvertTo-ProcessArgument", "Invoke-ChildProcess", "Invoke-OperatorCli"]) + (
        f"""
$Probe = {_psq(str(probe))}
$Python = {_psq(sys.executable)}
$RepoRoot = {_psq(str(tmp_path))}
$sent = [string[]](ConvertFrom-Json -InputObject {_psq(json.dumps(_AWKWARD_ARGS))})
$r = Invoke-OperatorCli -Arguments $sent -Secrets @{{}} 6>$null
ConvertTo-Json -Compress -InputObject @{{ code = $r.Code; text = $r.Text }}
"""
    )
    got = _run(host, tmp_path, script)
    assert got["code"] == 0, got
    assert json.loads(str(got["text"]).strip().splitlines()[-1]) == _AWKWARD_ARGS


def test_no_argument_is_wrapped_in_bare_quotes_any_more() -> None:
    src = _source()
    assert '"`"$_`""' not in src
    assert '--out `"$StoreKeyFile`"' not in src
    assert "--out $(ConvertTo-ProcessArgument $StoreKeyFile)" in src


# --- BACKLOG #6186 -------------------------------------------------------------------------------

_PROBE = re.compile(r"^\$ProbeSource = @'\r?\n(.*?)\r?\n'@", re.MULTILINE | re.DOTALL)


def _load_probe(tmp_path: Path) -> ModuleType:
    match = _PROBE.search(_source())
    assert match, "the $ProbeSource here-string was not found in measure-store-access.ps1"
    path = tmp_path / f"probe_{uuid.uuid4().hex}.py"
    path.write_text(match.group(1), encoding="ascii")
    spec = importlib.util.spec_from_file_location(path.stem, path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class _Handler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:
        if self.path == "/redirect":
            self.send_response(302)
            self.send_header("Location", "/landed")
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        body = b"landed" if self.path == "/landed" else b"direct"
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format: str, *args: object) -> None:
        pass


@pytest.fixture
def loopback() -> Iterator[str]:
    server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{server.server_address[1]}"
    finally:
        server.shutdown()
        server.server_close()


def _dead_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port: int = s.getsockname()[1]
    return port


def test_the_probe_ignores_a_configured_proxy(
    tmp_path: Path, loopback: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    probe = _load_probe(tmp_path)
    # A proxy that nothing listens on: a call that used it would fail to connect.
    dead = f"http://127.0.0.1:{_dead_port()}"
    for name in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy"):
        monkeypatch.setenv(name, dead)
    for name in ("NO_PROXY", "no_proxy", "REQUEST_METHOD"):
        monkeypatch.delenv(name, raising=False)
    # Control: a default opener, built now, does use that proxy, so the case below is not vacuous.
    # Not urlopen(): it caches one opener per process, with the proxies read when it was built.
    with pytest.raises(urllib.error.URLError):
        urllib.request.build_opener().open(loopback + "/direct", timeout=10)
    assert probe._call("GET", loopback + "/direct", None) == (200, "direct")


def test_the_probe_does_not_follow_a_redirect(tmp_path: Path, loopback: str) -> None:
    probe = _load_probe(tmp_path)
    status, _ = probe._call("GET", loopback + "/redirect", None)
    assert status == 302
