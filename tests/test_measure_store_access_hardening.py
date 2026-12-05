# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""``measure-store-access.ps1`` hardening: argv quoting, a pre-existing service, the probe's opener.

BACKLOG #6185, #6186 and #7216. NOTHING HERE RUNS THE SCRIPT: it installs a service, deletes its
``-DataDir`` and must run elevated, which only the hosted windows-service-smoke leg does. The
PowerShell cases lift single functions or the ``param()`` block out of the script's AST, or read
the AST itself; the probe cases import the embedded Python probe and point it at loopback servers
this test starts. Each PowerShell case needs its own host and skips where it is missing.

- #6185: every child the script starts through ``Invoke-ChildProcess`` (the probe and protect-key;
  not nssm, gen-key or the CA helper, which go through the host's own ``&`` argument passing) gets
  its command line from ``Join-ProcessArguments``, which
  quotes by the rules the child's C runtime parses with, so an argument holding a quote, a space or
  a trailing backslash reaches the child as one argument. ``-ServiceName`` is pinned to a pattern
  with no quote, since it is interpolated into WQL filters.
- #7216: a service already registered under ``-ServiceName`` stops the run before ``-DataDir`` is
  deleted and before anything is installed. It is checked at the start and again right before the
  delete, so neither refusal comes after it, and the second refusal does not send the operator to
  uninstall a service a concurrent run may own. The cleanup uninstalls only a service this run
  installed.
- #6186: the probe's HTTP calls ignore any configured proxy, follow no redirect, and cap each read.
"""

from __future__ import annotations

import importlib.util
import json
import re
import shutil
import socket
import sys
import threading
import uuid
from collections.abc import Iterator
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from types import ModuleType

import pytest

from tests._spawn_lock import run_single

_ROOT = Path(__file__).resolve().parent.parent
_SCRIPT = _ROOT / "scripts" / "service" / "measure-store-access.ps1"
_PROBE = re.compile(r"^\$ProbeSource = @'\r?\n(.*?)\r?\n'@", re.MULTILINE | re.DOTALL)

pytestmark = pytest.mark.timeout(180)


def _psq(value: str) -> str:
    return "'" + value.replace("'", "''") + "'"


def _run(host: str, tmp_path: Path, script: str) -> dict[str, object]:
    if shutil.which(host) is None:
        pytest.skip(f"SKIP (nothing run): {host} not on PATH")
    f = tmp_path / f"harden-{uuid.uuid4().hex}.ps1"
    # With a BOM, which Windows PowerShell 5.1 needs to read a non-ASCII path as UTF-8.
    f.write_text(script, encoding="utf-8-sig")
    # Windows PowerShell's default policy can refuse an unsigned -File; pwsh's does not.
    policy = ["-ExecutionPolicy", "Bypass"] if host == "powershell" else []
    proc = run_single(
        [host, "-NoProfile", "-NonInteractive", *policy, "-File", str(f)],
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )
    assert proc.returncode == 0, f"harness failed: {proc.stdout}\n{proc.stderr}"
    lines = proc.stdout.strip().splitlines()
    assert lines, f"harness printed nothing; stderr: {proc.stderr}"
    result: dict[str, object] = json.loads(lines[-1])
    return result


_PARSE = f"""
$ErrorActionPreference = 'Stop'
$errs = $null
$ast = [System.Management.Automation.Language.Parser]::ParseFile({_psq(str(_SCRIPT))}, [ref]$null, [ref]$errs)
if (@($errs).Count) {{ throw "the script does not parse: $($errs[0])" }}
"""


def _lift(functions: list[str]) -> str:
    """PowerShell that dot-sources the named functions out of the script's AST."""
    names = ", ".join(_psq(f) for f in functions)
    return (
        _PARSE
        + f"""
foreach ($name in @({names})) {{
  $def = $ast.Find({{ $args[0] -is [System.Management.Automation.Language.FunctionDefinitionAst] -and
      $args[0].Name -eq $name }}, $true)
  if (-not $def) {{ throw "missing function $name" }}
  . ([scriptblock]::Create($def.Extent.Text))
}}
"""
    )


# --- #6185: argv quoting ---------------------------------------------------------------------------

#: Arguments a naive ``"..."`` wrap breaks: a trailing backslash escapes the closing quote and merges
#: the next argument in, and an embedded quote ends the argument early.
_ARGS = [
    "plain",
    "with space",
    "C:\\data dir\\",
    "C:\\data\\",
    'a"b',
    'back\\\\"quote',
    "tab\there",
    # A backslash run before a final newline: no quote follows it, so it must not be doubled.
    "nl\\\n",
    "",
    "last",
]


@pytest.mark.parametrize("host", ["pwsh", "powershell"])
def test_the_operator_cli_hands_every_argument_through_whole(tmp_path: Path, host: str) -> None:
    child = tmp_path / "argv.py"
    child.write_text("import json, sys\nprint(json.dumps(sys.argv[1:]))\n", encoding="ascii")
    script = _lift(["Join-ProcessArguments", "Invoke-ChildProcess", "Invoke-OperatorCli"]) + (
        f"""
$Python = {_psq(sys.executable)}
$Probe = {_psq(str(child))}
$RepoRoot = {_psq(str(tmp_path))}
# Cast, since Windows PowerShell 5.1's ConvertFrom-Json emits the array as one object.
$argv = [string[]]({_psq(json.dumps(_ARGS))} | ConvertFrom-Json)
$r = Invoke-OperatorCli -Arguments $argv -Secrets @{{}}
ConvertTo-Json -Compress -InputObject @{{ code = $r.Code; text = $r.Text }}
"""
    )
    result = _run(host, tmp_path, script)
    assert result["code"] == 0, result
    assert json.loads(str(result["text"]).strip().splitlines()[-1]) == _ARGS, result


def test_every_child_command_line_is_built_by_join_process_arguments(tmp_path: Path) -> None:
    """Both children, the probe and protect-key, so neither keeps a hand-quoted command line."""
    script = (
        _PARSE
        + """
$calls = @($ast.FindAll({ $args[0] -is [System.Management.Automation.Language.CommandAst] -and
    $args[0].GetCommandName() -eq 'Invoke-ChildProcess' }, $true))
$built = 0
foreach ($c in $calls) {
    $els = $c.CommandElements
    for ($i = 0; $i -lt $els.Count - 1; $i++) {
        if ($els[$i] -is [System.Management.Automation.Language.CommandParameterAst] -and
            $els[$i].ParameterName -eq 'Arguments') {
            $v = $els[$i + 1]
            if ($v -is [System.Management.Automation.Language.ParenExpressionAst]) {
                $first = $v.Pipeline.PipelineElements[0]
                if ($first -is [System.Management.Automation.Language.CommandAst] -and
                    $first.GetCommandName() -eq 'Join-ProcessArguments') { $built++ }
            }
        }
    }
}
ConvertTo-Json -Compress -InputObject @{ calls = $calls.Count; built = $built }
"""
    )
    result = _run("pwsh", tmp_path, script)
    assert result["calls"] == 2, result
    assert result["built"] == result["calls"], result


@pytest.mark.parametrize(
    ("name", "bound"),
    [
        ("MessageFoundry", True),
        ("MessageFoundry-w0 test_2", True),
        ("Mefor'X", False),
        ('Mefor"X', False),
        ("Mefor\\X", False),
        ("'", False),
    ],
)
def test_a_service_name_that_could_break_a_wql_filter_is_refused(
    tmp_path: Path, name: str, bound: bool
) -> None:
    """Only the ``param()`` block runs, so a name that binds starts nothing."""
    script = (
        _PARSE
        + f"""
$block = [scriptblock]::Create($ast.ParamBlock.Extent.Text + "`n'bound'")
$ok = $true
try {{ $null = & $block -Order ProvisionFirst -DataDir 'C:\\unused' -ServiceName {_psq(name)} }}
catch [System.Management.Automation.ParameterBindingException] {{ $ok = $false }}
ConvertTo-Json -Compress -InputObject @{{ bound = $ok }}
"""
    )
    assert _run("pwsh", tmp_path, script)["bound"] is bound


# --- #7216: a pre-existing service ------------------------------------------------------------------


def test_a_registered_service_stops_the_run_before_data_dir_is_deleted(tmp_path: Path) -> None:
    script = (
        _PARSE
        + r"""
function Find-Calls([string]$Name) {
    @($ast.FindAll({ $args[0] -is [System.Management.Automation.Language.CommandAst] -and
        $args[0].GetCommandName() -eq $Name }, $true))
}
$assert = @(Find-Calls 'Assert-ServiceAbsent')
$remove = @(Find-Calls 'Remove-Item' | Where-Object { $_.Extent.Text -match '\$DataDir\b' -and $_.Extent.Text -match '-Recurse' })
# The & invocations only, not the Join-Path inside each that names the script.
function Find-Run([string]$Pattern) {
    @($ast.FindAll({ $args[0] -is [System.Management.Automation.Language.CommandAst] -and
        $args[0].InvocationOperator -eq 'Ampersand' -and
        $args[0].CommandElements[0].Extent.Text -match $Pattern }, $true))
}
$install = @(Find-Run '[^n]install-service\.ps1')
$uninstall = @(Find-Run 'uninstall-service\.ps1')
$sets = @($ast.FindAll({ $args[0] -is [System.Management.Automation.Language.AssignmentStatementAst] -and
    $args[0].Left.Extent.Text -eq '$ServiceInstalledByThisRun' }, $true))
$setTrue = @($sets | Where-Object { $_.Right.Extent.Text -eq '$true' })
$guards = @()
foreach ($u in $uninstall) {
    $p = $u.Parent
    $g = $false
    while ($p) {
        if ($p -is [System.Management.Automation.Language.IfStatementAst] -and
            $p.Clauses[0].Item1.Extent.Text -match '^\$ServiceInstalledByThisRun -and ') { $g = $true; break }
        $p = $p.Parent
    }
    $guards += $g
}
function First($xs) { if ($xs.Count) { $xs[0].Extent.StartOffset } else { -1 } }
# A statement of the script's own body, not inside an if, a loop or a function, so it always runs.
$top = @($assert | Where-Object { $_.Parent.Parent -is [System.Management.Automation.Language.NamedBlockAst] -and
    $_.Parent.Parent.Parent -eq $ast -and $_.CommandElements.Count -eq 2 -and
    $_.CommandElements[1].Extent.Text -eq '$ServiceName' }).Count
$firstTop = @($assert | Select-Object -First 1 | Where-Object { $_.Parent.Parent.Parent -eq $ast }).Count
# The re-check right before the delete: the one call that passes -Recheck, with $ServiceName.
$again = @($assert | Where-Object { $_.CommandElements.Count -eq 3 -and
    $_.CommandElements[1].Extent.Text -eq '$ServiceName' -and
    $_.CommandElements[2] -is [System.Management.Automation.Language.CommandParameterAst] -and
    $_.CommandElements[2].ParameterName -eq 'Recheck' })
ConvertTo-Json -Compress -InputObject @{
    assert_top = $top; first_top = $firstTop
    again_count = $again.Count; again = (First $again)
    assert = (First $assert); remove = (First $remove); remove_count = $remove.Count
    install = (First $install); set_true = (First $setTrue); set_count = $sets.Count
    uninstall_count = $uninstall.Count; guards = @($guards) }
"""
    )
    r = _run("pwsh", tmp_path, script)
    keys = ("assert", "remove", "install", "set_true", "set_count", "again", "again_count")
    at = {k: int(str(r[k])) for k in keys}
    assert r["remove_count"] == 1, r
    # Once at the top level, at the start, and once again (-Recheck) right before the delete, so
    # neither refusal comes after -DataDir is gone. Then the flag, then the installer.
    assert r["first_top"] == 1, r
    assert int(str(r["assert_top"])) >= 1, r
    assert at["again_count"] == 1, r
    assert 0 <= at["assert"] < at["again"] < at["remove"] < at["set_true"] < at["install"], r
    assert at["set_count"] >= 2, r  # cleared before the try, set before the install
    assert r["uninstall_count"] == 1 and r["guards"] == [True], r


def test_data_dir_is_deleted_before_the_work_and_config_folders_are_made(tmp_path: Path) -> None:
    """The re-check, then the -DataDir delete, then $Work and $ConfigDir are made.

    In that order nothing the run makes can be inside what it deletes, whatever -DataDir is.
    """
    script = (
        _PARSE
        + r"""
$cmds = @($ast.FindAll({ $args[0] -is [System.Management.Automation.Language.CommandAst] }, $true))
function At($xs) { if (@($xs).Count) { @($xs)[0].Extent.StartOffset } else { -1 } }
$recheck = @($cmds | Where-Object { $_.GetCommandName() -eq 'Assert-ServiceAbsent' -and
    $_.Extent.Text -match '-Recheck\b' })
$delete = @($cmds | Where-Object { $_.GetCommandName() -eq 'Remove-Item' -and
    $_.Extent.Text -match '\$DataDir\b' -and $_.Extent.Text -match '-Recurse' })
$made = @($cmds | Where-Object { $_.GetCommandName() -eq 'New-Item' -and
    $_.Extent.Text -match '\$(Work|ConfigDir)\b' })
$cleared = @($cmds | Where-Object { $_.GetCommandName() -eq 'Remove-Item' -and
    $_.Extent.Text -match '-LiteralPath \$Work\b' })
ConvertTo-Json -Compress -InputObject @{
    recheck = (At $recheck); recheck_count = $recheck.Count
    delete = (At $delete); delete_count = $delete.Count
    made = (At $made); made_count = $made.Count; cleared = (At $cleared) }
"""
    )
    r = _run("pwsh", tmp_path, script)
    at = {k: int(str(r[k])) for k in ("recheck", "delete", "made", "cleared")}
    assert r["recheck_count"] == 1 and r["delete_count"] == 1, r
    assert int(str(r["made_count"])) >= 2, r  # $Work and $ConfigDir
    assert 0 <= at["recheck"] < at["delete"] < at["cleared"] < at["made"], r


@pytest.mark.parametrize("host", ["pwsh", "powershell"])
def test_assert_service_absent_refuses_a_registered_name(tmp_path: Path, host: str) -> None:
    # A stand-in Get-Service, so no real service on this machine is read.
    script = _lift(["Get-RegisteredService", "Assert-ServiceAbsent"]) + (
        """
function Get-Service {
    [CmdletBinding()] param([string]$Name)
    switch ($Name) {
        'Present' { New-Object PSObject -Property @{ Name = $Name } }
        # Matched by DISPLAY name, as Get-Service -Name does. Names and display names share one SCM
        # namespace, so the install would fail after -DataDir was gone: it refuses too.
        'Windows Time' { New-Object PSObject -Property @{ Name = 'W32Time' } }
        'Unreadable' { Write-Error -Message 'access denied' -ErrorId 'CouldNotGetServiceInfo' }
        default { Write-Error -Message 'no such service' -ErrorId 'NoServiceFoundForGivenName' }
    }
}
function Probe([string]$Name, [switch]$Recheck) {
    try { Assert-ServiceAbsent $Name -Recheck:$Recheck; 'absent' } catch { $_.Exception.Message }
}
ConvertTo-Json -Compress -InputObject @{
    missing = (Probe 'Missing'); display = (Probe 'Windows Time')
    present = (Probe 'Present'); unreadable = (Probe 'Unreadable')
    recheck = (Probe 'Present' -Recheck); display_recheck = (Probe 'Windows Time' -Recheck) }
"""
    )
    r = _run(host, tmp_path, script)
    assert r["missing"] == "absent", r
    # Both calls come before the delete and the install, so both say so.
    untouched = "-DataDir was not deleted, and no service was installed or uninstalled."
    # A match by display name only is some other service whose display name collides: the remedy
    # suggests uninstalling nothing, on either call.
    collides = (
        "The display name of the registered service 'W32Time' collides with -ServiceName "
        "'Windows Time': choose another -ServiceName."
    )
    for key in ("display", "display_recheck"):
        display = str(r[key])
        assert "'Windows Time' (W32Time) is already registered" in display, r
        assert untouched in display, r
        assert collides in display, r
        assert "uninstall" not in display.split(untouched, 1)[1], r
    present = str(r["present"])
    assert "'Present' (Present) is already registered" in present, r
    assert untouched in present, r
    # The first check may still be racing a concurrent run: confirm whose it is before uninstalling.
    assert (
        "It may belong to a concurrent run of this script on this host, so confirm whose it is "
        "before you remove anything. Only if an earlier run of this script left it, and no run is "
        "using it, remove it with uninstall-service.ps1 -ServiceName 'Present'"
    ) in present, r
    assert "-ServiceName" in present, r  # the remedy names the knob
    # Changing only the name beside a concurrent run would pass both checks, and the delete would
    # then remove that run's live -DataDir: the fallback asks for a new -DataDir too.
    assert (
        "otherwise run on a disposable host, or pass a -ServiceName no registered service uses "
        "and a new -DataDir; never reuse a -DataDir another run may own."
    ) in present, r
    # The re-check found what the first check did not, so it may belong to a concurrent run: the
    # remedy must not send the operator to uninstall it, nor let them reuse that run's -DataDir.
    recheck = str(r["recheck"])
    assert "'Present' (Present) is already registered" in recheck, r
    assert untouched in recheck, r
    assert "uninstall-service" not in recheck, r
    assert (
        "pass a -ServiceName no registered service uses and a new -DataDir as well, or stop that "
        "other run first. Never reuse a -DataDir another run may own."
    ) in recheck, r
    # Any other SCM read failure is not "absent": the run stops rather than deleting -DataDir.
    assert "could not read 'Unreadable'" in str(r["unreadable"]), r


# --- #6186: the probe's opener ---------------------------------------------------------------------


def _load_probe(tmp_path: Path) -> ModuleType:
    match = _PROBE.search(_SCRIPT.read_text(encoding="utf-8"))
    assert match, "the $ProbeSource here-string was not found in measure-store-access.ps1"
    path = tmp_path / f"probe_{uuid.uuid4().hex}.py"
    path.write_text(match.group(1), encoding="ascii")
    spec = importlib.util.spec_from_file_location(path.stem, path)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class _Server:
    """A loopback HTTP server that records each request line and answers per ``routes``."""

    def __init__(self, routes: dict[str, tuple[int, dict[str, str], bytes]]) -> None:
        self.seen: list[str] = []
        seen = self.seen

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self) -> None:
                seen.append(self.path)
                status, headers, body = routes.get(self.path, (200, {}, b"{}"))
                self.send_response(status)
                for k, v in headers.items():
                    self.send_header(k, v)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, format: str, *args: object) -> None:
                pass

        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port = self.httpd.server_address[1]
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.thread.start()

    def close(self) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()


@pytest.fixture
def no_proxy_env(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    for k in ("no_proxy", "NO_PROXY", "http_proxy", "HTTP_PROXY", "https_proxy", "HTTPS_PROXY"):
        monkeypatch.delenv(k, raising=False)
    yield


def test_the_probe_ignores_a_configured_proxy(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, no_proxy_env: None
) -> None:
    probe = _load_probe(tmp_path)
    target = _Server({})
    proxy = _Server({})
    try:
        monkeypatch.setenv("http_proxy", f"http://127.0.0.1:{proxy.port}")
        status, _ = probe._call("GET", f"http://127.0.0.1:{target.port}/health", None)
    finally:
        target.close()
        proxy.close()
    assert status == 200
    assert proxy.seen == []
    assert target.seen == ["/health"]


class _Listener:
    """A loopback TCP listener that counts connections and closes each at once."""

    def __init__(self) -> None:
        self.count = 0
        self.sock = socket.socket()
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen()
        self.sock.settimeout(0.2)
        self.port = self.sock.getsockname()[1]
        self._stop = threading.Event()
        self.thread = threading.Thread(target=self._serve, daemon=True)
        self.thread.start()

    def _serve(self) -> None:
        while not self._stop.is_set():
            try:
                conn, _ = self.sock.accept()
            except TimeoutError:
                continue
            except OSError:
                return
            self.count += 1
            conn.close()

    def close(self) -> None:
        self._stop.set()
        self.thread.join(timeout=5)
        self.sock.close()


def test_the_probe_ignores_a_configured_https_proxy(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, no_proxy_env: None
) -> None:
    """The scheme the probe really speaks: an https_proxy would get a CONNECT for the sign-in.

    The target closes every connection, so the call fails; what matters is where it went.
    """
    probe = _load_probe(tmp_path)
    target = _Listener()
    proxy = _Listener()
    try:
        monkeypatch.setenv("https_proxy", f"http://127.0.0.1:{proxy.port}")
        with pytest.raises(OSError):
            probe._call("POST", f"https://127.0.0.1:{target.port}/auth/login", None, {"a": 1})
    finally:
        target.close()
        proxy.close()
    assert proxy.count == 0
    assert target.count >= 1


def test_the_probe_follows_no_redirect(tmp_path: Path, no_proxy_env: None) -> None:
    probe = _load_probe(tmp_path)
    target = _Server({"/auth/me": (302, {"Location": "/elsewhere"}, b"moved")})
    try:
        status, _ = probe._call("GET", f"http://127.0.0.1:{target.port}/auth/me", None)
    finally:
        target.close()
    assert status == 302
    assert target.seen == ["/auth/me"]


@pytest.mark.parametrize("status", [200, 401])
def test_the_probe_caps_each_read(tmp_path: Path, no_proxy_env: None, status: int) -> None:
    probe = _load_probe(tmp_path)
    big = b"x" * (2 * 1024 * 1024)
    target = _Server({"/big": (status, {}, big)})
    try:
        got, text = probe._call("GET", f"http://127.0.0.1:{target.port}/big", None)
    finally:
        target.close()
    assert got == status
    assert 0 < len(text) <= 64 * 1024
