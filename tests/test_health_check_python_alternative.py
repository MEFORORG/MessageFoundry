# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""The Python ``/health`` check the runbooks and the installer print beside each ``curl.exe`` line.

The API requires TLS 1.3 by default (BACKLOG #8725), and the inbox ``curl.exe`` on Windows Server
2019 and Windows 10 has none, so every runbook offers the engine's own interpreter instead. This
pins that each copy is the same check, that the installer prints it too, and that the check really
reaches a TLS 1.3 API listener serving the engine's minted certificate and verifies it."""

from __future__ import annotations

import http.server
import os
import re
import ssl
import subprocess  # nosec B404 -- fixed argv, the test's own interpreter, no shell
import sys
import threading
from collections.abc import Iterator
from pathlib import Path

import pytest

from messagefoundry import pki
from messagefoundry.api.tls import build_api_ssl_context
from messagefoundry.config.settings import ApiSettings

_ROOT = Path(__file__).resolve().parent.parent

#: Each page that prints the check, and how many times.
_SITES = {
    "docs/SERVICE.md": 2,
    "docs/USER-GUIDE.md": 1,
    "docs/EARLY-ADOPTER-GUIDE.md": 1,
    "docs/ANTIVIRUS-FIREWALL.md": 1,
    "docs/SYSTEM-REQUIREMENTS.md": 1,
}

_CODE_RE = re.compile(r'-I -c "(import ssl, urllib\.request as u; [^"]*)"')
_CAFILE_RE = re.compile(r"cafile=r'[^']*'")
_URL_RE = re.compile(r"'https://[^/']+/health'")


def _normalize(code: str) -> str:
    """The check with its site-specific certificate path and address replaced by placeholders."""
    return _URL_RE.sub("'https://HOST/health'", _CAFILE_RE.sub("cafile=r'CAFILE'", code))


def _doc_checks() -> list[str]:
    found: list[str] = []
    for page, count in _SITES.items():
        codes = _CODE_RE.findall((_ROOT / page).read_text(encoding="utf-8"))
        assert len(codes) == count, f"{page}: {len(codes)} Python health checks, expected {count}"
        found += codes
    return found


def _installer_check() -> str:
    """The Python code the installer prints, rebuilt from its ``Write-Host`` string literals."""
    text = (_ROOT / "scripts" / "service" / "install-service.ps1").read_text(encoding="utf-8")
    start = text.index('Write-Host ("  & `"$PythonExe`" -I -c `"')
    block = text[start : text.index("Write-Host", start + 1)]  # this statement only
    joined = "".join(re.findall(r'"((?:[^"`]|`.)*)"', block)).replace('`"', '"')
    (code,) = _CODE_RE.findall(joined)
    return code


def test_every_copy_is_the_same_check() -> None:
    copies = {_normalize(c) for c in [*_doc_checks(), _installer_check()]}
    assert len(copies) == 1, copies
    # _CODE_RE stops at the first double quote, so read the check's whole statement: it must end at
    # that closing quote, or a double quote inside the code (which PowerShell 5.1 mangles inside a
    # native argument) would leave a shortened match the comparison above still passes.
    (code,) = copies
    assert code.endswith(".read().decode())"), code


@pytest.fixture
def health_server(tmp_path: Path) -> Iterator[tuple[int, Path]]:
    """A ``/health`` endpoint behind the real API context at its default floor, serving a freshly
    minted engine certificate. Yields the port and the certificate's path."""
    cert_pem, key_pem = pki.make_self_signed("127.0.0.1", ["localhost"], 365)
    cert, key = tmp_path / "api-generated-cert.pem", tmp_path / "api-generated-key.pem"
    cert.write_bytes(cert_pem)
    key.write_bytes(key_pem)
    ctx = build_api_ssl_context(ApiSettings(tls_cert_file=str(cert), tls_key_file=str(key)))
    assert ctx.minimum_version is ssl.TLSVersion.TLSv1_3

    class Health(http.server.BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            body = b'{"status":"ok"}'
            self.send_response(200 if self.path == "/health" else 404)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *_args: object) -> None:
            pass

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Health)
    server.socket = ctx.wrap_socket(server.socket, server_side=True)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield server.server_address[1], cert
    finally:
        server.shutdown()
        server.server_close()


def _run(code: str, cafile: Path, port: int) -> subprocess.CompletedProcess[str]:
    # Callables, not replacement strings: a Windows path's backslashes are not escapes.
    filled = _URL_RE.sub(
        lambda _: f"'https://127.0.0.1:{port}/health'",
        _CAFILE_RE.sub(lambda _: f"cafile=r'{cafile}'", code),
    )
    # A proxy that does not exist: the check must not use it (-I does not drop HTTPS_PROXY), or a
    # host with a proxy configured would send its loopback health check there.
    env = {**os.environ, "HTTPS_PROXY": "http://127.0.0.1:9", "NO_PROXY": ""}
    return subprocess.run(  # noqa: S603 -- fixed argv, the test's own interpreter, no shell
        [sys.executable, "-I", "-c", filled],
        capture_output=True,
        text=True,
        check=False,
        timeout=30,
        env=env,
    )


def test_the_check_reaches_a_tls13_listener_and_verifies_it(
    health_server: tuple[int, Path], tmp_path: Path
) -> None:
    port, cert = health_server
    code = _doc_checks()[0]
    done = _run(code, cert, port)
    assert done.returncode == 0, done.stderr
    assert '"status":"ok"' in done.stdout
    # Control: trusting a different certificate, the same check refuses the listener, so the pass
    # above rests on verification against the named certificate.
    stranger = tmp_path / "other-cert.pem"
    stranger.write_bytes(pki.make_self_signed("127.0.0.1", ["localhost"], 365)[0])
    refused = _run(code, stranger, port)
    assert refused.returncode != 0
    assert "CERTIFICATE_VERIFY_FAILED" in refused.stderr, refused.stderr
