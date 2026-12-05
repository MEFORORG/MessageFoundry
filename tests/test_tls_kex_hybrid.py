# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""Hybrid post-quantum key exchange, measured by real handshakes (BACKLOG #8724, ASVS 11.6.2).

Python 3.14 can neither pin a group list (``SSLContext.set_groups``) nor report the negotiated group
(``SSLSocket.group``); both arrive in 3.15. So the ``openssl`` command reads the group, from the
``Negotiated TLS1.3 group:`` or ``Peer Temp Key:`` line ``s_client`` prints. Two halves:

* **The engine's own API server context**, from ``build_api_ssl_context``, against ``s_client``. On
  Python 3.14 that context carries the inherited OpenSSL default list, so these tests show what the
  engine negotiates today; on 3.15 they show the pin.
* **The pin string itself**, :data:`APPROVED_KEX_GROUPS`, carried by ``s_server`` and by ``s_client``,
  so the list the 3.15 pin will apply is measured now, in the server role and the client role.

Every test is skipped where the ``openssl`` command, or for the first half the interpreter's own
OpenSSL, is older than 3.5: no older OpenSSL has an ML-KEM group. So a green run on a host without
a 3.5 ``openssl`` command has not run them. The ``s_server``/``s_client`` handshakes name their
groups on both sides, so a host ``openssl.cnf`` does not change them; the engine-context half
measures the inherited default, which such a file can change. ``docs/PHI.md`` section 4 reads
these results.
"""

from __future__ import annotations

import datetime
import re
import shutil
import socket
import ssl
import subprocess
import threading
import time
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from messagefoundry.api.tls import build_api_ssl_context
from messagefoundry.config.settings import ApiSettings
from messagefoundry.config.tls_policy import APPROVED_KEX_GROUPS, CLASSICAL_KEX_GROUPS

_OPENSSL = shutil.which("openssl")

#: The list the engine pinned before BACKLOG #8724, kept as the control a refusal is read against.
_PREVIOUS_KEX_GROUPS = "X25519:secp384r1:secp256r1"

_GET = b"GET / HTTP/1.0\r\n\r\n"
_HANDSHAKE_TIMEOUT = 60.0


def _cli_version() -> tuple[int, int] | None:
    """The ``openssl`` command's (major, minor), or ``None`` where it is absent or not OpenSSL."""
    if _OPENSSL is None:
        return None
    try:
        out = subprocess.run(
            [_OPENSSL, "version"], capture_output=True, text=True, timeout=30, check=True
        ).stdout
    except (OSError, subprocess.SubprocessError):
        return None
    match = re.match(r"OpenSSL (\d+)\.(\d+)", out)
    return None if match is None else (int(match.group(1)), int(match.group(2)))


_CLI_VERSION = _cli_version()

pytestmark = pytest.mark.skipif(
    _CLI_VERSION is None or _CLI_VERSION < (3, 5),
    reason=f"needs an openssl command at 3.5 or later for the ML-KEM groups (found {_CLI_VERSION})",
)

_needs_hybrid_interpreter = pytest.mark.skipif(
    ssl.OPENSSL_VERSION_INFO < (3, 5),
    reason=f"the interpreter's OpenSSL has no ML-KEM group ({ssl.OPENSSL_VERSION})",
)


_Digest = hashes.SHA256 | hashes.SHA384 | hashes.SHA512


def _ecdsa_pair(tmp_path: Path, curve: ec.EllipticCurve, digest: _Digest) -> Path:
    """A self-signed ECDSA certificate and its key in one PEM file, for ``localhost``."""
    key = ec.generate_private_key(curve)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
    now = datetime.datetime.now(datetime.UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=7))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName("localhost")]), critical=False)
        .sign(key, digest)
    )
    path = tmp_path / f"{curve.name}.pem"
    path.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
        + cert.public_bytes(serialization.Encoding.PEM)
    )
    return path


@pytest.fixture(scope="module")
def p384_pair(tmp_path_factory: pytest.TempPathFactory) -> Path:
    return _ecdsa_pair(tmp_path_factory.mktemp("p384"), ec.SECP384R1(), hashes.SHA384())


def _free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port: int = sock.getsockname()[1]
        return port


def _negotiated_group(output: str) -> str | None:
    """The group ``s_client`` reports, in OpenSSL's group-list spelling, or ``None`` with no
    handshake. A KEM group has no peer key, so ``s_client`` names it on its own line; an EC group
    is read from the peer's ephemeral key."""
    if re.search(r"^New, \(NONE\), Cipher is \(NONE\)", output, re.MULTILINE):
        return None
    kem = re.search(r"^Negotiated TLS1\.3 group: (\S+)", output, re.MULTILINE)
    if kem is not None and kem.group(1) != "<NULL>":
        return kem.group(1)
    temp = re.search(r"^(?:Peer|Server) Temp Key: ([^\n]+)", output, re.MULTILINE)
    if temp is None:
        return None
    fields = [part.strip() for part in temp.group(1).split(",")]
    if fields[0] == "DH":  # "DH, 2048 bits": the named finite-field groups differ by size alone
        return f"ffdhe{fields[1].split()[0]}"
    curve = fields[1] if fields[0] == "ECDH" else fields[0]
    return {"prime256v1": "secp256r1"}.get(curve, curve)


def _assert_handshake_refused(output: str) -> None:
    """A refused handshake, not any failure: ``s_client`` connected, ran a handshake, and reports
    no cipher after a TLS alert. A lost port, a dead server or a refused ``-groups`` string fails
    this rather than passing as a refusal."""
    assert _negotiated_group(output) is None, output[-2000:]
    assert re.search(r"^CONNECTED\(", output, re.MULTILINE), output[-2000:]
    assert re.search(r"^New, \(NONE\), Cipher is \(NONE\)", output, re.MULTILINE), output[-2000:]
    assert "alert" in output, output[-2000:]


def _s_client(port: int, groups: str, version: str) -> str:
    """Handshake ``s_client`` offering exactly ``groups``; its whole output. ``s_client`` sends one
    HTTP request so the peer answers and closes, which ends it without reading a terminal."""
    assert _OPENSSL is not None
    done = subprocess.run(
        [_OPENSSL, "s_client", "-connect", f"127.0.0.1:{port}", f"-{version}", "-groups", groups],
        input=_GET,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        timeout=_HANDSHAKE_TIMEOUT,
        check=False,
    )
    return done.stdout.decode("utf-8", errors="replace")


@contextmanager
def _s_server(cert: Path, groups: str, version: str) -> Iterator[int]:
    """An ``s_server -www`` offering exactly ``groups``; yields its port once it accepts."""
    assert _OPENSSL is not None
    port = _free_port()
    proc = subprocess.Popen(
        [
            _OPENSSL,
            "s_server",
            "-accept",
            f"127.0.0.1:{port}",
            "-cert",
            str(cert),
            f"-{version}",
            "-groups",
            groups,
            # As CPython sets on every engine context (docs/PHI.md section 4 says what it changes).
            "-serverpref",
            "-www",
        ],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    try:
        # A bare connect fails that one handshake; -www keeps serving.
        deadline = time.monotonic() + _HANDSHAKE_TIMEOUT
        while True:
            try:
                socket.create_connection(("127.0.0.1", port), timeout=1).close()
                break
            except OSError:
                if proc.poll() is not None or time.monotonic() > deadline:
                    pytest.fail(f"s_server did not start (exit {proc.returncode}) with {groups!r}")
                time.sleep(0.05)
        yield port
    finally:
        proc.kill()
        proc.wait(timeout=_HANDSHAKE_TIMEOUT)


@contextmanager
def _engine_api_server(cert: Path, min_version: str) -> Iterator[int]:
    """The engine's own API server context, as ``build_api_ssl_context`` builds it, answering one
    connection; yields its port."""
    ctx = build_api_ssl_context(
        ApiSettings(tls_cert_file=str(cert), tls_key_file=str(cert), tls_min_version=min_version)
    )
    listener = socket.create_server(("127.0.0.1", 0))
    listener.settimeout(_HANDSHAKE_TIMEOUT)
    port: int = listener.getsockname()[1]

    def serve() -> None:
        try:
            raw, _ = listener.accept()
        except OSError:
            return
        with raw:
            raw.settimeout(_HANDSHAKE_TIMEOUT)
            try:
                with ctx.wrap_socket(raw, server_side=True) as tls:
                    tls.recv(len(_GET))
                    tls.sendall(b"HTTP/1.0 200 ok\r\n\r\n")
            except OSError:
                return  # a refused handshake; the client's output is what the test reads

    worker = threading.Thread(target=serve, daemon=True)
    worker.start()
    try:
        yield port
    finally:
        listener.close()
        worker.join(_HANDSHAKE_TIMEOUT)


# ---- the engine's own API server context -------------------------------------------------------


@_needs_hybrid_interpreter
@pytest.mark.parametrize(
    ("client_groups", "expected"),
    [
        # The pin string as a client: the hybrid group it sends a key share for.
        (APPROVED_KEX_GROUPS, "X25519MLKEM768"),
        ("X25519MLKEM768", "X25519MLKEM768"),
        # The hybrid group is preferred even where the client's key share is classical: one
        # HelloRetryRequest, then X25519MLKEM768. True of the inherited list and of the pin.
        ("*X25519:X25519MLKEM768", "X25519MLKEM768"),
        # A classical-only client still connects.
        ("X25519", "X25519"),
        ("secp384r1", "secp384r1"),
    ],
)
def test_the_engine_api_context_negotiates_a_hybrid_group_when_the_client_offers_one(
    p384_pair: Path, client_groups: str, expected: str
) -> None:
    with _engine_api_server(p384_pair, "1.3") as port:
        output = _s_client(port, client_groups, "tls1_3")
    assert _negotiated_group(output) == expected, output[-2000:]


# ---- the pin string, in the server role --------------------------------------------------------


@pytest.mark.parametrize(
    ("client_groups", "expected"),
    [
        ("*X25519MLKEM768:X25519", "X25519MLKEM768"),
        # The hybrid tuple outranks a classical key share: the reason for the "/".
        ("*X25519:X25519MLKEM768", "X25519MLKEM768"),
        ("*X25519:SecP384r1MLKEM1024", "SecP384r1MLKEM1024"),
        # Inside the hybrid tuple (docs/PHI.md section 4): no hybrid key share, the server's order;
        # a key share for the P-384 hybrid, that group.
        ("*secp384r1:SecP384r1MLKEM1024:X25519MLKEM768", "X25519MLKEM768"),
        ("*SecP384r1MLKEM1024:X25519MLKEM768", "SecP384r1MLKEM1024"),
        ("SecP256r1MLKEM768", "SecP256r1MLKEM768"),
        ("X25519", "X25519"),
        ("secp256r1", "secp256r1"),
        ("secp384r1", "secp384r1"),
        # Refused by the previous list.
        ("secp521r1", "secp521r1"),
    ],
)
def test_the_pin_as_a_server_prefers_any_hybrid_group_the_client_offers(
    p384_pair: Path, client_groups: str, expected: str
) -> None:
    with _s_server(p384_pair, APPROVED_KEX_GROUPS, "tls1_3") as port:
        output = _s_client(port, client_groups, "tls1_3")
    assert _negotiated_group(output) == expected, output[-2000:]


def test_the_pin_as_a_server_refuses_a_client_with_only_finite_field_groups(
    p384_pair: Path,
) -> None:
    """At TLS 1.3 the pin drops the finite-field groups OpenSSL 3.5's default list accepts. It does
    not govern TLS 1.2 DHE suites (docs/PHI.md section 4). The second handshake is the control
    that the harness reads a success."""
    with _s_server(p384_pair, APPROVED_KEX_GROUPS, "tls1_3") as port:
        refused = _s_client(port, "ffdhe2048:ffdhe3072", "tls1_3")
    _assert_handshake_refused(refused)
    with _s_server(p384_pair, "ffdhe2048", "tls1_3") as port:
        accepted = _s_client(port, "ffdhe2048:ffdhe3072", "tls1_3")
    assert _negotiated_group(accepted) == "ffdhe2048", accepted[-2000:]


# ---- the pin string, in the client role --------------------------------------------------------


@pytest.mark.parametrize(
    ("server_groups", "expected"),
    [
        ("X25519MLKEM768:X25519", "X25519MLKEM768"),
        ("SecP384r1MLKEM1024", "SecP384r1MLKEM1024"),
        ("X25519", "X25519"),
        ("secp384r1", "secp384r1"),
        ("secp521r1", "secp521r1"),
    ],
)
def test_the_pin_as_a_client_negotiates_hybrid_where_the_server_allows_it(
    p384_pair: Path, server_groups: str, expected: str
) -> None:
    with _s_server(p384_pair, server_groups, "tls1_3") as port:
        output = _s_client(port, APPROVED_KEX_GROUPS, "tls1_3")
    assert _negotiated_group(output) == expected, output[-2000:]


@pytest.mark.parametrize(
    ("curve", "digest"),
    [
        (ec.SECP256R1(), hashes.SHA256()),
        (ec.SECP384R1(), hashes.SHA384()),
        (ec.SECP521R1(), hashes.SHA512()),
    ],
    ids=["P-256", "P-384", "P-521"],
)
def test_the_pin_as_a_client_reaches_a_tls12_server_with_each_ecdsa_curve(
    tmp_path: Path, curve: ec.EllipticCurve, digest: _Digest
) -> None:
    """At TLS 1.2 a client's group list also limits the curve of the server's ECDSA certificate.
    So each curve a partner certificate may carry must be in the list, P-521 included."""
    cert = _ecdsa_pair(tmp_path, curve, digest)
    with _s_server(cert, CLASSICAL_KEX_GROUPS, "tls1_2") as port:
        for groups in (APPROVED_KEX_GROUPS, CLASSICAL_KEX_GROUPS):
            output = _s_client(port, groups, "tls1_2")
            assert _negotiated_group(output) == "X25519", f"{groups}: {output[-2000:]}"


def test_the_previous_list_could_not_reach_a_tls12_server_with_a_p521_certificate(
    tmp_path: Path,
) -> None:
    """The control for the test above: the list before BACKLOG #8724 omits secp521r1, and a
    client pinned to it fails that handshake, so the harness does read a refusal."""
    cert = _ecdsa_pair(tmp_path, ec.SECP521R1(), hashes.SHA512())
    with _s_server(cert, CLASSICAL_KEX_GROUPS, "tls1_2") as port:
        output = _s_client(port, _PREVIOUS_KEX_GROUPS, "tls1_2")
    _assert_handshake_refused(output)
