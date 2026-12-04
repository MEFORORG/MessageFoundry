# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""Which hybrid post-quantum key-exchange groups the REAL API server context negotiates.

Python 3.14 has no way to restrict a client to one hybrid ML-KEM group (``set_ecdh_curve`` rejects
the names, ``set_groups`` is a 3.15 API) and no getter for the negotiated group, so the client here is
the ``openssl s_client`` on PATH, restricted with ``-groups``, and the verdict is read from its own
output. Every test skips where no ``openssl`` is on PATH; the hybrid tests also skip, with the
reason, where that client or the interpreter's OpenSSL predates ML-KEM (OpenSSL 3.5).
"""

from __future__ import annotations

import contextlib
import datetime
import functools
import queue
import re
import shutil
import socket
import ssl
import subprocess  # nosec B404 -- fixed argv to the openssl CLI, no shell
import threading
import time
from collections.abc import Iterator
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from messagefoundry.api.tls import build_api_ssl_context
from messagefoundry.config.settings import ApiSettings
from messagefoundry.config.tls_policy import APPROVED_KEX_GROUP_NAMES, APPROVED_KEX_GROUPS
from tests._py315_tripwires import PY315_TLS_TRIPWIRE
from tests.test_api_tls import _SERVER_GROUP_REFUSALS, _self_signed

_HYBRID_BROWSER = "X25519MLKEM768"
_HYBRID_CNSA = "SecP384r1MLKEM1024"

_OPENSSL = shutil.which("openssl")

#: Every wait in this file, kept well under the suite's 60 s pytest-timeout so a stuck handshake fails
#: this test cleanly instead of the thread-method timeout killing the xdist worker.
_WAIT = 15


@functools.cache
def _no_mlkem_reason() -> str:
    """Why the hybrid tests cannot run here, or ``""`` when they can. Cached and called from a
    fixture, so collection never starts the probe."""
    if _OPENSSL is None:
        return "no openssl on PATH"
    if ssl.OPENSSL_VERSION_INFO < (3, 5):
        return f"the interpreter links {ssl.OPENSSL_VERSION}; hybrid ML-KEM groups need 3.5+"
    try:
        probe = subprocess.run(  # noqa: S603 -- fixed argv, no shell
            [_OPENSSL, "list", "-kem-algorithms"], capture_output=True, check=False, timeout=_WAIT
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        return f"the openssl at {_OPENSSL} did not run ({type(exc).__name__})"
    missing = [g for g in (_HYBRID_BROWSER, _HYBRID_CNSA) if g.encode() not in probe.stdout]
    if missing:
        return f"the openssl at {_OPENSSL} lists no {', '.join(missing)} (needs OpenSSL 3.5+)"
    return ""


@pytest.fixture
def require_mlkem() -> None:
    reason = _no_mlkem_reason()
    if reason:
        pytest.skip(reason)


needs_client = pytest.mark.skipif(_OPENSSL is None, reason="no openssl on PATH")
needs_mlkem = pytest.mark.usefixtures("require_mlkem")


def _dial(
    server_ctx: ssl.SSLContext, group: str, *, version: str = "-tls1_3"
) -> tuple[str, BaseException | None]:
    """Run one handshake against ``server_ctx`` from an ``s_client`` offering ONLY ``group`` (an
    OpenSSL group list), at TLS 1.3 unless ``version`` says otherwise.

    Returns the client's combined output and the server's handshake error (``None`` when the server
    completed the handshake)."""
    assert _OPENSSL is not None
    server_err: list[BaseException | None] = []
    with socket.create_server(("127.0.0.1", 0)) as listener:
        listener.settimeout(_WAIT)
        port = listener.getsockname()[1]

        def serve() -> None:
            try:
                conn, _ = listener.accept()
                with server_ctx.wrap_socket(conn, server_side=True):
                    pass
            except (OSError, ssl.SSLError) as exc:
                server_err.append(exc)
            else:
                server_err.append(None)

        thread = threading.Thread(target=serve, daemon=True)
        thread.start()
        client = subprocess.run(  # noqa: S603 -- fixed argv, no shell, a throwaway local cert only
            [_OPENSSL, "s_client", "-connect", f"127.0.0.1:{port}", version, "-groups", group],
            input=b"",
            capture_output=True,
            check=False,
            timeout=_WAIT,
        )
        thread.join(_WAIT)
    assert server_err, "the server thread never finished its handshake"
    return client.stdout.decode(errors="replace") + client.stderr.decode(
        errors="replace"
    ), server_err[0]


@pytest.fixture
def api_ctx(tmp_path: Path) -> ssl.SSLContext:
    """The engine's real API listener context, with a throwaway self-signed pair."""
    cert, key = _self_signed(tmp_path)
    return build_api_ssl_context(ApiSettings(tls_cert_file=str(cert), tls_key_file=str(key)))


@needs_mlkem
def test_the_api_context_negotiates_the_browser_hybrid(api_ctx: ssl.SSLContext) -> None:
    """A client offering ONLY ``X25519MLKEM768`` gets it: post-quantum key exchange on the API hop.

    On Python 3.14 this comes from OpenSSL 3.5's default group list (``harden_kex_groups`` pins
    nothing yet); once the pin takes, ``APPROVED_KEX_GROUPS`` must keep it, which the policy test
    ``test_approved_groups_put_a_hybrid_ml_kem_group_first`` holds. The positive control below shows a
    classical client still connects, so a broken harness cannot pass this by refusing everything."""
    out, server_err = _dial(api_ctx, _HYBRID_BROWSER)
    assert server_err is None, f"the server refused the browser hybrid: {server_err!r}\n{out}"
    assert f"Negotiated TLS1.3 group: {_HYBRID_BROWSER}" in out, out


@needs_client
def test_a_classical_p384_client_still_connects(api_ctx: ssl.SSLContext) -> None:
    """Positive control: a client offering only the approved classical group negotiates it.

    s_client names an EC group on its temp-key line, not on the ``Negotiated TLS1.3 group`` line it
    prints for the hybrids (measured, OpenSSL 3.5.7: ``Peer Temp Key: ECDH, secp384r1``). OpenSSL 3.0's
    source labels it ``Server Temp Key`` and 1.1.1 names the curve ``P-384``; both are accepted."""
    out, server_err = _dial(api_ctx, "secp384r1")
    assert server_err is None, f"the server refused secp384r1: {server_err!r}\n{out}"
    assert re.search(r"(Peer|Server) Temp Key: ECDH, (secp384r1|P-384)", out), out


@PY315_TLS_TRIPWIRE
@needs_mlkem
def test_the_cnsa_hybrid_waits_for_the_pin(api_ctx: ssl.SSLContext) -> None:
    """The residual of record: OpenSSL 3.5's default list leaves out ``SecP384r1MLKEM1024``, so until
    ``harden_kex_groups`` can pin (Python 3.15) a client offering only the CNSA hybrid is refused.

    This is the signal, not the goal: on the interpreter where the pin takes, the handshake succeeds,
    this assertion fails, and the 3.15 tripwire marks that as expected. Then re-derive the
    ``harden_kex_groups`` docstring and docs/PHI.md section 4, and flip this test to assert the
    group is negotiated."""
    out, server_err = _dial(api_ctx, _HYBRID_CNSA)
    assert server_err is not None, f"the CNSA hybrid was accepted: {out}"
    if not isinstance(server_err, ssl.SSLError):
        # A timeout or reset says the client never got there, not that the group was refused.
        pytest.fail(f"no TLS verdict from the server (harness fault): {server_err!r}\n{out}")
    assert server_err.reason in _SERVER_GROUP_REFUSALS, repr(server_err)


@pytest.mark.skipif(
    not hasattr(ssl.SSLContext, "set_groups"),
    reason=(
        "SSLContext.set_groups is a Python 3.15 API, so harden_kex_groups pins nothing here and the "
        "server inherits OpenSSL's default group list (docs/PHI.md section 4)"
    ),
)
@needs_client
def test_once_pinned_a_client_offering_only_x25519_is_refused(api_ctx: ssl.SSLContext) -> None:
    """Plain X25519 is outside ``APPROVED_KEX_GROUPS``. Once the pin takes, a client offering only
    it is refused."""
    out, server_err = _dial(api_ctx, "X25519")
    # No reason check: the server's reason under a real pin is unmeasured until 3.15 runs this.
    assert isinstance(server_err, ssl.SSLError), f"X25519 was accepted: {out}"


# --- TLS 1.2 with P-256 and P-521 ECDSA certificates under the approved list --------------------
#
# TLS 1.2 reuses the supported-groups list to limit which ECDSA certificate curves a peer may use
# (RFC 8422), so the approved list must keep secp256r1 and secp521r1 or every TLS 1.2 peer with a
# P-256 or P-521 certificate is refused. Python 3.14 cannot put a group LIST on a context, so here
# the openssl CLI carries APPROVED_KEX_GROUPS, parsed by OpenSSL's own group-list parser, as the
# pinned side, and the other side is a Python context with a certificate on the curve under test.
# Each direction has a control: the same list minus that curve's group must be refused, or the test
# could not see the property at all.


def _without(group: str) -> str:
    """:data:`APPROVED_KEX_GROUPS` with ``group`` removed, its tuples and markers otherwise kept."""
    assert group in APPROVED_KEX_GROUP_NAMES, group
    tuples = (
        ":".join(g for g in t.split(":") if g.lstrip("*") != group)
        for t in APPROVED_KEX_GROUPS.split("/")
    )
    return "/".join(t for t in tuples if t)


#: The certificate curves a TLS 1.2 peer may use under the approved list, by their group name.
_TLS12_CERT_CURVES = {"secp256r1": ec.SECP256R1(), "secp521r1": ec.SECP521R1()}

#: (group, groups the pinned side carries, accepted?) for each curve: the full list, then the control.
_TLS12_CERT_ROWS = [
    pytest.param(group, groups, accepted, id=f"{group}-{'approved' if accepted else 'control'}")
    for group in _TLS12_CERT_CURVES
    for groups, accepted in ((APPROVED_KEX_GROUPS, True), (_without(group), False))
]


def _ec_pair(tmp_path: Path, curve: ec.EllipticCurve, name: str) -> tuple[Path, Path]:
    """A self-signed ECDSA certificate and key on ``curve``, written under ``tmp_path``."""
    key = ec.generate_private_key(curve)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(datetime.datetime(2020, 1, 1, tzinfo=datetime.UTC))
        .not_valid_after(datetime.datetime(2040, 1, 1, tzinfo=datetime.UTC))
        .sign(key, hashes.SHA256())
    )
    cert_path, key_path = tmp_path / f"{name}.crt", tmp_path / f"{name}.key"
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    return cert_path, key_path


@needs_mlkem
@pytest.mark.parametrize(("group", "groups", "accepted"), _TLS12_CERT_ROWS)
def test_a_pinned_tls12_client_reaches_an_ecdsa_certificate_server(
    tmp_path: Path, group: str, groups: str, accepted: bool
) -> None:
    """The engine as CLIENT under the pin, to a server with an ECDSA certificate on ``group``'s
    curve: the real API context at the operator's ``"1.2"`` floor, since the default 1.3 floor
    (BACKLOG #8725) refuses a TLS 1.2 hello."""
    cert, key = _ec_pair(tmp_path, _TLS12_CERT_CURVES[group], "server")
    server_ctx = build_api_ssl_context(
        ApiSettings(tls_cert_file=str(cert), tls_key_file=str(key), tls_min_version="1.2")
    )
    out, server_err = _dial(server_ctx, groups, version="-tls1_2")
    if accepted:
        assert server_err is None, f"refused at TLS 1.2: {server_err!r}\n{out}"
    else:
        assert isinstance(server_err, ssl.SSLError), f"accepted without {group}: {out}"


@contextlib.contextmanager
def _s_server(groups: str, cert: Path, key: Path, *args: str) -> Iterator[int]:
    """Run ``openssl s_server`` for ONE connection with ``groups`` as its group list; yield its port.

    It binds port 0 itself and prints the port it got, so no other process can take the port
    between a probe and the bind. Its output is read on a thread with a deadline, so a server that
    never starts fails this test within ``_WAIT`` instead of hanging the worker."""
    assert _OPENSSL is not None
    server = subprocess.Popen(  # noqa: S603 -- fixed argv, no shell, throwaway local certs only
        [
            _OPENSSL,
            "s_server",
            "-accept",
            "127.0.0.1:0",
            # -www: without it, s_server on Windows waits on its stdin and never finishes the
            # handshake (measured: the client timed out).
            "-www",
            "-naccept",
            "1",
            "-groups",
            groups,
            "-cert",
            str(cert),
            "-key",
            str(key),
            *args,
        ],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
    )
    lines: queue.Queue[bytes] = queue.Queue()

    def pump() -> None:
        assert server.stdout is not None
        for line in server.stdout:
            lines.put(line)

    threading.Thread(target=pump, daemon=True).start()
    try:
        deadline = time.monotonic() + _WAIT
        seen: list[bytes] = []
        while True:
            try:
                line = lines.get(timeout=max(0.0, deadline - time.monotonic()))
            except queue.Empty:
                pytest.fail(f"s_server printed no ACCEPT line within {_WAIT} s: {seen}")
            seen.append(line)
            found = re.search(rb"ACCEPT 127\.0\.0\.1:(\d+)", line)
            if found:
                break
        yield int(found.group(1))
    finally:
        server.kill()
        server.wait(timeout=_WAIT)


@needs_mlkem
@pytest.mark.parametrize(("group", "groups", "accepted"), _TLS12_CERT_ROWS)
def test_a_pinned_tls12_server_accepts_an_ecdsa_client_certificate(
    tmp_path: Path, group: str, groups: str, accepted: bool
) -> None:
    """The engine as SERVER under the pin, to a client presenting an ECDSA certificate on
    ``group``'s curve. The server's own certificate is P-384, so only the client certificate's
    curve is at stake."""
    server_cert, server_key = _ec_pair(tmp_path, ec.SECP384R1(), "server")
    client_cert, client_key = _ec_pair(tmp_path, _TLS12_CERT_CURVES[group], "client")
    client = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    client.check_hostname = False
    client.verify_mode = ssl.CERT_NONE  # the server's identity is not what this test checks
    client.maximum_version = ssl.TLSVersion.TLSv1_2
    client.load_cert_chain(client_cert, client_key)
    error: ssl.SSLError | None = None
    with _s_server(groups, server_cert, server_key, "-tls1_2", "-verify", "1") as port:
        try:
            with (
                socket.create_connection(("127.0.0.1", port), timeout=_WAIT) as raw,
                client.wrap_socket(raw) as tls,
            ):
                # At TLS 1.2 the server sends Finished only after it has judged the client
                # certificate, so a completed handshake means that certificate was accepted.
                assert tls.version() == "TLSv1.2"
        except ssl.SSLError as exc:
            error = exc
    if accepted:
        assert error is None, f"a {group} client certificate was refused: {error!r}"
    else:
        assert error is not None, f"a {group} client certificate was accepted without {group}"


# --- The approved list as a SERVER preference order ----------------------------------------------
#
# A server context pinned to APPROVED_KEX_GROUPS must pick a hybrid whenever the client offers one,
# even when the client's key share is classical, and must pick P-384 before P-256. The openssl CLI
# carries the pin, as above; each row runs with and without server preference, which CPython sets
# on its server contexts. The flat-list control shows the test can see the difference.

_FLAT = APPROVED_KEX_GROUPS.replace("/", ":")


def _negotiated_group(out: str) -> str | None:
    """The group ``s_client`` reports: the TLS 1.3 group line for a hybrid, else the temp-key line."""
    found = re.search(r"Negotiated TLS1\.3 group: (\S+)", out)
    if found and found.group(1) != "<NULL>":
        return found.group(1)
    found = re.search(r"Temp Key: ECDH, (\w+)", out)
    return found.group(1) if found else None


@needs_mlkem
@pytest.mark.parametrize("serverpref", [False, True], ids=["clientpref", "serverpref"])
@pytest.mark.parametrize(
    ("server_groups", "client_groups", "expected"),
    [
        (APPROVED_KEX_GROUPS, "secp384r1:SecP384r1MLKEM1024", "SecP384r1MLKEM1024"),
        (APPROVED_KEX_GROUPS, "secp256r1:X25519MLKEM768", "X25519MLKEM768"),
        (APPROVED_KEX_GROUPS, "secp256r1:secp384r1", "secp384r1"),
        (APPROVED_KEX_GROUPS, "secp256r1", "prime256v1"),
        # secp521r1 is approved for TLS 1.2 certificate curves; it must not jump ahead of P-384.
        (APPROVED_KEX_GROUPS, "secp521r1:secp384r1", "secp384r1"),
        (APPROVED_KEX_GROUPS, "secp521r1", "secp521r1"),
        # Control: as one flat tuple, the client's classical key share wins over its hybrid.
        (_FLAT, "secp384r1:SecP384r1MLKEM1024", "secp384r1"),
    ],
)
def test_the_pinned_server_prefers_a_hybrid_then_p384(
    tmp_path: Path, server_groups: str, client_groups: str, expected: str, serverpref: bool
) -> None:
    assert _OPENSSL is not None
    cert, key = _ec_pair(tmp_path, ec.SECP384R1(), "server")
    extra = ["-tls1_3", *(["-serverpref"] if serverpref else [])]
    with _s_server(server_groups, cert, key, *extra) as port:
        client = subprocess.run(  # noqa: S603 -- fixed argv, no shell
            [_OPENSSL, "s_client", "-connect", f"127.0.0.1:{port}", "-tls1_3"]
            + ["-groups", client_groups],
            input=b"",
            capture_output=True,
            check=False,
            timeout=_WAIT,
        )
    out = client.stdout.decode(errors="replace") + client.stderr.decode(errors="replace")
    assert _negotiated_group(out) == expected, out
