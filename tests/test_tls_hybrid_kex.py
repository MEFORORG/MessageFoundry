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

import functools
import re
import shutil
import socket
import ssl
import subprocess  # nosec B404 -- fixed argv to the openssl CLI, no shell
import threading
from pathlib import Path

import pytest

from messagefoundry.api.tls import build_api_ssl_context
from messagefoundry.config.settings import ApiSettings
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


def _dial(server_ctx: ssl.SSLContext, group: str) -> tuple[str, BaseException | None]:
    """Run one TLS 1.3 handshake against ``server_ctx`` from an ``s_client`` offering ONLY ``group``.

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
            [_OPENSSL, "s_client", "-connect", f"127.0.0.1:{port}", "-tls1_3", "-groups", group],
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
@pytest.mark.parametrize("group", ["X25519", "secp256r1"])
def test_once_pinned_a_client_offering_only_a_dropped_group_is_refused(
    api_ctx: ssl.SSLContext, group: str
) -> None:
    """Plain X25519 and P-256 are outside ``APPROVED_KEX_GROUPS`` (NSA PP-26-4956: remove the weaker
    elliptic-curve options). Once the pin takes, a client offering only one of them is refused."""
    out, server_err = _dial(api_ctx, group)
    # No reason check: the server's reason under a real pin is unmeasured until 3.15 runs this.
    assert isinstance(server_err, ssl.SSLError), f"{group} was accepted: {out}"
