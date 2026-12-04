# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""WP-13a — in-process API TLS (ADR 0002): the SSL-context builder, ApiSettings validation, and the
serve-time wiring + bind-guard (a non-loopback API bind is allowed once TLS is configured)."""

from __future__ import annotations

import contextlib
import datetime
import errno
import inspect
import ipaddress
import json
import logging
import ssl
import subprocess  # nosec B404 -- runs our own interpreter only
import sys
import threading
import time
import tomllib
from collections.abc import Awaitable, Callable, Sequence
from pathlib import Path
from types import SimpleNamespace
from typing import Any, NamedTuple, cast

import httpx
import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
from fastapi import HTTPException
from pydantic import ValidationError
from starlette.requests import Request
from uvicorn.main import run as _uvicorn_run

from messagefoundry.__main__ import main
from messagefoundry.api import create_app
from messagefoundry.api.security import (
    peer_cert_from_request,
    require_service_cert,
    resolve_client_cert_identity,
)
from messagefoundry.api.tls import (
    _GENERATED_CERT_NAME,
    GENERATED_PAIR_REPLACED,
    GeneratedPairReplaced,
    _generated_pair,
    build_api_ssl_context,
    ensure_api_tls_material,
    plaintext_upstream_hop_off_loopback_remedy,
)
from messagefoundry.api.tls_client_cert import (
    ISSUER_INDEX_ATTR,
    MF_CLIENT_PEERCERT_STATE_KEY,
    client_cert_http_protocol_class,
    enriched_app_state,
    extract_verified_peercert,
    peercert_from_ssl_object,
)
from messagefoundry.auth import Permission, Role
from messagefoundry.auth.service import AuthService
from messagefoundry.auth.trust_anchors import TrustAnchorError
from messagefoundry.config.settings import (
    ApiSettings,
    AuthSettings,
    CertMonitorSettings,
    EgressSettings,
)
from messagefoundry.config.tls_policy import validate_proxy_tls_posture
from messagefoundry.credential import (
    OTHERNAMES_INTACT_KEY,
    VERIFIED_ISSUER_KEY,
    client_cert_principal,
    client_cert_principal_under_issuer,
)
from messagefoundry.pipeline import Engine
from messagefoundry.pipeline.alerts import AlertSink
from messagefoundry.pipeline.cert_expiry import (
    CertExpiryRunner,
    MonitoredCert,
    certs_from_registry,
)
from messagefoundry.pki import IssuerIndex, canonical_dn
from messagefoundry.restricted_file import write_restricted_file
from tests._admin_account import create_local_user_chosen
from tests._approved_key_wrap import approved_pkcs8_pem
from tests._py315_tripwires import PY315_TLS_TRIPWIRE

SAMPLES_CONFIG = Path(__file__).resolve().parent.parent / "samples" / "config"


def _self_signed(tmp_path: Path, *, password: str | None = None) -> tuple[Path, Path]:
    """Write a self-signed EC cert + key PEM to tmp_path; return (cert_path, key_path)."""
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(datetime.datetime(2020, 1, 1, tzinfo=datetime.UTC))
        .not_valid_after(datetime.datetime(2040, 1, 1, tzinfo=datetime.UTC))
        .sign(key, hashes.SHA256())
    )
    cert_path, key_path = tmp_path / "cert.pem", tmp_path / "key.pem"
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    # An encrypted key is written at the approved wrap: the loader refuses cryptography's own
    # BestAvailableEncryption (2048 PBKDF2 iterations, BACKLOG #1352). Written restricted, as an
    # operator's key must be: under enforce `serve` refuses one a broad group can read (#3402).
    # The restricted create refuses an existing name, and a test may mint twice into one directory.
    key_path.unlink(missing_ok=True)
    write_restricted_file(
        key_path,
        approved_pkcs8_pem(key, password)
        if password
        else key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        ),
    )
    return cert_path, key_path


def _self_signed_combined(tmp_path: Path) -> Path:
    """Write ONE PEM carrying both the cert and its unencrypted key; return its path.

    This is the shape `[api].tls_cert_file` set WITHOUT `tls_key_file` refers to -- documented as
    supported by ApiSettings ("the key may be in the cert PEM (tls_key_file optional)") and by
    build_api_ssl_context's own docstring. `ssl.load_cert_chain` reads the key out of the certfile
    only when `keyfile` is None.
    """
    cert_path, key_path = _self_signed(tmp_path)
    combined = tmp_path / "combined.pem"
    combined.unlink(missing_ok=True)
    write_restricted_file(combined, cert_path.read_bytes() + key_path.read_bytes())  # holds a key
    cert_path.unlink()  # leave only the combined PEM, so a stray two-file path cannot pass by luck
    key_path.unlink()
    return combined


# --- build_api_ssl_context ---------------------------------------------------


def test_context_defaults_to_tls_1_3_server(tmp_path: Path) -> None:
    assert ApiSettings().tls_min_version == "1.3"
    cert, key = _self_signed(tmp_path)
    ctx = build_api_ssl_context(ApiSettings(tls_cert_file=str(cert), tls_key_file=str(key)))
    assert isinstance(ctx, ssl.SSLContext)
    assert ctx.minimum_version == ssl.TLSVersion.TLSv1_3
    assert ctx.verify_mode == ssl.CERT_NONE  # no client auth unless a client CA is set


def _handshake_version(server: ssl.SSLContext, client_max: ssl.TLSVersion) -> str:
    """Drive a real in-memory handshake from a client capped at ``client_max``; return the
    negotiated version, or raise the :class:`ssl.SSLError` either side gave up with."""
    client = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    client.check_hostname = False
    client.verify_mode = ssl.CERT_NONE
    client.minimum_version = ssl.TLSVersion.TLSv1_2
    client.maximum_version = client_max
    c_in, c_out, s_in, s_out = (ssl.MemoryBIO() for _ in range(4))
    c = client.wrap_bio(c_in, c_out)
    s = server.wrap_bio(s_in, s_out, server_side=True)
    for _ in range(20):
        for end in (c, s):
            with contextlib.suppress(ssl.SSLWantReadError):
                end.do_handshake()
        s_in.write(c_out.read())
        c_in.write(s_out.read())
        version = c.version()
        if version is not None and s.version() is not None:
            return version
    raise AssertionError("handshake neither completed nor failed within 20 rounds")


def test_default_context_refuses_a_tls_1_2_only_client(tmp_path: Path) -> None:
    """The default floor holds on the wire: a client that offers only TLS 1.2 is refused, and the
    same context still completes a TLS 1.3 handshake (the positive control)."""
    cert, key = _self_signed(tmp_path)
    ctx = build_api_ssl_context(ApiSettings(tls_cert_file=str(cert), tls_key_file=str(key)))
    assert _handshake_version(ctx, ssl.TLSVersion.TLSv1_3) == "TLSv1.3"
    # The server is the first end to read a hello, so the error raised is the server's refusal.
    with pytest.raises(ssl.SSLError) as refused:
        _handshake_version(ctx, ssl.TLSVersion.TLSv1_2)
    assert refused.value.reason == "UNSUPPORTED_PROTOCOL", refused.value


def test_an_explicit_1_2_floor_still_admits_a_tls_1_2_client(tmp_path: Path) -> None:
    """``tls_min_version = "1.2"`` stays an operator choice, and it really admits a 1.2 client."""
    cert, key = _self_signed(tmp_path)
    ctx = build_api_ssl_context(
        ApiSettings(tls_cert_file=str(cert), tls_key_file=str(key), tls_min_version="1.2")
    )
    assert ctx.minimum_version == ssl.TLSVersion.TLSv1_2  # NIST 800-52r2 floor
    assert _handshake_version(ctx, ssl.TLSVersion.TLSv1_2) == "TLSv1.2"


def test_context_enforces_tls_1_3_floor(tmp_path: Path) -> None:
    cert, key = _self_signed(tmp_path)
    ctx = build_api_ssl_context(
        ApiSettings(tls_cert_file=str(cert), tls_key_file=str(key), tls_min_version="1.3")
    )
    assert ctx.minimum_version == ssl.TLSVersion.TLSv1_3


def test_context_requires_cert() -> None:
    with pytest.raises(ValueError, match="tls_cert_file"):
        build_api_ssl_context(
            ApiSettings()
        )  # tls_enabled is False → caller shouldn't call, but guard


def test_context_loads_encrypted_key_with_password(tmp_path: Path) -> None:
    cert, key = _self_signed(tmp_path, password="s3cret")
    # Right password loads; the wrong one raises (proves the password is actually used).
    build_api_ssl_context(
        ApiSettings(tls_cert_file=str(cert), tls_key_file=str(key), tls_key_password="s3cret")
    )
    with pytest.raises(ssl.SSLError):
        build_api_ssl_context(
            ApiSettings(tls_cert_file=str(cert), tls_key_file=str(key), tls_key_password="wrong")
        )


def test_context_mtls_requires_client_cert(tmp_path: Path) -> None:
    cert, key = _self_signed(tmp_path)
    ctx = build_api_ssl_context(
        ApiSettings(tls_cert_file=str(cert), tls_key_file=str(key), tls_client_ca_file=str(cert))
    )
    assert ctx.verify_mode == ssl.CERT_REQUIRED  # opt-in mTLS demands + verifies a client cert


# --- ApiSettings validation --------------------------------------------------


def test_tls_min_version_must_be_1_2_or_1_3() -> None:
    with pytest.raises(ValidationError, match="tls_min_version"):
        ApiSettings(tls_min_version="1.1")


def test_tls_key_without_cert_is_rejected() -> None:
    with pytest.raises(ValidationError, match="require .*tls_cert_file"):
        ApiSettings(tls_key_file="key.pem")


def test_tls_enabled_property() -> None:
    assert ApiSettings(tls_cert_file="cert.pem").tls_enabled is True
    assert ApiSettings().tls_enabled is False


# --- serve wiring + bind-guard -----------------------------------------------


def test_serve_allows_non_loopback_bind_with_tls(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    # TLS configured → a non-loopback bind is the first-class secure path: allowed WITHOUT
    # --allow-insecure-bind, and uvicorn.run gets an ssl_context_factory yielding a real SSLContext.
    # ADR 0078: in-process TLS off-loopback now ALSO requires the operator to attest a revocation-
    # checking terminator/PKI (the engine does no OCSP/CRL) — set the opt-out env so this stays a start.
    from messagefoundry.store.crypto import generate_key

    cert, key = _self_signed(tmp_path)
    captured: dict[str, Any] = {}
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("MEFOR_STORE_ENCRYPTION_KEY", generate_key())
    monkeypatch.setenv("MEFOR_TLS_REVOCATION_ATTESTED", "1")  # ADR 0078 opt-out
    monkeypatch.setattr("uvicorn.run", lambda *a, **k: captured.update(k))
    # GIVEN 1 (ADR 0148): declare synthetic so the PHI egress/retention/notify gates stay quiet — the
    # TLS bind-guard is the subject here.
    (tmp_path / "messagefoundry.toml").write_text(
        f"security.block_unlisted_outbound = true\n"
        "security.allow_unencrypted_phi = true\n"
        "security.allow_unencrypted_phi_under_strict_enforcement = true\n"
        "alerts.security_notifications_required = false\n"
        f'security.local_access_only = false\nsecurity.listen_address = "0.0.0.0"\n'
        f'[api]\ntls_cert_file = "{cert.as_posix()}"\n'
        f'tls_key_file = "{key.as_posix()}"\n',
        encoding="utf-8",
    )
    assert main(["serve", "--config", str(SAMPLES_CONFIG), "--env", "dev"]) == 0  # no flag needed
    err = capsys.readouterr().err
    assert "refusing to serve" not in err  # TLS is the allowed path, not the refused one
    factory = captured["ssl_context_factory"]
    assert isinstance(factory(None, None), ssl.SSLContext)


def _serve_mtls_with_cert_map(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, command: str = "serve"
) -> tuple[int, dict[str, Any]]:
    """Run ``command`` with in-process mTLS and a cert-identity map. Returns the exit code and what
    reached ``uvicorn.run``."""
    from messagefoundry.store.crypto import generate_key

    cert, key = _self_signed(tmp_path)
    captured: dict[str, Any] = {}
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("MEFOR_STORE_ENCRYPTION_KEY", generate_key())
    monkeypatch.setenv("MEFOR_TLS_REVOCATION_ATTESTED", "1")  # ADR 0078 opt-out (off-loopback TLS)
    monkeypatch.setattr("uvicorn.run", lambda *a, **k: captured.update(k))
    # GIVEN 1 (ADR 0148): declare synthetic so the PHI gates stay quiet — the mTLS shim wiring is under test.
    (tmp_path / "messagefoundry.toml").write_text(
        f"security.block_unlisted_outbound = true\n"
        "security.allow_unencrypted_phi = true\n"
        "security.allow_unencrypted_phi_under_strict_enforcement = true\n"
        "alerts.security_notifications_required = false\n"
        f'security.local_access_only = false\nsecurity.listen_address = "0.0.0.0"\n'
        f'[api]\ntls_cert_file = "{cert.as_posix()}"\n'
        f'tls_key_file = "{key.as_posix()}"\ntls_client_ca_file = "{cert.as_posix()}"\n'
        'tls_client_cert_identities = { "CN=Test CA" = '
        '{ "CN:svc" = "0123456789abcdef0123456789abcdef" } }\n',
        encoding="utf-8",
    )
    return main([command, "--config", str(SAMPLES_CONFIG), "--env", "dev"]), captured


def test_serve_mtls_with_cert_map_swaps_in_shim_protocol(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # ADR 0083 activation: in-process mTLS (client CA) + a cert-identity map → the scope-populating shim
    # is passed to uvicorn as the `http` protocol so a verified peer cert reaches the resolver.
    rc, captured = _serve_mtls_with_cert_map(tmp_path, monkeypatch)
    assert rc == 0
    http_cls = captured.get("http")
    assert http_cls is not None
    assert "connection_made" in vars(http_cls)  # the shim's per-connection cert-stashing override
    # BACKLOG #1120: the shim is stacked ON the header-floored protocol, never instead of it.
    assert "send_400_response" in vars(http_cls.__mro__[1])


@pytest.mark.parametrize(
    ("command", "refusing_to"), [("serve", "start."), ("supervise", "start the fleet.")]
)
def test_a_shim_that_answers_bare_is_refused_before_any_side_effect(
    command: str,
    refusing_to: str,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """BACKLOG #1120: with the shim stacked on, the shim is the class uvicorn serves, so the startup
    self-test drives it too. A shim that shadowed the floor's 400 writer is refused, by ``serve``
    and by ``supervise`` before it spawns a shard that would refuse. The test above is the control:
    the same fixture with the real shim starts, and it creates files."""
    from messagefoundry.api import tls_client_cert

    def _no_spawn(*args: Any, **kwargs: Any) -> Any:
        raise AssertionError("supervise spawned shards")

    monkeypatch.setattr("messagefoundry.pipeline.supervisor.supervise", _no_spawn)

    real = tls_client_cert.client_cert_http_protocol_class

    def _shadowing_shim(base: Any, **kwargs: Any) -> Any:
        shim: Any = real(base=base, **kwargs)
        shim.send_400_response = base.__mro__[1].send_400_response  # the server's own writer
        return shim

    monkeypatch.setattr(tls_client_cert, "client_cert_http_protocol_class", _shadowing_shim)
    rc, captured = _serve_mtls_with_cert_map(tmp_path, monkeypatch, command)
    assert rc == 2
    assert captured == {}, "uvicorn.run was reached"
    left = sorted(p.name for p in tmp_path.iterdir())
    assert left == ["cert.pem", "key.pem", "messagefoundry.toml"], (
        f"a side effect came first: {left}"
    )
    err = capsys.readouterr().err
    assert "failed its startup self-test: the malformed-request 400 lacked" in err, err
    assert f"refusing to {refusing_to}" in err, err


def test_serve_mtls_without_cert_map_gets_no_shim(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Mutual-auth-only (client CA but NO cert-identity map, e.g. console mTLS) never gets the mTLS
    # shim: no behaviour change without a client CA + map. Since BACKLOG #1120 uvicorn always gets
    # the header-floored protocol, so this asserts the shim is absent rather than that `http` is.
    from messagefoundry.store.crypto import generate_key

    cert, key = _self_signed(tmp_path)
    captured: dict[str, Any] = {}
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("MEFOR_STORE_ENCRYPTION_KEY", generate_key())
    monkeypatch.setenv("MEFOR_TLS_REVOCATION_ATTESTED", "1")
    monkeypatch.setattr("uvicorn.run", lambda *a, **k: captured.update(k))
    # GIVEN 1 (ADR 0148): declare synthetic so the PHI gates stay quiet — the stock-protocol path is under test.
    (tmp_path / "messagefoundry.toml").write_text(
        f"security.block_unlisted_outbound = true\n"
        "security.allow_unencrypted_phi = true\n"
        "security.allow_unencrypted_phi_under_strict_enforcement = true\n"
        "alerts.security_notifications_required = false\n"
        f'security.local_access_only = false\nsecurity.listen_address = "0.0.0.0"\n'
        f'[api]\ntls_cert_file = "{cert.as_posix()}"\n'
        f'tls_key_file = "{key.as_posix()}"\ntls_client_ca_file = "{cert.as_posix()}"\n',
        encoding="utf-8",
    )
    assert main(["serve", "--config", str(SAMPLES_CONFIG), "--env", "dev"]) == 0
    http_cls = captured["http"]
    assert "connection_made" not in vars(http_cls)  # the shim is never wired without a map
    assert "send_400_response" in vars(http_cls)  # the header-floored protocol (BACKLOG #1120)
    # The ws class is the floored one. On the sans-I/O protocol, which ws="auto" resolves to from
    # uvicorn 0.50, the floor's one hook is the conn property. On the legacy server it overrides
    # the WebSocket 500 and the handshake writer.
    from uvicorn.protocols.websockets.auto import AutoWebSocketsProtocol

    ws_base: Any = AutoWebSocketsProtocol
    ws_cls = captured["ws"]
    assert issubclass(ws_cls, ws_base) and ws_cls is not ws_base
    if hasattr(ws_base, "write_http_response"):
        assert ws_cls.send_500_response is not ws_base.send_500_response
        assert ws_cls.write_http_response is not ws_base.write_http_response
    else:
        assert isinstance(vars(ws_cls)["conn"], property)


def test_serve_loopback_without_a_certificate_now_mints_and_serves_tls(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from messagefoundry.store.crypto import generate_key

    captured: dict[str, Any] = {}
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("MEFOR_STORE_ENCRYPTION_KEY", generate_key())
    monkeypatch.setattr("uvicorn.run", lambda *a, **k: captured.update(k))
    (tmp_path / "messagefoundry.toml").write_text(
        "security.block_unlisted_outbound = true\n"
        "security.allow_unencrypted_phi = true\n"
        "security.allow_unencrypted_phi_under_strict_enforcement = true\n"
        "alerts.security_notifications_required = false\n"
        "security.local_access_only = true\n",
        encoding="utf-8",
    )
    assert main(["serve", "--config", str(SAMPLES_CONFIG), "--env", "dev"]) == 0
    # BACKLOG #1276, owner ruling 2026-08-22 (option 3): THIS ASSERTION IS DELIBERATELY INVERTED.
    # It previously read `"ssl_context_factory" not in captured  # plaintext loopback: no TLS
    # wiring`, which pinned the very behaviour the ruling removes -- an unconfigured engine opening
    # a cleartext socket. The engine now mints a self-signed placeholder and serves HTTPS.
    #
    # This is also what SUPERSEDES ADR 0143, whose browser hardening was premised on a "cleartext
    # loopback secure-context WITHOUT auto-TLS". Loopback is exactly the case it named.
    assert "ssl_context_factory" in captured
    assert (tmp_path / "api-generated-cert.pem").exists()
    assert (tmp_path / "api-generated-key.pem").exists()


def test_serve_insecure_bind_warn_path_serves_https_on_the_placeholder(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """BACKLOG #1672: the warn-plus-flag off-loopback arm serves HTTPS, so its warning must say so.

    The warning used to read "NO TLS ... cleartext" while the engine went on to serve https on the
    minted pair (ADR 0172). The new wording makes two claims, and this test proves each against
    the context uvicorn is actually handed, not against the message:

    1. it serves TLS on the generated placeholder -- a client that pins the minted certificate
       completes a real handshake with the factory's context;
    2. the placeholder has no chain of trust -- a client on the stock trust store refuses it.

    Arm 2 is also the control for arm 1: a harness that admitted every client would pass arm 1
    and fail here.
    """
    import uvicorn

    from messagefoundry.store.crypto import generate_key

    captured: dict[str, Any] = {}
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("MEFOR_STORE_ENCRYPTION_KEY", generate_key())
    monkeypatch.setattr("uvicorn.run", lambda *a, **k: captured.update(k))
    # The flag is clamped inert under the default enforce (#200), so the dial is turned down here.
    (tmp_path / "messagefoundry.toml").write_text(
        'security.enforcement = "warn"\n'
        "security.block_unlisted_outbound = true\n"
        "security.allow_unencrypted_phi = true\n"
        "security.allow_unencrypted_phi_under_strict_enforcement = true\n"
        "alerts.security_notifications_required = false\n"
        'security.local_access_only = false\nsecurity.listen_address = "0.0.0.0"\n',
        encoding="utf-8",
    )
    argv = ["serve", "--config", str(SAMPLES_CONFIG), "--allow-insecure-bind", "--env", "dev"]
    assert main(argv) == 0

    warnings = [
        line
        for line in capsys.readouterr().err.splitlines()
        # Another exposure advisory shares the "API bound to" prefix; the flag names this one.
        if line.startswith("warning: API bound to non-loopback host")
        and "--allow-insecure-bind" in line
    ]
    assert len(warnings) == 1, warnings
    assert "self-signed placeholder" in warnings[0]
    assert "cleartext" not in warnings[0].lower() and "NO TLS" not in warnings[0]

    # uvicorn is handed a TLS context factory under the kwarg it reads, so the socket speaks https.
    assert uvicorn.Config(app=object(), **captured).is_ssl
    server = captured["ssl_context_factory"](None, None)
    assert isinstance(server, ssl.SSLContext)

    minted = tmp_path / _GENERATED_CERT_NAME
    assert minted.exists()
    pinned = ssl.create_default_context(cafile=str(minted))
    pinned.minimum_version = ssl.TLSVersion.TLSv1_2  # pinned floor -- see _verifying_client_ctx
    # "0.0.0.0" verifies only because ensure_api_tls_material mints with the bind host in the SAN.
    assert _handshake(server, pinned, client_cert=None, server_hostname="0.0.0.0")  # claim 1

    stock = ssl.create_default_context()
    stock.minimum_version = ssl.TLSVersion.TLSv1_2
    with pytest.raises(ssl.SSLError, match="self.signed|unable to get local issuer"):  # claim 2
        _handshake(server, stock, client_cert=None, server_hostname="0.0.0.0")


# --- BACKLOG #1276: the certificate serve presents is the one the expiry monitor watches -----

_SYNTHETIC_LOOPBACK_TOML = (
    "security.block_unlisted_outbound = true\n"
    "security.allow_unencrypted_phi = true\n"
    "security.allow_unencrypted_phi_under_strict_enforcement = true\n"
    "alerts.security_notifications_required = false\n"
    "security.local_access_only = true\n"
)


def _serve_capturing_monitored_api_cert(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, toml: str
) -> tuple[str | None, dict[str, Any]]:
    """Run ``serve`` and return the ``api_tls_cert_file`` it handed the app, plus uvicorn's kwargs.

    That kwarg is the only route the ``[api]`` certificate takes to ``Engine._monitored_certs``,
    which feeds ``CertExpiryRunner``.
    """
    handed, captured = _serve_capturing(tmp_path, monkeypatch, toml)
    return handed["api_tls_cert_file"], captured


def _serve_capturing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, toml: str, extra: tuple[str, ...] = ()
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Run ``serve`` and return every kwarg it handed ``create_managed_app``, plus uvicorn's.

    The real ``create_managed_app`` still runs, so nothing else about the serve path changes under
    the spy.
    """
    import messagefoundry.api as api_pkg
    from messagefoundry.api.app import create_managed_app
    from messagefoundry.store.crypto import generate_key

    handed: dict[str, Any] = {}

    def _spy(*args: Any, **kwargs: Any) -> Any:
        handed.update(kwargs)
        return create_managed_app(*args, **kwargs)

    captured: dict[str, Any] = {}
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("MEFOR_STORE_ENCRYPTION_KEY", generate_key())
    monkeypatch.setattr("uvicorn.run", lambda *a, **k: captured.update(k))
    monkeypatch.setattr(api_pkg, "create_managed_app", _spy)
    (tmp_path / "messagefoundry.toml").write_text(toml, encoding="utf-8")
    assert main(["serve", "--config", str(SAMPLES_CONFIG), "--env", "dev", *extra]) == 0
    assert "api_tls_cert_file" in handed  # the spy saw the call, so a None below is a real None
    return handed, captured


def test_serve_hands_the_settings_monitored_files_to_the_expiry_monitor(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """BACKLOG #299: ``settings_monitored_files`` is the only route an outbound CRL takes to
    ``Engine._monitored_certs``. Without it a stale ``[tls].crl_file`` raised no alert."""
    ca_key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "crl-ca")])
    now = datetime.datetime.now(datetime.UTC)
    crl = (
        x509.CertificateRevocationListBuilder()
        .issuer_name(name)
        .last_update(now - datetime.timedelta(days=1))
        .next_update(now + datetime.timedelta(days=30))
        .sign(ca_key, hashes.SHA256())
    )
    crl_path = tmp_path / "outbound_crl.pem"
    crl_path.write_bytes(crl.public_bytes(serialization.Encoding.PEM))
    toml = _SYNTHETIC_LOOPBACK_TOML + f"tls.crl_file = {json.dumps(str(crl_path))}\n"
    handed, _captured = _serve_capturing(tmp_path, monkeypatch, toml)
    # The #1966 provision (verified_log_forwarding) configures a forwarder CRL, and serve hands
    # that one to the monitor too, after [tls].crl_file.
    import os

    assert list(handed["settings_monitored_files"]) == [
        MonitoredCert("tls.crl_file", str(crl_path), kind="crl"),
        MonitoredCert(
            "logging.forward_tls_crl_file",
            os.environ["MEFOR_LOGGING_FORWARD_TLS_CRL_FILE"],
            kind="crl",
        ),
    ]


def test_serve_hands_the_monitored_files_helper_output_to_the_expiry_monitor(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """BACKLOG #3714 item 5: serve passes exactly what ``monitored_files_from_settings`` returns,
    the helper ``cert inventory`` also calls. The CRL test above runs on SQLite, where the helper
    and ``crls_from_settings`` agree, so only a sentinel tells a call to the helper apart."""
    sentinel = [MonitoredCert("sentinel.row", str(tmp_path / "absent.pem"))]
    monkeypatch.setattr(
        "messagefoundry.pipeline.cert_expiry.monitored_files_from_settings",
        lambda _settings: sentinel,
    )
    handed, _captured = _serve_capturing(tmp_path, monkeypatch, _SYNTHETIC_LOOPBACK_TOML)
    assert list(handed["settings_monitored_files"]) == sentinel


def test_the_generated_api_certificate_is_watched_by_the_expiry_monitor(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """With no ``[api].tls_cert_file`` the engine serves a minted pair, and THAT cert is watched.

    Before this fix serve passed the PRE-mint config value, which is None exactly when the engine
    minted, so the monitored set was empty and an engine running past the placeholder's notAfter
    served an expired certificate with no alarm, while ``ensure_api_tls_material``'s docstring
    said the alarm existed.
    """
    monitored, captured = _serve_capturing_monitored_api_cert(
        tmp_path, monkeypatch, _SYNTHETIC_LOOPBACK_TOML
    )
    minted = tmp_path / _GENERATED_CERT_NAME
    assert "ssl_context_factory" in captured  # serve really did terminate TLS on the minted pair
    assert minted.exists()
    assert monitored is not None
    assert Path(monitored).resolve() == minted.resolve()

    # The runner's own path: certs_from_registry is what Engine._monitored_certs returns.
    certs = certs_from_registry(None, monitored)
    assert [c.label for c in certs] == ["api"]
    not_after = x509.load_pem_x509_certificate(minted.read_bytes()).not_valid_after_utc.timestamp()
    sink = _RecordingCertSink()
    runner = CertExpiryRunner(
        lambda: certs, CertMonitorSettings(warn_days=30), alert_sink=cast("AlertSink", sink)
    )
    runner.run_once(now=not_after - 40 * 86_400)
    assert sink.events == []  # outside the window: the control, so the next alarm is attributable
    runner.run_once(now=not_after + 86_400)
    assert [(e["name"], e["days_remaining"]) for e in sink.events] == [("api", -1)]
    assert Path(sink.events[0]["path"]).resolve() == minted.resolve()


def test_an_operator_api_certificate_is_still_watched_by_the_expiry_monitor(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Control: the operator branch passes its configured path through, and nothing is minted.
    cert, key = _self_signed(tmp_path)
    monitored, _ = _serve_capturing_monitored_api_cert(
        tmp_path,
        monkeypatch,
        _SYNTHETIC_LOOPBACK_TOML
        + f'[api]\ntls_cert_file = "{cert.as_posix()}"\ntls_key_file = "{key.as_posix()}"\n',
    )
    assert monitored is not None
    assert Path(monitored).resolve() == cert.resolve()
    assert not (tmp_path / _GENERATED_CERT_NAME).exists()


def test_an_upstream_terminated_api_has_no_certificate_to_watch(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Control: behind a declared upstream terminator the engine serves no certificate, so there is
    # nothing of its own to watch. The proxy's certificate is the proxy's to monitor. A loopback
    # bind, because BACKLOG #4636 refuses that plaintext hop off loopback.
    monitored, captured = _serve_capturing_monitored_api_cert(
        tmp_path,
        monkeypatch,
        "security.block_unlisted_outbound = true\n"
        "alerts.security_notifications_required = false\n"
        'security.enforcement = "warn"\n'
        "[api]\ntls_terminated_upstream = true\nplaintext_upstream_hop_acknowledged = true\n"
        'trusted_proxies = ["10.0.0.7"]\n'
        'proxy_intra_service_auth = "network"\nproxy_tls_min_version = "1.2"\n',
    )
    assert "ssl_context_factory" not in captured
    assert monitored is None
    assert certs_from_registry(None, monitored) == []
    assert not (tmp_path / _GENERATED_CERT_NAME).exists()


# --- WP-15: reverse-proxy / upstream TLS termination -------------------------


def test_tls_terminated_upstream_requires_trusted_proxies() -> None:
    with pytest.raises(ValidationError, match="trusted_proxies"):
        ApiSettings(tls_terminated_upstream=True)  # no proxy declared → unverifiable claim


def test_trusted_proxies_rejects_wildcard() -> None:
    # "*" makes uvicorn trust EVERY peer and echo back the client-authored leftmost X-Forwarded-For,
    # so any client can declare its own source address. It also satisfied the pairing check above.
    with pytest.raises(ValidationError, match="trusts the X-Forwarded-For header from EVERY peer"):
        ApiSettings(tls_terminated_upstream=True, trusted_proxies=["*"])


@pytest.mark.parametrize(
    # All non-routable/reserved forms on purpose: the repo's customer/PHI leak guard rejects a routable
    # literal even in test data, and a private-range host:port proves the same parse failure. RFC 1918
    # over RFC 5737 TEST-NET here: 10.x is unambiguously private, so a future tightening of the guard's
    # "looks routable" heuristic can't reach it.
    "entry",
    ["10.0.0.", "proxy.example.org", "10.0.0.1/33", "", "10.0.0.1:8080"],
)
def test_trusted_proxies_rejects_unparseable_entry(entry: str) -> None:
    # uvicorn degrades a malformed entry to a "trusted literal" that never matches — the pairing check
    # passes while nothing is actually trusted, silently collapsing every client to the proxy address.
    with pytest.raises(ValidationError, match="not a valid IP address or CIDR network"):
        ApiSettings(trusted_proxies=[entry])


@pytest.mark.parametrize(
    "entries",
    [
        [],  # the shipped default — trust nothing
        ["127.0.0.1"],
        ["10.0.0.1", "10.0.0.2"],
        ["10.0.0.0/24"],
        ["10.0.0.1/32"],  # a full-length prefix has no host bits, so it parses strictly
        ["::1"],
        ["2001:db8::/64"],
        ["fd00::/64"],
        ["fd00::1/128"],
    ],
)
def test_trusted_proxies_accepts_valid_addresses_and_networks(entries: list[str]) -> None:
    # A non-empty list must name its terminator (BACKLOG #2055), so declare one for the parse arms.
    api = ApiSettings(trusted_proxies=entries, tls_terminated_upstream=bool(entries))
    assert api.trusted_proxies == entries


@pytest.mark.parametrize(
    ("entry", "address", "network"),
    [
        ("10.0.0.1/24", "10.0.0.1", "10.0.0.0/24"),
        ("10.1.2.3/0", "10.1.2.3", "0.0.0.0/0"),
        ("fd00::1/64", "fd00::1", "fd00::/64"),
        # The zone is dropped from the suggested address: a peer is reported without one, and a
        # zoned host entry would never equal it (BACKLOG #3042).
        ("fe80::1%eth0/64", "fe80::1", "fe80::/64"),
    ],
)
def test_trusted_proxies_refuses_a_host_bits_cidr(entry: str, address: str, network: str) -> None:
    """BACKLOG #2488: uvicorn parses an entry holding "/" with a STRICT ``ip_network``, so a
    host-bits CIDR becomes a literal that matches no peer. The validator parsed it with
    ``strict=False`` and let it load, which would collapse every client to the proxy address on a
    first deployment. The refusal names the single address, then the network the entry spans.

    Mutation: put ``strict=False`` back on the validator's parse. Red: DID NOT RAISE."""
    from uvicorn.middleware.proxy_headers import _TrustedHosts

    # The premise, read from uvicorn itself: the entry matches neither its own host nor another
    # address in its range, while the address and the network the message names do match.
    in_range = str(ipaddress.ip_network(network)[-2])
    assert in_range != address  # so the second arm tests a different host than the first
    assert address not in _TrustedHosts([entry])
    assert in_range not in _TrustedHosts([entry])
    assert address in _TrustedHosts([address])
    assert in_range in _TrustedHosts([network])

    with pytest.raises(ValidationError) as exc:
        ApiSettings(trusted_proxies=["10.0.0.7", entry], tls_terminated_upstream=True)
    message = str(exc.value)
    assert f"[api].trusted_proxies entry {entry!r} has host bits set" in message
    named_address = f"List the proxy's own address '{address}'"
    named_network = f"'{network}'"
    assert named_address in message
    assert named_network in message
    # The address comes first, and the network is named with a caution, never offered as a fix.
    assert message.index(named_address) < message.index(named_network)
    assert "write the network" not in message
    if network.endswith("/0"):
        assert "as the refused '*' does" in message
    else:
        assert "Trust that range only if every host in it is a proxy" in message
    # Both names load.
    ApiSettings(trusted_proxies=[network], tls_terminated_upstream=True)
    ApiSettings(trusted_proxies=[address], tls_terminated_upstream=True)


def _link_local_peer() -> tuple[str, int]:
    """The host string and scope id CPython reports for a peer on a link-local socket, measured by
    connecting to one. Skips where the host has no link-local address to bind."""
    import socket

    try:
        infos = socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET6)
    except OSError:
        pytest.skip("no IPv6 address to resolve")
    link_local = [info[4] for info in infos if info[4][0].lower().startswith("fe80")]
    if not link_local:
        pytest.skip("no link-local IPv6 address on this host")
    host, _, _, scope = link_local[0][:4]
    try:
        with socket.socket(socket.AF_INET6) as server, socket.socket(socket.AF_INET6) as client:
            server.bind((host, 0, 0, scope))
            server.listen()
            client.connect(server.getsockname())
            conn, peer = server.accept()
            conn.close()
    except OSError as exc:
        pytest.skip(f"cannot connect over link-local: {exc}")
    return peer[0], scope


def test_a_link_local_peer_is_reported_without_its_zone() -> None:
    """BACKLOG #3042's premise for refusing a zoned host entry, measured rather than assumed: CPython
    reports a link-local peer's host WITHOUT its zone (the zone is the tuple's scope id), which is
    the string uvicorn's ``get_remote_addr`` hands ``_TrustedHosts``. So the zoneless entry matches
    and the zoned one never does."""
    from uvicorn.middleware.proxy_headers import _TrustedHosts

    host, scope = _link_local_peer()
    assert "%" not in host
    assert host in _TrustedHosts([host])
    assert host not in _TrustedHosts([f"{host}%{scope}"])
    ApiSettings(trusted_proxies=[host], tls_terminated_upstream=True)
    with pytest.raises(ValidationError, match="is an IPv6 entry with a zone"):
        ApiSettings(trusted_proxies=[f"{host}%{scope}"], tls_terminated_upstream=True)


@pytest.mark.parametrize(
    ("entry", "peer"),
    [
        ("fe80::1%eth0", "fe80::1"),
        ("fd00::1%eth0", "fd00::1"),
    ],
)
def test_trusted_proxies_refuses_a_zoned_host_uvicorn_parses_and_never_matches(
    entry: str, peer: str
) -> None:
    """BACKLOG #3042: a zoned IPv6 host parses in uvicorn and then matches no peer, because every
    peer is reported without a zone, which ``IPv6Address`` compares (measured in the test above).
    It would collapse every client to the proxy address on a first deployment, so the load refuses
    it and names the form that matches.

    Mutation: return None from ``_matching_form``. Red: DID NOT RAISE."""
    from uvicorn.middleware.proxy_headers import _TrustedHosts

    # The premise, read from uvicorn itself: the entry misses the peer, the named fix matches it.
    assert peer not in _TrustedHosts([entry])
    assert peer in _TrustedHosts([peer])

    with pytest.raises(ValidationError) as exc:
        ApiSettings(trusted_proxies=["10.0.0.7", entry], tls_terminated_upstream=True)
    message = str(exc.value)
    assert f"[api].trusted_proxies entry {entry!r} is an IPv6 entry with a zone" in message
    assert f"List {peer!r} instead" in message
    ApiSettings(trusted_proxies=[peer], tls_terminated_upstream=True)


def test_a_zoned_hop_misses_the_zoneless_host_entry_and_becomes_the_client() -> None:
    """BACKLOG #3764 item 1: the gap the refusal's advice leaves, pinned as the trusted_proxies row
    of docs/CONFIGURATION.md states it. uvicorn compares a host entry's zone, so a hop an inner
    proxy writes WITH its zone misses the zoneless host the refusal recommends and becomes the
    client address.

    The one-address network ``fe80::1/128`` loads and does match the zoned hop, on any zone. That is
    pinned here as a measurement only: whether to advise it is an open question, since the zoned
    network refusal names trusting an address on every interface as its reason."""
    from uvicorn.middleware.proxy_headers import _TrustedHosts

    from messagefoundry.config.settings import uvicorn_trusted_hosts

    hosts = _TrustedHosts(uvicorn_trusted_hosts(["10.0.0.9", "fe80::1"]))
    assert hosts.get_trusted_client_address("203.0.113.5, fe80::1%eth0") == ("fe80::1%eth0", 0)
    # Control: the same hop written without its zone is trusted, so the real client resolves.
    assert hosts.get_trusted_client_address("203.0.113.5, fe80::1") == ("203.0.113.5", 0)

    network = _TrustedHosts(uvicorn_trusted_hosts(["fe80::1/128"]))
    for hop in ("fe80::1%eth0", "fe80::1%eth9", "fe80::1"):
        assert network.get_trusted_client_address(f"203.0.113.5, {hop}") == ("203.0.113.5", 0)
    ApiSettings(trusted_proxies=["fe80::1/128"], tls_terminated_upstream=True)


#: The caveat both refusal paths add after their zoneless advice, which names no zone.
_ZONED_HOP_CAVEAT_TEXT = (
    "A hop an inner proxy writes into X-Forwarded-For with a zone will not match 'fe80::1', and "
    "becomes the client address; the trusted_proxies row of docs/CONFIGURATION.md says"
)


@pytest.mark.parametrize(
    ("entry", "advice"),
    [
        ("fe80::1%eth0", "List 'fe80::1' instead."),
        ("fe80::1%eth0/128", "List 'fe80::1' instead."),
        ("fe80::1%eth0/64", "List the proxy's own address 'fe80::1'."),  # the host-bits path
        ("fe80::1%eth0\nFORGED LOG LINE/64", "List the proxy's own address 'fe80::1'."),
    ],
)
def test_the_zoned_host_refusal_states_the_gap_its_advice_leaves(entry: str, advice: str) -> None:
    """BACKLOG #3764 item 1: each refusal that advises a zoneless host says what that leaves open.
    The caveat names no zone, which ipaddress takes almost unchecked; the entry itself is quoted
    escaped, so a newline in it never reaches the message raw.

    Mutation: drop ``_ZONED_HOP_CAVEAT`` from either refusal. Red: the caveat assertion."""
    with pytest.raises(ValidationError) as exc:
        ApiSettings(trusted_proxies=[entry], tls_terminated_upstream=True)
    message = str(exc.value)
    assert advice in message
    assert _ZONED_HOP_CAVEAT_TEXT in message
    assert "\nFORGED" not in message


def test_a_zoneless_host_bits_refusal_carries_no_zone_caveat() -> None:
    """The control for the host-bits arm above: a zoneless entry gets no zoned-hop caveat."""
    with pytest.raises(ValidationError) as exc:
        ApiSettings(trusted_proxies=["fe80::1/64"], tls_terminated_upstream=True)
    assert "with a zone will not match" not in str(exc.value)


#: A forwarded chain whose last hop, the proxy at 10.0.0.1, a dual-stack proxy behind it wrote in
#: the IPv4-mapped spelling.
_MAPPED_XFF = "203.0.113.9, ::ffff:10.0.0.1"


@pytest.mark.parametrize(
    ("entry", "missed"),
    [
        ("10.0.0.1", "::ffff:10.0.0.1"),
        ("::ffff:10.0.0.1", "10.0.0.1"),
        ("10.0.0.0/8", "::ffff:10.0.0.1"),
        ("::ffff:10.0.0.0/104", "10.0.0.1"),
    ],
)
def test_serve_hands_uvicorn_both_spellings_of_an_ipv4_entry(entry: str, missed: str) -> None:
    """BACKLOG #3042: uvicorn's ``_TrustedHosts`` never normalises a mapped address, so an entry in
    one spelling misses a hop written in the other, and the client resolves to the proxy's hop.
    ``uvicorn_trusted_hosts`` adds the other spelling, so either entry trusts both and the client
    behind a dual-stack inner proxy is the real one. The load accepts the entry as written.

    Mutation: return None from ``_other_spelling``. Red: the both-spellings assertions."""
    from uvicorn.middleware.proxy_headers import _TrustedHosts

    from messagefoundry.config.settings import uvicorn_trusted_hosts

    # The premise, read from uvicorn itself: the entry alone misses the other spelling.
    assert missed not in _TrustedHosts([entry])
    assert ApiSettings(trusted_proxies=[entry], tls_terminated_upstream=True).trusted_proxies == [
        entry
    ]

    hosts = _TrustedHosts(uvicorn_trusted_hosts([entry]))
    assert "10.0.0.1" in hosts and "::ffff:10.0.0.1" in hosts
    assert hosts.get_trusted_client_address(_MAPPED_XFF)[0] == "203.0.113.9"
    assert hosts.get_trusted_client_address("203.0.113.9, 10.0.0.1")[0] == "203.0.113.9"
    # Control: a hop outside the entry is still untrusted, so the doubling widened nothing.
    assert "172.16.0.1" not in hosts and "::ffff:172.16.0.1" not in hosts


def test_uvicorn_trusted_hosts_keeps_the_entries_and_adds_only_missing_twins() -> None:
    """BACKLOG #3042: the configured entries come first, as written. A twin the list already holds
    is not repeated, and an IPv6 entry outside the mapped block has none."""
    from messagefoundry.config.settings import uvicorn_trusted_hosts

    assert uvicorn_trusted_hosts([]) == []
    assert uvicorn_trusted_hosts(["10.0.0.1", "::ffff:10.0.0.1"]) == ["10.0.0.1", "::ffff:10.0.0.1"]
    assert uvicorn_trusted_hosts(["fd00::7", "fe80::/64"]) == ["fd00::7", "fe80::/64"]
    assert uvicorn_trusted_hosts(["10.0.0.0/24", "::ffff:0:0/96"]) == [
        "10.0.0.0/24",
        "::ffff:0:0/96",
        "::ffff:10.0.0.0/120",
        "0.0.0.0/0",
    ]


@pytest.mark.parametrize(
    ("entry", "other_link_peer", "spans"),
    [
        ("fe80::%eth0/64", "fe80::1", "It spans the network 'fe80::/64'"),
        ("fe80::1%eth0/128", "fe80::1", "List 'fe80::1' instead"),
        # A zone on the mapped boundary used to slip past ``subnet_of``, which compares zones. The
        # zoneless range is the whole IPv4 family in its mapped spelling.
        (
            "::ffff:0:0%eth0/96",
            "::ffff:10.0.0.1",
            "It spans '::ffff:0.0.0.0/96', which would trust",
        ),
    ],
)
def test_trusted_proxies_refuses_a_zoned_network_whose_zone_uvicorn_ignores(
    entry: str, other_link_peer: str, spans: str
) -> None:
    """BACKLOG #3042: uvicorn matches a network by prefix and ignores its zone, so a zoned network
    trusts the prefix on every interface while claiming one. The load refuses the zone and names
    the zoneless network without recommending it.

    Mutation: delete the zoned-network arm of ``_matching_form``. Red: DID NOT RAISE."""
    from uvicorn.middleware.proxy_headers import _TrustedHosts

    assert other_link_peer in _TrustedHosts([entry])  # the zone narrowed nothing
    with pytest.raises(ValidationError) as exc:
        ApiSettings(trusted_proxies=[entry], tls_terminated_upstream=True)
    message = str(exc.value)
    assert f"[api].trusted_proxies entry {entry!r} is an" in message
    assert spans in message


@pytest.mark.parametrize(
    ("entry", "peer"),
    [
        ("fe80::1", "fe80::1"),  # the zoneless host is the form a link-local peer is reported in
        ("fe80::/64", "fe80::1"),  # a network matches by prefix
        ("::fffe:0:0/95", "::fffe:0:1"),  # wider than the mapped range, so it matches other peers
        ("::ffff:10.0.0.1/128", "::ffff:10.0.0.1"),  # a mapped host, written as a network
    ],
)
def test_trusted_proxies_accepts_the_neighbouring_forms_that_match(entry: str, peer: str) -> None:
    """The positive control for the refusals above: each neighbouring form loads, and uvicorn
    matches a peer with it."""
    from uvicorn.middleware.proxy_headers import _TrustedHosts

    assert peer in _TrustedHosts([entry])
    api = ApiSettings(trusted_proxies=[entry], tls_terminated_upstream=True)
    assert api.trusted_proxies == [entry]


@pytest.mark.parametrize(
    ("entry", "address", "spans"),
    [
        ("fe80::1%eth0/64", "fe80::1", "It spans the network 'fe80::/64'"),
        ("::1/80", "::1", "It spans '::/80', which would trust every IPv4 peer"),
        ("::1/0", "::1", "It spans '::/0', which would trust every IPv6 peer"),
        ("::ffff:10.0.0.1/120", "::ffff:10.0.0.1", "It spans the network '::ffff:10.0.0.0/120'"),
        (
            "::ffff:10.0.0.1/96",
            "::ffff:10.0.0.1",
            "It spans '::ffff:0.0.0.0/96', which would trust every IPv4 peer",
        ),
    ],
)
def test_the_host_bits_refusal_never_suggests_a_refused_form(
    entry: str, address: str, spans: str
) -> None:
    """BACKLOG #3042: the host-bits message named the host part as written, so for a zoned entry it
    suggested a zoned host, which the load refuses. It names the form that matches, and a mapped
    range spanning the whole IPv4 family gets the whole-family wording.

    Mutation: name ``entry.partition('/')[0]`` again. Red: the address assertion."""
    with pytest.raises(ValidationError) as exc:
        ApiSettings(trusted_proxies=[entry], tls_terminated_upstream=True)
    message = str(exc.value)
    assert f"List the proxy's own address {address!r}" in message
    assert spans in message
    ApiSettings(trusted_proxies=[address], tls_terminated_upstream=True)


def test_trusted_proxies_without_a_terminator_or_an_operator_cert_is_refused() -> None:
    """BACKLOG #2055, ASVS 3.3.1 and 3.3.3: the reverse of the pairing above.

    uvicorn takes the request scheme from a trusted peer's ``X-Forwarded-Proto``. With neither key
    set, ``exposure_protected`` is false, so a proxy forwarding ``http`` turned the session cookie's
    Secure flag off on the minted-placeholder bind. The message names both keys.

    Mutation: delete the new refusal in ``_check_tls_cert_dependency``. Red: DID NOT RAISE."""
    with pytest.raises(ValidationError) as exc:
        ApiSettings(trusted_proxies=["10.0.0.7"])
    message = str(exc.value)
    assert "[api].trusted_proxies requires [api].tls_terminated_upstream" in message
    assert "[api].tls_cert_file" in message
    # Neither key and no proxy: the shipped default trusts no forwarded header, and still loads.
    assert ApiSettings().trusted_proxies == []


@pytest.mark.parametrize(
    "kwargs",
    [
        # Both keys: the declared TLS-terminating proxy (WP-15).
        {"trusted_proxies": ["10.0.0.7"], "tls_terminated_upstream": True},
        # An operator certificate: a proxy that re-encrypts to the engine.
        {"trusted_proxies": ["10.0.0.7"], "tls_cert_file": "c.pem"},
    ],
    ids=["both-keys", "operator-cert"],
)
def test_every_accepted_trusted_proxy_posture_forces_a_secure_cookie(
    kwargs: dict[str, Any],
) -> None:
    """Any accepted config that trusts a forwarded scheme has ``exposure_protected`` true, so a
    forwarded ``http`` cannot reach the cookie decision.

    Mutation: widen the refusal to every ``trusted_proxies`` without ``tls_terminated_upstream``.
    Red: the operator-cert arm raises."""
    api = ApiSettings(**kwargs)
    assert _cookie_names_for("http", exposure_protected=api.exposure_protected) == (
        "__Host-mf_session",
        "__Host-mf_oidc_flow",
    )


def test_exposure_protected_property() -> None:
    assert ApiSettings().exposure_protected is False
    assert ApiSettings(tls_cert_file="c.pem").exposure_protected is True  # in-process TLS
    assert (
        ApiSettings(tls_terminated_upstream=True, trusted_proxies=["10.0.0.1"]).exposure_protected
        is True  # upstream TLS behind a trusted proxy
    )


# --- BACKLOG #2116, ADR 0068 section 7: the WebAuthn rp_id never comes from a proxied Host ---------

#: Vault BACKLOG #3538: under `enforce` a proxy in `trusted_proxies` now meets the ASVS 12.1.1 probe,
#: which refuses with no public address and dials one that is set. The two tests below are about
#: the rp_id and the console, not the probe, so they run under `warn`, where the probe does not run.
#: Every arm takes it, so each control arm still differs from its proxied arm only by the proxy.
_PROXY_PROBE_OFF = 'security.enforcement = "warn"\n'

#: The Host a proxy in front of the bind would forward. A client can set it, so an rp_id taken from it
#: anchors a passkey to whatever origin the client named.
_FORWARDED_HOST = "attacker.example.test"
_PUBLIC_ORIGIN = "https://ops.example.test"


def _rp_for(public_origin: str | None, from_request: bool) -> tuple[str, str] | None:
    """What ``webauthn_rp`` returns for a request whose Host is ``_FORWARDED_HOST``."""
    from messagefoundry_webconsole._auth import webauthn_rp

    state = SimpleNamespace(public_origin=public_origin, webauthn_rp_from_request=from_request)
    request = Request(
        {
            "type": "http",
            "scheme": "https",
            "method": "GET",
            "path": "/ui/account",
            "query_string": b"",
            "server": ("127.0.0.1", 8765),
            "headers": [(b"host", _FORWARDED_HOST.encode())],
            "app": SimpleNamespace(state=state),
        }
    )
    return webauthn_rp(request)


@pytest.mark.parametrize(
    ("top_extra", "api_extra", "from_request", "rp", "warns"),
    [
        # The console is explicit: since BACKLOG #2218 a set trusted_proxies counts as exposed, so a
        # default-on console would auto-degrade to JSON-only and the warning would be silent for that.
        (
            "security.serve_web_console = true\n",
            'trusted_proxies = ["127.0.0.1"]\n',
            False,
            None,
            True,
        ),
        # Control: the fix is keyed on the proxy, not on the certificate. A direct loopback browser
        # keeps the dev flow ADR 0068 section 7 allows, so the None above is the proxy's doing.
        ("", "", True, (_FORWARDED_HOST, f"https://{_FORWARDED_HOST}"), False),
        # The recovery the warning names: with the external origin set the rp_id is that origin and
        # serve is quiet. The console is explicit, or a set origin would degrade the default-on
        # console to JSON-only and the warning would be silent for that reason instead.
        (
            "security.serve_web_console = true\n"
            f'security.web_console_public_address = "{_PUBLIC_ORIGIN}"\n',
            'trusted_proxies = ["127.0.0.1"]\n',
            False,
            ("ops.example.test", _PUBLIC_ORIGIN),
            False,
        ),
    ],
    ids=["operator-cert-proxy", "operator-cert-direct", "operator-cert-proxy-public-origin"],
)
def test_serve_keys_the_request_derived_rp_id_on_a_configured_proxy(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    top_extra: str,
    api_extra: str,
    from_request: bool,
    rp: tuple[str, str] | None,
    warns: bool,
) -> None:
    """BACKLOG #2116. A loopback bind with an operator certificate and ``trusted_proxies`` set is an
    accepted posture since #2055, and nothing in it declares a terminator. Under ``enforce`` it also
    needs the public address since vault BACKLOG #3538, so these arms run under ``warn``. The Host such a proxy
    forwards is client-controllable, so a passkey ceremony must fail closed, not take its rp_id
    from it, and ``serve`` says so.

    Mutation: drop ``not self.trusted_proxies`` from ``ApiSettings.webauthn_rp_from_request``.
    Red: the proxy arm's flag is True and its rp_id is the forwarded Host, as on ``main``."""
    cert, key = _self_signed(tmp_path)
    toml = (
        _SYNTHETIC_LOOPBACK_TOML
        + _PROXY_PROBE_OFF
        + top_extra
        + f'[api]\ntls_cert_file = "{cert.as_posix()}"\ntls_key_file = "{key.as_posix()}"\n'
        + api_extra
    )
    handed, _ = _serve_capturing(tmp_path, monkeypatch, toml)
    assert handed["serve_ui"] is True  # the warning's silence below is not a console switched off
    assert handed["webauthn_rp_from_request"] is from_request
    assert _rp_for(handed["public_origin"], handed["webauthn_rp_from_request"]) == rp
    warned = "[api].trusted_proxies is set without" in capsys.readouterr().err
    assert warned is warns


@pytest.mark.parametrize(
    ("kwargs", "expected"),
    [
        ({}, True),  # bare loopback: the browser connected directly
        ({"tls_cert_file": "c.pem"}, True),  # operator cert, no proxy
        ({"tls_cert_file": "c.pem", "trusted_proxies": ["127.0.0.1"]}, False),  # BACKLOG #2116
        ({"tls_terminated_upstream": True, "trusted_proxies": ["127.0.0.1"]}, False),
        ({"host": "0.0.0.0", "tls_cert_file": "c.pem"}, False),  # nosec B104 -- off-loopback
    ],
    ids=["bare", "operator-cert", "operator-cert-proxy", "declared-terminator", "off-loopback"],
)
def test_webauthn_rp_from_request_property(kwargs: dict[str, Any], expected: bool) -> None:
    assert ApiSettings(**kwargs).webauthn_rp_from_request is expected


_DEGRADED = "so the console is NOT served"
_ADVISORY_842 = "OFF-LOOPBACK-DEPLOYMENT.md (ASVS 8.4.2)"
_ADVISORY_NEW_IP = "admin_new_ip_step_up off"


@pytest.mark.parametrize(
    ("explicit", "proxied"),
    [(False, True), (False, False), (True, True)],
    ids=["default-proxy", "default-direct", "explicit-proxy"],
)
def test_a_trusted_proxy_on_a_loopback_bind_counts_as_exposure(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    explicit: bool,
    proxied: bool,
) -> None:
    """BACKLOG #2218. In the #2116 posture a proxy fronts the loopback bind, so the console is off-box.
    ``console_exposed`` now counts ``trusted_proxies``, so a default-on console auto-degrades to
    JSON-only (ADR 0143), and ``ui_exposed`` does, so an explicit one gets the ASVS 8.4.2 pointer and,
    with the new-IP step-up turned off, that warning. The direct arm is the control: the same
    operator certificate with no proxy stays local, so every signal above is the proxy's doing.

    Mutation: drop the ``trusted_proxies`` term from either predicate in ``_serve``. Red: the
    proxied arms read as local, as on ``main``."""
    cert, key = _self_signed(tmp_path)
    toml = (
        _SYNTHETIC_LOOPBACK_TOML
        + _PROXY_PROBE_OFF
        + ("security.serve_web_console = true\n" if explicit else "")
        + "auth.admin_new_ip_step_up = false\n"
        + f'[api]\ntls_cert_file = "{cert.as_posix()}"\ntls_key_file = "{key.as_posix()}"\n'
        + ('trusted_proxies = ["127.0.0.1"]\n' if proxied else "")
    )
    handed, _ = _serve_capturing(tmp_path, monkeypatch, toml)
    err = capsys.readouterr().err
    degraded = proxied and not explicit
    assert handed["serve_ui"] is not degraded
    assert (_DEGRADED in err) is degraded
    advised = proxied and explicit
    assert (_ADVISORY_842 in err) is advised
    assert (_ADVISORY_NEW_IP in err) is advised


@pytest.mark.parametrize(
    ("kwargs", "expected"),
    [
        ({"loopback": True, "trusted_proxies": ["127.0.0.1"]}, False),  # the #2116 posture
        ({"loopback": True, "tls_terminated_upstream": True}, False),  # unvalidated: no proxy list
        ({}, False),  # a bind nobody declared loopback
        # Control: a declared direct loopback bind keeps the dev flow, so the Falses are the rule's.
        ({"loopback": True}, True),
        # An explicit value still wins, for a caller that knows its own posture.
        ({"trusted_proxies": ["127.0.0.1"], "webauthn_rp_from_request": True}, True),
    ],
    ids=["trusted-proxy", "terminator-only", "undeclared-bind", "loopback", "explicit"],
)
@pytest.mark.parametrize("factory", ["create_app", "create_managed_app"])
def test_the_app_factories_derive_the_rp_flag_from_their_own_settings(
    tmp_path: Path, factory: str, kwargs: dict[str, Any], expected: bool
) -> None:
    """BACKLOG #2219. Both factories defaulted ``webauthn_rp_from_request`` to True, so an embedder
    that set ``trusted_proxies`` and omitted the flag took the rp_id, and after #2217 the /ui origin
    fallback, from the Host a proxy forwards. Unpassed, it now follows the rule
    ``ApiSettings.webauthn_rp_from_request`` uses.

    Mutation: restore the ``True`` default on either factory. Red: the trusted-proxy, terminator-only
    and undeclared-bind arms read True, as on ``main``. Nothing here runs the lifespan, so the
    managed factory opens no store."""
    from messagefoundry.api import create_managed_app

    if factory == "create_app":
        app = create_app(**kwargs)
    else:
        app = create_managed_app(
            db_path=tmp_path / "unused.db", egress_settings=EgressSettings(), **kwargs
        )
    assert app.state.webauthn_rp_from_request is expected


def test_serve_allows_non_loopback_with_upstream_tls(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    # A declared TLS-terminating proxy in front of a NIC bind: allowed without --allow-insecure-bind,
    # and uvicorn trusts XFF only from the proxy. Since BACKLOG #4636 that bind needs an operator
    # certificate, because the plaintext proxy-to-engine hop is refused off loopback, so the proxy
    # re-encrypts to the engine's own TLS listener.
    from messagefoundry.store.crypto import generate_key
    from tests.test_ambient_proxy_disclosure import _kept

    captured: dict[str, Any] = {}
    # On serve's own logger, not caplog: serve's configure_logging replaces the root handlers.
    serve_logger = logging.getLogger("messagefoundry.__main__")
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("MEFOR_STORE_ENCRYPTION_KEY", generate_key())
    monkeypatch.setattr("uvicorn.run", lambda *a, **k: captured.update(k))
    # The upstream-TLS exposed gate is the subject here, so everything around it is pre-satisfied
    # per-gate. Since BACKLOG #1279 a dev box cannot declare its way past the Posture-B attestations
    # either, and an undeclared one would refuse before this gate is reached. Since BACKLOG #4636 the
    # declared terminator no longer exempts the operator certificate from the ADR 0078 revocation
    # gate, so revocation is attested too.
    monkeypatch.setenv("MEFOR_TLS_REVOCATION_ATTESTED", "1")
    cert, key = _self_signed(tmp_path)
    (tmp_path / "messagefoundry.toml").write_text(
        "security.block_unlisted_outbound = true\n"
        "alerts.security_notifications_required = false\n"
        'security.local_access_only = false\nsecurity.listen_address = "0.0.0.0"\n'
        'security.enforcement = "warn"\n'
        '[api]\ntls_terminated_upstream = true\ntrusted_proxies = ["10.0.0.7"]\n'
        f'tls_cert_file = "{cert.as_posix()}"\ntls_key_file = "{key.as_posix()}"\n'
        'proxy_intra_service_auth = "network"\nproxy_tls_min_version = "1.2"\n',
        encoding="utf-8",
    )
    with _kept(serve_logger) as records:
        serve_logger.setLevel(logging.INFO)
        assert main(["serve", "--config", str(SAMPLES_CONFIG), "--env", "dev"]) == 0
    assert "refusing to serve" not in capsys.readouterr().err
    # XFF trusted only from the proxy, in both its spellings (BACKLOG #3042).
    assert captured["forwarded_allow_ips"] == ["10.0.0.7", "::ffff:10.0.0.7"]
    assert "ssl_context_factory" in captured  # the proxy re-encrypts to in-process TLS
    # The startup line names the CONFIGURED list, not uvicorn's doubled one. That form is not free
    # of CodeQL's clear-text-logging query: alert 209 is open on this configured-list argument, as
    # an alert was raised on the doubled list on PR 2380. Each message is read here, at the end, as
    # an operator reads it: serve's RedactionFilter, a filter on the root's handlers, rewrites the
    # record only after this logger's own handler has taken it (BACKLOG #3764 item 15).
    proxy_lines = [r.getMessage() for r in records if "TLS-terminating proxy" in r.getMessage()]
    assert len(proxy_lines) == 1
    assert "['10.0.0.7']" in proxy_lines[0]
    assert "::ffff:10.0.0.7" not in proxy_lines[0]
    # BACKLOG #3764 item 7: the line says which entries gain a twin, and claims none for IPv6.
    assert "an entry inside ::ffff:0:0/96 in its plain IPv4 one" in proxy_lines[0]


def test_serve_forwarded_allow_ips_empty_when_no_proxy(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from messagefoundry.store.crypto import generate_key

    captured: dict[str, Any] = {}
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("MEFOR_STORE_ENCRYPTION_KEY", generate_key())
    monkeypatch.setattr("uvicorn.run", lambda *a, **k: captured.update(k))
    (tmp_path / "messagefoundry.toml").write_text(
        "security.block_unlisted_outbound = true\n"
        "security.allow_unencrypted_phi = true\n"
        "security.allow_unencrypted_phi_under_strict_enforcement = true\n"
        "alerts.security_notifications_required = false\n"
        "security.local_access_only = true\n",
        encoding="utf-8",
    )
    assert main(["serve", "--config", str(SAMPLES_CONFIG), "--env", "dev"]) == 0
    # Trust nothing by default (override uvicorn's loopback default), so XFF can't spoof the source IP.
    assert captured["forwarded_allow_ips"] == []
    # Vault BACKLOG #3764 item 6: the premise of tests/test_api_listener_ipv6_only.py. serve names
    # no loop, so uvicorn.run's own "auto" default runs it on uvloop wherever that imports, and it
    # binds by host and port, so the loop's create_server makes the socket that file reads.
    # uvicorn.run is stubbed here, so the default is read off the unpatched function.
    premise = "the premise of tests/test_api_listener_ipv6_only.py no longer holds"
    assert "loop" not in captured, premise
    assert inspect.signature(_uvicorn_run).parameters["loop"].default == "auto", premise
    assert "fd" not in captured and "uds" not in captured, premise
    # WP-L3-07 (ASVS 13.4.6): the `Server: uvicorn` banner is suppressed.
    assert captured["server_header"] is False
    # BACKLOG #3256: the connection drain before the lifespan teardown is bounded.
    from messagefoundry.__main__ import _UVICORN_DRAIN_SECONDS

    assert captured["timeout_graceful_shutdown"] == _UVICORN_DRAIN_SECONDS


# --- #200: Posture-B (upstream TLS termination) declared-floor validation --------------------


def test_validate_proxy_tls_posture_accepts_empty_and_coherent() -> None:
    # An empty declaration is coherent (presence is enforced separately at serve-time), and a NIST
    # version floor + forward-secret cipher list passes.
    validate_proxy_tls_posture(None, None)
    validate_proxy_tls_posture("1.2", None)
    validate_proxy_tls_posture("1.3", "ECDHE+AESGCM")


def test_validate_proxy_tls_posture_rejects_bad_version() -> None:
    with pytest.raises(ValueError, match="proxy_tls_min_version"):
        validate_proxy_tls_posture("1.1", None)


def test_validate_proxy_tls_posture_rejects_non_forward_secret_ciphers() -> None:
    # A declared floor must not itself name a static-RSA (non-forward-secret) key exchange (11.6.2).
    with pytest.raises(ValueError, match="proxy_tls_ciphers"):
        validate_proxy_tls_posture("1.2", "AES128-SHA")


def test_proxy_settings_validate_at_load() -> None:
    with pytest.raises(ValidationError, match="proxy_tls_min_version"):
        ApiSettings(proxy_tls_min_version="1.0")
    # The declared-floor / intra-service predicates read cleanly.
    ok = ApiSettings(
        tls_terminated_upstream=True,
        trusted_proxies=["10.0.0.1"],
        proxy_intra_service_auth="mtls",
        proxy_tls_min_version="1.2",
    )
    assert ok.proxy_intra_service_declared is True
    assert ok.proxy_tls_floor_declared is True
    default = ApiSettings()
    assert default.proxy_intra_service_declared is False
    assert default.proxy_tls_floor_declared is False


def test_cert_identity_map_requires_client_ca() -> None:
    # A cert-identity allow-list is meaningless without in-process mTLS to verify the peer cert first.
    with pytest.raises(ValidationError, match="tls_client_ca_file"):
        ApiSettings(tls_client_cert_identities={"CN=Test CA": {"CN:svc": _UID}})


_WITH_CLIENT_CA = {"tls_cert_file": "server.pem", "tls_client_ca_file": "ca.pem"}
_UID = "0123456789abcdef0123456789abcdef"  # a well-formed users-row id for settings cases


@pytest.mark.parametrize(
    ("cert_map", "message"),
    [
        # BACKLOG #2237: the pre-#2237 flat shape names no issuer, so any trusted CA could issue it.
        ({"CN:svc": _UID}, "names no issuer"),
        ({"": {"CN:svc": _UID}}, "not an RFC 4514"),
        ({"   ": {"CN:svc": _UID}}, "not an RFC 4514"),
        ({"Service CA": {"CN:svc": _UID}}, "not an RFC 4514"),
        # Parses, but is not the string the engine compares, so it would silently never match.
        ({"CN=Svc\\2C CA": {"CN:svc": _UID}}, "write it as the key 'CN=Svc"),
        ({"CN=Service CA": {}}, "maps no certificate names"),
        ({"CN=Service CA": {"svc.internal": "svc"}}, "is not qualified"),
        # Prefixed, but no candidate cert_name_candidates yields can ever equal them.
        ({"CN=Service CA": {"CN:": "svc"}}, "is not qualified"),
        ({"CN=Service CA": {"SAN:": "svc"}}, "is not qualified"),
        ({"CN=Service CA": {"SAN:DNS": "svc"}}, "is not qualified"),
        ({"CN=Service CA": {"SAN::svc.internal": "svc"}}, "is not qualified"),
        ({"CN=Service CA": {"CN:svc": ""}}, "is not an account id"),
        ({"CN=Service CA": {"CN:svc": " " + _UID}}, "is not an account id"),
        # BACKLOG #2238: a username is refused, because a rename can hand it to another row.
        ({"CN=Service CA": {"CN:svc": "svc"}}, "not its username"),
        ({"CN=Service CA": {"CN:svc": _UID.upper()}}, "is not an account id"),
        ({"CN=Service CA": {"CN:svc": _UID[:-1]}}, "is not an account id"),
    ],
)
def test_cert_identity_map_refuses_a_shape_that_cannot_be_trusted(
    cert_map: dict[str, Any], message: str
) -> None:
    with pytest.raises(ValidationError, match=message):
        ApiSettings(**_WITH_CLIENT_CA, tls_client_cert_identities=cert_map)


def test_cert_identity_map_accepts_an_issuer_keyed_map() -> None:
    settings = ApiSettings(
        **_WITH_CLIENT_CA,
        tls_client_cert_identities={
            "CN=Service CA,O=Acme\\, Inc.,C=US": {"CN:svc": _UID, "SAN:DNS:api.internal": _UID}
        },
    )
    assert settings.tls_client_cert_identities == {
        "CN=Service CA,O=Acme\\, Inc.,C=US": {"CN:svc": _UID, "SAN:DNS:api.internal": _UID}
    }


# --- #200: Posture-B fail-closed serve gate (refuse prod-PHI / warn non-prod / quiet synthetic) ----
#
# In Posture-B the engine cannot verify the proxy→engine internal hop or observe the proxy's TLS/KEX,
# so a PHI-PRODUCTION bind must AFFIRMATIVELY DECLARE both (attestations made fail-closed). Mirrors the
# require_mfa posture exactly. create_managed_app + uvicorn are mocked so no socket is opened. The keyless
# gate is pre-satisfied with an encryption key so only the Posture-B posture decides prod refusals.

_SECURE_ALERTS = (
    '[alerts]\nemail_smtp_host = "smtp.example.org"\nemail_from = "sec@example.org"\n'
    'email_to = ["ops@example.org"]\n'
)


def _posture_b_toml(
    tmp_path: Path,
    *,
    intra: str = "none",
    floor: str | None = None,
    enforcement: str | None = None,
    relax_phi_gates: bool = False,
    loopback: bool = False,
    public_origin: str | None = "https://mefor.example.org",
    ack: bool = True,
    cert: tuple[Path, Path] | None = None,
    terminator: bool = True,
    auto_cert: bool = True,
    listen_address: str = "0.0.0.0",
) -> None:
    """A non-loopback Posture-B bind (declared proxy) with every NON-Posture-B exposure gate satisfied
    (egress deny-by-default + secure retention + SMTP alerts), so only the intra-service-auth + KEX-floor
    attestations are under test. ``intra``/``floor`` toggle the two Posture-B knobs. ``terminator=False``
    leaves out the terminator, the intra-service attestation and the hop acknowledgement (the loader
    refuses that without a terminator): the trusted_proxies-only shape (vault BACKLOG #3538), which
    loads only with ``cert`` set.

    Off loopback with no ``cert``, ``auto_cert`` mints an operator certificate, because BACKLOG #4636
    refuses a plaintext proxy-to-engine hop off loopback before any gate these cases name.
    ``auto_cert=False`` leaves it out, to put that refusal itself under test. ``listen_address`` is
    the bind host written when ``loopback`` is False."""
    if auto_cert and terminator and not loopback and cert is None:
        cert = _self_signed(tmp_path)
    lines = ["[api]", 'trusted_proxies = ["10.0.0.9"]']
    if terminator:
        lines += ["tls_terminated_upstream = true", f'proxy_intra_service_auth = "{intra}"']
    # PRE-SATISFIED by default for the same reason as public_origin below: BACKLOG #1179 made the
    # plaintext-hop acknowledgement a precondition of this topology in every mode. `ack=False`
    # puts that precondition itself under test.
    if ack and terminator:
        lines.append("plaintext_upstream_hop_acknowledged = true")
    # An operator certificate beside the terminator: the engine then serves the proxy-to-engine hop
    # over TLS, so there is no plaintext hop to acknowledge. POSIX spelling because a TOML basic
    # string would read a Windows backslash as an escape.
    if cert is not None:
        lines.append(f'tls_cert_file = "{cert[0].as_posix()}"')
        lines.append(f'tls_key_file = "{cert[1].as_posix()}"')
    # PRE-SATISFIED, exactly like intra/floor above and for the same reason. Since BACKLOG #1026 a
    # PHI instance behind a declared terminator under `enforce` REFUSES without `public_origin` --
    # the ASVS 12.1.1 probe dials it, so leaving it unset silently disabled that check. Declaring it
    # here keeps these cases testing the two Posture-B attestations rather than the new precondition.
    # `_posture_probe_toml` passes None to put the precondition itself under test.
    if floor is not None:
        lines.append(f'proxy_tls_min_version = "{floor}"')
    # [security] posture switches lead (document root); non-security [api] plumbing follows.
    # enforcement=warn reproduces the historical non-production dial (the Posture-B gate WARNS + starts).
    # loopback=True is the topology OFF-LOOPBACK-DEPLOYMENT.md RECOMMENDS: the engine stays on
    # 127.0.0.1 and the proxy on the same host faces the network. The bind-keyed gates never fire
    # there, which is exactly why the attestation gate had to move onto the declaration.
    body = (
        (f'security.enforcement = "{enforcement}"\n' if enforcement else "")
        # `synthetic=True` used to write `handles_real_patient_data = false` here and relax the whole
        # PHI family on one line. BACKLOG #1279 retired that, so the flag writes the per-gate acks a
        # keyless fixture needs. Egress is declared unconditionally below, so it is not repeated here.
        + (
            # NO `alerts.` line here: `_SECURE_ALERTS` below declares the `[alerts]` TABLE, and TOML
            # refuses to declare one twice. This fixture satisfies the notification gate the honest
            # way, with a configured SMTP transport, so the opt-out would be redundant as well.
            "security.allow_unencrypted_phi = true\n"
            "security.allow_unencrypted_phi_under_strict_enforcement = true\n"
            if relax_phi_gates
            else ""
        )
        + (
            ""
            if loopback
            else f'security.local_access_only = false\nsecurity.listen_address = "{listen_address}"\n'
        )
        + "security.block_unlisted_outbound = true\n"
        # PRE-SATISFIED, exactly like intra/floor and for the same reason. Since BACKLOG #1026 a PHI
        # instance behind a declared terminator under `enforce` REFUSES without a public address --
        # the ASVS 12.1.1 probe dials it, so leaving it unset silently disabled that check. Declared
        # here so these cases keep testing the Posture-B attestations rather than the new
        # precondition; `_posture_probe_toml` passes None to put the precondition itself under test.
        # NOTE THE KEY: ADR 0118 moved the authored form to `[security].web_console_public_address`.
        # `[api].public_origin` is the INTERNAL settings name and is refused outright -- that rename
        # caught this fixture twice, once for the console and once for the address.
        + (
            f'security.web_console_public_address = "{public_origin}"\n'
            if public_origin is not None
            else ""
        )
        + "security.delete_message_bodies_after_days = 30\n"
        # ADR 0152 rung 2: a declared TLS terminator counts as EXPOSED, so a PHI instance here also
        # warns without an in-use data-protection declaration. Declared with the rest of the
        # non-Posture-B plumbing so these cases keep testing the two Posture-B attestations and not
        # the last rung in the ladder.
        "security.memory_encryption_operator_declared = true\n"
        + "\n".join(lines)
        + "\n[retention]\ndead_letter_days = 30\n"
        + _SECURE_ALERTS
    )
    (tmp_path / "messagefoundry.toml").write_text(body, encoding="utf-8")


class _PassingProbe:
    """Minimal stand-in for TlsFloorProbe: the ladder reads only `.ok` and `.describe()`."""

    ok = True

    def describe(self) -> str:
        return "stubbed probe (test)"


def _run_posture_b(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    *,
    env: str,
    key: bool = True,
    probe: Callable[[str], Any] = lambda origin: _PassingProbe(),
    attest: bool | None = None,
    extra_args: Sequence[str] = (),
) -> int:
    """``attest`` None attests revocation exactly when the TOML carries a certificate (below);
    True or False sets or clears the attestation by hand. ``extra_args`` follow ``serve``'s own."""
    monkeypatch.chdir(tmp_path)
    if key:
        monkeypatch.setenv("MEFOR_STORE_ENCRYPTION_KEY", "x" * 44)
    else:
        monkeypatch.delenv("MEFOR_STORE_ENCRYPTION_KEY", raising=False)
    monkeypatch.setattr("messagefoundry.api.create_managed_app", lambda **kw: object())
    monkeypatch.setattr("uvicorn.run", lambda *a, **k: None)
    # The ASVS 12.1.1 TLS-floor probe makes real handshakes against `public_origin`. Since BACKLOG
    # #1026 this posture REQUIRES `public_origin`, so the probe now runs in every Posture-B case --
    # and with nothing listening it returns 2, which would make every test here fail for a reason
    # none of them is about. Stubbed to PASS for the same reason `uvicorn.run` is stubbed: these
    # cases test CONFIG gates, and the probe's own network behaviour is covered by
    # tests/test_tls_floor_probe.py. A test that stubbed it to FAIL would be asserting the probe,
    # not the ladder.
    monkeypatch.setattr("messagefoundry.config.tls_probe.probe_tls_floor", probe)
    # Revocation is not the subject of any case here either. Since BACKLOG #4636 a declared terminator
    # no longer exempts an off-loopback operator certificate from the ADR 0078 revocation gate, so a
    # case whose TOML carries one (`_posture_b_toml`'s cert branch) attests revocation, as a
    # deployment of that shape must. The gate reads the attestation only for in-process TLS.
    if attest is None:
        api_table = tomllib.loads(
            (tmp_path / "messagefoundry.toml").read_text(encoding="utf-8")
        ).get("api", {})
        attest = bool(api_table.get("tls_cert_file"))
    if attest:
        monkeypatch.setenv("MEFOR_TLS_REVOCATION_ATTESTED", "1")
    else:
        monkeypatch.delenv("MEFOR_TLS_REVOCATION_ATTESTED", raising=False)
    return main(["serve", "--config", str(SAMPLES_CONFIG), "--env", env, *extra_args])


def test_serve_refuses_posture_b_prod_without_intra_service_auth(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    # Floor declared but intra-service-auth undeclared ("none") → prod-PHI refuses fail-closed.
    _posture_b_toml(tmp_path, intra="none", floor="1.2")
    assert _run_posture_b(tmp_path, monkeypatch, env="prod") == 2
    err = capsys.readouterr().err
    assert "refusing to serve on a production PHI" in err
    assert "proxy_intra_service_auth" in err


def test_serve_refuses_posture_b_prod_without_kex_floor(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    # Intra-service-auth declared but no proxy_tls_min_version → prod-PHI refuses fail-closed.
    _posture_b_toml(tmp_path, intra="mtls", floor=None)
    assert _run_posture_b(tmp_path, monkeypatch, env="prod") == 2
    err = capsys.readouterr().err
    assert "refusing to serve on a production PHI" in err
    assert "proxy_tls_min_version" in err


def test_serve_warns_posture_b_in_staging(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    # enforcement=warn reproduces the historical non-production dial: the Posture-B gate WARNS + starts
    # (the security dial is decoupled from the production tier — staging under default enforce refuses).
    _posture_b_toml(tmp_path, intra="none", floor=None, enforcement="warn")
    assert _run_posture_b(tmp_path, monkeypatch, env="staging") == 0
    err = capsys.readouterr().err
    assert "proxy_intra_service_auth" in err and "refusing to serve" not in err


def test_serve_posture_b_prod_with_attestations_starts(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    # Both attestations declared → the Posture-B gate opens; a production PHI bind starts (every other
    # prod gate pre-satisfied), so the Posture-B refusal text is absent.
    _posture_b_toml(tmp_path, intra="mtls", floor="1.2")
    assert _run_posture_b(tmp_path, monkeypatch, env="prod") == 0
    assert "refusing to serve on a production PHI" not in capsys.readouterr().err


def test_serve_warns_not_refuses_posture_b_on_loopback_behind_declared_proxy(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    # The gate used to require `not is_loopback`, so the RECOMMENDED topology (engine on 127.0.0.1,
    # proxy on the same host facing the network) never consulted it at all — the discouraged direct
    # NIC bind got the check and the recommended one did not. Now the DECLARATION triggers it, but the
    # loopback arm WARNS and still starts; _serve's comment on the declared-proxy gate says why.
    _posture_b_toml(tmp_path, intra="none", floor=None, loopback=True)
    assert _run_posture_b(tmp_path, monkeypatch, env="prod") == 0
    err = capsys.readouterr().err
    assert "proxy_intra_service_auth" in err and "proxy_tls_min_version" in err
    assert "refusing to serve" not in err
    assert "recommended loopback-behind-proxy topology" in err


def test_serve_still_refuses_posture_b_off_loopback_after_the_loopback_widening(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    # Regression pin: widening the gate onto the declaration must be ADDITIVE. The off-loopback
    # production-PHI arm keeps refusing exactly as before — a warning was added, never a refusal removed.
    _posture_b_toml(tmp_path, intra="none", floor=None, loopback=False)
    assert _run_posture_b(tmp_path, monkeypatch, env="prod") == 2
    assert "refusing to serve on a production PHI" in capsys.readouterr().err


def test_serve_posture_b_loopback_warns_rather_than_staying_silent(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    # This asserted BYTE-IDENTICAL SILENCE for a loopback dev box that declared itself synthetic.
    # BACKLOG #1279 retired the declaration, so the Posture-B attestation gate now reaches it --
    # and on the LOOPBACK arm it warns rather than refusing, which is the property that matters:
    # the recommended proxy-in-front topology still starts.
    _posture_b_toml(tmp_path, intra="none", floor=None, relax_phi_gates=True, loopback=True)
    assert _run_posture_b(tmp_path, monkeypatch, env="dev", key=False) == 0
    assert "proxy_intra_service_auth" in capsys.readouterr().err


def test_serve_posture_b_offloopback_refuses_on_dev_too(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    # THE INVERSE, and the pair with the loopback case above is the useful part: OFF-loopback the
    # same undeclared attestations now REFUSE on a dev box, where they used to be silent. Exposure
    # decides the severity; the environment name never did and the data class no longer can.
    _posture_b_toml(tmp_path, intra="none", floor=None, relax_phi_gates=True)
    assert _run_posture_b(tmp_path, monkeypatch, env="dev", key=False) == 2
    assert "proxy_intra_service_auth" in capsys.readouterr().err


# --- BACKLOG #1179: the plaintext proxy-to-engine hop must be acknowledged ------------------------
# ADR 0172 decision 3: behind a declared terminator the engine mints nothing, so the proxy-to-engine
# hop is plaintext by design and securing it is the deploying site's job. Unlike the attestations
# above, the acknowledgement is required in EVERY mode -- enforce or warn -- so the matrix below
# crosses that axis. The attestations are declared in every cell, so the acknowledgement is the only
# thing that varies between the refusing and the starting arm. Off loopback the acknowledgement
# covers nothing (BACKLOG #4636), so that axis has its own cases after these.

_ACK_MODES = pytest.mark.parametrize(
    ("loopback", "enforcement"),
    [(True, "enforce"), (True, "warn"), (False, "enforce"), (False, "warn")],
    ids=["loopback-enforce", "loopback-warn", "offloopback-enforce", "offloopback-warn"],
)
_LOOPBACK_ACK_MODES = pytest.mark.parametrize("enforcement", ["enforce", "warn"])


@_LOOPBACK_ACK_MODES
def test_serve_refuses_a_declared_terminator_without_the_hop_acknowledgement(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    enforcement: str,
) -> None:
    _posture_b_toml(
        tmp_path,
        intra="network",
        floor="1.2",
        enforcement=enforcement,
        loopback=True,
        ack=False,
    )
    assert _run_posture_b(tmp_path, monkeypatch, env="prod") == 2
    err = capsys.readouterr().err
    # The exit code alone is not enough: other gates also return 2. The message is what pins it.
    assert "without [api].plaintext_upstream_hop_acknowledged" in err
    assert "PLAINTEXT by design" in err
    assert "deploying site's job" in err
    # The certificate remedy must say the proxy has to move to https too, or it breaks the hop.
    assert "point the proxy at https" in err


@_LOOPBACK_ACK_MODES
def test_serve_starts_a_declared_terminator_once_the_hop_is_acknowledged(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    enforcement: str,
) -> None:
    # The control arm: the same cells, acknowledgement set, and every one starts. Without it the
    # refusing arm above could be passing on some other gate's refusal in a cell it does not name.
    _posture_b_toml(
        tmp_path, intra="network", floor="1.2", enforcement=enforcement, loopback=True, ack=True
    )
    assert _run_posture_b(tmp_path, monkeypatch, env="prod") == 0
    captured = capsys.readouterr()
    assert "plaintext_upstream_hop_acknowledged" not in captured.err
    # The acknowledgement's runtime record: named in the log at every start. serve's logging setup
    # installs its own stdout handler, so the record is read from stdout, not caplog.
    # BACKLOG #1179, owner ruling 2026-09-27: a WARNING-level AUDIT line, in the shape of the #1967
    # retention acknowledgements. It was INFO, which a WARNING-level log config filters out, and the
    # owner held that a silent weakening keeps ASVS 12.3.3 at partial.
    assert (
        "WARNING  messagefoundry.__main__: AUDIT: [api].plaintext_upstream_hop_acknowledged=true "
        "permits a PLAINTEXT proxy-to-engine hop behind the upstream TLS terminator on a production "
        "PHI instance (environment 'prod')" in captured.out
    )
    # Negative control on the level: the old INFO record must be gone, not merely joined.
    assert "INFO     messagefoundry.__main__: [api].plaintext_upstream_hop_acknowledged" not in (
        captured.out
    )
    # And it is a listed loosening, so the serve-time loosening warning names it too.
    assert "posture loosened from the secure defaults" in captured.out
    assert "plaintext_upstream_hop_acknowledged (the proxy-to-engine hop" in captured.out


# --- BACKLOG #4636: the acknowledgement covers a loopback bind only ------------------------------
# Owner ruling R1 of 2026-10-27 on BACKLOG #1179: the plaintext hop is accepted from a proxy on the
# same machine only. Off loopback serve refuses it whether or not it is acknowledged, in every mode,
# and names the loopback bind and the operator certificate as the two ways out.

_OFF_LOOPBACK_REFUSAL = "refusing to serve a PLAINTEXT proxy-to-engine hop on the non-loopback API"


@pytest.mark.parametrize("ack", [True, False], ids=["acknowledged", "unacknowledged"])
@pytest.mark.parametrize("enforcement", ["enforce", "warn"])
# 127.0.0.2 is in 127.0.0.0/8 but is not one of ApiSettings.is_loopback's three hosts.
@pytest.mark.parametrize("host", ["0.0.0.0", "127.0.0.2"])
def test_serve_refuses_a_plaintext_hop_off_loopback_acknowledged_or_not(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    ack: bool,
    enforcement: str,
    host: str,
) -> None:
    _posture_b_toml(
        tmp_path,
        intra="network",
        floor="1.2",
        enforcement=enforcement,
        ack=ack,
        auto_cert=False,
        listen_address=host,
    )
    assert _run_posture_b(tmp_path, monkeypatch, env="prod") == 2
    err = capsys.readouterr().err
    assert _OFF_LOOPBACK_REFUSAL in err
    assert f"{host!r}" in err
    assert "accepts only on a loopback bind" in err
    # The remedy sentence the next test drives to a start, word for word.
    assert plaintext_upstream_hop_off_loopback_remedy(_SERVE_LOOPBACK_LEVERS) in err
    # Checked first, so an unacknowledged hop is not told to set an acknowledgement that would
    # then be refused.
    assert "without [api].plaintext_upstream_hop_acknowledged" not in err


@pytest.mark.parametrize("host", ["127.0.0.1", "::1", "localhost"])
def test_serve_starts_an_acknowledged_plaintext_hop_on_every_loopback_spelling(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], host: str
) -> None:
    # The control for the refusal above: the same off-box-declared shape, with the bind host moved
    # onto each spelling ApiSettings.is_loopback accepts, starts.
    _posture_b_toml(tmp_path, intra="network", floor="1.2", auto_cert=False, listen_address=host)
    assert _run_posture_b(tmp_path, monkeypatch, env="prod") == 0
    captured = capsys.readouterr()
    assert _OFF_LOOPBACK_REFUSAL not in captured.err
    assert "AUDIT: [api].plaintext_upstream_hop_acknowledged=true" in captured.out


def test_the_off_loopback_refusal_names_serve_host_alone_when_the_flag_set_the_bind(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    # The file binds loopback and `serve --host` moves it off. The flag overrides the file, so the
    # refusal must not send the operator to [security].listen_address (BACKLOG #1361).
    _posture_b_toml(
        tmp_path, intra="network", floor="1.2", auto_cert=False, listen_address="127.0.0.1"
    )
    rc = _run_posture_b(tmp_path, monkeypatch, env="prod", extra_args=("--host", "0.0.0.0"))
    err = capsys.readouterr().err
    assert rc == 2
    assert _OFF_LOOPBACK_REFUSAL in err
    levers = "serve --host, which overrides [security].listen_address"
    assert plaintext_upstream_hop_off_loopback_remedy(levers) in err


@pytest.mark.parametrize(
    ("extra", "levers"),
    [
        ((), "[security].listen_address or serve --host"),
        (("--host", "0.0.0.0"), "serve --host, which overrides [security].listen_address"),
    ],
    ids=["file", "serve --host"],
)
def test_the_revocation_refusal_names_the_loopback_lever_in_effect(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    extra: tuple[str, ...],
    levers: str,
) -> None:
    # The same lever choice as the plaintext-hop refusal, on the ADR 0078 revocation refusal.
    _posture_b_toml(
        tmp_path,
        intra="network",
        floor="1.2",
        ack=False,
        auto_cert=False,
        listen_address="0.0.0.0" if not extra else "127.0.0.1",
        cert=_self_signed(tmp_path),
    )
    rc = _run_posture_b(tmp_path, monkeypatch, env="prod", attest=False, extra_args=extra)
    err = capsys.readouterr().err
    assert rc == 2
    assert "in-process TLS on non-loopback" in err
    assert f"bind the engine to loopback ({levers})" in err


#: The loopback levers serve's off-loopback plaintext-hop refusal names. The remedy sentence itself
#: comes from plaintext_upstream_hop_off_loopback_remedy, the one source serve and the check share.
_SERVE_LOOPBACK_LEVERS = "[security].listen_address or serve --host"


@pytest.mark.parametrize("enforcement", ["enforce", "warn"])
@pytest.mark.parametrize(
    ("ack", "host", "extra", "cert"),
    [
        (True, "127.0.0.1", (), False),
        (True, "0.0.0.0", ("--host", "127.0.0.1"), False),
        (False, "0.0.0.0", (), True),
    ],
    ids=["listen_address", "serve --host", "certificate"],
)
def test_serve_starts_once_the_off_loopback_plaintext_hop_remedy_is_applied(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    enforcement: str,
    ack: bool,
    host: str,
    extra: tuple[str, ...],
    cert: bool,
) -> None:
    # The refusal is only as good as the remedy it names: each one, applied to the config the refusal
    # test above refuses and nothing else, must start. The certificate arm attests revocation (the
    # _run_posture_b default for a TOML carrying a certificate), which the remedy names because off
    # loopback the certificate alone is refused by the ADR 0078 revocation gate; the next test
    # shows that.
    _posture_b_toml(
        tmp_path,
        intra="network",
        floor="1.2",
        enforcement=enforcement,
        ack=ack,
        auto_cert=False,
        listen_address=host,
        cert=_self_signed(tmp_path) if cert else None,
    )
    rc = _run_posture_b(tmp_path, monkeypatch, env="prod", extra_args=extra)
    err = capsys.readouterr().err
    assert rc == 0, err
    assert _OFF_LOOPBACK_REFUSAL not in err


def test_the_certificate_remedy_needs_the_revocation_attestation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    # The control for the certificate arm above: without the attestation the revocation gate refuses.
    _posture_b_toml(
        tmp_path,
        intra="network",
        floor="1.2",
        ack=False,
        auto_cert=False,
        cert=_self_signed(tmp_path),
    )
    assert _run_posture_b(tmp_path, monkeypatch, env="prod", attest=False) == 2
    assert "in-process TLS on non-loopback" in capsys.readouterr().err


def test_the_phi_read_refusal_names_the_loopback_and_certificate_remedies() -> None:
    from fastapi import FastAPI

    from messagefoundry.api.security import enforce_phi_read_hop
    from messagefoundry.config.tls_policy import TLS_REVOCATION_ATTESTED_ENV, HopDisposition

    app = FastAPI()
    app.state.phi_read_hop_disposition = HopDisposition.REFUSE
    with pytest.raises(HTTPException) as refused:
        enforce_phi_read_hop(Request({"type": "http", "app": app}))
    detail = str(refused.value.detail)
    for spelling in (
        _SERVE_LOOPBACK_LEVERS,
        "[api].tls_cert_file",
        f"{TLS_REVOCATION_ATTESTED_ENV}=1",
    ):
        assert spelling in detail, detail


_OFF_LOOPBACK_SYNTHETIC_TOML = _SYNTHETIC_LOOPBACK_TOML.replace(
    "security.local_access_only = true\n", "security.local_access_only = false\n"
)


@pytest.mark.parametrize(
    ("listen", "cert", "extra"),
    [
        ("127.0.0.1", False, ()),
        ("0.0.0.0", False, ("--host", "127.0.0.1")),
        ("0.0.0.0", True, ()),
    ],
    ids=["listen_address", "serve --host", "certificate + attestation"],
)
def test_each_phi_read_remedy_starts_with_a_secure_serve_hop(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    listen: str,
    cert: bool,
    extra: tuple[str, ...],
) -> None:
    # Each remedy the PHI-read 403 names, applied to an off-loopback config serve refuses, must start
    # AND hand create_managed_app a serve hop it counts as secure, which is what keeps the 403 away.
    from messagefoundry.store.crypto import generate_key

    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("MEFOR_TLS_REVOCATION_ATTESTED", raising=False)
    monkeypatch.setenv("MEFOR_STORE_ENCRYPTION_KEY", generate_key())
    # Stubbed for the control too, so a regression that let it start cannot bind a real port.
    monkeypatch.setattr("uvicorn.run", lambda *a, **k: None)
    refused = f'{_OFF_LOOPBACK_SYNTHETIC_TOML}security.listen_address = "0.0.0.0"\n'
    (tmp_path / "messagefoundry.toml").write_text(refused, encoding="utf-8")
    assert main(["serve", "--config", str(SAMPLES_CONFIG), "--env", "dev"]) == 2
    # Refused by the exposed-bind gate, not by some unrelated exit-2 refusal.
    assert "refusing to serve the API on non-loopback host '0.0.0.0'" in capsys.readouterr().err
    toml = f'{_OFF_LOOPBACK_SYNTHETIC_TOML}security.listen_address = "{listen}"\n'
    if cert:
        cert_file, key_file = _self_signed(tmp_path)
        toml += (
            f'[api]\ntls_cert_file = "{cert_file.as_posix()}"\n'
            f'tls_key_file = "{key_file.as_posix()}"\n'
        )
        monkeypatch.setenv("MEFOR_TLS_REVOCATION_ATTESTED", "1")
    handed, _ = _serve_capturing(tmp_path, monkeypatch, toml, extra)
    assert handed["phi_read_hop_secure"] is True


@pytest.mark.parametrize(
    ("host", "refused"),
    [
        ("127.0.0.1", False),
        ("::1", False),
        ("localhost", False),
        ("0.0.0.0", True),
        ("::", True),
        ("10.0.0.12", True),
        ("mefor.example.org", True),
        # ApiSettings.is_loopback is the exact three hosts above, the one definition every other
        # bind decision reads, so any other spelling is refused: the fail-closed side.
        ("127.0.0.2", True),
        ("LOCALHOST", True),
        ("::ffff:127.0.0.1", True),
        # An empty bind host listens on every interface.
        ("", True),
    ],
)
def test_the_off_loopback_predicate_reads_the_bind_host(host: str, refused: bool) -> None:
    from messagefoundry.api.tls import plaintext_upstream_hop_off_loopback

    plaintext = ApiSettings(
        host=host,
        tls_terminated_upstream=True,
        trusted_proxies=["10.0.0.9"],
        plaintext_upstream_hop_acknowledged=True,
    )
    assert plaintext_upstream_hop_off_loopback(plaintext) is refused
    # Unacknowledged reads the same: the bind host decides, not the acknowledgement.
    assert (
        plaintext_upstream_hop_off_loopback(
            plaintext.model_copy(update={"plaintext_upstream_hop_acknowledged": False})
        )
        is refused
    )
    # No plaintext hop, nothing to refuse: an operator certificate, or no terminator at all.
    assert not plaintext_upstream_hop_off_loopback(
        plaintext.model_copy(update={"tls_cert_file": "/etc/mefor/api.crt"})
    )
    assert not plaintext_upstream_hop_off_loopback(ApiSettings(host=host))


@_ACK_MODES
def test_serve_needs_no_hop_acknowledgement_when_an_operator_cert_serves_the_hop_over_tls(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    loopback: bool,
    enforcement: str,
) -> None:
    # The acknowledgement covers a PLAINTEXT hop. An operator tls_cert_file wins over the no-mint
    # branch (api_tls_source), so serve builds a real TLS context for this listener and the hop is
    # encrypted. Nothing to acknowledge, so it starts without one, in every mode. The SSL context is
    # built for real here -- only uvicorn.run is stubbed -- so a cert the listener could not serve
    # would fail this test rather than pass it. Off loopback this is also the control for BACKLOG
    # #4636: with the hop on TLS, a non-loopback bind is not refused (the refusal names the
    # acknowledgement, which the assertion below rules out).
    cert, key = _self_signed(tmp_path)
    _posture_b_toml(
        tmp_path,
        intra="mtls",
        floor="1.2",
        enforcement=enforcement,
        loopback=loopback,
        ack=False,
        cert=(cert, key),
    )
    assert _run_posture_b(tmp_path, monkeypatch, env="prod") == 0
    assert "plaintext_upstream_hop_acknowledged" not in capsys.readouterr().err


def test_serve_allows_the_hop_acknowledgement_alongside_an_operator_cert(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    # Harmless and allowed: an operator who acknowledged the hop and then added a certificate has
    # nothing to undo.
    cert, key = _self_signed(tmp_path)
    _posture_b_toml(tmp_path, intra="mtls", floor="1.2", ack=True, cert=(cert, key))
    assert _run_posture_b(tmp_path, monkeypatch, env="prod") == 0
    # BACKLOG #1179: with a certificate the hop is TLS, so the acknowledgement is inert. It writes no
    # AUDIT line and is not a listed loosening, the control for the positive arm above.
    out = capsys.readouterr().out
    # The zeros below mean something only if serve's log records reached stdout in this run.
    assert "messagefoundry." in out
    assert "PLAINTEXT proxy-to-engine hop" not in out
    assert "plaintext_upstream_hop_acknowledged (" not in out


def test_hop_acknowledgement_without_a_declared_terminator_is_refused_at_load() -> None:
    # Mirrors ad_session_recheck_seconds without ad_enabled: a stray acknowledgement reads as a
    # decision about a hop that does not exist, so it is refused rather than ignored.
    with pytest.raises(ValidationError, match="plaintext_upstream_hop_acknowledged requires"):
        ApiSettings(plaintext_upstream_hop_acknowledged=True)
    # The pairing itself loads, and the default is off.
    assert ApiSettings(
        tls_terminated_upstream=True,
        trusted_proxies=["10.0.0.9"],
        plaintext_upstream_hop_acknowledged=True,
    ).plaintext_upstream_hop_acknowledged
    assert ApiSettings().plaintext_upstream_hop_acknowledged is False


def test_serve_refuses_a_stray_hop_acknowledgement_from_the_config_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    # The same refusal through the real loader: a messagefoundry.toml carrying the acknowledgement
    # with no terminator does not start.
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr("uvicorn.run", lambda *a, **k: None)
    (tmp_path / "messagefoundry.toml").write_text(
        "[api]\nplaintext_upstream_hop_acknowledged = true\n", encoding="utf-8"
    )
    assert main(["serve", "--config", str(SAMPLES_CONFIG), "--env", "dev"]) == 2
    assert "plaintext_upstream_hop_acknowledged requires" in capsys.readouterr().err


# --- BACKLOG #1181 (ASVS 12.3.5): the one attestation the engine can check against its own config --
# "mtls" says the proxy presents a client certificate. The engine verifies one only with
# [api].tls_client_ca_file set, so with no client CA its configuration contradicts the declaration.
# It WARNS and never refuses -- a sidecar can terminate the proxy's mTLS in front of the engine, which
# is a true "mtls" hop the engine sees as plaintext. What the handshake actually does with a client CA
# is measured on a real socket in tests/test_proxy_intra_service_auth.py.


def test_serve_warns_when_mtls_is_declared_but_the_engine_verifies_no_client_cert(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _posture_b_toml(tmp_path, intra="mtls", floor="1.2")
    assert _run_posture_b(tmp_path, monkeypatch, env="prod") == 0  # a warning, never a refusal
    err = capsys.readouterr().err
    assert "verifies no client certificate" in err
    assert "tls_client_ca_file" in err
    assert "refusing to serve" not in err


def test_serve_says_nothing_about_client_certs_when_the_declaration_is_not_mtls(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """The discriminating arm. "network" names a control outside the process, so there is nothing here
    to contradict it — a warning on every declared value would be noise rather than a check."""
    _posture_b_toml(tmp_path, intra="network", floor="1.2")
    assert _run_posture_b(tmp_path, monkeypatch, env="prod") == 0
    assert "verifies no client certificate" not in capsys.readouterr().err


def test_serve_mtls_coherence_warning_now_reaches_a_dev_instance(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """The diagnostic used to skip a box declared synthetic; BACKLOG #1279 removed the label.

    It is a pure coherence check -- the declaration says the proxy presents a client certificate
    and this engine verifies none -- so a data class was never a reason to suppress it. It still
    WARNS and never refuses, because a sidecar can legitimately terminate the mTLS in front."""
    _posture_b_toml(tmp_path, intra="mtls", floor="1.2", relax_phi_gates=True)
    assert _run_posture_b(tmp_path, monkeypatch, env="dev", key=False) == 0
    assert "verifies no client certificate" in capsys.readouterr().err


def test_serve_loopback_emits_no_new_stderr(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    # Loopback byte-identity gate: a 127.0.0.1 serve is unchanged by #200 — no Posture-B / TLS stderr.
    from messagefoundry.store.crypto import generate_key

    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("MEFOR_STORE_ENCRYPTION_KEY", generate_key())
    monkeypatch.setattr("uvicorn.run", lambda *a, **k: None)
    (tmp_path / "messagefoundry.toml").write_text(
        # A KEY is configured above, so this fixture takes NO at-rest ack -- and must not, because the
        # ack is audited and would put a line on the very stream this test asserts is empty. Same
        # reason the retention windows are set EXPLICITLY rather than left to the secure-by-default
        # auto-bound: since BACKLOG #1279 that default reaches every instance, and it announces itself.
        "security.block_unlisted_outbound = true\n"
        # SATISFIED, not opted out. `security_notifications_required = false` is itself an audited
        # loosening and warns, which on this test's own terms is a line on the stream it asserts is
        # empty. Configuring the transport is the honest way past the gate and stays silent.
        'alerts.email_smtp_host = "smtp.example.org"\n'
        'alerts.email_from = "sec@example.org"\n'
        'alerts.email_to = ["ops@example.org"]\n'
        "security.delete_message_bodies_after_days = 30\n"
        "retention.dead_letter_days = 30\n"
        "retention.reference_snapshot_days = 30\n"
        "retention.processed_archive_days = 30\n"
        # The two PL-2 tiers the engine deliberately does NOT default, because each keys on a
        # timestamp that only moves on a write, so a silent default would delete data still in use.
        # They warn when unset, which on this test's own terms is a line on a stream it asserts is
        # empty -- so they are set here rather than the assertion being loosened.
        "retention.state_max_age_days = 30\n"
        "retention.search_preset_days = 30\n"
        "security.local_access_only = true\n",
        encoding="utf-8",
    )
    assert main(["serve", "--config", str(SAMPLES_CONFIG), "--env", "dev"]) == 0
    assert capsys.readouterr().err == ""  # nothing new on the loopback path


# --- #200: mTLS client-cert → Identity resolver (positive + negative) ------------------------------


#: The verified issuer every synthetic peer cert below carries, as the shim records it (#2237).
_ISSUER = "CN=Svc CA,O=Acme,C=US"


def _peercert(cn: str, *sans: tuple[str, str]) -> dict[str, object]:
    """The dict the mTLS shim stashes: a ``getpeercert()`` shape for subject CN ``cn`` and optional
    SANs, plus the verified issuer ``_ISSUER`` under ``VERIFIED_ISSUER_KEY``."""
    cert: dict[str, object] = {"subject": ((("commonName", cn),),), VERIFIED_ISSUER_KEY: _ISSUER}
    if sans:
        cert["subjectAltName"] = sans
    return cert


def test_client_cert_principal_maps_cn_and_san() -> None:
    cert_map = {"CN:svc.internal": "svc-user", "SAN:DNS:api.internal": "api-user"}
    # Positive: subject CN maps.
    assert client_cert_principal(_peercert("svc.internal"), cert_map) == "svc-user"
    # Positive: a SAN maps (qualified by type).
    assert (
        client_cert_principal(_peercert("other", ("DNS", "api.internal")), cert_map) == "api-user"
    )


def test_client_cert_principal_denies_unmapped_and_empty() -> None:
    cert_map = {"CN:svc.internal": "svc-user"}
    # Negative: a spoofed / unmapped CN resolves to nothing (deny-by-default).
    assert client_cert_principal(_peercert("attacker.evil"), cert_map) is None
    # No cert, or an empty map, also deny.
    assert client_cert_principal(None, cert_map) is None
    assert client_cert_principal(_peercert("svc.internal"), {}) is None


def test_client_cert_principal_cn_cannot_collide_with_pinned_san() -> None:
    # AUTHN-18 CELL A: the CN/SAN namespaces are DISJOINT (_cert_name_candidates yields "CN:<v>" vs
    # "SAN:DNS:<v>"), so a spoofed commonName can never collide with a pinned DNS SAN — the cross-
    # namespace impersonation the deny-by-default chain must refuse.
    # A bare CN whose string EQUALS a pinned SAN value resolves to NO principal (it is a CN:, not SAN:DNS:).
    assert (
        client_cert_principal(_peercert("api.internal"), {"SAN:DNS:api.internal": "api-user"})
        is None
    )
    # Mirror: a SAN DNS value equal to a pinned CN is likewise denied (SAN:DNS: never matches a CN: key).
    assert (
        client_cert_principal(
            _peercert("x", ("DNS", "svc.internal")), {"CN:svc.internal": "svc-user"}
        )
        is None
    )


def test_peer_cert_from_request_none_under_stock_scope() -> None:
    # HONEST LIMITATION: stock uvicorn puts no transport in the ASGI scope, so no peer cert surfaces.
    req = Request({"type": "http", "headers": []})
    assert peer_cert_from_request(req) is None


class _FakeSSL:
    def __init__(self, cert: object | None) -> None:
        self._cert = cert

    def getpeercert(self) -> object | None:
        return self._cert


class _FakeTransport:
    def __init__(self, ssl_obj: _FakeSSL) -> None:
        self._ssl = ssl_obj

    def get_extra_info(self, name: str) -> object | None:
        return self._ssl if name == "ssl_object" else None


def _cert_request(app: object, peercert: object | None) -> Request:
    """A Request whose scope state carries ``peercert`` as the mTLS shim stashes it (ADR 0083)."""
    scope = {
        "type": "http",
        "app": app,
        "headers": [],
        "state": {MF_CLIENT_PEERCERT_STATE_KEY: peercert},
    }
    return Request(scope)


async def test_resolve_client_cert_identity_positive_and_negative(tmp_path: Path) -> None:
    engine = await Engine.create(
        tmp_path / "mtls.db",
        poll_interval=0.02,
        egress_settings=EgressSettings(deny_by_default=False),
    )
    try:
        service = AuthService(engine.store, AuthSettings(require_mfa=False))
        await service.initialize()
        user_id = await create_local_user_chosen(
            service,
            username="svc",
            password="Correct-horse-battery-9",
            display_name=None,
            email=None,
            roles=[Role.OPERATOR.value],
            actor="test",
        )
        assert user_id
        app = create_app(
            engine,
            auth=service,
            tls_client_cert_identities={_ISSUER: {"CN:svc.internal": user_id}},
        )
        # Positive: a verified peer cert whose CN maps resolves to the mapped principal's Identity.
        pos = await resolve_client_cert_identity(_cert_request(app, _peercert("svc.internal")))
        assert pos is not None and pos.username == "svc"
        # Negative: an unmapped / spoofed CN is denied (no identity).
        neg = await resolve_client_cert_identity(_cert_request(app, _peercert("attacker.evil")))
        assert neg is None
        # Negative: no client cert presented (empty getpeercert()) → denied.
        assert await resolve_client_cert_identity(_cert_request(app, {})) is None
        # Negative (BACKLOG #2237): the mapped subject, verified by a CA the map does not name.
        other_ca = {**_peercert("svc.internal"), VERIFIED_ISSUER_KEY: "CN=Other CA"}
        assert await resolve_client_cert_identity(_cert_request(app, other_ca)) is None
        # Negative: no issuer could be verified, whatever the leaf's own issuer field says.
        unverified = {
            **_peercert("svc.internal"),
            "issuer": ((("commonName", "Svc CA"),), (("organizationName", "Acme"),)),
            VERIFIED_ISSUER_KEY: "",
        }
        assert await resolve_client_cert_identity(_cert_request(app, unverified)) is None
        # Negative: the fallback transport path cannot verify an issuer on an ssl object that has no
        # verified chain, so it records "" and denies even a mapped subject.
        via_transport = Request(
            {
                "type": "http",
                "app": app,
                "headers": [],
                "transport": _FakeTransport(_FakeSSL(_peercert("svc.internal"))),
            }
        )
        assert await resolve_client_cert_identity(via_transport) is None
    finally:
        await engine.stop()


async def test_a_renamed_account_keeps_its_cert_and_the_name_does_not_move(tmp_path: Path) -> None:
    # Limb C of cell 6.8.1 (BACKLOG #2238). The map targets the users-row id. A username can be
    # released by a rename and taken by another row, and a map keyed by name would then hand the cert
    # to that other account. Here the first account is renamed and a second row takes its old name;
    # the cert still reaches the first account.
    engine = await Engine.create(
        tmp_path / "mtls_rename.db",
        poll_interval=0.02,
        egress_settings=EgressSettings(deny_by_default=False),
    )
    try:
        service = AuthService(engine.store, AuthSettings(require_mfa=False))
        await service.initialize()
        first = await create_local_user_chosen(
            service,
            username="svc",
            password="Correct-horse-battery-9",
            display_name=None,
            email=None,
            roles=[Role.OPERATOR.value],
            actor="test",
        )
        assert first
        app = create_app(
            engine, auth=service, tls_client_cert_identities={_ISSUER: {"CN:svc.internal": first}}
        )
        # The rename. set_user_username is the store's only username write (the directory cache
        # refresh), and it is exactly the event that frees a name for another row.
        assert await engine.store.set_user_username(
            first, "svc-old", expected_username="svc", audits=()
        )
        second = await create_local_user_chosen(
            service,
            username="svc",
            password="Correct-horse-battery-9",
            display_name=None,
            email=None,
            roles=[Role.ADMINISTRATOR.value],
            actor="test",
        )
        assert second and second != first
        ident = await resolve_client_cert_identity(_cert_request(app, _peercert("svc.internal")))
        assert ident is not None
        assert ident.user_id == first
        assert ident.username == "svc-old"
    finally:
        await engine.stop()


async def test_an_unknown_account_id_resolves_to_nothing(tmp_path: Path) -> None:
    engine = await Engine.create(
        tmp_path / "mtls_unknown.db",
        poll_interval=0.02,
        egress_settings=EgressSettings(deny_by_default=False),
    )
    try:
        service = AuthService(engine.store, AuthSettings(require_mfa=False))
        await service.initialize()
        app = create_app(
            engine,
            auth=service,
            tls_client_cert_identities={_ISSUER: {"CN:svc.internal": "f" * 32}},
        )
        assert (
            await resolve_client_cert_identity(_cert_request(app, _peercert("svc.internal")))
            is None
        )
    finally:
        await engine.stop()


async def test_disabled_mapped_account_denied_via_cert_path(tmp_path: Path) -> None:
    # AUTHN-18 CELL B: identity_for_cert_user_id's disabled branch fails CLOSED through the
    # cert plane. A VALID, MAPPED, verified cert whose backing account was DISABLED is still denied — a
    # pinned cert map can never keep a deactivated service account alive.
    engine = await Engine.create(
        tmp_path / "mtls_disabled.db",
        poll_interval=0.02,
        egress_settings=EgressSettings(deny_by_default=False),
    )
    try:
        service = AuthService(engine.store, AuthSettings(require_mfa=False))
        await service.initialize()
        uid = await create_local_user_chosen(
            service,
            username="svc",
            password="Correct-horse-battery-9",
            display_name=None,
            email=None,
            roles=[Role.OPERATOR.value],
            actor="test",
        )
        assert uid
        # Deactivate the account AFTER creating + mapping it — the cert map still points at its id.
        await service.update_user(uid, display_name=None, email=None, disabled=True, actor="test")
        app = create_app(
            engine, auth=service, tls_client_cert_identities={_ISSUER: {"CN:svc.internal": uid}}
        )
        # Resolver: a verified, MAPPED cert for the now-disabled account resolves to no identity.
        assert (
            await resolve_client_cert_identity(_cert_request(app, _peercert("svc.internal")))
            is None
        )
        # Route: the /service/identity route denies the same disabled principal → 401 (deny-by-default).
        transport = httpx.ASGITransport(app=_wrap_with_cert(app, _peercert("svc.internal")))
        async with httpx.AsyncClient(transport=transport, base_url="http://t") as c:
            assert (await c.get("/service/identity")).status_code == 401
    finally:
        await engine.stop()


# --- ASVS 6.4.5 arm 3: a service caller's client cert is watched at the mTLS handshake -------------


class _RecordingCertSink:
    """Captures cert_expiry alerts (an AlertSink stand-in — only the one method is exercised)."""

    def __init__(self, *, fail: bool = False) -> None:
        self.fail = fail
        self.events: list[dict[str, Any]] = []

    def cert_expiry(self, name: str, *, path: str, not_after: str, days_remaining: int) -> None:
        if self.fail:
            raise RuntimeError("sink down")
        self.events.append(
            {
                "name": name,
                "path": path,
                "not_after": not_after,
                "days_remaining": days_remaining,
            }
        )


def _expiring_peercert(cn: str, *, in_days: float) -> dict[str, object]:
    """A verified peer cert for ``cn`` whose notAfter is ``in_days`` out, in OpenSSL's textual form."""
    when = datetime.datetime.now(datetime.UTC) + datetime.timedelta(days=in_days)
    cert = _peercert(cn)
    cert["notAfter"] = when.strftime("%b %d %H:%M:%S %Y GMT")
    return cert


async def _cert_app(engine: Engine, **state: Any) -> Any:
    """An app with the cert map wired, plus whatever app.state the monitor arm reads."""
    service = AuthService(engine.store, AuthSettings(require_mfa=False))
    await service.initialize()
    # Idempotent: some cases build two apps over one store (the user then already exists).
    existing = await engine.store.get_user_by_username("svc")
    if existing is None:
        uid = await create_local_user_chosen(
            service,
            username="svc",
            password="Correct-horse-battery-9",
            display_name=None,
            email=None,
            roles=[Role.OPERATOR.value],
            actor="test",
        )
        assert uid
    else:
        uid = existing.id
    app = create_app(
        engine, auth=service, tls_client_cert_identities={_ISSUER: {"CN:svc.internal": uid}}
    )
    for key, value in state.items():
        setattr(app.state, key, value)
    return app


async def test_service_cert_inside_warn_window_raises_cert_expiry(tmp_path: Path) -> None:
    # The residual's acceptance test: a service-cert handshake inside the warn window raises cert_expiry
    # with the caller's label. The engine never holds this cert as a FILE — the handshake is the only
    # place its expiry is observable — so without this arm a service caller's cert expires unannounced.
    engine = await Engine.create(
        tmp_path / "certwarn.db",
        poll_interval=0.02,
        egress_settings=EgressSettings(deny_by_default=False),
    )
    try:
        sink = _RecordingCertSink()
        app = await _cert_app(
            engine, notifier=sink, cert_monitor_settings=CertMonitorSettings(warn_days=30)
        )
        ident = await resolve_client_cert_identity(
            _cert_request(app, _expiring_peercert("svc.internal", in_days=10))
        )
        # Advisory: the alert never gates the resolution — the caller still authenticates.
        assert ident is not None and ident.username == "svc"
        assert len(sink.events) == 1
        event = sink.events[0]
        assert event["name"] == "api-client:svc"  # the caller's label, namespaced
        assert event["days_remaining"] == 9  # floor of just-under-10 days
        assert "handshake" in event["path"]  # honest provenance: there is no local PEM file
    finally:
        await engine.stop()


async def test_service_cert_outside_warn_window_is_silent(tmp_path: Path) -> None:
    engine = await Engine.create(
        tmp_path / "certok.db",
        poll_interval=0.02,
        egress_settings=EgressSettings(deny_by_default=False),
    )
    try:
        sink = _RecordingCertSink()
        app = await _cert_app(
            engine, notifier=sink, cert_monitor_settings=CertMonitorSettings(warn_days=30)
        )
        ident = await resolve_client_cert_identity(
            _cert_request(app, _expiring_peercert("svc.internal", in_days=400))
        )
        assert ident is not None
        assert sink.events == []  # comfortably valid → nothing to say
    finally:
        await engine.stop()


async def test_client_cert_expiry_alert_is_throttled_per_cert(tmp_path: Path) -> None:
    # This runs on a PER-REQUEST path: without the throttle a chatty caller would drive an
    # alert_instance upsert per request (durable alert-state is written BEFORE the sink's own
    # notification throttle). A renewed cert (new notAfter) must still alert immediately.
    engine = await Engine.create(
        tmp_path / "certthrottle.db",
        poll_interval=0.02,
        egress_settings=EgressSettings(deny_by_default=False),
    )
    try:
        sink = _RecordingCertSink()
        app = await _cert_app(
            engine, notifier=sink, cert_monitor_settings=CertMonitorSettings(warn_days=30)
        )
        cert = _expiring_peercert("svc.internal", in_days=10)
        for _ in range(5):
            assert await resolve_client_cert_identity(_cert_request(app, cert)) is not None
        assert len(sink.events) == 1  # five requests, one alert
        # A DIFFERENT notAfter is a different cert — it is not muted by the replaced cert's cooldown.
        renewed = _expiring_peercert("svc.internal", in_days=20)
        assert await resolve_client_cert_identity(_cert_request(app, renewed)) is not None
        assert len(sink.events) == 2
    finally:
        await engine.stop()


async def test_client_cert_expiry_silent_when_monitor_off_or_unwired(tmp_path: Path) -> None:
    # warn_days=0 disables the monitor; an app with no [cert_monitor] on state (the direct create_app /
    # embedding path) is likewise inert — deny-by-default for a monitoring signal.
    engine = await Engine.create(
        tmp_path / "certoff.db",
        poll_interval=0.02,
        egress_settings=EgressSettings(deny_by_default=False),
    )
    try:
        off = _RecordingCertSink()
        app_off = await _cert_app(
            engine, notifier=off, cert_monitor_settings=CertMonitorSettings(warn_days=0)
        )
        assert await resolve_client_cert_identity(
            _cert_request(app_off, _expiring_peercert("svc.internal", in_days=1))
        )
        assert off.events == []

        unwired = _RecordingCertSink()
        app_unwired = await _cert_app(engine, notifier=unwired)  # no cert_monitor_settings at all
        assert await resolve_client_cert_identity(
            _cert_request(app_unwired, _expiring_peercert("svc.internal", in_days=1))
        )
        assert unwired.events == []
    finally:
        await engine.stop()


async def test_unmapped_cert_never_raises_an_expiry_alert(tmp_path: Path) -> None:
    # The alert label space must stay bounded by the operator's OWN allow-list: an unmapped/spoofed cert
    # is denied before the check, so a stranger cannot drive alert volume or grow the throttle dict.
    engine = await Engine.create(
        tmp_path / "certunmapped.db",
        poll_interval=0.02,
        egress_settings=EgressSettings(deny_by_default=False),
    )
    try:
        sink = _RecordingCertSink()
        app = await _cert_app(
            engine, notifier=sink, cert_monitor_settings=CertMonitorSettings(warn_days=30)
        )
        assert (
            await resolve_client_cert_identity(
                _cert_request(app, _expiring_peercert("attacker.evil", in_days=1))
            )
            is None
        )
        assert sink.events == []
    finally:
        await engine.stop()


async def test_client_cert_expiry_check_never_breaks_authentication(tmp_path: Path) -> None:
    # A monitoring signal hangs off an AUTH path: a sink that raises must degrade to "no alert", never
    # to a failed authentication.
    engine = await Engine.create(
        tmp_path / "certraise.db",
        poll_interval=0.02,
        egress_settings=EgressSettings(deny_by_default=False),
    )
    try:
        app = await _cert_app(
            engine,
            notifier=_RecordingCertSink(fail=True),
            cert_monitor_settings=CertMonitorSettings(warn_days=30),
        )
        ident = await resolve_client_cert_identity(
            _cert_request(app, _expiring_peercert("svc.internal", in_days=1))
        )
        assert ident is not None and ident.username == "svc"
    finally:
        await engine.stop()


async def test_cert_without_notafter_still_authenticates(tmp_path: Path) -> None:
    # A peer cert dict carrying no parseable notAfter simply yields no alert (the pre-6.4.5 shape).
    engine = await Engine.create(
        tmp_path / "certnona.db",
        poll_interval=0.02,
        egress_settings=EgressSettings(deny_by_default=False),
    )
    try:
        sink = _RecordingCertSink()
        app = await _cert_app(
            engine, notifier=sink, cert_monitor_settings=CertMonitorSettings(warn_days=30)
        )
        ident = await resolve_client_cert_identity(_cert_request(app, _peercert("svc.internal")))
        assert ident is not None and ident.username == "svc"
        assert sink.events == []
    finally:
        await engine.stop()


# --- ADR 0083 activation: scope-populating shim (tls_client_cert) ----------------------------------


class _PlainTransport:
    """A non-TLS transport: get_extra_info('ssl_object') is None (nothing to surface)."""

    def get_extra_info(self, name: str) -> object | None:
        return None


class _RaisingSSL:
    """An ssl_object whose getpeercert() raises ValueError (handshake not yet complete)."""

    def getpeercert(self) -> object:
        raise ValueError("handshake not complete")


def test_extract_verified_peercert_variants() -> None:
    cert = _peercert("svc.internal")
    # A verified client cert surfaces as its getpeercert() dict. The verified issuer is always
    # re-derived, never passed through: this fake has no verified chain, so it is "".
    surfaced = extract_verified_peercert(_FakeTransport(_FakeSSL(cert)))  # type: ignore[arg-type]
    assert surfaced == {**cert, VERIFIED_ISSUER_KEY: "", OTHERNAMES_INTACT_KEY: False}
    # Server-only TLS (empty getpeercert()) surfaces nothing — deny-by-default upstream.
    assert extract_verified_peercert(_FakeTransport(_FakeSSL({}))) is None  # type: ignore[arg-type]
    # A None cert, a plaintext transport, and an incomplete handshake all surface nothing.
    assert extract_verified_peercert(_FakeTransport(_FakeSSL(None))) is None  # type: ignore[arg-type]
    assert extract_verified_peercert(_PlainTransport()) is None  # type: ignore[arg-type]
    assert extract_verified_peercert(_FakeTransport(_RaisingSSL())) is None  # type: ignore[arg-type]


def test_enriched_app_state_snapshots_only_with_cert() -> None:
    base = {"shared": 1}
    # No cert → the SAME dict is returned (byte-identical; nothing stashed, no mutation).
    same = enriched_app_state(base, _FakeTransport(_FakeSSL({})), trusted_proxies=())  # type: ignore[arg-type]
    assert same is base
    # A verified cert → a fresh per-connection copy carrying the cert; the shared dict is untouched.
    cert = _peercert("svc.internal")
    enriched = enriched_app_state(base, _FakeTransport(_FakeSSL(cert)), trusted_proxies=())  # type: ignore[arg-type]
    assert enriched is not base
    assert enriched[MF_CLIENT_PEERCERT_STATE_KEY] == {
        **cert,
        VERIFIED_ISSUER_KEY: "",
        OTHERNAMES_INTACT_KEY: False,
    }
    assert enriched["shared"] == 1
    assert MF_CLIENT_PEERCERT_STATE_KEY not in base  # producer never mutates the shared state


class _StubProtocolBase:
    """A stand-in for uvicorn's HTTP protocol: carries app_state + records connection_made(transport)."""

    def __init__(self) -> None:
        self.app_state: dict[str, Any] = {"shared": 1}
        self.made: object | None = None

    def connection_made(self, transport: object) -> None:
        self.made = transport


def test_client_cert_protocol_enriches_app_state_post_handshake() -> None:
    cls = client_cert_http_protocol_class(base=_StubProtocolBase, trusted_proxies=())
    proto = cls()
    transport = _FakeTransport(_FakeSSL(_peercert("svc.internal")))
    proto.connection_made(transport)  # type: ignore[attr-defined]
    # super().connection_made ran (base behaviour preserved) AND the verified cert is now in app_state.
    assert proto.made is transport  # type: ignore[attr-defined]
    stashed = proto.app_state[MF_CLIENT_PEERCERT_STATE_KEY]  # type: ignore[attr-defined]
    assert stashed == {
        **_peercert("svc.internal"),
        VERIFIED_ISSUER_KEY: "",
        OTHERNAMES_INTACT_KEY: False,
    }
    assert proto.app_state["shared"] == 1  # type: ignore[attr-defined]


def test_client_cert_protocol_no_cert_is_byte_identical() -> None:
    cls = client_cert_http_protocol_class(base=_StubProtocolBase, trusted_proxies=())
    proto = cls()
    before = proto.app_state  # type: ignore[attr-defined]
    proto.connection_made(_FakeTransport(_FakeSSL({})))  # type: ignore[attr-defined]
    # No client cert → app_state is the SAME object: nothing stashed, byte-identical to stock.
    assert proto.app_state is before  # type: ignore[attr-defined]
    assert MF_CLIENT_PEERCERT_STATE_KEY not in proto.app_state  # type: ignore[attr-defined]


def test_peer_cert_from_request_reads_shim_state_key() -> None:
    cert = _peercert("svc.internal")
    # The activated path: the shim stashed the verified cert under scope['state'][key].
    req = Request({"type": "http", "headers": [], "state": {MF_CLIENT_PEERCERT_STATE_KEY: cert}})
    assert peer_cert_from_request(req) == cert
    # An empty stash is treated as no cert (deny-by-default).
    empty = Request({"type": "http", "headers": [], "state": {MF_CLIENT_PEERCERT_STATE_KEY: {}}})
    assert peer_cert_from_request(empty) is None


# --- BACKLOG #2237: the verified issuer, from real handshakes ---------------------------------------
#
# These drive REAL in-memory TLS rather than hand-written dicts, because the claims are about what
# OpenSSL verified: which CA certificate actually signed the leaf, and whether it is one the operator
# loaded. A hand-written dict would only test the code against itself.

_NOW = datetime.datetime.now(datetime.UTC)
_CaPair = tuple[x509.Certificate, ec.EllipticCurvePrivateKey]


def _dn(*attrs: tuple[Any, str]) -> x509.Name:
    return x509.Name([x509.NameAttribute(oid, value) for oid, value in attrs])


def _signed(
    subject: x509.Name,
    key: ec.EllipticCurvePrivateKey,
    by: _CaPair | None,
    *,
    key_usage: bool = False,
    key_ids: bool = True,
) -> x509.Certificate:
    """A cert for ``subject`` signed by ``by`` (self-signed CA when ``None``). Key identifiers are
    set so OpenSSL picks the issuer by key, not only by name, as real CAs do, unless ``key_ids`` is
    false.

    ``key_usage`` adds a ``keyUsage`` extension, which a verifier under ``VERIFY_X509_STRICT``
    requires on a CA, as the inbound HTTP listener is (``tests/test_inbound_http_intake_issuer.py``).
    The cases here build their own context without that flag, so they need none."""
    issuer_name, signer = (subject, key) if by is None else (by[0].subject, by[1])
    builder = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer_name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(_NOW - datetime.timedelta(minutes=5))
        .not_valid_after(_NOW + datetime.timedelta(days=1))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
    )
    if key_ids:
        builder = builder.add_extension(
            x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False
        ).add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(signer.public_key()), critical=False
        )
    if key_usage:
        builder = builder.add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=True,
                crl_sign=True,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
    return builder.sign(signer, hashes.SHA256())


def _new_ca(
    dn: x509.Name, by: _CaPair | None = None, *, key_usage: bool = False, key_ids: bool = True
) -> _CaPair:
    key = ec.generate_private_key(ec.SECP256R1())
    return _signed(dn, key, by, key_usage=key_usage, key_ids=key_ids), key


def _pem(cert: x509.Certificate) -> bytes:
    return cert.public_bytes(serialization.Encoding.PEM)


def _relabelled(pem: bytes, label: str) -> bytes:
    """A ``CERTIFICATE`` PEM block's markers rewritten under ``label``, body unchanged."""
    return pem.replace(
        b"-----BEGIN CERTIFICATE-----", f"-----BEGIN {label}-----".encode("ascii")
    ).replace(b"-----END CERTIFICATE-----", f"-----END {label}-----".encode("ascii"))


def _labelled(cert: x509.Certificate, label: str) -> bytes:
    """``cert`` as one PEM block under ``label`` in place of ``CERTIFICATE``."""
    return _relabelled(_pem(cert), label)


def _upn(value: bytes) -> x509.OtherName:
    """A UPN otherName holding ``value`` as a DER UTF8String, as written, NUL bytes included."""
    assert len(value) < 0x80  # short-form length keeps the encoding one line
    return x509.OtherName(
        x509.ObjectIdentifier("1.3.6.1.4.1.311.20.2.3"), b"\x0c" + bytes([len(value)]) + value
    )


#: A UPN with a NUL in it, and the UPN ``ssl`` reports in its place: CPython's ``ssl`` stops an
#: otherName at its first NUL (BACKLOG #4907), so the certificate reads as the listed one.
_NUL_UPN = b"victim@acme.example\x00evil"
_LISTED_UPN = "SAN:othername:UPN:victim@acme.example"


def _client_bundle(
    tmp_path: Path,
    signer: _CaPair,
    *,
    cn: str = "svc.internal",
    leaf_issuer: x509.Name | None = None,
    sent: tuple[x509.Certificate, ...] = (),
    san: tuple[x509.GeneralName, ...] = (),
    client_auth: bool = True,
) -> Path:
    """A client cert + key PEM in ``tmp_path``: a leaf ``cn`` signed by ``signer``, then ``sent``.

    ``leaf_issuer`` overrides the leaf's issuer FIELD (the signer still signs it); ``sent`` are
    intermediates the client presents; ``san``, when given, is the leaf's subjectAltName. The leaf
    carries a ``clientAuth`` extended key usage unless ``client_auth`` is false, which leaves the
    extension out (BACKLOG #5628). Shared with ``tests/test_inbound_http_intake_issuer.py``."""
    leaf_key = ec.generate_private_key(ec.SECP256R1())
    builder = (
        x509.CertificateBuilder()
        .subject_name(_dn((NameOID.COMMON_NAME, cn)))
        .issuer_name(leaf_issuer or signer[0].subject)
        .public_key(leaf_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(_NOW - datetime.timedelta(minutes=5))
        .not_valid_after(_NOW + datetime.timedelta(days=1))
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(signer[1].public_key()),
            critical=False,
        )
    )
    if san:
        builder = builder.add_extension(x509.SubjectAlternativeName(list(san)), critical=False)
    if client_auth:
        builder = builder.add_extension(
            x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH]), critical=False
        )
    leaf = builder.sign(signer[1], hashes.SHA256())
    bundle = tmp_path / f"client-{len(list(tmp_path.iterdir()))}.pem"
    bundle.write_bytes(
        _pem(leaf)
        + b"".join(_pem(c) for c in sent)
        + leaf_key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    return bundle


def _shim_view(
    tmp_path: Path,
    signer: _CaPair,
    trusted: list[x509.Certificate],
    *,
    cn: str = "svc.internal",
    leaf_issuer: x509.Name | None = None,
    sent: tuple[x509.Certificate, ...] = (),
    san: tuple[x509.GeneralName, ...] = (),
    client_auth: bool = True,
) -> dict[str, Any]:
    """What the mTLS shim records for a leaf ``cn`` signed by ``signer``, verified against ``trusted``.

    The leaf and its arguments are :func:`_client_bundle`'s. Fails the test if the handshake itself
    does not verify."""
    bundle = _client_bundle(
        tmp_path,
        signer,
        cn=cn,
        leaf_issuer=leaf_issuer,
        sent=sent,
        san=san,
        client_auth=client_auth,
    )
    client = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    client.check_hostname = False
    client.verify_mode = ssl.CERT_NONE  # the ENGINE side is the verifier under test
    client.load_cert_chain(bundle)
    engine = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    engine.load_cert_chain(*_self_signed(tmp_path))
    engine.verify_mode = ssl.CERT_REQUIRED
    cadata = b"".join(_pem(c) for c in trusted).decode("ascii")
    engine.load_verify_locations(cadata=cadata)
    setattr(engine, ISSUER_INDEX_ATTR, IssuerIndex(cadata))  # as build_api_ssl_context does
    c_in, c_out, e_in, e_out = (ssl.MemoryBIO() for _ in range(4))
    c = client.wrap_bio(c_in, c_out)
    e = engine.wrap_bio(e_in, e_out, server_side=True)
    for _ in range(10):
        for end in (c, e):
            with contextlib.suppress(ssl.SSLWantReadError):
                end.do_handshake()
        e_in.write(c_out.read())
        c_in.write(e_out.read())
    view = peercert_from_ssl_object(e)
    assert view, "the engine side did not verify the client certificate"
    return dict(view)


def test_the_verified_issuer_is_the_dn_an_operator_computes_from_the_ca(tmp_path: Path) -> None:
    # Escapes, a leading '#' and space, non-ASCII, and attributes cryptography renders as OIDs. The
    # operator's side is rfc4514_string() of the CA certificate, which is what the docs tell them to
    # run, and the loader accepts that exact string as already canonical.
    ca = _new_ca(
        _dn(
            (NameOID.COUNTRY_NAME, "US"),
            (NameOID.ORGANIZATION_NAME, 'Acme, Inc. <"x"; y>'),
            (NameOID.ORGANIZATIONAL_UNIT_NAME, " lead+trail\\ "),
            (NameOID.EMAIL_ADDRESS, "ca@acme.test"),
            (NameOID.GIVEN_NAME, "Pat"),
            (NameOID.COMMON_NAME, "#Acme CA \u00e9"),
        )
    )
    operator_form = ca[0].subject.rfc4514_string()
    assert _shim_view(tmp_path, ca, [ca[0]])[VERIFIED_ISSUER_KEY] == operator_form
    assert canonical_dn(operator_form) == operator_form


def test_two_cas_issuing_one_subject_map_only_under_the_named_issuer(tmp_path: Path) -> None:
    # Limb B of cell 6.8.1: with two CAs trusted, both can issue CN=svc.internal. Before the issuer
    # key, both certificates reached the one account. Now only the named CA's does.
    named = _new_ca(_dn((NameOID.ORGANIZATION_NAME, "Acme"), (NameOID.COMMON_NAME, "Service CA")))
    other = _new_ca(
        _dn((NameOID.ORGANIZATION_NAME, "Partner"), (NameOID.COMMON_NAME, "Partner CA"))
    )
    trusted = [named[0], other[0]]
    issuer_map = {named[0].subject.rfc4514_string(): {"CN:svc.internal": "svc"}}
    from_named = _shim_view(tmp_path, named, trusted)
    from_other = _shim_view(tmp_path, other, trusted)
    assert from_named["subject"] == from_other["subject"]  # same subject, both verified
    assert client_cert_principal_under_issuer(from_named, issuer_map) == "svc"
    assert client_cert_principal_under_issuer(from_other, issuer_map) is None


def test_a_leaf_whose_issuer_field_names_another_ca_maps_under_neither(
    tmp_path: Path,
) -> None:
    # The issuing CA writes the leaf's issuer field, and OpenSSL matches it to a CA loosely (case and
    # whitespace folded). So a second CA named "CN=ACME   CA" can sign a leaf whose field reads
    # "CN=Acme CA", and it verifies. The key must follow the signature, not the field.
    named = _new_ca(_dn((NameOID.COMMON_NAME, "Acme CA")))
    lookalike = _new_ca(_dn((NameOID.COMMON_NAME, "ACME   CA")))
    view = _shim_view(tmp_path, lookalike, [named[0], lookalike[0]], leaf_issuer=named[0].subject)
    assert view["issuer"] == ((("commonName", "Acme CA"),),)  # the field names the other CA
    # The named CA's key did not sign it, and the signer's subject is not the field: no issuer.
    assert view[VERIFIED_ISSUER_KEY] == ""
    assert (
        client_cert_principal_under_issuer(view, {"CN=Acme CA": {"CN:svc.internal": "svc"}}) is None
    )


def test_an_intermediate_the_client_sends_is_never_the_issuer(tmp_path: Path) -> None:
    # Any trusted CA can mint an intermediate carrying another CA's EXACT name. A client-sent
    # intermediate is therefore never an issuer the map can name: only a CA the operator loaded is.
    named = _new_ca(_dn((NameOID.COMMON_NAME, "Acme CA")))
    rogue_root = _new_ca(_dn((NameOID.COMMON_NAME, "Other CA")))
    impostor = _new_ca(_dn((NameOID.COMMON_NAME, "Acme CA")), by=rogue_root)
    view = _shim_view(tmp_path, impostor, [named[0], rogue_root[0]], sent=(impostor[0],))
    assert view[VERIFIED_ISSUER_KEY] == ""
    assert (
        client_cert_principal_under_issuer(view, {"CN=Acme CA": {"CN:svc.internal": "svc"}}) is None
    )


def test_two_loaded_cas_with_one_name_are_ambiguous(tmp_path: Path) -> None:
    # The map is keyed by name, so two loaded CAs that share one exact subject cannot be told apart.
    # Neither is an issuer then, rather than both.
    first = _new_ca(_dn((NameOID.COMMON_NAME, "Acme CA")))
    second = _new_ca(_dn((NameOID.COMMON_NAME, "Acme CA")))
    assert _shim_view(tmp_path, first, [first[0], second[0]])[VERIFIED_ISSUER_KEY] == ""
    # Control: with only one of them loaded, the same handshake does name it.
    assert _shim_view(tmp_path, first, [first[0]])[VERIFIED_ISSUER_KEY] == "CN=Acme CA"


def test_an_othername_holding_a_nul_maps_to_no_one(tmp_path: Path) -> None:
    # ssl reports a UPN "victim@acme.example<NUL>evil" as the listed "UPN:victim@acme.example", so
    # the text alone matched before BACKLOG #4907. The shim reads the leaf's DER and drops it.
    ca = _new_ca(_dn((NameOID.COMMON_NAME, "Acme CA")))
    issuer_map = {"CN=Acme CA": {_LISTED_UPN: "svc"}}
    cut = _shim_view(tmp_path, ca, [ca[0]], cn="unlisted.example", san=(_upn(_NUL_UPN),))
    assert cut["subjectAltName"] == (("othername", "UPN:victim@acme.example"),)
    assert cut[OTHERNAMES_INTACT_KEY] is False
    assert client_cert_principal_under_issuer(cut, issuer_map) is None
    # Control: the whole name, from the same CA, maps.
    whole = _shim_view(
        tmp_path, ca, [ca[0]], cn="unlisted.example", san=(_upn(b"victim@acme.example"),)
    )
    assert whole[OTHERNAMES_INTACT_KEY] is True
    assert client_cert_principal_under_issuer(whole, issuer_map) == "svc"


def test_a_ca_reissued_under_the_same_key_is_one_issuer(tmp_path: Path) -> None:
    # A re-issued CA certificate (new serial and dates, same name, SAME key) is the same signer, so
    # loading both is not ambiguous. Only two KEYS under one name are.
    first = _new_ca(_dn((NameOID.COMMON_NAME, "Acme CA")))
    reissued = (_signed(first[0].subject, first[1], None), first[1])
    assert reissued[0].serial_number != first[0].serial_number
    view = _shim_view(tmp_path, first, [first[0], reissued[0]])
    assert view[VERIFIED_ISSUER_KEY] == "CN=Acme CA"


@pytest.mark.parametrize("label", ["CERTIFICATE", "X509 CERTIFICATE"])
def test_serve_context_carries_the_issuer_index_and_warns_about_dead_keys(
    tmp_path: Path, caplog: pytest.LogCaptureFixture, label: str
) -> None:
    # The shim reads the index off the real API context. If the builder stopped attaching it, every
    # mapped certificate would be denied while every shim test (which attaches it by hand) stayed
    # green; and a key naming no loaded CA would deny with nothing in the log. The context loads a
    # CA under the legacy X509 CERTIFICATE label too, so the index must hold it (BACKLOG #4948).
    cert, key = _self_signed(tmp_path)
    ca = _new_ca(_dn((NameOID.COMMON_NAME, "Acme CA")))
    ca_file = tmp_path / "client-ca.pem"
    ca_file.write_bytes(_labelled(ca[0], label))
    uid = "0123456789abcdef0123456789abcdef"
    api = ApiSettings(
        tls_cert_file=str(cert),
        tls_key_file=str(key),
        tls_client_ca_file=str(ca_file),
        tls_client_cert_identities={
            "CN=Acme CA": {"CN:svc.internal": uid},
            "CN=Missing CA": {"CN:svc.internal": uid},
        },
    )
    with caplog.at_level(logging.WARNING, logger="messagefoundry.api.tls"):
        ctx = build_api_ssl_context(api, enforcing=False)
    index = getattr(ctx, ISSUER_INDEX_ATTR)
    assert isinstance(index, IssuerIndex)
    warned = [r.getMessage() for r in caplog.records]
    assert any("'CN=Missing CA'" in m and "names no CA" in m for m in warned), warned
    assert not any("'CN=Acme CA'" in m for m in warned), warned
    # Control: with no cert map, no index is attached.
    plain = build_api_ssl_context(
        ApiSettings(
            tls_cert_file=str(cert), tls_key_file=str(key), tls_client_ca_file=str(ca_file)
        ),
        enforcing=False,
    )
    assert getattr(plain, ISSUER_INDEX_ATTR, None) is None


def test_serve_context_refuses_a_client_ca_file_the_issuer_index_cannot_match(
    tmp_path: Path,
) -> None:
    # OpenSSL silently stops loading the file at an empty block, so the CA after it is never
    # trusted. An index naming it would admit a client that sends it as its intermediate, so the
    # build refuses, naming the setting (BACKLOG #4948). Since BACKLOG #5229 the anchor check
    # refuses such a file first, as a load by path does.
    cert, key = _self_signed(tmp_path)
    root = _new_ca(_dn((NameOID.COMMON_NAME, "Root CA")))
    inter = _new_ca(_dn((NameOID.COMMON_NAME, "Inter CA")), root)
    ca_file = tmp_path / "client-ca.pem"
    ca_file.write_bytes(
        _pem(root[0]) + b"-----BEGIN FOO-----\n-----END FOO-----\n" + _pem(inter[0])
    )
    api = ApiSettings(
        tls_cert_file=str(cert),
        tls_key_file=str(key),
        tls_client_ca_file=str(ca_file),
        tls_client_cert_identities={"CN=Inter CA": {"CN:svc.internal": "0" * 32}},
    )
    with pytest.raises(
        TrustAnchorError, match=r"\[api\]\.tls_client_ca_file: the TLS library stops reading"
    ):
        build_api_ssl_context(api, enforcing=False)


def test_a_resumed_session_still_maps_under_its_issuer(tmp_path: Path) -> None:
    # On resumption OpenSSL keeps the peer certificate but not the verified chain. An issuer read from
    # the chain came back empty there, so a mapped service was denied on every connection after its
    # first. Both TLS versions resume differently (1.3 tickets, 1.2 session ids), so both are driven.
    ca = _new_ca(_dn((NameOID.COMMON_NAME, "Acme CA")))
    leaf_key = ec.generate_private_key(ec.SECP256R1())
    leaf = (
        x509.CertificateBuilder()
        .subject_name(_dn((NameOID.COMMON_NAME, "svc.internal")))
        .issuer_name(ca[0].subject)
        .public_key(leaf_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(_NOW - datetime.timedelta(minutes=5))
        .not_valid_after(_NOW + datetime.timedelta(days=1))
        .add_extension(  # the shim maps only a clientAuth leaf (BACKLOG #5628)
            x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH]), critical=False
        )
        .sign(ca[1], hashes.SHA256())
    )
    bundle = tmp_path / "client.pem"
    bundle.write_bytes(
        _pem(leaf)
        + leaf_key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    cadata = _pem(ca[0]).decode("ascii")
    for version in (ssl.TLSVersion.TLSv1_2, ssl.TLSVersion.TLSv1_3):
        engine = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        engine.load_cert_chain(*_self_signed(tmp_path))
        engine.verify_mode = ssl.CERT_REQUIRED
        engine.load_verify_locations(cadata=cadata)
        setattr(engine, ISSUER_INDEX_ATTR, IssuerIndex(cadata))
        client = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        client.check_hostname = False
        client.verify_mode = ssl.CERT_NONE
        client.load_cert_chain(bundle)
        client.minimum_version = client.maximum_version = version
        session = None
        for attempt in range(2):
            c_in, c_out, e_in, e_out = (ssl.MemoryBIO() for _ in range(4))
            c = client.wrap_bio(c_in, c_out, session=session)
            e = engine.wrap_bio(e_in, e_out, server_side=True)
            for _ in range(10):
                for end in (c, e):
                    with contextlib.suppress(ssl.SSLWantReadError):
                        end.do_handshake()
                e_in.write(c_out.read())
                c_in.write(e_out.read())
            # TLS 1.3 sends its ticket after the handshake; one read on each side delivers it.
            for end in (c, e):
                with contextlib.suppress(ssl.SSLWantReadError):
                    end.read(1)
            e_in.write(c_out.read())
            c_in.write(e_out.read())
            with contextlib.suppress(ssl.SSLWantReadError):
                c.read(1)
            view = peercert_from_ssl_object(e)
            assert view is not None, (version, attempt)
            assert view[VERIFIED_ISSUER_KEY] == "CN=Acme CA", (version, attempt)
            if attempt == 1:
                assert e.session_reused, f"{version}: the control did not resume"
            session = c.session


def test_a_pinned_client_certificate_is_its_own_issuer(tmp_path: Path) -> None:
    # A self-signed client certificate loaded directly in tls_client_ca_file, with CA:FALSE, is not a
    # CA the TLS library lists as one. It still verifies, and it names itself.
    key = ec.generate_private_key(ec.SECP256R1())
    name = _dn((NameOID.COMMON_NAME, "svc.internal"))
    pinned = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(_NOW - datetime.timedelta(minutes=5))
        .not_valid_after(_NOW + datetime.timedelta(days=1))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .sign(key, hashes.SHA256())
    )
    index = IssuerIndex(_pem(pinned).decode("ascii"))
    assert index.issuer_of(pinned.public_bytes(serialization.Encoding.DER)) == "CN=svc.internal"


def test_the_start_check_names_keys_that_can_never_match() -> None:
    one = _new_ca(_dn((NameOID.COMMON_NAME, "Acme CA")))
    twin = _new_ca(_dn((NameOID.COMMON_NAME, "Acme CA")))  # a rollover: same name, new key
    other = _new_ca(_dn((NameOID.COMMON_NAME, "Other CA")))
    index = IssuerIndex((_pem(one[0]) + _pem(twin[0]) + _pem(other[0])).decode("ascii"))
    problems = index.unmatched_keys(["CN=Acme CA", "CN=Other CA", "CN=Missing CA"])
    assert set(problems) == {"CN=Acme CA", "CN=Missing CA"}
    assert "2 loaded CA certificates" in problems["CN=Acme CA"]
    assert "names no CA certificate" in problems["CN=Missing CA"]


def test_the_issuer_lookup_never_breaks_the_handshake() -> None:
    class _Broken:
        context = SimpleNamespace(**{ISSUER_INDEX_ATTR: None})

        def getpeercert(self, binary_form: bool = False) -> object:
            if binary_form:
                raise ssl.SSLError("boom")
            return {"subject": ((("commonName", "svc.internal"),),)}

    broken = _Broken()
    ca = _pem(_new_ca(_dn((NameOID.COMMON_NAME, "Acme CA")))[0]).decode("ascii")
    setattr(broken.context, ISSUER_INDEX_ATTR, IssuerIndex(ca))
    view = peercert_from_ssl_object(broken)
    assert view is not None and view[VERIFIED_ISSUER_KEY] == ""


@pytest.mark.parametrize(
    ("written", "expected"),
    [
        ("CN=Service CA,O=Acme,C=US", "CN=Service CA,O=Acme,C=US"),
        ("CN=A\\, B,O=x", "CN=A\\, B,O=x"),
        ("CN=a+OU=b,C=US", "CN=a+OU=b,C=US"),
        # Parses, but is written differently: the loader names what to write instead.
        ("0.9.2342.19200300.100.1.25=acme", "DC=acme"),
        ("CN=A\\2C B", "CN=A\\, B"),
        # cryptography will not parse these, yet its renderer prints some such names for real CAs,
        # so they pass through unchanged and the start-time check says whether one names a loaded CA.
        ("C=USA,CN=x", "C=USA,CN=x"),
        ("CN=" + "x" * 70, "CN=" + "x" * 70),
        # Unparsed but in the rendered shape: an escaped trailing space (how cryptography writes a
        # real one) and an empty value (it writes an empty attribute as "OU=").
        ("C=USA,CN=x\\ ", "C=USA,CN=x\\ "),
        ("C=USA,OU=", "C=USA,OU="),
        (
            "1.2.840.113549.1.9.1=admin@acme.test,C=USA",
            "1.2.840.113549.1.9.1=admin@acme.test,C=USA",
        ),
        # cryptography renders these attributes as dotted OIDs, never by these names, so a key
        # using them could never match.
        ("E=admin@acme.test,CN=Acme CA", None),
        ("SERIALNUMBER=1,CN=Acme CA", None),
        ("EMAILADDRESS=admin@acme.test,CN=Acme CA", None),
        # Characters cryptography always escapes, left unescaped.
        ("C=USA,CN=a<b", None),
        ("C=USA,CN=a>b", None),
        ('C=USA,CN=a"b', None),
        ("C=USA,CN=#x", None),
        ("C=USA,CN=x ", None),
        # Neither parses nor has the shape the renderer writes: refused, not passed through.
        ("CN=Service CA, O=Acme", None),
        ("commonName=Service CA", None),
        ("CN=x,", None),
        ("CN=a;O=b", None),
        ("CN=x ", None),
        ("Service CA", None),
        ("=x", None),
        ("", None),
        ("   ", None),
    ],
)
def test_canonical_dn(written: str, expected: str | None) -> None:
    assert canonical_dn(written) == expected


# --- ADR 0083 activation: require_service_cert (fenced cert-only dependency) ------------------------


def test_require_service_cert_refuses_phi_permissions() -> None:
    # A cert-identity has no step-up/MFA — wiring it onto a PHI-view permission must fail LOUD at build.
    with pytest.raises(ValueError, match="PHI"):
        require_service_cert(Permission.MESSAGES_VIEW_RAW)
    with pytest.raises(ValueError, match="PHI"):
        require_service_cert(Permission.MESSAGES_VIEW_SUMMARY, Permission.MONITORING_READ)
    # A non-PHI service permission builds a dependency.
    assert callable(require_service_cert(Permission.MONITORING_READ))


def _wrap_with_cert(
    app: Any, peercert: object | None
) -> Callable[[Any, Any, Any], Awaitable[None]]:
    """Wrap an ASGI app to inject ``peercert`` into scope['state'] — standing in for the connection-made
    shim (which the ASGI TestClient transport never runs). ``None`` = no client cert presented."""

    async def wrapped(scope: Any, receive: Any, send: Any) -> None:
        if scope["type"] == "http" and peercert is not None:
            state = dict(scope.get("state") or {})
            state[MF_CLIENT_PEERCERT_STATE_KEY] = peercert
            scope = {**scope, "state": state}
        await app(scope, receive, send)

    return wrapped


#: The 'svc' account's passphrase. Named rather than inlined so the bearer-plane POSITIVE CONTROL in
#: ``test_service_cert_authz_denial_is_audited`` signs in with the SAME credential this creates — a
#: second copy that drifted would fail the login, and the control would report a tidy, wrong zero.
_SVC_PW = "Correct-horse-battery-9"


async def _svc_app(tmp_path: Path, db: str, *roles: Role) -> tuple[Any, Any]:
    """An engine + create_app wired with a cert-identity map for username 'svc' (given ``roles``)."""
    engine = await Engine.create(
        tmp_path / db, poll_interval=0.02, egress_settings=EgressSettings(deny_by_default=False)
    )
    service = AuthService(engine.store, AuthSettings(require_mfa=False))
    await service.initialize()
    uid = await create_local_user_chosen(
        service,
        username="svc",
        password=_SVC_PW,
        display_name=None,
        email=None,
        roles=[r.value for r in roles],
        actor="test",
    )
    assert uid
    # Clear the first-login must-change flag. The CERT plane never consults it (require_service_cert
    # carries none of require()'s session concerns), so this is inert for the tests that only drive
    # the cert gate — but require() refuses a must-change identity ABOVE its permission loop, which
    # would make the bearer-plane POSITIVE CONTROL below record no denial row and report a false zero.
    user = await service.store.get_user(uid)
    assert user is not None and user.password_hash is not None
    await service.store.set_password(
        uid, password_hash=user.password_hash, must_change_password=False, password_generated=False
    )
    app = create_app(
        engine, auth=service, tls_client_cert_identities={_ISSUER: {"CN:svc.internal": uid}}
    )
    return engine, app


async def test_service_identity_route_authenticates_via_client_cert(tmp_path: Path) -> None:
    engine, app = await _svc_app(tmp_path, "svc_id.db", Role.VIEWER)
    try:
        # Positive: a verified, mapped client cert authenticates the service route (no bearer token).
        transport = httpx.ASGITransport(app=_wrap_with_cert(app, _peercert("svc.internal")))
        async with httpx.AsyncClient(transport=transport, base_url="http://t") as c:
            r = await c.get("/service/identity")
            assert r.status_code == 200
            body = r.json()
            assert body["username"] == "svc"
            assert body["auth"] == "mtls-client-cert"
            assert "viewer" in body["roles"]
        # Negative: no client cert → 401 (deny-by-default), byte-identical to stock uvicorn.
        t_none = httpx.ASGITransport(app=_wrap_with_cert(app, None))
        async with httpx.AsyncClient(transport=t_none, base_url="http://t") as c:
            assert (await c.get("/service/identity")).status_code == 401
        # Negative: a spoofed / unmapped CN → 401.
        t_spoof = httpx.ASGITransport(app=_wrap_with_cert(app, _peercert("attacker.evil")))
        async with httpx.AsyncClient(transport=t_spoof, base_url="http://t") as c:
            assert (await c.get("/service/identity")).status_code == 401
    finally:
        await engine.stop()


async def test_client_cert_cannot_bypass_phi_or_step_up_routes(tmp_path: Path) -> None:
    # THE #1 security invariant (ADR 0083): a cert-identity — even one mapped to a FULL ADMINISTRATOR —
    # must NEVER satisfy a require_phi_read / require_step_up route. It has no session/MFA/step-up, and
    # those routes only ever consult the bearer plane, so a cert-only caller is denied (would be 200 on a
    # bypass). This is the guardrail against wiring the resolver as a drop-in for require().
    engine, app = await _svc_app(tmp_path, "svc_bypass.db", Role.ADMINISTRATOR)
    try:
        transport = httpx.ASGITransport(app=_wrap_with_cert(app, _peercert("svc.internal")))
        async with httpx.AsyncClient(transport=transport, base_url="http://t") as c:
            # PHI list route (require_phi_read) — cert present, no bearer → denied, NOT 200.
            assert (await c.get("/messages")).status_code == 401
            # Step-up route (require_step_up) — same denial.
            assert (await c.get("/messages/search")).status_code == 401
            # And the service route itself works for this same principal, proving the cert IS valid — it
            # is the ROUTE plane, not a broken cert, that fences PHI off.
            assert (await c.get("/service/identity")).status_code == 200
    finally:
        await engine.stop()


# --- #200 residual: cert-authenticated intra-service auth is AUDITED (ADR 0083/0092) ---------------


async def test_service_cert_auth_emits_audit_event(tmp_path: Path) -> None:
    # Residual (Posture-B tail): a successful mTLS cert authentication must not be a SILENT admission — it
    # writes a `service_cert_auth` row into the tamper-evident audit chain naming the mapped principal.
    engine, app = await _svc_app(tmp_path, "svc_audit.db", Role.VIEWER)
    try:
        transport = httpx.ASGITransport(app=_wrap_with_cert(app, _peercert("svc.internal")))
        async with httpx.AsyncClient(transport=transport, base_url="http://t") as c:
            assert (await c.get("/service/identity")).status_code == 200
        rows = await engine.store.list_audit(action="service_cert_auth")
        assert len(rows) == 1
        assert rows[0]["actor"] == "svc"
        # PHI/secret-safe: the audit detail carries only the auth plane + route, never a cert body.
        assert "mtls-client-cert" in (rows[0]["detail"] or "")
        # Negative: a denied (spoofed) cert never authenticates, so it writes NO audit row.
        t_spoof = httpx.ASGITransport(app=_wrap_with_cert(app, _peercert("attacker.evil")))
        async with httpx.AsyncClient(transport=t_spoof, base_url="http://t") as c:
            assert (await c.get("/service/identity")).status_code == 401
        assert len(await engine.store.list_audit(action="service_cert_auth")) == 1
    finally:
        await engine.stop()


# --- BACKLOG #1197 (ASVS 16.3.2): the cert plane's AUTHORIZATION decisions ------------------------
# The row above covers AUTHENTICATION, and it is written by the ROUTE BODY of `GET /service/identity`
# rather than by the gate — so it says nothing about the authorization decision, and a future route
# built on the same factory inherits none of it. These two pin the gate's own behaviour.


def _shim_cert_request(app: object, cn: str = "svc.internal") -> Request:
    """A request carrying a verified, mapped client cert — the shape the connection-made SHIM leaves.

    Named apart from :func:`_cert_request` above on purpose: that one stashes the cert on
    ``scope['transport']`` (the TLS-extension-capable server arm) and this one on ``scope['state']``
    (the shipped shim arm). They are different code paths in :func:`peer_cert_from_request`, and a
    module-level redefinition would silently rebind every earlier caller to the wrong one.

    Driven through the FACTORY rather than through ``GET /service/identity`` because every built-in
    role holds ``monitoring:read``, so the only wired route cannot produce a denial at all; and because
    the property under test belongs to the gate that any future service route would also use. The
    query string is deliberately non-empty: the audit row must carry the PATH and never the full URL.

    ``client`` is a REAL peer address (RFC 5737 TEST-NET-1) and not an omitted key: starlette resolves
    an absent one to None without raising, which would make the BACKLOG #1644 assertion below vacuous
    rather than failing.
    """
    return Request(
        {
            "type": "http",
            "method": "GET",
            "path": "/service/probe",
            "query_string": b"q=a-clinician-search-term",
            "headers": [],
            "app": app,
            "scheme": "http",
            "server": ("t", 80),
            "client": ("192.0.2.77", 51234),
            "state": {MF_CLIENT_PEERCERT_STATE_KEY: _peercert(cn)},
        }
    )


async def test_service_cert_authz_denial_is_audited(tmp_path: Path) -> None:
    """A refused cert-identity authorization reaches the tamper-evident chain, not only the log.

    RED when the ``audit_permission_denied`` call is removed from ``require_service_cert``. Measured at
    HEAD before it existed: the denial emitted a ``log.warning`` and ZERO audit rows. The positive
    control is re-run here rather than quoted — ``require``'s bearer-plane denial writes its row for
    the same principal, on the same store, through the same counter — because a zero is otherwise a
    fact about the instrument rather than about the gate.

    The exact-equality assertion on ``detail`` is the second half and is deliberate: widening it to the
    full URL would put the query string, where an operator's search terms live, into the chain.
    """
    from messagefoundry.api.security import require

    engine, app = await _svc_app(tmp_path, "svc_authz_denial.db", Role.VIEWER)
    try:
        # VIEWER holds monitoring:read but not users:manage, so the permission loop is what refuses.
        with pytest.raises(HTTPException) as excinfo:
            await require_service_cert(Permission.USERS_MANAGE)(_shim_cert_request(app))
        assert excinfo.value.status_code == 403

        rows = await engine.store.list_audit(action="auth.permission_denied")
        assert len(rows) == 1, "the refused cert-identity left no denial row"
        assert rows[0]["actor"] == "svc"
        assert json.loads(str(rows[0]["detail"])) == {
            "permission": "users:manage",
            "path": "/service/probe",
        }
        # BACKLOG #1644 (ADR 0150): the row records WHERE FROM, and this gate needs its own threading
        # to get it — the comment on the ``audit_permission_denied`` call in ``require_service_cert``
        # says why. RED when ``client=`` is dropped from that call; nothing else covers it.
        assert rows[0]["client"] == "192.0.2.77"

        # POSITIVE CONTROL, same store and same counter: the bearer plane's denial also lands, so the
        # zero this test was written against could not have been an inert audit path on this app.
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://t"
        ) as client:
            token = (
                await client.post("/auth/login", json={"username": "svc", "password": _SVC_PW})
            ).json()["token"]
        bearer = Request(
            {
                "type": "http",
                "method": "GET",
                "path": "/probe-bearer",
                "query_string": b"",
                "app": app,
                "scheme": "http",
                "server": ("t", 80),
                "headers": [(b"authorization", f"Bearer {token}".encode())],
            }
        )
        with pytest.raises(HTTPException):
            await require(Permission.USERS_MANAGE)(bearer)
        assert len(await engine.store.list_audit(action="auth.permission_denied")) == 2
    finally:
        await engine.stop()


async def test_service_cert_grant_writes_no_authorization_row(tmp_path: Path) -> None:
    """The cert plane's GRANT side stays out of the chain, and that is a scope decision, not a bug.

    BACKLOG #1197 measured that a grant row is per-request while the audit chain has no drain
    (``[retention].audit_days`` is reserved and unenforced, ``[retention].max_db_mb`` ships at 0), so
    grant parity waits on the drain. This is the guard that a later mirror cannot arrive unnoticed.

    It also pins the measured fact that ``[diagnostics].audit_all_authz`` does not reach this gate:
    the switch is asserted True on this app and the grant still writes nothing. Reading that as an
    access-control hole would be wrong — the DENIAL row above is unconditional.
    """
    engine, app = await _svc_app(tmp_path, "svc_authz_grant.db", Role.VIEWER)
    try:
        assert app.state.audit_all_authz is True  # the shipped default (BACKLOG #1277)
        identity = await require_service_cert(Permission.MONITORING_READ)(_shim_cert_request(app))
        assert identity.username == "svc"
        actions = {row["action"] for row in await engine.store.list_audit()}
        assert "auth.permission_granted" not in actions
        assert "auth.permission_denied" not in actions
    finally:
        await engine.stop()


# --- #200 residual: runtime KEX enforcement + a real (mutual) TLS handshake on the built context ----


#: The time limit in :func:`_drive_handshake` on both the client socket and the wait for the server
#: thread to finish, read at call time so the stall guard can shorten it.
_HANDSHAKE_TIMEOUT = 5.0


class _Handshake(NamedTuple):
    cipher: str | None
    client_err: OSError | None
    server_err: OSError | None
    #: False when the server thread was still running after the join, so ``server_err`` is unread.
    #: Read BEFORE ``server_err``, so a thread that finishes between the two reads is not mistaken
    #: for one that finished with no error.
    server_done: bool
    #: True only once the server's ``wrap_socket`` returned: the server COMPLETED the handshake.
    server_completed: bool


def _drive_handshake(
    server_ctx: ssl.SSLContext,
    client_ctx: ssl.SSLContext,
    *,
    client_cert: tuple[Path, Path] | None,
    server_hostname: str = "localhost",
    label: str = "",
) -> _Handshake:
    """Drive a REAL TLS handshake over a loopback socket using ``server_ctx`` (the exact context the serve
    path builds via :func:`build_api_ssl_context`), and return both sides' view of it.
    ``client_cert`` presents a client cert (mTLS). ``server_hostname`` is the name the client verifies
    against -- it must be a SAN of the server's certificate, so the minted-pair arms pass ``[api].host``
    rather than the ``localhost`` default. ``label`` names the probe in a failure.

    A CLIENT TIMEOUT FAILS THE TEST HERE, and is never returned as an error. ``TimeoutError``
    subclasses ``OSError``, so a caller that read any ``OSError`` as a refusal would pass a negative
    test of a security control on a runner stall, a server that never answered, while proving nothing.
    ``pytest.fail`` raises an exception that no ``except OSError`` or ``pytest.raises(OSError)``
    catches. The same limit applies to the wait for the server thread. A stalled server shows as the
    client's timeout only while the client is waiting for it."""
    import socket
    import threading

    if client_cert is not None:
        client_ctx.load_cert_chain(certfile=str(client_cert[0]), keyfile=str(client_cert[1]))
    lsock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    lsock.bind(("127.0.0.1", 0))
    lsock.listen(1)
    host, port = lsock.getsockname()
    server_err: list[OSError] = []
    server_completed: list[bool] = []

    def _serve_once() -> None:
        try:
            raw, _ = lsock.accept()
        except OSError:
            return
        try:
            ss = server_ctx.wrap_socket(raw, server_side=True)  # the handshake
        except (
            OSError
        ) as exc:  # a handshake refusal (e.g. missing/invalid client cert) — the real signal
            server_err.append(exc)
            raw.close()
            return
        server_completed.append(True)
        # Handshake OK: a one-byte ping-pong so the client does not RST-close before the server finishes
        # the handshake (a Windows race that would masquerade as a handshake failure). Post-handshake
        # teardown aborts are ignored — only a handshake refusal is the signal.
        try:
            ss.sendall(b"1")
            ss.recv(16)
        except OSError:
            pass
        finally:
            try:  # noqa: SIM105
                ss.close()
            except OSError:
                pass

    t = threading.Thread(target=_serve_once, daemon=True)
    t.start()
    client_cipher: str | None = None
    client_err: OSError | None = None
    timeout = _HANDSHAKE_TIMEOUT
    try:
        with socket.create_connection((host, port), timeout=timeout) as raw:  # noqa: SIM117
            with client_ctx.wrap_socket(raw, server_hostname=server_hostname) as cs:
                cipher = cs.cipher()
                client_cipher = cipher[0] if cipher else None
                cs.recv(
                    16
                )  # wait for the server's ping so we don't close before it exits the handshake
                cs.sendall(b"ok")
    except (
        OSError
    ) as exc:  # ssl.SSLError subclasses OSError; a server-side abort surfaces as OSError too
        client_err = exc
    finally:
        t.join(timeout=timeout)
        lsock.close()
    server_done = not t.is_alive()  # first, before the reads it vouches for
    if isinstance(client_err, TimeoutError):
        pytest.fail(
            f"{label + ': ' if label else ''}the client timed out during the connect, the "
            f"handshake or the ping wait ({client_err!r}), so the test fails. This does not show "
            "whether the server refused the peer. Server view when read: "
            f"error={(server_err[0] if server_err else None)!r}, "
            f"completed={bool(server_completed)}, thread finished={server_done}"
        )
    return _Handshake(
        client_cipher,
        client_err,
        server_err[0] if server_err else None,
        server_done,
        bool(server_completed),
    )


def _handshake(
    server_ctx: ssl.SSLContext,
    client_ctx: ssl.SSLContext,
    *,
    client_cert: tuple[Path, Path] | None,
    server_hostname: str = "localhost",
) -> str | None:
    """:func:`_drive_handshake`, returning the negotiated cipher name on success and raising the
    refusal otherwise. A refusal may surface on EITHER side (TLS 1.3: the client can finish before
    the server validates the peer cert, so a missing-client-cert rejection appears server-side, and a
    rejected client sees an alert or a connection reset). The client's error is raised first. A
    caller that needs the server's view of a refusal uses :func:`_refused_handshake`."""
    seen = _drive_handshake(
        server_ctx, client_ctx, client_cert=client_cert, server_hostname=server_hostname
    )
    if seen.client_err is not None:
        raise seen.client_err
    if seen.server_err is not None:
        raise seen.server_err
    return seen.cipher


def _require_the_server_view(seen: _Handshake) -> None:
    """Fail unless the server thread finished, either refusing or completing, so a caller reading
    ``server_err`` reads the server's actual verdict and not an empty slot."""
    if not seen.server_done:
        pytest.fail(
            f"the server thread was still running, so its view may be incomplete ({seen!r})"
        )
    if seen.server_err is None and not seen.server_completed:
        pytest.fail(f"the server thread ended with neither a refusal nor a handshake ({seen!r})")


def _refused_handshake(
    server_ctx: ssl.SSLContext,
    client_ctx: ssl.SSLContext,
    *,
    client_cert: tuple[Path, Path] | None,
    expect: tuple[type[ssl.SSLError], str],
    verify_code: int | None = None,
) -> None:
    """Drive a handshake the SERVER must refuse, and assert the server's error is ``expect``: an
    instance of its type, carrying its OpenSSL ``reason``, and ``verify_code`` where given.

    The server's error is the refusal evidence. The client's view of the same refusal is not
    stable: measured on CPython 3.14 / OpenSSL 3.5 on Windows, a refused mTLS client saw either the
    server's alert or a bare ``ConnectionResetError``, while the server's error held one reason
    across runs. So the client's error is only reported, never asserted on."""
    seen = _drive_handshake(server_ctx, client_ctx, client_cert=client_cert)
    _require_the_server_view(seen)
    if seen.server_completed:
        pytest.fail(f"the server completed the handshake it had to refuse ({seen!r})")
    kind, reason = expect
    assert isinstance(seen.server_err, kind), seen
    assert getattr(seen.server_err, "reason", None) == reason, seen
    if verify_code is not None:
        assert isinstance(seen.server_err, ssl.SSLCertVerificationError), seen
        assert seen.server_err.verify_code == verify_code, seen


def _strict_ca_and_leaf(tmp_path: Path) -> tuple[Path, Path, Path]:
    """A RFC 5280-conformant CA + a localhost leaf (serverAuth+clientAuth EKU) that pass the
    ``VERIFY_X509_STRICT`` flag ``build_api_ssl_context`` ORs on. Returns ``(ca_pem, leaf_cert, leaf_key)``;
    the single leaf serves as BOTH the server cert and (for mTLS) the client cert, and the CA PEM is the
    shared trust anchor for both directions."""
    ca_key = ec.generate_private_key(ec.SECP256R1())
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "MEFOR Test CA")])
    nb = datetime.datetime(2020, 1, 1, tzinfo=datetime.UTC)
    na = datetime.datetime(2040, 1, 1, tzinfo=datetime.UTC)
    ca_cert = (
        x509.CertificateBuilder()
        .subject_name(ca_name)
        .issuer_name(ca_name)
        .public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(nb)
        .not_valid_after(na)
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .add_extension(
            x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key()), critical=False
        )
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                key_cert_sign=True,
                crl_sign=True,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .sign(ca_key, hashes.SHA256())
    )
    leaf_key = ec.generate_private_key(ec.SECP256R1())
    leaf_cert = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")]))
        .issuer_name(ca_cert.subject)
        .public_key(leaf_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(nb)
        .not_valid_after(na)
        .add_extension(x509.SubjectAlternativeName([x509.DNSName("localhost")]), critical=False)
        .add_extension(
            x509.ExtendedKeyUsage(
                [ExtendedKeyUsageOID.SERVER_AUTH, ExtendedKeyUsageOID.CLIENT_AUTH]
            ),
            critical=False,
        )
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()), critical=False
        )
        .sign(ca_key, hashes.SHA256())
    )
    ca_pem = tmp_path / "ca.pem"
    leaf_c = tmp_path / "leaf-c.pem"
    leaf_k = tmp_path / "leaf-k.pem"
    ca_pem.write_bytes(ca_cert.public_bytes(serialization.Encoding.PEM))
    leaf_c.write_bytes(leaf_cert.public_bytes(serialization.Encoding.PEM))
    leaf_k.write_bytes(
        leaf_key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    return ca_pem, leaf_c, leaf_k


def _verifying_client_ctx(ca: Path) -> ssl.SSLContext:
    ctx = ssl.create_default_context(ssl.Purpose.SERVER_AUTH, cafile=str(ca))
    # THE FLOOR IS PINNED RATHER THAN INHERITED, AND THE PIN IS A RUNTIME NO-OP. Measured on
    # CPython 3.14.6 / OpenSSL 3.5.7: `ssl.create_default_context().minimum_version` is ALREADY
    # `TLSVersion.TLSv1_2` (771). Python 3.10 made `PROTOCOL_TLS`, `PROTOCOL_TLS_CLIENT` and
    # `PROTOCOL_TLS_SERVER` use TLS 1.2 as their minimum version, `create_default_context` builds a
    # `PROTOCOL_TLS_CLIENT` context, and this project requires >=3.14 -- so the line below assigns
    # the value that was already there. What it buys is the guarantee being STATED IN THE SOURCE
    # instead of inherited from an interpreter default.
    #
    # WHY THAT MATTERS HERE: CodeQL's `py/insecure-protocol` model hardcodes the PRE-3.10 answer.
    # `SslDefaultContextCreation.getProtocol` in the query's own Ssl.qll returns TLSv1 and TLSv1_1
    # among the versions `create_default_context` allows, and a static analyser cannot read the
    # runtime default -- so the single `wrap_socket` call these client contexts reach (then inside
    # `_handshake`, now inside `_drive_handshake`) was reported HIGH, naming all three as sources.
    # `ContextSetVersion` in that same model makes
    # `ctx.minimum_version = ssl.TLSVersion.TLSv1_2` a ProtocolRestriction over every version
    # `lessThan` it, clearing exactly those two bits, and it is the remediation the rule's own help
    # page prescribes. So this is ADR 0034's `Fix` disposition, not another dismissal.
    #
    # Nothing in this file wants a weak client. The tests that MEASURE a refused protocol build
    # their own context (see messagefoundry/config/tls_probe.py for the one place that deliberately
    # offers 1.0/1.1, and ADR 0034's 2026-07-29 amendment for why that one is a `won't fix`).
    # Other contexts in this file that are used as clients point back here where they carry the
    # same pin.
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    return ctx


#: Key-exchange groups OUTSIDE `APPROVED_KEX_GROUPS` that a client can pin via `set_ecdh_curve`.
#: `x448` and the hybrid ML-KEM groups are deliberately absent — they are TLS groups but not EC curve
#: NAMES, so `set_ecdh_curve` raises on them and this technique cannot measure them (the hybrids are
#: measured with the openssl CLI in tests/test_tls_hybrid_kex.py).
_NON_APPROVED_KEX_PROBES = (
    "X25519",
    "ffdhe2048",
    "ffdhe3072",
    "secp224r1",
    "sect571r1",
)

#: The classical approved groups, spelled for `set_ecdh_curve` — `prime256v1`, never `secp256r1` (the
#: group-list alias and the EC curve name differ for exactly this curve). The hybrids cannot be.
_APPROVED_KEX_PROBES = ("secp384r1", "prime256v1", "secp521r1")


#: OpenSSL ``verify_code`` values a refusal is pinned to: ``X509_V_ERR_DEPTH_ZERO_SELF_SIGNED_CERT``
#: (a self-signed certificate no anchor names) and ``X509_V_ERR_IP_ADDRESS_MISMATCH`` (an IP literal
#: the certificate does not carry), and ``X509_V_ERR_HOSTNAME_MISMATCH`` (a DNS name it does not).
_X509_V_ERR_DEPTH_ZERO_SELF_SIGNED_CERT = 18
_X509_V_ERR_HOSTNAME_MISMATCH = 62
_X509_V_ERR_IP_ADDRESS_MISMATCH = 64

#: The server's reasons for refusing a client's key-exchange group. Only measured reasons belong
#: here (``NO_SUITABLE_KEY_SHARE``: a TLS 1.3 server pinned to one curve, a client pinned to another),
#: because each one turns a server error into "the group policy refused it".
_SERVER_GROUP_REFUSALS = frozenset({"NO_SUITABLE_KEY_SHARE"})

_KEX_ACCEPTED = "accepted"
#: The client's own OpenSSL refused to offer the group, so the server's policy never ran.
_KEX_CLIENT_CANNOT_OFFER = "client cannot offer"


def _kex_group_verdict(server_ctx: ssl.SSLContext, ca: Path, group: str) -> str:
    """What happens when a client offering ONLY ``group`` dials ``server_ctx``: ``"accepted"``,
    ``"server refused: <reason>"``, or ``"client cannot offer"``.

    Anything else fails the test. An EOF, a reset or ``UNEXPECTED_MESSAGE`` says the peer went away,
    not why, so it is never read as a refusal of the group."""
    client = _verifying_client_ctx(ca)
    # A ValueError here is a bug in this test's group table, not a finding — let it raise loudly rather
    # than degrade into "not accepted", which would silently manufacture the result we want.
    client.set_ecdh_curve(group)
    seen = _drive_handshake(server_ctx, client, client_cert=None, label=group)
    _require_the_server_view(seen)
    if seen.client_err is None and seen.server_err is None and seen.cipher:
        return _KEX_ACCEPTED
    server_reason = getattr(seen.server_err, "reason", None)
    if isinstance(seen.server_err, ssl.SSLError) and server_reason in _SERVER_GROUP_REFUSALS:
        return f"server refused: {server_reason}"
    client_reason = getattr(seen.client_err, "reason", None)
    if isinstance(seen.client_err, ssl.SSLError) and client_reason == "NO_SUITABLE_GROUPS":
        return _KEX_CLIENT_CANNOT_OFFER
    pytest.fail(
        f"{group}: no recognised group refusal on either side ({seen!r}; {ssl.OPENSSL_VERSION})"
    )


@PY315_TLS_TRIPWIRE
def test_which_kex_groups_the_built_context_actually_accepts(tmp_path: Path) -> None:
    """MEASURE the built context's key-exchange groups (ASVS 11.6.2).

    This replaces a test that asserted the opposite of the truth and stayed green by skipping. It read:
    "a client offering ONLY ffdhe2048 ... shares no key-exchange group with the pinned server, so the
    handshake is refused — runtime enforcement". It reached that assertion only through client-side
    ``set_groups``, a **Python 3.15** API, so on every interpreter this project runs on it hit
    ``pytest.skip``. And the claim was false: measured, this context ACCEPTS ffdhe2048, because
    ``harden_kex_groups`` pins nothing. A skip was concealing a wrong assertion, which is worse than no
    test — ADR 0092 §4(b) cited it as proof.

    ``set_ecdh_curve`` is the API that does exist, and it genuinely constrains the TLS 1.3
    ``supported_groups``: verified separately that a server pinned to ``prime256v1`` refuses a client
    pinned to ``secp384r1`` (``NO_SUITABLE_KEY_SHARE``) while the unpinned control accepts it. Each
    handshake offers one group. This test covers only the groups in ``_APPROVED_KEX_PROBES`` and
    ``_NON_APPROVED_KEX_PROBES``, so it does not list every group the server accepts. A group the
    client's own OpenSSL will not offer is read as "client cannot offer", never as the server's
    refusal (see the weak-curve arms below).

    Asserted as INVARIANTS, not as an exact table: the accepted set comes from the linked OpenSSL's
    default group list and a CI leg may link a different build. What must hold is that every PROBED
    approved group gets in, which is the classical ``secp384r1``, ``prime256v1`` and ``secp521r1`` only (the hybrids
    cannot be probed this way; tests/test_tls_hybrid_kex.py covers them). Else the server is
    over-restricted, or the harness is broken, and the second assertion would pass for the wrong
    reason. And *some* non-approved group must get in, proving the approved list is not enforced. The assertions on the verdicts print the measured table when they
    fail. A probe that fails first does not.

    Mutation: make ``_kex_group_verdict`` return "accepted" unconditionally. Red — the "genuinely weak curves
    stay out" assertions fail, so a probe that cannot distinguish anything is caught.
    """
    ca, cert, key = _strict_ca_and_leaf(tmp_path)
    server_ctx = build_api_ssl_context(
        ApiSettings(tls_cert_file=str(cert), tls_key_file=str(key), tls_min_version="1.3")
    )

    # Positive control first: a default client must negotiate a forward-secret TLS 1.3 suite at all.
    cipher = _handshake(server_ctx, _verifying_client_ctx(ca), client_cert=None)
    assert cipher and cipher.startswith("TLS_")

    approved = {g: _kex_group_verdict(server_ctx, ca, g) for g in _APPROVED_KEX_PROBES}
    non_approved = {g: _kex_group_verdict(server_ctx, ca, g) for g in _NON_APPROVED_KEX_PROBES}
    table = f"approved={approved} non_approved={non_approved}"

    assert all(v == _KEX_ACCEPTED for v in approved.values()), (
        f"the built context refuses an APPROVED group — {table}"
    )

    # The residual of record: the approved list is NOT enforced, because a group outside it gets in.
    leaked = sorted(g for g, v in non_approved.items() if v == _KEX_ACCEPTED)
    assert leaked, (
        "no non-approved key-exchange group was accepted, so the built context now DOES constrain "
        "groups to the approved list. That is an improvement, not a test failure — re-score ASVS "
        f"11.6.2, update docs/PHI.md §4 and the register, then tighten this test. {table}"
    )

    # ...and the two weak-curve probes must not read as accepted. WHAT THESE TWO ARMS DO NOT SHOW:
    # the PR's author measured both verdicts as "client cannot offer" on CPython 3.14 / OpenSSL 3.5.
    # In each probe, the client's only group is one of these curves, and that client fails before
    # the server's group policy runs. So this does not show that the server refuses either curve,
    # and it does not test a client that offers other groups too, or a TLS 1.2 handshake. An
    # "accepted" verdict needs investigating. A server-side test is still to be written.
    assert non_approved["secp224r1"] != _KEX_ACCEPTED, (
        f"secp224r1 (112-bit security strength) was accepted — {table}"
    )
    assert non_approved["sect571r1"] != _KEX_ACCEPTED, (
        f"a binary-field curve was accepted — {table}"
    )


def test_the_kex_probe_reads_a_server_group_refusal_by_its_reason(tmp_path: Path) -> None:
    """The control for ``_kex_group_verdict``'s server-refusal branch: a server pinned to one curve,
    probed with another, is read as the server's refusal for that reason, and probed with its own
    curve, as accepted. Without this, the branch the probe exists for is never shown to fire."""
    ca, cert, key = _strict_ca_and_leaf(tmp_path)
    server_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server_ctx.load_cert_chain(cert, key)
    server_ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    server_ctx.set_ecdh_curve("prime256v1")
    assert _kex_group_verdict(server_ctx, ca, "prime256v1") == _KEX_ACCEPTED
    assert _kex_group_verdict(server_ctx, ca, "secp384r1") in {
        f"server refused: {reason}" for reason in _SERVER_GROUP_REFUSALS
    }


@pytest.mark.parametrize(
    ("seen", "message"),
    [
        (_Handshake(None, None, None, False, False), "still running"),
        (_Handshake(None, ConnectionResetError(), None, True, False), "neither a refusal"),
        (_Handshake("TLS_AES_128_GCM_SHA256", None, None, True, True), "completed the handshake"),
    ],
)
def test_a_refusal_helper_fails_unless_the_server_refused(
    seen: _Handshake, message: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Branches the injected stall below does not reach: a server whose view was never read, a server
    that ended with neither verdict, and a server that completed the handshake. None may pass a
    refusal arm.

    Mutation: delete either check in ``_require_the_server_view``, or the completed check in
    ``_refused_handshake``. Red: rows 2 and 3 reach the type assertion. Row 1 is stopped by the other
    check, with a message that does not match, so it does not show that the ``server_done`` check is
    needed."""
    monkeypatch.setattr(sys.modules[__name__], "_drive_handshake", lambda *_a, **_k: seen)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2  # pinned floor -- see _verifying_client_ctx
    with pytest.raises(pytest.fail.Exception, match=message):
        _refused_handshake(ctx, ctx, client_cert=None, expect=(ssl.SSLError, "ANY"))


@pytest.mark.parametrize("helper", ["_handshake", "_refused_handshake", "_kex_group_verdict"])
def test_a_stalled_handshake_fails_the_test_rather_than_reading_as_a_refusal(
    helper: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The guard under every negative handshake in this file: a server that accepts the connection
    and never answers raises ``TimeoutError`` on the client, an ``OSError``, and once the client
    hangs up the server raises ``SSLEOFError``, an ``ssl.SSLError``. Before this guard the
    ``OSError`` refusal arms passed on that, and a probe reading any ``ssl.SSLError`` as a refusal
    would too. Each helper a negative arm uses must fail the test, naming the timeout.

    Mutation: drop the ``TimeoutError`` check in ``_drive_handshake``. Red: every row, because the
    failure is not the ``pytest.fail`` this test matches."""
    import socket

    ca, cert, key = _strict_ca_and_leaf(tmp_path)
    server_ctx = build_api_ssl_context(ApiSettings(tls_cert_file=str(cert), tls_key_file=str(key)))

    def _never_answers(raw: socket.socket, **_kw: object) -> ssl.SSLSocket:
        # Read the ClientHello and write nothing until the client hangs up. A Windows hang-up can
        # arrive as a reset rather than EOF; either way the client has gone, which is all this waits for.
        with contextlib.suppress(ConnectionError):
            while raw.recv(4096):
                pass
        # The shape a real server raises on that hang-up, reason included.
        eof = ssl.SSLEOFError("EOF occurred in violation of protocol")
        eof.reason = "UNEXPECTED_EOF_WHILE_READING"
        raise eof

    monkeypatch.setattr(server_ctx, "wrap_socket", _never_answers)
    monkeypatch.setattr(sys.modules[__name__], "_HANDSHAKE_TIMEOUT", 0.5)
    with pytest.raises(
        pytest.fail.Exception,
        match="the client timed out during the connect, the handshake or the ping wait",
    ):
        if helper == "_handshake":
            _handshake(server_ctx, _verifying_client_ctx(ca), client_cert=None)
        elif helper == "_refused_handshake":
            _refused_handshake(
                server_ctx,
                _verifying_client_ctx(ca),
                client_cert=None,
                expect=(ssl.SSLError, "PEER_DID_NOT_RETURN_A_CERTIFICATE"),
            )
        else:
            _kex_group_verdict(server_ctx, ca, "secp384r1")


def test_real_mutual_tls_handshake_on_built_context(tmp_path: Path) -> None:
    # A REAL mutual-TLS handshake against the exact server context the serve path builds (CERT_REQUIRED via
    # tls_client_ca_file). A client presenting the trusted cert completes; a client presenting NO cert is
    # refused by the server. This is the handshake-level integration the core shipment left as unit-only.
    ca, cert, key = _strict_ca_and_leaf(tmp_path)
    server_ctx = build_api_ssl_context(
        ApiSettings(tls_cert_file=str(cert), tls_key_file=str(key), tls_client_ca_file=str(ca))
    )
    assert server_ctx.verify_mode == ssl.CERT_REQUIRED
    # Positive: the client presents the trusted leaf cert → mutual handshake succeeds.
    cipher = _handshake(server_ctx, _verifying_client_ctx(ca), client_cert=(cert, key))
    assert cipher
    # Negative: no client cert → the server (CERT_REQUIRED) refuses the handshake, for that reason.
    _refused_handshake(
        server_ctx,
        _verifying_client_ctx(ca),
        client_cert=None,
        expect=(ssl.SSLError, "PEER_DID_NOT_RETURN_A_CERTIFICATE"),
    )


# --- BACKLOG #1181 (ASVS 12.3.5): the three arms the mutual-TLS test above leaves open -------------
#
# That test covers trusted-cert-completes and no-cert-refused. The cell's severity turns on a claim
# those two arms cannot settle: that the proxy→engine hop is CLOSABLE TODAY by setting
# `[api].tls_client_ca_file`. Three things were missing. (1) An unconfigured issuer: presenting SOME
# certificate must not be enough. (2) The causation control -- without it a refusal is consistent with
# a harness that refuses everything, so the same harness must ADMIT the uncertificated peer once the
# client CA is dropped. (3) Reachability in the topology the setting is actually about (Posture B).


def test_a_client_certificate_the_configured_ca_did_not_sign_is_refused(tmp_path: Path) -> None:
    ca, cert, key = _strict_ca_and_leaf(tmp_path)
    stranger_cert, stranger_key = _self_signed(tmp_path)  # a different issuer entirely
    server_ctx = build_api_ssl_context(
        ApiSettings(tls_cert_file=str(cert), tls_key_file=str(key), tls_client_ca_file=str(ca))
    )
    # The server's own verification of the presented chain is the refusal, not a reset or a stall.
    _refused_handshake(
        server_ctx,
        _verifying_client_ctx(ca),
        client_cert=(stranger_cert, stranger_key),
        expect=(ssl.SSLCertVerificationError, "CERTIFICATE_VERIFY_FAILED"),
        # Refused because no configured anchor issued it, not for a validity, purpose or strict
        # defect, which share the generic reason above.
        verify_code=_X509_V_ERR_DEPTH_ZERO_SELF_SIGNED_CERT,
    )


def test_dropping_the_client_ca_admits_the_same_uncertificated_peer(tmp_path: Path) -> None:
    """The causation control for the refusal above: the client CA is what refuses, not the harness.

    Without this arm, "no client cert is refused" is equally consistent with a bad port, an unreadable
    anchor or a broken server key -- every one of which also refuses, and every one of which would
    read as "mTLS works".
    """
    ca, cert, key = _strict_ca_and_leaf(tmp_path)
    no_client_ca = build_api_ssl_context(
        ApiSettings(tls_cert_file=str(cert), tls_key_file=str(key))
    )
    assert no_client_ca.verify_mode == ssl.CERT_NONE
    assert _handshake(no_client_ca, _verifying_client_ctx(ca), client_cert=None)  # admitted


def test_mtls_is_reachable_under_a_declared_upstream_terminator(tmp_path: Path) -> None:
    """Posture B plus an operator certificate plus a client CA is a VALID, VERIFYING configuration.

    `test_the_upstream_terminator_topology_keeps_the_host_prefix_without_minting` pins the other half:
    with no operator certificate, `ensure_api_tls_material` mints nothing, because serving https
    underneath a proxy that speaks plaintext would break the proxy's own hop. Read alone, that says the
    mTLS `[api].proxy_intra_service_auth = "mtls"` names is unreachable exactly where it is declared.
    It is not -- the operator-supplied branch sits ABOVE the no-mint one, so a site that wants the
    engine itself to verify the proxy's certificate can have it. The handshake is not repeated here;
    `test_real_mutual_tls_handshake_on_built_context` owns that arm.
    """
    ca, cert, key = _strict_ca_and_leaf(tmp_path)
    api = ApiSettings(
        tls_terminated_upstream=True,
        trusted_proxies=["10.0.0.9"],
        proxy_intra_service_auth="mtls",
        proxy_tls_min_version="1.2",
        tls_cert_file=str(cert),
        tls_key_file=str(key),
        tls_client_ca_file=str(ca),
    )
    assert ensure_api_tls_material(api, state_dir=tmp_path) == (str(cert), str(key))
    assert build_api_ssl_context(api).verify_mode == ssl.CERT_REQUIRED


def test_no_value_of_the_declaration_changes_the_listener(tmp_path: Path) -> None:
    """THE SUCCESSOR ABSENCE CLAIM for ASVS 12.3.5, pinned in code.

    The cell's original claim was "nothing branches on WHICH value is set". A startup diagnostic now
    does (see the Posture-B coherence warning above), so that claim would start matching for a reason
    that is not a control. The claim that survives, and that actually decides the verdict, is: **no
    value of `proxy_intra_service_auth` changes what the listener accepts.**
    """
    cert, key = _self_signed(tmp_path)
    verify_modes = {
        build_api_ssl_context(
            ApiSettings(
                tls_cert_file=str(cert), tls_key_file=str(key), proxy_intra_service_auth=mode
            )
        ).verify_mode
        for mode in ("none", "mtls", "network", "shared_secret")
    }
    assert verify_modes == {ssl.CERT_NONE}, (
        "a value of proxy_intra_service_auth changed the listener's peer verification — the setting "
        "is documented as an attestation, so this is either a new control that needs documenting or "
        "an accident"
    )


# NOTE (residual, honest scope): a full uvicorn-on-a-real-socket mTLS handshake through the serve path
# (build_api_ssl_context wired into a live uvicorn bind) is a CI/infra-bound integration left to the
# windows-service-smoke / TLS CI legs — the handshake logic above exercises the SAME server context the
# serve path builds, so the drift it would catch is the uvicorn wiring, not the TLS policy itself.


# --- #1026: `public_origin` is REQUIRED in the declared-terminator PHI posture -------------------
#
# The ASVS 12.1.1 TLS-floor probe's gate has FOUR conditions; the comment above it named THREE and
# asserted every other posture "never reaches here". The undocumented fourth was `public_origin`,
# and the only thing that required `public_origin` was itself gated on `serve_ui`. So with the
# console OFF, a PHI instance behind a declared terminator under `enforce` started with the probe
# silently inert and nothing reported the skip.
#
# The same block already refuses twice for exactly this shape: it returns 2 when the probe's
# MECHANISM is missing ("a check that degrades to a no-op ... reports success forever afterwards")
# and on unreachable ("a gate that is trivially defeated is not a gate"). Owner ruling 2026-08-14:
# require it regardless of `serve_ui`.


def _posture_probe_toml(
    tmp_path: Path,
    *,
    public_origin: str | None,
    serve_ui: bool,
    enforcement: str = "enforce",
    relax_phi_gates: bool = False,
) -> None:
    """The declared-terminator PHI posture under `enforce`, with the console and `public_origin`
    varied independently -- which is the pair the defect coupled."""
    _posture_b_toml(
        tmp_path,
        intra="mtls",
        floor="1.2",
        enforcement=enforcement,
        relax_phi_gates=relax_phi_gates,
        public_origin=public_origin,
    )
    path = tmp_path / "messagefoundry.toml"
    body = path.read_text(encoding="utf-8")
    # The console is `[security].serve_web_console` on the AUTHORED surface; `[api].serve_ui` is the
    # internal settings name and ADR 0118 retired the authored form outright. Writing the wrong one
    # here refused with a clear message rather than silently ignoring it, which is the config surface
    # behaving well -- and a reminder that the internal name and the authored key are not the same.
    body = body.replace(
        "security.block_unlisted_outbound = true\n",
        f"security.serve_web_console = {'true' if serve_ui else 'false'}\n"
        "security.block_unlisted_outbound = true\n",
        1,
    )
    if public_origin is not None:
        body = body.replace("[api]\n", f'[api]\npublic_origin = "{public_origin}"\n', 1)
    path.write_text(body, encoding="utf-8")


def test_phi_behind_a_declared_terminator_refuses_without_public_origin_console_OFF(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """THE DEFECT. With `serve_ui` false nothing required `public_origin`, so this posture started
    and the 12.1.1 probe never ran -- silently."""
    _posture_probe_toml(tmp_path, public_origin=None, serve_ui=False)
    assert _run_posture_b(tmp_path, monkeypatch, env="prod") == 2
    err = capsys.readouterr().err
    # The remediation names the OPERATOR-FACING key, not the internal field. It used to say
    # `[api].public_origin`, which ADR 0118 relocated and the loader REJECTS -- see the pinning
    # test below (BACKLOG #1026).
    assert "web_console_public_address" in err
    assert "12.1.1" in err, "the refusal must name the control it protects, not just the setting"


def test_the_refusal_does_not_depend_on_the_console(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """The console-ON arm refused before #1026 too. Pinning both arms is what makes the fix a
    property of the POSTURE rather than of an unrelated console setting."""
    _posture_probe_toml(tmp_path, public_origin=None, serve_ui=True)
    assert _run_posture_b(tmp_path, monkeypatch, env="prod") == 2
    assert "web_console_public_address" in capsys.readouterr().err


def test_a_non_enforcing_instance_is_not_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """POSITIVE CONTROL, and the one that stops this becoming a blanket refusal: the scope is the
    posture the requirement is about, so SOME posture must still start with no `public_origin`.

    That used to be a synthetic-data instance. BACKLOG #1279 removed the data class, so the scope
    narrowing this control exercises is now the enforcement dial -- which is the only one left, and
    therefore the only thing that can prove the refusal is scoped at all."""
    _posture_probe_toml(
        tmp_path, public_origin=None, serve_ui=False, enforcement="warn", relax_phi_gates=True
    )
    rc = _run_posture_b(tmp_path, monkeypatch, env="prod")
    assert rc != 2 or "public_origin" not in capsys.readouterr().err


def test_the_refusal_names_a_key_the_loader_actually_accepts() -> None:
    """BACKLOG #1026: the refusal handed the operator a remediation that fails at load.

    `[api].public_origin` is the INTERNAL field this code reads. ADR 0118 relocated the
    operator-facing key to `[security].web_console_public_address` and REJECTS the old spelling as
    file or env input, so an operator who did what the refusal said got "unrecognized config key(s)"
    on the next start. A hard refusal naming an unusable fix is worse than one naming none: it costs
    a restart cycle to discover and it reads as authoritative, because it comes from the gate itself.

    PINNED AGAINST THE RELOCATION MAP RATHER THAN AGAINST A STRING LITERAL. Asserting the message
    contains some remembered spelling would pass just as well after a future relocation moved the key
    again -- the two would drift apart silently, which is the defect this test exists to stop. So the
    expected key is READ FROM `_RELOCATED_TO_SECURITY`, and a relocation that is not mirrored in the
    message reds here.
    """
    from messagefoundry.config.settings import _RELOCATED_TO_SECURITY

    expected = _RELOCATED_TO_SECURITY[("api", "public_origin")]
    src = (Path(__file__).resolve().parents[1] / "messagefoundry" / "__main__.py").read_text(
        encoding="utf-8"
    )
    # The 12.1.1 refusal block, located by the control it names rather than by a line number.
    marker = "the ASVS 12.1.1 TLS-floor "
    assert marker in src, "the 12.1.1 refusal moved; re-anchor this test on the control it names"
    start = src.index(marker)
    block = src[max(0, start - 600) : start + 600]
    assert expected in block, (
        f"the ASVS 12.1.1 refusal does not name {expected!r}, the key the loader accepts. "
        "_RELOCATED_TO_SECURITY says that is where [api].public_origin moved, so a message naming "
        "the old spelling tells an operator to write a key that is REFUSED at load."
    )
    assert "[api].public_origin" not in block, (
        "the refusal still names the relocated spelling, which the loader rejects as file or env "
        "input. Name the [security] key instead."
    )


# --- vault BACKLOG #3538: a re-encrypting proxy is probed and owes the floor attestation ----------
#
# The shape: [api].trusted_proxies set, no declared terminator, and an operator tls_cert_file. The
# loader refuses trusted_proxies without one of the other two (BACKLOG #2055), so a fixture with no
# operator certificate fails at load and proves nothing about these gates. The browser's TLS ends at
# that proxy just as it does behind a terminator. The batch 253 Manager decided, under the driver
# rule, that the ASVS 12.1.1 probe and the proxy_tls_min_version attestation cover it too (#3475
# question 1). That is a Manager decision, not an owner ruling on the substance.


class _RecordingProbe:
    """A TlsFloorProbe stand-in that records the origin it was asked to dial."""

    def __init__(self, ok: bool) -> None:
        self.ok = ok
        self.dialled: list[str] = []

    def __call__(self, origin: str) -> _RecordingProbe:
        self.dialled.append(origin)
        return self

    def describe(self) -> str:
        return "stubbed probe (test)" if self.ok else "stubbed probe (test): TLS 1.0 accepted"


def _reencrypting_proxy_toml(
    tmp_path: Path,
    *,
    floor: str | None,
    loopback: bool = False,
    enforcement: str | None = None,
    public_origin: str | None = "https://mefor.example.org",
) -> None:
    """The trusted_proxies-only shape, every other exposure gate pre-satisfied as in
    ``_posture_b_toml``."""
    _posture_b_toml(
        tmp_path,
        floor=floor,
        loopback=loopback,
        enforcement=enforcement,
        public_origin=public_origin,
        cert=_self_signed(tmp_path),
        terminator=False,
    )


def _run_reencrypting(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, probe: _RecordingProbe
) -> int:
    # The fixture serves an operator certificate, so _run_posture_b attests revocation (ADR 0078).
    return _run_posture_b(tmp_path, monkeypatch, env="prod", probe=probe)


def test_reencrypting_proxy_shape_loads_without_a_terminator(tmp_path: Path) -> None:
    """The precondition for every test below: the fixture is the shape the row names."""
    from messagefoundry.config.settings import load_settings

    _reencrypting_proxy_toml(tmp_path, floor="1.2")
    api = load_settings(config_path=tmp_path / "messagefoundry.toml", environ={}).api
    assert api.trusted_proxies and not api.tls_terminated_upstream and api.tls_enabled


def test_reencrypting_proxy_off_loopback_refuses_without_the_floor_attestation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _reencrypting_proxy_toml(tmp_path, floor=None)
    probe = _RecordingProbe(ok=True)
    assert _run_reencrypting(tmp_path, monkeypatch, probe) == 2
    err = capsys.readouterr().err
    # Other gates also exit 2; the message pins that THIS one refused.
    assert "without [api].proxy_tls_min_version" in err
    assert "[api].trusted_proxies" in err
    # It refuses before the probe dials anything: cheap config refusals come first.
    assert probe.dialled == []


@pytest.mark.parametrize(
    ("loopback", "enforcement"), [(True, None), (False, "warn")], ids=["loopback", "warn"]
)
def test_reencrypting_proxy_warns_without_the_floor_attestation(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    loopback: bool,
    enforcement: str | None,
) -> None:
    # Same split as the terminator gate: on loopback or under warn it warns, and only off loopback
    # under enforce does it refuse.
    _reencrypting_proxy_toml(tmp_path, floor=None, loopback=loopback, enforcement=enforcement)
    assert _run_reencrypting(tmp_path, monkeypatch, _RecordingProbe(ok=True)) == 0
    err = capsys.readouterr().err
    assert "warning:" in err and "without [api].proxy_tls_min_version" in err
    assert "refusing to serve" not in err


_LOOPBACK_ARMS = pytest.mark.parametrize("loopback", [False, True], ids=["offloopback", "loopback"])


@_LOOPBACK_ARMS
def test_reencrypting_proxy_is_probed_at_its_public_origin(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    loopback: bool,
) -> None:
    # The attestation is declared and the intra-service attestation is not: this shape owes only
    # the floor, so it starts. The probe must have dialled the public address, on loopback too.
    _reencrypting_proxy_toml(tmp_path, floor="1.2", loopback=loopback)
    probe = _RecordingProbe(ok=True)
    assert _run_reencrypting(tmp_path, monkeypatch, probe) == 0
    assert probe.dialled == ["https://mefor.example.org"]
    err = capsys.readouterr().err
    assert "TLS-floor probe passed" in err
    assert "proxy_intra_service_auth" not in err


def test_reencrypting_proxy_refuses_when_the_probe_fails(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _reencrypting_proxy_toml(tmp_path, floor="1.2")
    assert _run_reencrypting(tmp_path, monkeypatch, _RecordingProbe(ok=False)) == 2
    err = capsys.readouterr().err
    assert "whose TLS floor does not verify" in err and "TLS 1.0 accepted" in err


@_LOOPBACK_ARMS
def test_reencrypting_proxy_refuses_without_a_public_address(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    loopback: bool,
) -> None:
    # The #1026 rule carries over: an unset origin would silently disable the probe, so it refuses,
    # on loopback too, and the remediation names the key the loader accepts.
    _reencrypting_proxy_toml(tmp_path, floor="1.2", public_origin=None, loopback=loopback)
    probe = _RecordingProbe(ok=True)
    assert _run_reencrypting(tmp_path, monkeypatch, probe) == 2
    err = capsys.readouterr().err
    from messagefoundry.config.settings import _RELOCATED_TO_SECURITY

    assert _RELOCATED_TO_SECURITY[("api", "public_origin")] in err
    assert "12.1.1" in err and "[api].trusted_proxies" in err
    assert probe.dialled == []


def test_reencrypting_proxy_under_warn_needs_no_public_address(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    # The scope control: the probe and its origin refusal are `enforce`-only, as behind a terminator.
    _reencrypting_proxy_toml(tmp_path, floor="1.2", public_origin=None, enforcement="warn")
    probe = _RecordingProbe(ok=True)
    assert _run_reencrypting(tmp_path, monkeypatch, probe) == 0
    assert probe.dialled == []


# --- BACKLOG #1276: the engine always serves TLS -----------------------------------------------
#
# Owner ruling 2026-08-22 (option 3), superseding ADR 0143's cleartext-loopback premise. An
# operator certificate always wins; with none configured the engine mints a self-signed
# PLACEHOLDER rather than opening a cleartext socket.


def test_an_operator_certificate_always_wins_and_nothing_is_minted(tmp_path: Path) -> None:
    # POSITIVE CONTROL for every test below: the generated pair is a fallback BENEATH
    # [api].tls_cert_file, never a replacement. A site that configures its own chain must see no
    # behaviour change at all -- and must not find engine-minted files appearing in its state dir.
    api = ApiSettings(tls_cert_file="operator-cert.pem", tls_key_file="operator-key.pem")
    cert, key = ensure_api_tls_material(api, state_dir=tmp_path)
    assert (cert, key) == ("operator-cert.pem", "operator-key.pem")
    assert list(tmp_path.iterdir()) == []  # nothing minted


def test_an_operator_combined_cert_pem_still_builds_a_serving_context(tmp_path: Path) -> None:
    # THE CERT-ONLY BRANCH, END TO END. The test above sets BOTH tls_cert_file and tls_key_file, so
    # it never reaches the case where tls_key_file is None -- which is a SUPPORTED configuration
    # (ApiSettings: "the key may be in the cert PEM (tls_key_file optional)").
    #
    # The None must survive ensure_api_tls_material AND the serve path's model_copy, because
    # model_copy does not re-validate: whatever it carries reaches ssl.load_cert_chain(keyfile=...)
    # raw, and that reads a combined PEM only for None. Substituting "" raises
    # OSError [Errno 22] Invalid argument, so an operator with a combined PEM could not start the
    # engine at all. Driving the real pair of calls is what makes that reachable here.
    combined = _self_signed_combined(tmp_path)
    api = ApiSettings(tls_cert_file=str(combined))
    assert api.tls_key_file is None  # the configuration under test, before anything touches it

    material = ensure_api_tls_material(api, state_dir=tmp_path)
    assert material is not None
    cert, key = material
    assert cert == str(combined)
    serving = api.model_copy(update={"tls_cert_file": cert, "tls_key_file": key})
    ctx = build_api_ssl_context(serving)  # the regression raised OSError [Errno 22] right here
    assert ctx.minimum_version is ssl.TLSVersion.TLSv1_3
    # Pin the contract the line above depends on, so a future "or ''" cannot creep back silently.
    assert key is None
    assert serving.tls_key_file is None


def test_a_first_run_mints_a_usable_self_signed_pair(tmp_path: Path) -> None:
    api = ApiSettings()
    assert not api.tls_enabled  # the state this fallback exists for
    cert, key = ensure_api_tls_material(api, state_dir=tmp_path)
    assert Path(cert).exists() and Path(key).exists()
    # It must be loadable as a real chain, not merely present: a file that exists but cannot be
    # loaded would fail at uvicorn's socket rather than here.
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(cert, key)


def test_the_minted_certificate_names_the_bind_host(tmp_path: Path) -> None:
    # The CN/SAN must match what a client dials, or every verifying first-party client fails the
    # hostname check against the very certificate the engine just minted for them.
    api = ApiSettings()
    cert, _ = ensure_api_tls_material(api, state_dir=tmp_path)
    loaded = x509.load_pem_x509_certificate(Path(cert).read_bytes())
    common_names = [a.value for a in loaded.subject.get_attributes_for_oid(NameOID.COMMON_NAME)]
    assert api.host in common_names


def _san_entries(cert: str | Path) -> list[tuple[str, str]]:
    """The certificate's SAN as ``(kind, value)`` in certificate order: kind ``ip`` for an
    iPAddress, ``dns`` for a DNSName, and the class name for any other type, so none passes as
    either."""
    loaded = x509.load_pem_x509_certificate(Path(cert).read_bytes())
    san = loaded.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    kinds = {x509.IPAddress: "ip", x509.DNSName: "dns"}
    return [(kinds.get(type(n), type(n).__name__), str(n.value)) for n in san]


#: The three loopback names a generated certificate carries for a loopback bind (BACKLOG #5790):
#: the two loopback IP literals as iPAddress entries, which is what hostname verification of an
#: IP-literal URL matches, and ``localhost`` as a DNSName.
_LOOPBACK_SANS = (("ip", "127.0.0.1"), ("ip", "::1"), ("dns", "localhost"))


@pytest.mark.parametrize(
    ("host", "names"),
    [
        ("127.0.0.1", _LOOPBACK_SANS),
        ("::1", (("ip", "::1"), ("ip", "127.0.0.1"), ("dns", "localhost"))),
        ("localhost", (("dns", "localhost"), ("ip", "127.0.0.1"), ("ip", "::1"))),
        # A specific off-loopback bind gets its own name alone.
        ("10.0.0.9", (("ip", "10.0.0.9"),)),
        ("engine.example.test", (("dns", "engine.example.test"),)),
        # A wildcard gets its own family's loopback, the address it is dialled on (BACKLOG #5973),
        # and nothing more: what origin/main gave it.
        ("0.0.0.0", (("ip", "0.0.0.0"), ("ip", "127.0.0.1"))),
        ("::", (("ip", "::"), ("ip", "::1"))),
        # A spelling ApiSettings.is_loopback does not list is not a loopback bind here either, as
        # on origin/main: it names its own host alone.
        ("0:0:0:0:0:0:0:1", (("ip", "::1"),)),
        ("LOCALHOST", (("dns", "LOCALHOST"),)),
        # Named by its address without brackets (BACKLOG #5973).
        ("[::1]", (("ip", "::1"),)),
        ("localhost.", (("dns", "localhost."),)),
        ("::1%1", (("ip", "::1"),)),
        # Another loopback address is not one of the three names.
        ("127.0.0.2", (("ip", "127.0.0.2"),)),
    ],
)
def test_the_minted_certificate_names_the_loopback_names_for_a_loopback_bind_only(
    host: str, names: tuple[tuple[str, str], ...], tmp_path: Path
) -> None:
    """Exact equality, so no other name, the machine host name included, is ever added (decision
    d20261119T191457909-25c3aa).

    Mutation: mint with the SAN origin/main had before BACKLOG #5790, the bind host plus a wildcard
    bind's own loopback. Red: the 127.0.0.1, ::1 and localhost rows. Mutation: add the loopback
    names for every bind. Red: every other row."""
    cert, _ = ensure_api_tls_material(ApiSettings(host=host), state_dir=tmp_path)
    assert tuple(_san_entries(cert)) == names


@pytest.mark.parametrize("dialled", ["localhost", "127.0.0.1", "::1"])
def test_a_pair_minted_for_a_127_bind_verifies_at_each_loopback_name(
    dialled: str, tmp_path: Path
) -> None:
    """A real hostname-checked handshake against the minted pair, trusting only that certificate
    (BACKLOG #5790). Mutation: the pre-#5790 SAN. Red: ``localhost`` and ``::1`` fail the
    hostname check for a ``127.0.0.1`` bind."""
    api = ApiSettings()
    assert api.host == "127.0.0.1"
    cert, key = ensure_api_tls_material(api, state_dir=tmp_path)
    server_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server_ctx.load_cert_chain(cert, key)
    client_ctx = ssl.create_default_context(cafile=cert)
    client_ctx.minimum_version = ssl.TLSVersion.TLSv1_2  # pinned floor -- see _verifying_client_ctx
    assert client_ctx.check_hostname
    assert _handshake(server_ctx, client_ctx, client_cert=None, server_hostname=dialled)


def test_a_pair_minted_for_a_127_bind_fails_verification_at_a_name_it_lacks(
    tmp_path: Path,
) -> None:
    """The negative control for the handshake above: the same harness refuses a name absent from
    the SAN, so its passes prove the hostname check ran."""
    cert, key = ensure_api_tls_material(ApiSettings(), state_dir=tmp_path)
    server_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server_ctx.load_cert_chain(cert, key)
    client_ctx = ssl.create_default_context(cafile=cert)
    client_ctx.minimum_version = ssl.TLSVersion.TLSv1_2  # pinned floor -- see _verifying_client_ctx
    with pytest.raises(ssl.SSLCertVerificationError) as refused:
        _handshake(server_ctx, client_ctx, client_cert=None, server_hostname="127.0.0.2")
    # Refused for the address, not for another chain defect the same exception type carries.
    assert refused.value.verify_code == _X509_V_ERR_IP_ADDRESS_MISMATCH


@pytest.mark.parametrize(
    ("first", "then", "names"),
    [
        # What a first-run mint for the new bind names, plus, for a bind dialled on loopback, the
        # loopback names the old certificate carried and the default host 127.0.0.1.
        ("10.0.0.9", "::", ["::", "::1", "127.0.0.1"]),
        ("10.0.0.9", "0.0.0.0", ["0.0.0.0", "127.0.0.1"]),
        # A pair minted for a wildcard lacks the loopback names a loopback bind gets (BACKLOG
        # #5790), so a move from a wildcard to a loopback bind re-mints.
        ("0.0.0.0", "127.0.0.1", ["127.0.0.1", "::1", "localhost"]),
        ("::", "::1", ["::1", "127.0.0.1", "localhost"]),
        # A loopback bind names all three, whatever the old pair named.
        ("10.0.0.9", "localhost", ["localhost", "127.0.0.1", "::1"]),
        # A spelling is_loopback does not list keeps the default host, as on origin/main.
        ("10.0.0.9", "LOCALHOST", ["LOCALHOST", "127.0.0.1"]),
        ("10.0.0.9", "0:0:0:0:0:0:0:1", ["::1", "127.0.0.1"]),
        # A bracketed IPv6 bind is named by the address, not a DNS name spelled "[::1]".
        ("10.0.0.9", "[::1]", ["::1", "127.0.0.1"]),
        # A [::1] pair names ::1 alone, so a move to ::1, which needs all three, re-mints.
        ("[::1]", "::1", ["::1", "127.0.0.1", "localhost"]),
        # Off loopback, nothing is kept: the CLI defaults cannot reach this bind anyway. A re-mint
        # carries only the fixed loopback set, as origin/main's does, so the old names are dropped.
        ("127.0.0.1", "myhost.example", ["myhost.example"]),
        # Hostname verification keeps a trailing dot, so a name with one and the same name without
        # are two names a client dials (#8291 item 1). localhost. is dialled on loopback, so it
        # keeps every loopback name the old pair named, localhost among them.
        ("localhost", "localhost.", ["localhost.", "127.0.0.1", "::1", "localhost"]),
        ("localhost.", "localhost", ["localhost", "127.0.0.1", "::1"]),
        ("myhost.example", "myhost.example.", ["myhost.example."]),
        # A client that ignores the dot verified the old localhost. pair at localhost, so a
        # re-mint for a bind dialled on loopback keeps localhost, as it did before the bind
        # check kept the dot.
        ("localhost.", "0.0.0.0", ["0.0.0.0", "127.0.0.1", "localhost"]),
    ],
)
def test_a_reused_pair_is_re_minted_when_the_bind_moves_to_a_name_it_lacks(
    first: str, then: str, names: list[str], tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    """BACKLOG #5973, #5790. A pair minted for one bind, reused after the bind moved, must carry
    every name ``_names_missing`` requires for the new bind (the host a client dials, and for a
    loopback bind the other loopback names), or a client fails hostname verification until the
    renewal months later. The re-mint is a reported, audited replacement.

    Mutation: drop the bind check in ``_replacement_due``. Red: every row, since the second start
    reuses the first certificate. Mutation: require only the dialled host. Red: the wildcard to
    loopback rows, whose old pair names it."""
    old_cert, old_key = ensure_api_tls_material(ApiSettings(host=first), state_dir=tmp_path)
    old_sha = _sha256(Path(old_cert))
    events: list[GeneratedPairReplaced] = []

    with caplog.at_level(logging.WARNING, logger="messagefoundry.api.tls"):
        cert, key = ensure_api_tls_material(
            ApiSettings(host=then), state_dir=tmp_path, replacements=events
        )

    assert (cert, key) == (old_cert, old_key)  # the same fixed names
    reminted = [
        r.getMessage() for r in caplog.records if "re-minted the generated" in r.getMessage()
    ]
    assert len(reminted) == 1 and f"needed for the bind {then}" in reminted[0]
    _load_pair(Path(cert), Path(key))
    loaded = x509.load_pem_x509_certificate(Path(cert).read_bytes())
    san = loaded.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    assert [str(n.value) for n in san] == names
    # An IP literal is an iPAddress entry, which is all hostname verification of an IP URL reads.
    for entry in san:
        try:
            ipaddress.ip_address(str(entry.value))
        except ValueError:
            assert isinstance(entry, x509.DNSName)
        else:
            assert isinstance(entry, x509.IPAddress)
    assert [(e.reason, e.old_sha256) for e in events] == [("bind_changed", old_sha)]
    assert events[0].new_sha256 == _sha256(Path(cert)) != old_sha
    # Once it names the bind, the next start reuses it and writes nothing.
    again: list[GeneratedPairReplaced] = []
    ensure_api_tls_material(ApiSettings(host=then), state_dir=tmp_path, replacements=again)
    assert again == []


def _plant_engine_shaped_pair(state_dir: Path, names: list[str]) -> tuple[Path, Path]:
    """A loadable, self-signed ``CA=false`` pair at the generated paths, a year from expiry."""
    from messagefoundry import pki

    cert, key = _generated_pair(state_dir)
    cert_pem, key_pem = pki.make_self_signed(names[0], names[1:], 365)
    cert.write_bytes(cert_pem)
    write_restricted_file(key, key_pem)
    return cert, key


@pytest.mark.parametrize(
    ("old_names", "then"),
    [
        # Every name the bind check requires for ``then``, less only the dot.
        (["localhost", "127.0.0.1", "::1"], "localhost."),
        (["localhost.", "127.0.0.1", "::1"], "localhost"),
        (["myhost.example"], "myhost.example."),
    ],
)
def test_a_bind_move_across_a_trailing_dot_serves_a_pair_that_verifies_at_the_new_bind(
    old_names: list[str], then: str, tmp_path: Path
) -> None:
    """#8291 item 1, under BACKLOG #5973. A client dials ``then`` as written, and its hostname
    check keeps the trailing dot, so the pair the engine serves for that bind must name ``then``
    with the dot or without it as ``then`` has it. The planted pair is one the engine minted, and
    names everything the bind check requires except that. Before the fix the check ignored the
    dot, reused the pair, and the pinned client refused it.

    The control is the planted pair itself: the same handshake at ``then`` refuses it, so the pass
    after the start is the re-mint's doing, not a hostname check that went away."""
    old_cert, old_key = _plant_engine_shaped_pair(tmp_path, old_names)
    old_server = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    old_server.load_cert_chain(old_cert, old_key)
    with pytest.raises(ssl.SSLCertVerificationError) as refused:
        _handshake(
            old_server,
            _verifying_client_ctx(old_cert),
            client_cert=None,
            server_hostname=then,
        )
    # Refused for the name, not for another reason the re-mint might also clear.
    assert refused.value.verify_code == _X509_V_ERR_HOSTNAME_MISMATCH

    events: list[GeneratedPairReplaced] = []
    cert, key = ensure_api_tls_material(
        ApiSettings(host=then), state_dir=tmp_path, replacements=events
    )
    assert [e.reason for e in events] == ["bind_changed"]
    server_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server_ctx.load_cert_chain(cert, key)
    client_ctx = _verifying_client_ctx(Path(cert))
    assert client_ctx.check_hostname
    assert _handshake(server_ctx, client_ctx, client_cert=None, server_hostname=then)


@pytest.mark.parametrize(
    ("old_names", "then"),
    [
        (["localhost", "127.0.0.1", "::1"], "localhost."),
        (["localhost.", "127.0.0.1", "::1"], "localhost"),
    ],
)
def test_a_re_mint_caused_only_by_a_trailing_dot_keeps_the_old_pair(
    old_names: list[str], then: str, tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    """#8291 item 1, under BACKLOG #5973 (Lander hold on PR 3383). The check before that item
    ignored the dot, so it reused this pair and kept its key. The re-mint the dot now causes must
    keep the old key at ``<key>.replaced``, written restricted, and the old certificate at
    ``<cert>.replaced``, name both in its WARNING, and skip a later such re-mint rather than
    overwrite a key it kept.

    Mutation: replace the old key without the copy. Red: no ``<key>.replaced``. Mutation: drop the
    write of ``<cert>.replaced``. Red: no ``<cert>.replaced``. Mutation: drop the skip. Red: the second
    start re-mints and its events are not empty."""
    cert, key = _plant_engine_shaped_pair(tmp_path, old_names)
    old = _snapshot(cert, key)
    kept_cert = cert.with_name(cert.name + ".replaced")
    kept_key = key.with_name(key.name + ".replaced")

    events: list[GeneratedPairReplaced] = []
    with caplog.at_level(logging.WARNING, logger="messagefoundry.api.tls"):
        ensure_api_tls_material(ApiSettings(host=then), state_dir=tmp_path, replacements=events)

    assert [e.reason for e in events] == ["bind_changed"]
    assert key.read_bytes() != old[key]  # the live key is new
    assert kept_key.read_bytes() == old[key]  # the old key survives, byte for byte
    assert kept_cert.read_bytes() == old[cert]  # the old certificate is kept too
    _load_pair(kept_cert, kept_key)  # and the two still load as one pair
    if sys.platform != "win32":
        assert kept_key.stat().st_mode & 0o077 == 0
    assert not list(tmp_path.glob("*.prior")) and not list(tmp_path.glob("*.renewing"))
    reminted = [
        r.getMessage() for r in caplog.records if "re-minted the generated" in r.getMessage()
    ]
    assert len(reminted) == 1
    assert str(kept_key) in reminted[0] and str(kept_cert) in reminted[0]

    # A second dot-only pair, with a kept key already there: served as found, nothing written.
    cert.unlink()
    key.unlink()
    cert, key = _plant_engine_shaped_pair(tmp_path, old_names)
    before = _snapshot(cert, key, kept_cert, kept_key)
    caplog.clear()
    again: list[GeneratedPairReplaced] = []
    with caplog.at_level(logging.WARNING, logger="messagefoundry.api.tls"):
        served = ensure_api_tls_material(
            ApiSettings(host=then), state_dir=tmp_path, replacements=again
        )
    assert served == (str(cert), str(key))  # the start goes on
    assert again == []
    assert _snapshot(cert, key, kept_cert, kept_key) == before
    assert any(
        "not re-minting" in r.getMessage() and str(kept_key) in r.getMessage()
        for r in caplog.records
    )


@pytest.mark.parametrize("planted", ["cert", "key"])
def test_a_dot_only_re_mint_skips_when_either_kept_file_exists(
    planted: str, tmp_path: Path
) -> None:
    """A lone kept certificate blocks the re-mint as a lone kept key does, so a later re-mint never
    writes over the certificate that belongs with a key an operator moved away."""
    cert, key = _plant_engine_shaped_pair(tmp_path, ["localhost", "127.0.0.1", "::1"])
    kept = (cert if planted == "cert" else key).with_name(
        (cert if planted == "cert" else key).name + ".replaced"
    )
    kept.write_bytes(b"kept earlier")
    before = _snapshot(cert, key, kept)
    events: list[GeneratedPairReplaced] = []
    ensure_api_tls_material(ApiSettings(host="localhost."), state_dir=tmp_path, replacements=events)
    assert events == []
    assert _snapshot(cert, key, kept) == before
    assert sorted(p.name for p in tmp_path.glob("*.replaced")) == [kept.name]


@pytest.mark.parametrize("refused", ["cert", "key"])
def test_a_failed_dot_only_re_mint_removes_the_kept_pair_it_wrote(
    refused: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A key replace refused and rolled back leaves the old pair live, so the kept copies go too,
    or every later start would skip the re-mint over copies nothing needs.

    Mutation: drop ``*written`` from either cleanup. Red: that row's ``.replaced`` files remain."""
    import messagefoundry.api.tls as tls

    cert, key = _plant_engine_shaped_pair(tmp_path, ["localhost", "127.0.0.1", "::1"])
    before = _snapshot(cert, key)
    real = tls._replace_generated

    def refuse_the_key(staged: Path, live: Path) -> None:
        if live == (cert if refused == "cert" else key):
            raise PermissionError(13, "simulated refusal of the key replace")
        real(staged, live)

    monkeypatch.setattr(tls, "_replace_generated", refuse_the_key)
    events: list[GeneratedPairReplaced] = []
    ensure_api_tls_material(ApiSettings(host="localhost."), state_dir=tmp_path, replacements=events)
    assert events == []
    assert _snapshot(cert, key) == before
    assert not list(tmp_path.glob("*.replaced"))


def test_a_re_mint_for_a_name_the_old_pair_lacks_keeps_nothing(tmp_path: Path) -> None:
    """The control for the tests above: a re-mint the dot does not cause, here a bind moved to a
    name the old certificate does not hold with or without one, replaces the pair, keeps no
    ``.replaced`` file, and is not skipped for one already there.

    Mutation: drop ``keep_old and`` from the skip. Red: the re-mint is skipped."""
    cert, key = _plant_engine_shaped_pair(tmp_path, ["localhost", "127.0.0.1", "::1"])
    kept_key = key.with_name(key.name + ".replaced")
    kept_key.write_bytes(b"kept earlier")
    events: list[GeneratedPairReplaced] = []
    ensure_api_tls_material(
        ApiSettings(host="myhost.example"), state_dir=tmp_path, replacements=events
    )
    assert [e.reason for e in events] == ["bind_changed"]
    assert [p.name for p in tmp_path.glob("*.replaced")] == [kept_key.name]
    assert kept_key.read_bytes() == b"kept earlier"


def test_a_renewal_keeps_nothing_and_is_not_skipped_for_a_kept_key(tmp_path: Path) -> None:
    """A renewal of a pair that names its bind is not a dot-only re-mint, so it replaces the pair as
    before: no ``.replaced`` file is written, and one already there does not stop it.

    Mutation: drop ``reason == "bind_changed" and`` from ``keep_old``. Red: the renewal is
    skipped."""
    cert, key = _plant_generated_pair(tmp_path, lived_days=300, left_days=65)
    kept_key = key.with_name(key.name + ".replaced")
    kept_key.write_bytes(b"kept earlier")
    before = _snapshot(cert, key)
    events: list[GeneratedPairReplaced] = []
    ensure_api_tls_material(ApiSettings(host="127.0.0.1"), state_dir=tmp_path, replacements=events)
    assert [e.reason for e in events] == ["renewal"]
    assert _snapshot(cert, key) != before
    assert [p.name for p in tmp_path.glob("*.replaced")] == [kept_key.name]


@pytest.mark.parametrize(
    ("first", "then", "renew"),
    [
        # The old certificate already names every name the new bind requires. A pair minted for
        # a loopback bind names all three loopback names (BACKLOG #5790), so a move to any of
        # them, in any spelling, needs no new name. A wildcard requires only its family's
        # loopback, never its own 0.0.0.0 or ::, which no client dials.
        ("127.0.0.1", "0.0.0.0", True),
        ("127.0.0.1", "::", True),
        ("::1", "[::]", True),
        ("127.0.0.1", "localhost", True),
        ("::1", "localhost", True),
        ("127.0.0.1", "LOCALHOST", True),
        ("127.0.0.1", "0:0:0:0:0:0:0:1", True),
        ("127.0.0.1", "[::1]", True),
        # Hostname matching ignores case, and a SAN cannot carry an IPv6 zone.
        ("myhost", "MYHOST", True),
        ("myhost.", "MYHOST.", True),
        ("fe80::1%12", "fe80::1%12", True),
        # A bracketed host is minted and checked without its brackets, as the address.
        ("[::1]", "[::1]", True),
        ("::1", "[::1]", True),
        # An engine shard (renew=False) reuses a loadable pair as found, the bind check included,
        # so a lone restarted shard cannot serve a different certificate from its siblings.
        ("10.0.0.9", "::", False),
    ],
)
def test_a_bind_move_that_needs_no_new_name_or_is_a_shard_reuses_the_pair(
    first: str, then: str, renew: bool, tmp_path: Path
) -> None:
    ensure_api_tls_material(ApiSettings(host=first), state_dir=tmp_path)
    cert, key = _generated_pair(tmp_path)
    before = _snapshot(cert, key)
    events: list[GeneratedPairReplaced] = []
    ensure_api_tls_material(
        ApiSettings(host=then), state_dir=tmp_path, replacements=events, renew=renew
    )
    assert events == [] and _snapshot(cert, key) == before


def test_a_loopback_to_wildcard_and_back_round_trip_reuses_the_pair(tmp_path: Path) -> None:
    """A wildcard requires only its family's loopback, and a loopback pair names all three
    loopback names, so 127.0.0.1 -> 0.0.0.0 -> 127.0.0.1 never replaces the first pair, and it
    names what a 127.0.0.1 client dials throughout.

    Mutation: require a wildcard's own subject. Red: the move to 0.0.0.0 re-mints."""
    cert, key = ensure_api_tls_material(ApiSettings(host="127.0.0.1"), state_dir=tmp_path)
    before = _snapshot(Path(cert), Path(key))
    for host in ("0.0.0.0", "127.0.0.1"):
        events: list[GeneratedPairReplaced] = []
        ensure_api_tls_material(ApiSettings(host=host), state_dir=tmp_path, replacements=events)
        assert events == []
        assert _snapshot(Path(cert), Path(key)) == before
    assert tuple(_san_entries(cert)) == _LOOPBACK_SANS


def test_a_bind_re_mint_keeps_a_non_default_loopback_name_the_old_pair_named(
    tmp_path: Path,
) -> None:
    """BACKLOG #5973. A pair minted for ``::`` names ``::1``; a move to ``0.0.0.0`` re-mints it,
    because it lacks ``127.0.0.1``, and the re-mint keeps the ``::1`` the old pair named, which is
    not the default host.

    Mutation: keep only the default host. Red: ``::1`` is dropped."""
    ensure_api_tls_material(ApiSettings(host="::"), state_dir=tmp_path)
    events: list[GeneratedPairReplaced] = []
    cert, _ = ensure_api_tls_material(
        ApiSettings(host="0.0.0.0"), state_dir=tmp_path, replacements=events
    )
    assert [e.reason for e in events] == ["bind_changed"]
    assert _san_entries(cert) == [("ip", "0.0.0.0"), ("ip", "127.0.0.1"), ("ip", "::1")]


def test_a_renewal_keeps_the_loopback_names_a_reused_pair_carried(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """BACKLOG #5973. A pair minted for ``::1`` is reused after a move to ``::``, which requires
    only ``::1``, so it still names ``127.0.0.1``, which the CLI, IDE and harness dial by default,
    and ``localhost``. The renewal months later must keep them, or those clients fail hostname
    verification then. A bind ``ApiSettings.is_loopback`` lists gets all three names anyway
    (BACKLOG #5790), so keeping shows at a wildcard or another spelling.

    Mutation: keep the names on a bind re-mint only. Red: the renewal names only ``::`` and
    ``::1``."""
    import messagefoundry.api.tls as tls

    ensure_api_tls_material(ApiSettings(host="::1"), state_dir=tmp_path)
    ensure_api_tls_material(ApiSettings(host="::"), state_dir=tmp_path)
    monkeypatch.setattr(tls, "_RENEW_REMAINING_FRACTION", 1.01)  # every pair is due now
    events: list[GeneratedPairReplaced] = []
    cert, _ = ensure_api_tls_material(
        ApiSettings(host="::"), state_dir=tmp_path, replacements=events
    )
    assert [e.reason for e in events] == ["renewal"]
    assert _san_entries(cert) == [
        ("ip", "::"),
        ("ip", "::1"),
        ("ip", "127.0.0.1"),
        ("dns", "localhost"),
    ]


def test_a_kept_loopback_name_the_bind_already_names_is_not_repeated(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A bind spelled ``0:0:0:0:0:0:0:1`` is the address ``::1``, so a renewal of a certificate
    naming ``::1`` keeps no second ``::1`` entry."""
    import messagefoundry.api.tls as tls

    ensure_api_tls_material(ApiSettings(host="::1"), state_dir=tmp_path)
    monkeypatch.setattr(tls, "_RENEW_REMAINING_FRACTION", 1.01)
    cert, _ = ensure_api_tls_material(ApiSettings(host="0:0:0:0:0:0:0:1"), state_dir=tmp_path)
    assert _san_entries(cert) == [("ip", "::1"), ("ip", "127.0.0.1"), ("dns", "localhost")]


def test_a_pre_5790_pair_for_the_default_bind_is_re_minted_and_names_all_three(
    tmp_path: Path,
) -> None:
    """BACKLOG #5790. A fresh pair naming 127.0.0.1 alone, as a mint did before, lacks ``::1``
    and ``localhost``, so it is re-minted rather than served until its renewal.

    Mutation: test only the dialled host in ``_replacement_due``. Red: it is reused."""
    cert, _ = _plant_generated_pair(tmp_path, lived_days=1, left_days=300, legacy=True)
    events: list[GeneratedPairReplaced] = []
    ensure_api_tls_material(ApiSettings(), state_dir=tmp_path, replacements=events)
    assert [e.reason for e in events] == ["bind_changed"]
    assert tuple(_san_entries(cert)) == _LOOPBACK_SANS


def test_a_pair_both_due_and_missing_a_name_is_audited_as_a_renewal(tmp_path: Path) -> None:
    """A pre-#5790 pair naming 127.0.0.1 alone, inside its last third, lacks ``::1`` and
    ``localhost`` and is due, so it is replaced once, with reason ``renewal``, and the new pair
    names all three (BACKLOG #5790).

    Mutation: test missing names before expiry in ``_replacement_due``. Red: ``bind_changed``."""
    cert, _ = _plant_generated_pair(tmp_path, lived_days=300, left_days=65, legacy=True)
    events: list[GeneratedPairReplaced] = []
    ensure_api_tls_material(ApiSettings(), state_dir=tmp_path, replacements=events)
    assert [e.reason for e in events] == ["renewal"]
    assert tuple(_san_entries(cert)) == _LOOPBACK_SANS


def test_an_engine_shaped_pair_with_no_san_is_re_minted(tmp_path: Path) -> None:
    """A certificate with no SubjectAlternativeName verifies against no URL at all."""
    cert, key = _plant_generated_pair(tmp_path, lived_days=1, left_days=300, sans=False)
    events: list[GeneratedPairReplaced] = []
    ensure_api_tls_material(ApiSettings(), state_dir=tmp_path, replacements=events)
    assert [e.reason for e in events] == ["bind_changed"]
    assert tuple(_san_entries(cert)) == _LOOPBACK_SANS


@pytest.mark.parametrize("host", ["a" * 70 + ".example.com", ""])
def test_a_bind_the_mint_refuses_still_starts_on_the_existing_pair(
    host: str, tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    """BACKLOG #5973. A re-mint for a changed bind that the certificate builder refuses (a CN over
    64 characters, an empty host) must not stop the start: the old pair still loads and is fresh,
    so it is served, with a WARNING naming the mismatch and the refusal class.

    Mutation: let the refusal propagate (fc22bef7204). Red: ``ValueError`` out of the start."""
    cert, key = _plant_generated_pair(tmp_path, lived_days=1, left_days=300)
    before = _snapshot(cert, key)
    events: list[GeneratedPairReplaced] = []
    with caplog.at_level(logging.WARNING, logger="messagefoundry.api.tls"):
        material = ensure_api_tls_material(
            ApiSettings(host=host), state_dir=tmp_path, replacements=events
        )
    assert material == (str(cert), str(key))
    assert events == [] and _snapshot(cert, key) == before
    refused = [
        r.getMessage() for r in caplog.records if "was refused (ValueError)" in r.getMessage()
    ]
    assert len(refused) == 1 and repr(host) in refused[0]
    assert "PRIVATE KEY" not in caplog.text


def test_a_pair_not_the_engines_shape_is_never_re_minted_for_a_bind_move(tmp_path: Path) -> None:
    """A certificate at the generated path that the engine did not mint is served as found."""
    cert, key = _plant_generated_pair(tmp_path, lived_days=1, left_days=300, shape="issued")
    before = _snapshot(cert, key)
    events: list[GeneratedPairReplaced] = []
    ensure_api_tls_material(ApiSettings(host="0.0.0.0"), state_dir=tmp_path, replacements=events)
    assert events == [] and _snapshot(cert, key) == before


def test_a_second_start_reuses_a_fresh_pair_and_never_re_mints(tmp_path: Path) -> None:
    # MINT ONCE, THEN REUSE WHILE FRESH. A pair with most of its lifetime left is never replaced:
    # early renewal (ADR 0172, 2026-09-26 amendment) starts only in its last third, and the tests
    # under "early, audited renewal" below cover that. Asserting the bytes are unchanged proves the
    # reuse branch is taken rather than the write being attempted and swallowed.
    api = ApiSettings()
    first_cert, first_key = ensure_api_tls_material(api, state_dir=tmp_path)
    cert_bytes = Path(first_cert).read_bytes()
    key_bytes = Path(first_key).read_bytes()
    events: list[GeneratedPairReplaced] = []
    second_cert, second_key = ensure_api_tls_material(api, state_dir=tmp_path, replacements=events)
    assert events == []
    assert (second_cert, second_key) == (first_cert, first_key)
    assert Path(second_cert).read_bytes() == cert_bytes
    assert Path(second_key).read_bytes() == key_bytes


def test_the_plan_answers_the_same_three_postures_without_touching_the_disk(
    tmp_path: Path,
) -> None:
    """BACKLOG #1695. `plan_api_tls_material` is what a READ-ONLY caller asks, and it must agree
    with the minting path exactly -- it is the same branch order, which is why `ensure` consumes it.

    A client (the VS Code extension, via `cert inventory --json`) needs the served certificate's path
    to verify the handshake, and asking must not mint a key. So the pure function is graded on both
    halves: the same answer, and no file created.
    """
    from messagefoundry.api.tls import plan_api_tls_material

    operator = ApiSettings(tls_cert_file="/etc/mf/chain.pem", tls_key_file="/etc/mf/key.pem")
    plan = plan_api_tls_material(operator, state_dir=tmp_path)
    assert (plan.source, plan.cert_file, plan.key_file) == (
        "operator",
        "/etc/mf/chain.pem",
        "/etc/mf/key.pem",
    )
    assert plan.scheme == "https"
    assert plan.material() == ("/etc/mf/chain.pem", "/etc/mf/key.pem")

    proxied = ApiSettings(tls_terminated_upstream=True, trusted_proxies=["10.0.0.7"])
    upstream = plan_api_tls_material(proxied, state_dir=tmp_path)
    assert upstream.source == "upstream"
    assert upstream.material() is None
    assert upstream.scheme == "http"  # the one posture a client must NOT dial over https

    generated = plan_api_tls_material(ApiSettings(), state_dir=tmp_path)
    assert generated.source == "generated" and generated.scheme == "https"
    assert generated.cert_file is not None and Path(generated.cert_file).parent == tmp_path
    # PURE: naming the pair must not create it. This is the whole reason the function exists -- a
    # `cert inventory` that minted would write a private key on a read-only command.
    assert not any(tmp_path.iterdir())

    # And now the agreement. Minting returns exactly what the plan named, for the same settings.
    assert ensure_api_tls_material(ApiSettings(), state_dir=tmp_path) == generated.material()
    assert ensure_api_tls_material(operator, state_dir=tmp_path) == (
        "/etc/mf/chain.pem",
        "/etc/mf/key.pem",
    )
    assert ensure_api_tls_material(proxied, state_dir=tmp_path) is None


def test_the_branch_order_is_callable_without_the_settings_machinery(tmp_path: Path) -> None:
    """`api_tls_source` is the order itself, over two values rather than an `ApiSettings`.

    It exists because the tray asks the same question of a raw, possibly-malformed TOML dict and
    cannot afford this module's imports (ADR 0113). The shape is graded here so that convergence
    stays available: an operator cert wins even when an upstream terminator is ALSO declared, which
    is the one ordering a reader is most likely to get backwards.
    """
    from messagefoundry.api.tls import api_tls_source, plan_api_tls_material

    assert api_tls_source(cert_file="/x.pem", tls_terminated_upstream=False) == "operator"
    assert api_tls_source(cert_file="/x.pem", tls_terminated_upstream=True) == "operator"
    assert api_tls_source(cert_file=None, tls_terminated_upstream=True) == "upstream"
    assert api_tls_source(cert_file=None, tls_terminated_upstream=False) == "generated"
    assert api_tls_source(cert_file="", tls_terminated_upstream=False) == "generated"

    # And the planner really is built on it, rather than repeating the order beside it.
    both = ApiSettings(
        tls_cert_file="/x.pem", tls_terminated_upstream=True, trusted_proxies=["10.0.0.7"]
    )
    assert plan_api_tls_material(both, state_dir=tmp_path).source == "operator"


def test_the_minted_certificate_verifies_against_itself_as_a_ca_file(tmp_path: Path) -> None:
    """BACKLOG #1695, the property every first-party client's trust seam rests on.

    A client cannot import the minted certificate into an OS trust store on the user's behalf, so it
    hands the PEM to its TLS layer as the anchor for that one engine instead. That only works if a
    SELF-SIGNED leaf with `CA:FALSE` is accepted when it IS the trust anchor. It is -- but nothing
    pinned it, and the whole client half would fail silently at handshake time if the minting
    primitive ever grew a constraint that broke it.
    """
    api = ApiSettings()
    cert, key = ensure_api_tls_material(api, state_dir=tmp_path)
    server = build_api_ssl_context(
        api.model_copy(update={"tls_cert_file": cert, "tls_key_file": key})
    )
    client = ssl.create_default_context(cafile=cert)
    client.minimum_version = ssl.TLSVersion.TLSv1_2  # pinned floor -- see _verifying_client_ctx
    assert client.verify_mode is ssl.CERT_REQUIRED  # verification stays ON; only the anchor changed
    assert _handshake(server, client, client_cert=None, server_hostname=api.host)

    # NEGATIVE CONTROL: the stock trust store does NOT accept it, which is the defect being fixed
    # (Node reports the same refusal as DEPTH_ZERO_SELF_SIGNED_CERT). Without this arm the assertion
    # above could pass on a client that verifies nothing.
    stock = ssl.create_default_context()
    stock.minimum_version = ssl.TLSVersion.TLSv1_2  # pinned floor -- see _verifying_client_ctx
    with pytest.raises(ssl.SSLError, match="self.signed|unable to get local issuer"):
        _handshake(server, stock, client_cert=None, server_hostname=api.host)


def test_a_failed_cert_write_leaves_no_orphaned_key(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """THE MINT IS ALL-OR-NOTHING. The key is written first, so a cert write that fails would leave
    a lone key.pem, and that half-pair would brick every later start rather than degrade it.

    The reuse branch needs BOTH files. With only the key present, a next start falls through to
    re-mint, and `_write_private_key`'s O_EXCL then refuses the surviving key -- so the engine would
    raise FileExistsError on every start, forever, naming no cause and no remedy. On a deploying
    site whose disk filled during first-run mint, that is an engine that will not come up again
    until someone finds and deletes a file nothing told them about.

    Mutation: drop the `try/finally` around `cert_path.write_bytes`. Red: the key survives alone."""
    from messagefoundry.api import tls as tls_mod

    def _cert_write_dies(_self: Path, _data: bytes) -> int:
        raise OSError(errno.ENOSPC, "No space left on device")

    monkeypatch.setattr(Path, "write_bytes", _cert_write_dies)
    api = ApiSettings()

    with pytest.raises(OSError, match="No space left on device"):
        ensure_api_tls_material(api, state_dir=tmp_path)

    monkeypatch.undo()  # read the directory with the real Path again
    key_path = tmp_path / tls_mod._GENERATED_KEY_NAME
    cert_path = tmp_path / tls_mod._GENERATED_CERT_NAME
    assert not key_path.exists(), "a lone key.pem would make every later start die on O_EXCL"
    assert not cert_path.exists()

    # The state it must leave behind is a re-mintable one, which is the whole point of removing it.
    cert, key = ensure_api_tls_material(api, state_dir=tmp_path)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(cert, key)


def test_a_lone_key_from_a_crashed_mint_is_discarded_and_re_minted(tmp_path: Path) -> None:
    """THE CRASH WINDOW, which the mint's own `try/finally` cannot reach.

    That guard unwinds an EXCEPTION. A SIGKILL, a power loss or an OOM kill between the key write
    and the cert write runs no `finally` at all, and leaves exactly the same lone key.pem. So the
    guard tidies up the failures it can see, and THIS is what makes the engine recoverable from the
    ones it cannot.

    Without the discard, the next start finds cert missing, falls through to re-mint, and
    `_write_private_key`'s O_EXCL refuses the surviving key. That is a FileExistsError on every
    start, forever, naming no file to delete -- and since ADR 0172 makes the generated pair the
    default first-run path, it is a fresh deployment that never comes up.

    The crash is simulated by its RESULT rather than by killing a process: mint a real pair, then
    remove the cert. A test that patched the write to raise would exercise the `finally` instead,
    which is the path already covered and not the one at issue here.

    Mutation: drop the `_discard_half_minted_pair` call. Red: FileExistsError."""
    api = ApiSettings()
    first_cert, first_key = ensure_api_tls_material(api, state_dir=tmp_path)
    orphan_key_bytes = Path(first_key).read_bytes()
    Path(first_cert).unlink()  # what a crash between the two writes leaves behind

    cert, key = ensure_api_tls_material(api, state_dir=tmp_path)

    # A usable pair, not a refusal: this is the whole point.
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(cert, key)
    # RE-minted, not reused. A cert minted against a different key would load here and fail at the
    # handshake, so asserting the key actually changed is what separates recovery from a half-fix.
    assert Path(key).read_bytes() != orphan_key_bytes


def test_a_lone_cert_from_a_crashed_mint_is_discarded_too(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    """The symmetric half, asserted on the LOG because nothing else observes it.

    A lone cert bricks nothing: the key is absent, so the mint writes it and `write_bytes` overwrites
    the stale file either way. The first version of this test asserted the new cert differed from the
    stale one, which is true whether or not the cert half is discarded -- a test that could not fail
    for the reason its own docstring gave. Running its stated control is what caught that, so the
    control is recorded here rather than the claim.

    What the discard actually buys on this half is the invariant "either both or neither", and the
    only place that is observable is the warning. Asserting it keeps the cleanup symmetric, so a
    later edit narrowing it to the key half reds here instead of silently leaving the pair's two
    halves governed by different rules.

    Mutation: narrow the loop to `(key_path,)`. Red: no warning names the cert."""
    api = ApiSettings()
    first_cert, first_key = ensure_api_tls_material(api, state_dir=tmp_path)
    Path(first_key).unlink()  # what a crash before the key write leaves behind

    with caplog.at_level(logging.WARNING, logger="messagefoundry.api.tls"):
        cert, key = ensure_api_tls_material(api, state_dir=tmp_path)

    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(cert, key)
    discards = [r.getMessage() for r in caplog.records if "half-minted TLS pair" in r.getMessage()]
    assert len(discards) == 1, f"expected exactly one discard warning, got {discards}"
    assert _GENERATED_CERT_NAME in discards[0]  # the CERT half, not only the key


# --- BACKLOG #1276: every `serve --shards` shard mints into ONE shared state dir ----------------
#
# The shards all derive the same state dir (the store's directory; only the file stem varies), so
# a first run is N processes minting into one place at once. These tests drive the real function
# concurrently. Before the one-writer lock, the natural race killed every starter but one with
# FileExistsError, and the interleaved race left a mismatched pair that failed every later start.


def _load_pair(cert: str | Path, key: str | Path | None) -> None:
    """Load the pair the way the serving path does. Raises ssl.SSLError on a mismatch."""
    ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER).load_cert_chain(str(cert), None if key is None else key)


def _count_and_slow_the_mint(monkeypatch: pytest.MonkeyPatch, delay_s: float) -> list[int]:
    """Make every mint take ``delay_s`` longer, and count the mints. Returns the live counter.

    The delay is what makes the race deterministic: without it a mint is fast enough that starters
    can serialise by luck, and a test that passes by luck proves nothing about the lock.
    """
    from messagefoundry import pki

    real = pki.make_self_signed
    mints = [0]

    def slow(*args: Any, **kwargs: Any) -> tuple[bytes, bytes]:
        mints[0] += 1
        pair = real(*args, **kwargs)
        time.sleep(delay_s)
        return pair

    monkeypatch.setattr(pki, "make_self_signed", slow)
    return mints


def test_concurrent_first_starts_all_come_up_on_one_minted_pair(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """THE NATURAL RACE: six starters, one empty state dir, released together.

    Mutation: take the reuse check, discard and mint out from under `_generated_pair_lock`. Red:
    five FileExistsError from `_write_private_key`'s O_EXCL, and `mints` reads 6, not 1."""
    mints = _count_and_slow_the_mint(monkeypatch, 0.3)
    starters = 6
    barrier = threading.Barrier(starters)
    results: list[tuple[str, str | None] | None] = []
    errors: list[Exception] = []
    guard = threading.Lock()

    def start() -> None:
        barrier.wait()
        try:
            material = ensure_api_tls_material(ApiSettings(), state_dir=tmp_path)
        except Exception as exc:  # collected and asserted below, so no failure is swallowed
            with guard:
                errors.append(exc)
            return
        with guard:
            results.append(material)

    threads = [threading.Thread(target=start) for _ in range(starters)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=60)

    assert errors == []
    assert len(results) == starters and len(set(results)) == 1
    assert mints[0] == 1, "exactly one starter may mint; every other must reuse its pair"
    material = results[0]
    assert material is not None
    _load_pair(*material)


_SHARD_START = """
import sys, time
from pathlib import Path
from messagefoundry import pki
from messagefoundry.api.tls import ensure_api_tls_material
from messagefoundry.config.settings import ApiSettings

real = pki.make_self_signed
def slow(*args, **kwargs):
    pair = real(*args, **kwargs)
    time.sleep(0.5)
    return pair
pki.make_self_signed = slow

state, go, ready = Path(sys.argv[1]), Path(sys.argv[2]), Path(sys.argv[3])
ready.touch()
deadline = time.monotonic() + 60
while not go.exists():
    if time.monotonic() > deadline:
        sys.exit("never released")
    time.sleep(0.01)
print(ensure_api_tls_material(ApiSettings(), state_dir=state), flush=True)
"""


def _wait_until_ready(children: list[subprocess.Popen[str]], readies: list[Path]) -> None:
    """Wait, with a deadline, for every child to touch its ready file; fail fast if one dies."""
    deadline = time.monotonic() + 120
    while not all(ready.exists() for ready in readies):
        dead = [child.communicate()[1] for child in children if child.poll() is not None]
        assert dead == [], dead
        assert time.monotonic() < deadline, "a child never became ready"
        time.sleep(0.05)


def test_concurrent_first_starts_in_separate_processes_share_one_pair(tmp_path: Path) -> None:
    """The same race across PROCESSES, which is what `serve --shards` actually runs.

    Threads prove the lock conflicts between two opens in one process; this proves the OS lock
    holds across processes too. Each child imports first and reports ready, so the release is a
    single instant rather than staggered by import time."""
    state = tmp_path / "state"
    go = tmp_path / "go"
    readies = [tmp_path / f"ready-{n}" for n in range(4)]
    children = [
        subprocess.Popen(  # nosec B603 -- our own interpreter and a literal script
            [sys.executable, "-c", _SHARD_START, str(state), str(go), str(ready)],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        for ready in readies
    ]
    try:
        _wait_until_ready(children, readies)
        go.touch()
        outcomes = [child.communicate(timeout=120) for child in children]
    finally:
        for child in children:
            if child.poll() is None:
                child.kill()

    failures = [err for child, (_, err) in zip(children, outcomes, strict=True) if child.returncode]
    assert failures == [], failures
    printed = {out.strip() for out, _ in outcomes}
    assert len(printed) == 1, printed
    _load_pair(state / _GENERATED_CERT_NAME, state / "api-generated-key.pem")


def test_a_start_arriving_mid_mint_waits_instead_of_discarding_the_key_being_written(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """THE INTERLEAVED RACE, forced: A has written its key and not yet its cert when B arrives.

    Before the lock, B read A's lone key as crash debris, deleted it, and minted a full pair of its
    own; A then wrote its cert over B's. Both calls returned success and the pair on disk failed to
    load with KEY_VALUES_MISMATCH -- and the reuse branch never checked, so every later start
    failed.

    Mutation: drop the lock. Red: the final pair will not load, and B was not waiting."""
    import messagefoundry.__main__ as cli
    from messagefoundry.api import tls as tls_mod

    real_write = cli._write_private_key
    key_written = threading.Event()
    release = threading.Event()
    refused = threading.Event()
    real_try_lock = getattr(tls_mod, "_try_lock", None)

    def observed_try_lock(fd: int) -> bool:
        assert real_try_lock is not None
        taken: bool = real_try_lock(fd)
        if not taken:
            refused.set()  # someone asked for the lock while another start held it
        return taken

    # raising=False so the parent commit, which has no lock, still runs to the real defect below.
    monkeypatch.setattr(tls_mod, "_try_lock", observed_try_lock, raising=False)

    def paused_write(path: Path, pem: bytes) -> None:
        real_write(path, pem)
        if not key_written.is_set():  # pause only the FIRST writer, between key and cert
            key_written.set()
            assert release.wait(30)

    monkeypatch.setattr(cli, "_write_private_key", paused_write)
    results: dict[str, tuple[str, str | None] | None] = {}
    errors: list[Exception] = []

    def start(name: str) -> None:
        try:
            results[name] = ensure_api_tls_material(ApiSettings(), state_dir=tmp_path)
        except Exception as exc:  # collected and asserted below
            errors.append(exc)

    first = threading.Thread(target=start, args=("a",))
    first.start()
    assert key_written.wait(30)
    second = threading.Thread(target=start, args=("b",))
    second.start()
    # B must be REFUSED the lock A holds. An event, not `is_alive()`, because a thread a loaded
    # runner has not yet scheduled is also alive, and that would pass with no lock at all.
    waiting = refused.wait(timeout=10)
    release.set()
    first.join(timeout=30)
    second.join(timeout=30)

    assert errors == []
    assert results["a"] == results["b"]
    material = results["a"]
    assert material is not None
    _load_pair(*material)  # the defect itself: before the lock, KEY_VALUES_MISMATCH here
    assert waiting, "B must wait for A's mint, not act on A's half-written pair"


@pytest.mark.parametrize("damage", ["foreign_cert", "empty_cert", "empty_key"])
def test_an_unusable_generated_pair_on_disk_is_re_minted_and_said_aloud(
    tmp_path: Path, caplog: pytest.LogCaptureFixture, damage: str
) -> None:
    """RECOVERY, NOT ROTATION. A pair whose two files do not load together is useless -- reusing it
    failed every start until someone deleted it by hand -- so it is replaced, loudly.

    `foreign_cert` is the exact shape the interleaved race used to leave. The two truncated cases
    are what a disk fault leaves. Mutation: return the pair on presence alone. Red: the returned
    pair will not load."""
    api = ApiSettings()
    material = ensure_api_tls_material(api, state_dir=tmp_path / "state")
    assert material is not None
    cert, key = material
    assert key is not None
    old_key = Path(key).read_bytes()
    if damage == "foreign_cert":
        other = ensure_api_tls_material(api, state_dir=tmp_path / "other")
        assert other is not None
        Path(cert).write_bytes(Path(other[0]).read_bytes())
    elif damage == "empty_cert":
        Path(cert).write_bytes(b"")
    else:
        Path(key).write_bytes(b"")
    with pytest.raises(ssl.SSLError):  # CONTROL: the damage is real, or the recovery is vacuous
        _load_pair(cert, key)

    with caplog.at_level(logging.WARNING, logger="messagefoundry.api.tls"):
        again = ensure_api_tls_material(api, state_dir=tmp_path / "state")

    assert again == (cert, key)  # the same fixed names, which clients already pin by path
    _load_pair(cert, key)
    assert Path(key).read_bytes() != old_key
    discards = [r for r in caplog.records if "unusable generated TLS pair" in r.getMessage()]
    assert len(discards) == 1 and discards[0].levelno == logging.WARNING
    assert "PRIVATE KEY" not in caplog.text  # the reason names the refusal, never the key


def test_a_valid_generated_pair_is_never_touched_or_warned_about(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    """CONTROL for the recovery above: the check must not fire on a pair that loads."""
    api = ApiSettings()
    material = ensure_api_tls_material(api, state_dir=tmp_path)
    assert material is not None
    cert, key = material
    assert key is not None
    before = {p: (Path(p).read_bytes(), Path(p).stat().st_mtime_ns) for p in (cert, key)}
    caplog.clear()  # the first run's own mint warning is expected; only the reuse is graded

    with caplog.at_level(logging.WARNING, logger="messagefoundry.api.tls"):
        assert ensure_api_tls_material(api, state_dir=tmp_path) == (cert, key)

    assert {p: (Path(p).read_bytes(), Path(p).stat().st_mtime_ns) for p in (cert, key)} == before
    assert caplog.records == []


def test_an_operator_pair_is_never_inspected_even_when_it_does_not_match(tmp_path: Path) -> None:
    """CONTROL: the recovery is for the engine's OWN generated names. An operator pair -- here a
    deliberately mismatched one -- is passed through unread, and nothing is written beside the
    store, not even the lock file."""
    op_a, op_b = tmp_path / "a", tmp_path / "b"
    op_a.mkdir()
    op_b.mkdir()
    cert, _ = _self_signed(op_a)
    _, key = _self_signed(op_b)
    before = (cert.read_bytes(), key.read_bytes())
    state = tmp_path / "state"
    state.mkdir()
    api = ApiSettings(tls_cert_file=str(cert), tls_key_file=str(key))

    assert ensure_api_tls_material(api, state_dir=state) == (str(cert), str(key))
    assert (cert.read_bytes(), key.read_bytes()) == before
    assert list(state.iterdir()) == []


def test_a_pair_the_engine_cannot_read_is_refused_not_deleted(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Only a CONTENT refusal (ssl.SSLError) makes a pair disposable. A denied read says nothing
    about the bytes, so it must surface, and the key must survive it.

    Mutation: widen `_why_generated_pair_is_unusable`'s except to OSError. Red: the key is gone."""
    api = ApiSettings()
    material = ensure_api_tls_material(api, state_dir=tmp_path)
    assert material is not None
    cert, key = material
    assert key is not None
    before = (Path(cert).read_bytes(), Path(key).read_bytes())

    def denied(*_args: Any, **_kwargs: Any) -> None:
        raise PermissionError(errno.EACCES, "Permission denied")

    monkeypatch.setattr(ssl.SSLContext, "load_cert_chain", denied)
    with pytest.raises(PermissionError):
        ensure_api_tls_material(api, state_dir=tmp_path)
    monkeypatch.undo()
    assert (Path(cert).read_bytes(), Path(key).read_bytes()) == before


def test_a_hung_mint_holder_times_out_with_a_named_lock_and_mints_nothing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The wait is BOUNDED. A holder that never finishes yields an error naming the lock file, not
    a start that hangs forever."""
    from messagefoundry.api import tls as tls_mod

    monkeypatch.setattr(tls_mod, "_MINT_LOCK_TIMEOUT_S", 0.3)
    with (
        tls_mod._generated_pair_lock(tmp_path),
        pytest.raises(TimeoutError, match=tls_mod._GENERATED_LOCK_NAME),
    ):
        ensure_api_tls_material(ApiSettings(), state_dir=tmp_path)
    assert not (tmp_path / _GENERATED_CERT_NAME).exists()
    assert not (tmp_path / tls_mod._GENERATED_KEY_NAME).exists()


_HOLD_THE_LOCK = """
import sys, time
from pathlib import Path
from messagefoundry.api.tls import _generated_pair_lock

state, ready = Path(sys.argv[1]), Path(sys.argv[2])
with _generated_pair_lock(state):
    ready.touch()
    time.sleep(300)
"""


def test_a_killed_lock_holder_does_not_block_the_next_start(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Why an OS lock and not an O_EXCL lock file: a SIGKILL or a power loss leaves the FILE, and
    the kernel releases the LOCK with the process. So a holder that dies mid-mint costs nothing.

    CONTROL first: while the holder lives, a start really is refused, or the second half proves
    nothing about a lock at all."""
    from messagefoundry.api import tls as tls_mod

    ready = tmp_path / "ready"
    holder = subprocess.Popen(  # nosec B603 -- our own interpreter and a literal script
        [sys.executable, "-c", _HOLD_THE_LOCK, str(tmp_path), str(ready)],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        _wait_until_ready([holder], [ready])
        monkeypatch.setattr(tls_mod, "_MINT_LOCK_TIMEOUT_S", 0.3)
        with pytest.raises(TimeoutError):
            ensure_api_tls_material(ApiSettings(), state_dir=tmp_path)
    finally:
        holder.kill()
        holder.communicate(timeout=60)

    assert (tmp_path / tls_mod._GENERATED_LOCK_NAME).exists()  # the file outlives its holder
    monkeypatch.setattr(tls_mod, "_MINT_LOCK_TIMEOUT_S", 30.0)
    material = ensure_api_tls_material(ApiSettings(), state_dir=tmp_path)
    assert material is not None
    _load_pair(*material)


@pytest.mark.skipif(sys.platform != "win32", reason="a sharing violation is Windows behaviour")
def test_a_cert_held_open_elsewhere_is_waited_out_during_recovery(tmp_path: Path) -> None:
    """On Windows another process holding the certificate open (the tray pinning it, a backup, an
    antivirus scan) refuses its deletion. Recovery must ride out that brief hold, not crash on it.

    Mutation: make `unlink_generated` a bare `path.unlink()`. Red: PermissionError [WinError 32]."""
    api = ApiSettings()
    material = ensure_api_tls_material(api, state_dir=tmp_path)
    assert material is not None
    cert, key = material
    Path(cert).write_bytes(b"")  # unusable, so the next start must replace it
    # Python opens without delete sharing, as a reader would. The timer closes it mid-recovery.
    with Path(cert).open("rb") as handle:
        closer = threading.Timer(0.5, handle.close)
        closer.start()
        try:
            again = ensure_api_tls_material(api, state_dir=tmp_path)
        finally:
            closer.cancel()
    assert again == (cert, key)
    _load_pair(cert, key)


def test_the_minted_pair_builds_a_serving_context(tmp_path: Path) -> None:
    # END TO END for this half: the paths the helper returns must survive build_api_ssl_context,
    # which is what the serve path actually calls. A pair that mints but cannot build a context
    # would move the failure to startup instead of removing it.
    api = ApiSettings()
    cert, key = ensure_api_tls_material(api, state_dir=tmp_path)
    serving = api.model_copy(update={"tls_cert_file": cert, "tls_key_file": key})
    ctx = build_api_ssl_context(serving)
    assert ctx.minimum_version is ssl.TLSVersion.TLSv1_3


# --- BACKLOG #1118 / ASVS 3.3.3: what always-serve-TLS did to the `__Host-` cookie prefix ---------


def test_a_minted_pair_does_not_satisfy_the_off_loopback_exposure_gate(tmp_path: Path) -> None:
    """THE TRAP, pinned. A generated certificate must never make `exposure_protected` true.

    `tls_enabled` is literally `bool(tls_cert_file)` and `exposure_protected` is
    `tls_enabled or (tls_terminated_upstream and trusted_proxies)`. So surfacing the minted pair
    through `[api].tls_cert_file` would flip the off-loopback /ui refusal open on EVERY bind, and a
    self-signed placeholder with no chain of trust would silently satisfy a gate written for an
    operator chain. The serve path avoids it by copying the paths into a LOCAL `model_copy` that
    uvicorn reads and no gate does; this test is what stops a later refactor from "simplifying" that
    copy back into `settings.api`.
    """
    api = ApiSettings()
    cert, key = ensure_api_tls_material(api, state_dir=tmp_path)
    assert Path(cert).exists()  # it really did mint -- otherwise the assertions below are vacuous
    assert not api.tls_enabled
    assert not api.exposure_protected
    # POSITIVE CONTROL: the same two properties DO flip for an operator-supplied chain, which is the
    # posture the gate was written for. Without this arm the assertions above would also pass if
    # `exposure_protected` were broken to a constant False.
    operator = api.model_copy(update={"tls_cert_file": cert, "tls_key_file": key})
    assert operator.tls_enabled and operator.exposure_protected


def _cookie_names_for(scheme: str, *, exposure_protected: bool) -> tuple[str, str]:
    """The two cookie names the /ui resolvers pick for a connection with this scheme + declaration."""
    from messagefoundry_webconsole._auth import oidc_flow_cookie_name, session_cookie_name

    conn: Any = SimpleNamespace(
        app=SimpleNamespace(state=SimpleNamespace(exposure_protected=exposure_protected)),
        url=SimpleNamespace(scheme=scheme),
    )
    return session_cookie_name(conn), oidc_flow_cookie_name(conn)


def test_the_shipped_default_mints_tls_and_so_resolves_both_cookies_to_their_host_twins(
    tmp_path: Path,
) -> None:
    """The #1118 premise measurement, made durable -- and JOINED to the thing it depends on.

    The item was filed to research how to reach ASVS 3.3.3 without breaking a cleartext loopback
    login. ADR 0172 removed the cleartext loopback bind, so the request scheme is https and the
    cookie code that was already correct resolves both names to their `__Host-` twins with no edit
    at all.

    **This test used to hand `"https"` in as a literal, and its docstring claimed that a change
    reintroducing a cleartext default would fail it. That was false** -- the body never touched the
    serve path, so the claim named a guarantee the instrument did not provide (SDS-3.8: confirm the
    instrument answers the question you asked, not one adjacent to it). It now DERIVES the scheme
    from `ensure_api_tls_material`, which is the same predicate the serve path uses to decide
    whether to hand uvicorn an `ssl_context_factory`. Remove the mint and this test goes red naming
    the cookie consequence, which is what it always said it did.
    """
    api = ApiSettings()  # the shipped default: no operator chain, no declared proxy
    material = ensure_api_tls_material(api, state_dir=tmp_path)
    assert material is not None  # not vacuous: the default really does mint rather than opt out
    assert Path(material[0]).exists()
    # The serve path's own rule: material -> an ssl_context_factory -> the socket speaks https.
    # `test_serve_loopback_without_a_certificate_now_mints_and_serves_tls` pins that half through
    # `main`; this derives the scheme from the same predicate so the two halves cannot drift apart.
    served_scheme = "https" if material is not None else "http"
    assert _cookie_names_for(served_scheme, exposure_protected=api.exposure_protected) == (
        "__Host-mf_session",
        "__Host-mf_oidc_flow",
    )

    # POSITIVE CONTROL -- the pre-0172 default, and the reason an unconditional rename is wrong: a
    # browser rejects a `__Host-` cookie that is not Secure, so over cleartext the bare name is the
    # correct answer rather than a weaker one. It also proves the resolver is not a constant.
    assert _cookie_names_for("http", exposure_protected=False) == ("mf_session", "mf_oidc_flow")


def test_the_upstream_terminator_topology_keeps_the_host_prefix_without_minting(
    tmp_path: Path,
) -> None:
    """The one topology ADR 0172 deliberately excludes still earns the prefix, and nothing else did.

    `[api].tls_terminated_upstream` says a reverse proxy terminates TLS in front and speaks
    plaintext to the engine, so `ensure_api_tls_material` mints NOTHING -- serving https underneath
    that proxy would break the proxy's own hop. The wire scheme reaching the cookie code is
    therefore `http`, which every scheme-keyed intuition reads as "bare name". The correct answer is
    the prefixed one, because the BROWSER's origin is https, and `effective_https` gets there only
    through its `exposure_protected` disjunct.

    **That disjunct is a deletion magnet.** Once the default mints TLS it reads as redundant, and
    dropping it would silently revert both cookies to their bare names on the single topology that
    still reaches the app over cleartext -- with every scheme-keyed test in the suite staying green,
    because they all run with `exposure_protected` false. #1117's
    `test_session_clear_follows_exposure_protected_not_only_the_wire_scheme` builds this posture but
    grades Secure and set/clear symmetry, never the NAME.
    """
    proxied = ApiSettings(tls_terminated_upstream=True, trusted_proxies=["10.0.0.7"])
    assert ensure_api_tls_material(proxied, state_dir=tmp_path) is None  # the proxy hop is intact
    assert not any(tmp_path.iterdir())  # and it really minted nothing, rather than minting quietly
    assert proxied.exposure_protected  # the declaration, which is what carries the prefix here
    assert _cookie_names_for("http", exposure_protected=proxied.exposure_protected) == (
        "__Host-mf_session",
        "__Host-mf_oidc_flow",
    )

    # WHY THE DECLARATION CANNOT BE HALF-PRESENT: validation refuses the proxy posture without
    # `trusted_proxies`, so there is no startable topology that reaches the app over cleartext with
    # `exposure_protected` false. Without this arm the assertion above would look like it depended
    # on an operator remembering to set both keys.
    with pytest.raises(ValidationError, match="requires .api..trusted_proxies"):
        ApiSettings(tls_terminated_upstream=True)


def _sddl(path: str, out_dir: Path) -> str:
    """The file's DACL as SDDL, via ``icacls /save``: SIDs as aliases, so no display language."""
    import subprocess

    out = out_dir / (Path(path).name + ".acl")
    subprocess.run(["icacls", path, "/save", str(out)], check=True, capture_output=True)
    return out.read_bytes().decode("utf-16")


@pytest.mark.skipif(sys.platform != "win32", reason="the grant is Windows-only, as the tray is")
def test_local_users_can_read_the_minted_certificate_but_not_the_key(tmp_path: Path) -> None:
    """The tray runs as the logged-on user and must pin this certificate, while the installer locks
    the data directory to SYSTEM, Administrators and the service account. The cert is public (every
    handshake hands it out); the key must stay owner-only. BU is the SDDL alias for BUILTIN\\Users.
    """
    state = tmp_path / "state"
    cert, key = ensure_api_tls_material(ApiSettings(), state_dir=state)
    cert_acl = _sddl(cert, tmp_path)
    key_acl = _sddl(key, tmp_path)
    assert ";;;BU)" in cert_acl, cert_acl
    assert ";;;BU)" not in key_acl, key_acl


@pytest.mark.skipif(sys.platform != "win32", reason="the grant is Windows-only, as the tray is")
def test_a_failed_read_grant_never_stops_the_mint(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """Best-effort, like ``store._secure_file``: the engine still gets its pair, and the log says why
    the tray will not be able to pin it."""
    monkeypatch.setattr(
        "messagefoundry.store.store._system_exe", lambda *_p: str(tmp_path / "no-icacls.exe")
    )
    with caplog.at_level(logging.WARNING):
        cert, key = ensure_api_tls_material(ApiSettings(), state_dir=tmp_path / "state")
    assert Path(cert).exists() and Path(key).exists()
    assert "could not grant read on" in caplog.text


# --- BACKLOG #1276: early, audited renewal of the generated pair ---------------------------------
#
# Owner ruling 2026-09-26, recorded as the ADR 0172 amendment of that date. At startup, under the
# one-writer lock, a generated pair with less than a third of its lifetime left (about 122 of 365
# days), or past it, is renewed. Only the engine's own shape is ever touched, and every replacement
# of an existing pair is reported for the audit log.

_DAY = datetime.timedelta(days=1)


def _plant_generated_pair(
    state: Path,
    *,
    lived_days: float,
    left_days: float,
    shape: str = "engine",
    sans: bool = True,
    legacy: bool = False,
) -> tuple[Path, Path]:
    """Write a loadable pair at the GENERATED names, valid from ``lived_days`` ago to ``left_days``
    from now. ``shape`` is ``engine`` (what the engine mints: self-signed, CA=false), ``ca_true``
    (self-signed, CA=true) or ``issued`` (a leaf another key signed). ``legacy`` plants the SAN a
    mint for the default bind carried before BACKLOG #5790: ``127.0.0.1`` alone."""
    state.mkdir(parents=True, exist_ok=True)
    cert_path, key_path = _generated_pair(state)
    key = ec.generate_private_key(ec.SECP256R1())
    now = datetime.datetime.now(datetime.UTC)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "127.0.0.1")])
    issuer_name, signer = name, key
    if shape == "issued":
        signer = ec.generate_private_key(ec.SECP256R1())
        issuer_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Operator CA")])
    builder = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(issuer_name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - lived_days * _DAY)
        .not_valid_after(now + left_days * _DAY)
        .add_extension(
            x509.BasicConstraints(ca=shape == "ca_true", path_length=None), critical=True
        )
    )
    if sans:
        # The names a mint for the default bind carries (BACKLOG #5790), so a fresh planted pair is
        # not replaced for a name it lacks (BACKLOG #5973).
        names: list[x509.GeneralName] = [x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]
        if not legacy:
            names += [x509.IPAddress(ipaddress.ip_address("::1")), x509.DNSName("localhost")]
        builder = builder.add_extension(x509.SubjectAlternativeName(names), critical=False)
    cert = builder.sign(signer, hashes.SHA256())
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    # Restricted, as the engine creates its own key (vault BACKLOG #2601). `serve` and `supervise`
    # refuse a generated key a broad account can read, and a plain write is group- and
    # world-readable on POSIX, so a planted pair must not differ from a minted one on that axis.
    key_path.unlink(missing_ok=True)
    write_restricted_file(
        key_path,
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        ),
    )
    return cert_path, key_path


def _sha256(cert: Path) -> str:
    return x509.load_pem_x509_certificate(cert.read_bytes()).fingerprint(hashes.SHA256()).hex()


def _snapshot(*paths: Path) -> dict[Path, bytes]:
    return {p: p.read_bytes() for p in paths}


@pytest.mark.parametrize(
    ("lived", "left", "renews"),
    [
        (240, 125, False),  # CONTROL: just above a third of 365 days left, so untouched
        (247, 118, True),  # just below it
        (370, -5, True),  # already expired
    ],
)
def test_a_generated_pair_renews_inside_its_last_third_and_not_before(
    tmp_path: Path, caplog: pytest.LogCaptureFixture, lived: int, left: int, renews: bool
) -> None:
    """The threshold, both sides of it, and an expired pair.

    Mutation: drop the renewal branch (the parent commit). Red: the two renewing rows keep their old
    bytes, and the expired one keeps serving a certificate every client rejects."""
    cert, key = _plant_generated_pair(tmp_path, lived_days=lived, left_days=left)
    before = _snapshot(cert, key)
    old_sha = _sha256(cert)
    events: list[GeneratedPairReplaced] = []

    with caplog.at_level(logging.WARNING, logger="messagefoundry.api.tls"):
        material = ensure_api_tls_material(ApiSettings(), state_dir=tmp_path, replacements=events)

    assert material == (str(cert), str(key))  # the same fixed names clients already pin by path
    _load_pair(cert, key)
    if not renews:
        assert _snapshot(cert, key) == before
        assert events == []
        assert caplog.records == []
        return
    assert cert.read_bytes() != before[cert] and key.read_bytes() != before[key]
    new = x509.load_pem_x509_certificate(cert.read_bytes())
    remaining = new.not_valid_after_utc - datetime.datetime.now(datetime.UTC)
    assert 364 * _DAY < remaining <= 365 * _DAY  # a whole new lifetime
    # The planted pair is P-256, as an earlier release minted it: reused as found above while not
    # due, and replaced on the curve the engine mints now (docs/SERVICE.md).
    renewed_key = new.public_key()
    assert isinstance(renewed_key, ec.EllipticCurvePublicKey)
    assert isinstance(renewed_key.curve, ec.SECP384R1)
    assert len(events) == 1
    event = events[0]
    assert event.reason == "renewal" and event.cert_file == str(cert)
    assert event.old_sha256 == old_sha and event.new_sha256 == _sha256(cert)
    assert event.old_sha256 != event.new_sha256
    assert event.new_not_after == new.not_valid_after_utc.isoformat()
    # A renewal for the default bind names what a mint for it names (BACKLOG #5790).
    assert tuple(_san_entries(cert)) == _LOOPBACK_SANS
    renewed = [r for r in caplog.records if "renewed the generated" in r.getMessage()]
    assert len(renewed) == 1 and renewed[0].levelno == logging.WARNING
    assert "PRIVATE KEY" not in caplog.text
    assert not list(tmp_path.glob("*.renewing"))  # nothing staged is left behind


def test_a_second_start_after_a_renewal_reuses_the_renewed_pair(tmp_path: Path) -> None:
    """Renew once, then reuse: a renewed pair is fresh, so the next start writes nothing."""
    _plant_generated_pair(tmp_path, lived_days=300, left_days=65)
    first: list[GeneratedPairReplaced] = []
    material = ensure_api_tls_material(ApiSettings(), state_dir=tmp_path, replacements=first)
    assert material is not None and len(first) == 1
    renewed = _snapshot(Path(material[0]), Path(cast("str", material[1])))
    second: list[GeneratedPairReplaced] = []
    assert (
        ensure_api_tls_material(ApiSettings(), state_dir=tmp_path, replacements=second) == material
    )
    assert second == []
    assert _snapshot(*renewed) == renewed


@pytest.mark.parametrize("shape", ["issued", "ca_true"])
def test_a_certificate_the_engine_did_not_generate_is_never_renewed(
    tmp_path: Path, caplog: pytest.LogCaptureFixture, shape: str
) -> None:
    """CONTROL: an EXPIRED pair at the generated path that is not the engine's shape -- a leaf some
    other key signed, or a self-signed CA -- is served as found, never replaced, and the log says
    why. Mutation: drop the shape check. Red: both pairs are replaced."""
    cert, key = _plant_generated_pair(tmp_path, lived_days=370, left_days=-5, shape=shape)
    before = _snapshot(cert, key)
    events: list[GeneratedPairReplaced] = []

    with caplog.at_level(logging.WARNING, logger="messagefoundry.api.tls"):
        material = ensure_api_tls_material(ApiSettings(), state_dir=tmp_path, replacements=events)

    assert material == (str(cert), str(key))
    assert _snapshot(cert, key) == before
    assert events == []
    assert "not renewing" in caplog.text


def test_an_expired_operator_certificate_is_never_renewed_or_inspected(tmp_path: Path) -> None:
    """CONTROL: `[api].tls_cert_file` wins, expired or not. The engine's pair is a fallback beneath
    it and the renewal is part of that fallback, so nothing is written, not even the lock file."""
    op = tmp_path / "operator"
    cert, key = _plant_generated_pair(op, lived_days=370, left_days=-5)
    before = _snapshot(cert, key)
    state = tmp_path / "state"
    state.mkdir()
    events: list[GeneratedPairReplaced] = []
    api = ApiSettings(tls_cert_file=str(cert), tls_key_file=str(key))

    assert ensure_api_tls_material(api, state_dir=state, replacements=events) == (
        str(cert),
        str(key),
    )
    assert _snapshot(cert, key) == before
    assert events == [] and list(state.iterdir()) == []


def test_nothing_is_renewed_behind_a_declared_upstream_terminator(tmp_path: Path) -> None:
    """CONTROL: the engine serves no certificate of its own there, so it renews none, even when an
    expired generated pair from an earlier posture is still on disk."""
    cert, key = _plant_generated_pair(tmp_path, lived_days=370, left_days=-5)
    before = _snapshot(cert, key)
    events: list[GeneratedPairReplaced] = []
    api = ApiSettings(tls_terminated_upstream=True, trusted_proxies=["10.0.0.7"])

    assert ensure_api_tls_material(api, state_dir=tmp_path, replacements=events) is None
    assert _snapshot(cert, key) == before
    assert events == []


def test_concurrent_starts_renew_a_due_pair_exactly_once(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Six shards starting together on one due pair: one renews, five reuse its result, and one
    renewal is reported in total. Mutation: renew outside `_generated_pair_lock`. Red: several
    renewals, several reports, and pairs that do not load."""
    _plant_generated_pair(tmp_path, lived_days=300, left_days=65)
    mints = _count_and_slow_the_mint(monkeypatch, 0.3)
    starters = 6
    barrier = threading.Barrier(starters)
    results: list[tuple[str, str | None] | None] = []
    reported: list[GeneratedPairReplaced] = []
    errors: list[Exception] = []
    guard = threading.Lock()

    def start() -> None:
        events: list[GeneratedPairReplaced] = []
        barrier.wait()
        try:
            material = ensure_api_tls_material(
                ApiSettings(), state_dir=tmp_path, replacements=events
            )
        except Exception as exc:  # collected and asserted below, so no failure is swallowed
            with guard:
                errors.append(exc)
            return
        with guard:
            results.append(material)
            reported.extend(events)

    threads = [threading.Thread(target=start) for _ in range(starters)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=60)

    assert errors == []
    assert len(results) == starters and len(set(results)) == 1
    assert mints[0] == 1, "exactly one starter may renew; every other must reuse its pair"
    assert [e.reason for e in reported] == ["renewal"]
    material = results[0]
    assert material is not None
    _load_pair(*material)
    assert _sha256(Path(material[0])) == reported[0].new_sha256


@pytest.mark.parametrize("host", ["127.0.0.1", "localhost"])
def test_a_failed_key_replace_puts_the_previous_certificate_back(
    host: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """BACKLOG #5973. An ``OSError`` on the key's replace, after the certificate's, would leave a
    new certificate beside the old key, and that start would fail. The swap rolls the certificate
    back instead, so the pair on disk always matches, and the start serves the previous pair. Both a
    renewal (``127.0.0.1``, near expiry) and a bind re-mint (``localhost``) take this path.

    Mutation: drop the rollback in ``_renew_generated_pair``. Red: the start raises, and the pair
    does not load."""
    import messagefoundry.api.tls as tls

    renewal = host == "127.0.0.1"
    cert, key = _plant_generated_pair(
        tmp_path,
        lived_days=300 if renewal else 1,
        left_days=65 if renewal else 300,
        legacy=not renewal,  # a 127.0.0.1-only pair lacks localhost, so localhost re-mints it
    )
    before = _snapshot(cert, key)
    real = tls._replace_generated

    def refuse_the_key(staged: Path, live: Path) -> None:
        if live == key:
            raise PermissionError(13, "simulated refusal of the key replace")
        real(staged, live)

    monkeypatch.setattr(tls, "_replace_generated", refuse_the_key)
    events: list[GeneratedPairReplaced] = []
    with caplog.at_level(logging.WARNING, logger="messagefoundry.api.tls"):
        material = ensure_api_tls_material(
            ApiSettings(host=host), state_dir=tmp_path, replacements=events
        )
    assert material == (str(cert), str(key))
    _load_pair(cert, key)
    assert _snapshot(cert, key) == before
    assert events == []
    assert "put the previous certificate back" in caplog.text
    assert not list(tmp_path.glob("*.renewing")) and not list(tmp_path.glob("*.prior"))


def test_a_renewal_interrupted_between_its_replaces_recovers_and_is_reported(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A crash after the certificate's replace and before the key's, with no rollback, leaves a new
    certificate beside the old key: here the key's replace AND the rollback fail. That pair does not
    load, so the next start discards and re-mints it, and reports it as an unusable pair. The staged
    files the crash left are discarded first, or the next renewal's O_EXCL write would refuse the
    key."""
    import messagefoundry.api.tls as tls

    cert, key = _plant_generated_pair(tmp_path, lived_days=300, left_days=65)
    real = tls._replace_generated
    calls = [0]

    def die_after_the_cert(staged: Path, live: Path) -> None:
        calls[0] += 1
        if calls[0] >= 2:
            raise OSError("simulated crash between the two replaces")
        real(staged, live)

    monkeypatch.setattr(tls, "_replace_generated", die_after_the_cert)
    monkeypatch.setattr(tls, "_remove_quietly", lambda *paths: None)  # a crash cleans up nothing
    with pytest.raises(OSError, match="simulated crash"):
        ensure_api_tls_material(ApiSettings(), state_dir=tmp_path)
    with pytest.raises(ssl.SSLError):  # CONTROL: the interruption really left a mismatched pair
        _load_pair(cert, key)
    assert (tmp_path / (key.name + ".renewing")).exists()
    assert (tmp_path / (cert.name + ".prior")).exists()
    monkeypatch.undo()

    events: list[GeneratedPairReplaced] = []
    assert ensure_api_tls_material(ApiSettings(), state_dir=tmp_path, replacements=events) == (
        str(cert),
        str(key),
    )
    _load_pair(cert, key)
    assert [e.reason for e in events] == ["unusable"]
    assert events[0].old_sha256 is not None  # the half-installed new certificate, identified
    assert not list(tmp_path.glob("*.renewing")) and not list(tmp_path.glob("*.prior"))


@pytest.mark.parametrize(("left", "keeps_old"), [(65, True), (-5, False)])
def test_a_renewal_that_fails_before_any_replace_keeps_a_still_valid_pair(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
    left: int,
    keeps_old: bool,
) -> None:
    """The certificate is the file other processes hold open, so its replace is the one most likely
    to be refused. A refusal there has changed nothing: a pair that still serves is kept and the
    next start tries again. An EXPIRED pair has nothing to fall back on, so the failure stops the
    start rather than serving a certificate every client rejects."""
    import messagefoundry.api.tls as tls

    cert, key = _plant_generated_pair(tmp_path, lived_days=300, left_days=left)
    before = _snapshot(cert, key)

    def refused(staged: Path, live: Path) -> None:
        raise PermissionError(13, "held open elsewhere")

    monkeypatch.setattr(tls, "_replace_generated", refused)
    events: list[GeneratedPairReplaced] = []
    with caplog.at_level(logging.WARNING, logger="messagefoundry.api.tls"):
        if keeps_old:
            assert ensure_api_tls_material(
                ApiSettings(), state_dir=tmp_path, replacements=events
            ) == (str(cert), str(key))
            assert "could not check or renew" in caplog.text
        else:
            with pytest.raises(PermissionError):
                ensure_api_tls_material(ApiSettings(), state_dir=tmp_path, replacements=events)
    assert _snapshot(cert, key) == before
    assert events == []
    assert not list(tmp_path.glob("*.renewing"))


@pytest.mark.parametrize("damage", ["foreign_cert", "lone_key", "lone_cert"])
def test_every_recovery_re_mint_is_reported_for_the_audit_log(tmp_path: Path, damage: str) -> None:
    """ADR 0172 decision 6 covers every re-mint, not only the renewal: a replaced unusable pair and
    a replaced half-pair are reported too, with the old certificate's fingerprint when one exists."""
    api = ApiSettings()
    material = ensure_api_tls_material(api, state_dir=tmp_path / "state")
    assert material is not None
    cert, key = Path(material[0]), Path(cast("str", material[1]))
    if damage == "foreign_cert":
        other = ensure_api_tls_material(api, state_dir=tmp_path / "other")
        assert other is not None
        cert.write_bytes(Path(other[0]).read_bytes())
        expected = ("unusable", _sha256(cert))
    elif damage == "lone_key":
        cert.unlink()
        expected = ("half_pair", None)
    else:
        key.unlink()
        expected = ("half_pair", _sha256(cert))

    events: list[GeneratedPairReplaced] = []
    ensure_api_tls_material(api, state_dir=tmp_path / "state", replacements=events)

    _load_pair(cert, key)
    assert [(e.reason, e.old_sha256) for e in events] == [expected]
    assert events[0].new_sha256 == _sha256(cert)


def test_what_the_engine_mints_is_what_it_would_renew() -> None:
    """The renewal tests plant hand-built pairs. This pins the link to the real primitive: a
    certificate `make_self_signed` produces must read as the engine's shape, or renewal would
    silently stop while every planted-pair test stayed green."""
    from messagefoundry import pki

    cert_pem, _ = pki.make_self_signed("127.0.0.1", [], 365)
    assert pki.read_self_signed_facts(cert_pem).engine_shaped


@pytest.mark.parametrize(("left", "keeps_old"), [(65, True), (-5, False)])
def test_a_lock_the_start_cannot_take_keeps_a_still_valid_pair(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
    left: int,
    keeps_old: bool,
) -> None:
    """A due pair can no longer be reused without the lock, so a lock the start cannot take -- a
    read-only state dir, a hung holder -- must not stop a start the old pair can still serve. An
    expired pair has nothing to fall back on, so the error propagates."""
    import messagefoundry.api.tls as tls

    cert, key = _plant_generated_pair(tmp_path, lived_days=300, left_days=left)
    before = _snapshot(cert, key)

    def unavailable(state_dir: Path) -> Any:
        raise TimeoutError(f"{state_dir} lock held by a hung holder")

    monkeypatch.setattr(tls, "_generated_pair_lock", unavailable)
    events: list[GeneratedPairReplaced] = []
    with caplog.at_level(logging.WARNING, logger="messagefoundry.api.tls"):
        if keeps_old:
            assert ensure_api_tls_material(
                ApiSettings(), state_dir=tmp_path, replacements=events
            ) == (str(cert), str(key))
            assert "could not check or renew" in caplog.text
            assert (
                " +0000, and the next start" in caplog.text
            )  # the deadline is named, not only the failure
        else:
            with pytest.raises(TimeoutError):
                ensure_api_tls_material(ApiSettings(), state_dir=tmp_path, replacements=events)
    assert _snapshot(cert, key) == before
    assert events == []


def test_a_first_run_mint_replaces_nothing_and_reports_nothing(tmp_path: Path) -> None:
    """CONTROL for the reports above: a mint into an empty state dir is not a re-mint."""
    events: list[GeneratedPairReplaced] = []
    assert ensure_api_tls_material(ApiSettings(), state_dir=tmp_path, replacements=events)
    assert events == []


@pytest.mark.skipif(sys.platform != "win32", reason="the grant is Windows-only, as the tray is")
def test_local_users_can_read_the_renewed_certificate_but_not_the_key(tmp_path: Path) -> None:
    """The renewed certificate is a new file, so the tray's read grant has to be made again. It is
    made on the staged file, and the rename keeps it."""
    state = tmp_path / "state"
    cert, key = _plant_generated_pair(state, lived_days=300, left_days=65)
    events: list[GeneratedPairReplaced] = []
    ensure_api_tls_material(ApiSettings(), state_dir=state, replacements=events)
    assert len(events) == 1  # it really renewed, so the ACLs below are the renewed files'
    cert_acl = _sddl(str(cert), tmp_path)
    key_acl = _sddl(str(key), tmp_path)
    assert ";;;BU)" in cert_acl, cert_acl
    assert ";;;BU)" not in key_acl, key_acl


@pytest.mark.skipif(sys.platform != "win32", reason="a held file is Windows behaviour")
def test_a_cert_held_open_by_a_reader_is_waited_out_during_renewal(tmp_path: Path) -> None:
    """The tray opens the pinned certificate on every poll, and Python on Windows opens without
    delete sharing, so a renewal's replace can land during a read. Replacing a file held open
    returns ERROR_ACCESS_DENIED (a delete returns ERROR_SHARING_VIOLATION); both are ridden out.

    Mutation: make `_replace_generated` a bare `os.replace`. Red: the renewal gives up, keeps the
    old pair, and reports nothing."""
    cert, key = _plant_generated_pair(tmp_path, lived_days=300, left_days=65)
    old_sha = _sha256(cert)
    events: list[GeneratedPairReplaced] = []
    with cert.open("rb") as handle:  # the tray's read, released mid-renewal by the timer
        closer = threading.Timer(0.5, handle.close)
        closer.start()
        try:
            ensure_api_tls_material(ApiSettings(), state_dir=tmp_path, replacements=events)
        finally:
            closer.cancel()
    assert [(e.reason, e.old_sha256) for e in events] == [("renewal", old_sha)]
    assert _sha256(cert) == events[0].new_sha256
    _load_pair(cert, key)


@pytest.mark.parametrize("shard", [None, "a"])
def test_plain_serve_renews_and_an_engine_shard_never_does(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, shard: str | None
) -> None:
    """End to end on the serve path, same due pair. A plain ``serve`` renews it before the app is
    built and hands the report to `create_managed_app`, whose lifespan audits it. An engine shard
    (``serve --shard``, which is how the supervisor starts every shard, a lone restart included)
    reuses it untouched: `supervise` renews for the whole fleet before spawning, so one restarted
    shard can never serve a certificate its siblings do not.

    Mutation: drop ``renew=args.shard is None``. Red: the shard row renews."""
    cert = tmp_path / _GENERATED_CERT_NAME
    _plant_generated_pair(tmp_path, lived_days=300, left_days=65)
    old = cert.read_bytes()
    old_sha = _sha256(cert)
    extra = () if shard is None else ("--shard", shard)
    handed, _ = _serve_capturing(tmp_path, monkeypatch, _SYNTHETIC_LOOPBACK_TOML, extra)
    events = handed["api_tls_replacements"]
    if shard is not None:
        assert events == []
        assert cert.read_bytes() == old
        return
    assert [(e.reason, e.old_sha256) for e in events] == [("renewal", old_sha)]
    assert events[0].new_sha256 == _sha256(cert)


def test_supervise_renews_once_before_it_spawns_any_shard(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """`supervise` is where a sharded fleet's pair is renewed: once, before the first shard starts,
    so every shard then serves the new certificate. It passes nothing new to the shards. The
    renewal is audited in the store the shards are about to open.

    Mutation: drop the call in `_supervise`. Red: the pair is unchanged at spawn and no row."""
    import argparse
    import asyncio

    from messagefoundry import __main__ as cli
    from messagefoundry.store import open_store, sqlite_settings
    from messagefoundry.store.crypto import generate_key

    monkeypatch.setenv("MEFOR_STORE_ENCRYPTION_KEY", generate_key())
    cert = tmp_path / _GENERATED_CERT_NAME
    _plant_generated_pair(tmp_path, lived_days=300, left_days=65)
    old = cert.read_bytes()
    old_sha = _sha256(cert)
    at_spawn: dict[str, Any] = {}

    async def fake_supervise(config: str, **kwargs: Any) -> int:
        at_spawn["cert"] = cert.read_bytes()
        at_spawn["kwargs"] = set(kwargs)
        return 0

    monkeypatch.setattr("messagefoundry.pipeline.supervisor.supervise", fake_supervise)
    db = tmp_path / "mefor.db"
    args = argparse.Namespace(
        config=str(SAMPLES_CONFIG),
        db=str(db),
        base_port=8765,
        env="dev",
        service_config=None,
        project_root=str(tmp_path),
    )
    # The supervisor runs serve's open-egress gate before it forwards (BACKLOG #2356). Its
    # logging setup is stubbed, so no forwarder is built and no collector name is resolved.
    from tests._phi_gate_provisions import setenv_declared_egress

    setenv_declared_egress(monkeypatch)
    monkeypatch.setattr(cli, "configure_logging", lambda *args, **kwargs: False)
    assert cli._supervise(args) == 0

    assert at_spawn["cert"] != old  # renewed BEFORE the fleet was spawned
    assert at_spawn["kwargs"] == {
        "store_backend",
        "db_base",
        "base_port",
        "env",
        "service_config",
        "project_root",
        # Not handed to the engine shards: the supervisor calls it on the graph it loads (vault
        # BACKLOG #2368), and build_shard_specs never sees it.
        "registry_guard",
        # Not handed to the engine shards either: the cap for the supervisor's own CRL reload
        # (BACKLOG #3314); each engine shard reads its own from its settings.
        "crl_max_reloads",
    }  # nothing new handed to the shards
    _load_pair(cert, tmp_path / "api-generated-key.pem")

    async def rows() -> list[Any]:
        store = await open_store(sqlite_settings(db))
        try:
            return list(await store.list_audit(action=GENERATED_PAIR_REPLACED, limit=10))
        finally:
            await store.close()

    found = asyncio.run(rows())
    assert len(found) == 1
    detail = json.loads(found[0]["detail"])
    assert (detail["reason"], detail["old_sha256"]) == ("renewal", old_sha)
    assert detail["new_sha256"] == _sha256(cert)

    # A second supervise start finds a fresh pair: nothing renewed, no second row.
    assert cli._supervise(args) == 0
    assert len(asyncio.run(rows())) == 1


def test_supervise_renews_the_pair_the_shards_will_serve_under_a_file_set_base_dir(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A shard anchors a relative store path under ``[environments].base_dir`` from the settings
    file, even with no ``--project-root``. The supervisor must renew THAT pair, not one beside its
    own working directory, or the shards would serve a pair that never renews.

    Mutation: derive the state dir from ``db_base`` alone. Red: the pair under base_dir is untouched
    and a new pair appears in the working directory."""
    import argparse

    from messagefoundry import __main__ as cli
    from messagefoundry.store.crypto import generate_key

    monkeypatch.setenv("MEFOR_STORE_ENCRYPTION_KEY", generate_key())
    base = tmp_path / "base"
    elsewhere = tmp_path / "cwd"
    elsewhere.mkdir()
    monkeypatch.chdir(elsewhere)
    cert, _ = _plant_generated_pair(base, lived_days=300, left_days=65)
    old = cert.read_bytes()
    service = tmp_path / "messagefoundry.toml"
    service.write_text(f'[environments]\nbase_dir = "{base.as_posix()}"\n', encoding="utf-8")

    async def fake_supervise(config: str, **kwargs: Any) -> int:
        return 0

    monkeypatch.setattr("messagefoundry.pipeline.supervisor.supervise", fake_supervise)
    args = argparse.Namespace(
        config=str(SAMPLES_CONFIG),
        db="mefor.db",  # relative, so the shards anchor it under base_dir
        base_port=8765,
        env="dev",
        service_config=str(service),
        project_root=None,
    )
    # The supervisor runs serve's open-egress gate before it forwards (BACKLOG #2356). Its
    # logging setup is stubbed, so no forwarder is built and no collector name is resolved.
    from tests._phi_gate_provisions import setenv_declared_egress

    setenv_declared_egress(monkeypatch)
    monkeypatch.setattr(cli, "configure_logging", lambda *args, **kwargs: False)
    assert cli._supervise(args) == 0
    assert cert.read_bytes() != old
    assert not (elsewhere / _GENERATED_CERT_NAME).exists()
    assert (base / "mefor.db").exists()  # the audit row went to the store the shards will open


def test_a_shard_with_a_due_pair_reuses_it_and_reports_nothing(tmp_path: Path) -> None:
    """The unit form of the shard rule: ``renew=False`` reuses a due pair that loads. The control
    is the same pair with ``renew`` left on, which renews."""
    cert, key = _plant_generated_pair(tmp_path, lived_days=300, left_days=65)
    before = _snapshot(cert, key)
    events: list[GeneratedPairReplaced] = []
    material = ensure_api_tls_material(
        ApiSettings(), state_dir=tmp_path, replacements=events, renew=False
    )
    assert material == (str(cert), str(key))
    assert _snapshot(cert, key) == before and events == []
    ensure_api_tls_material(ApiSettings(), state_dir=tmp_path, replacements=events)
    assert [e.reason for e in events] == ["renewal"]


def test_a_shard_still_recovers_a_pair_that_does_not_load(tmp_path: Path) -> None:
    """A shard never renews, but a shard that finds no loadable pair has nothing to serve, so the
    first-run mint and the unloadable-pair recovery still run there, and are still reported."""
    cert, key = _plant_generated_pair(tmp_path, lived_days=300, left_days=65)
    cert.write_bytes(b"")
    events: list[GeneratedPairReplaced] = []
    ensure_api_tls_material(ApiSettings(), state_dir=tmp_path, replacements=events, renew=False)
    _load_pair(cert, key)
    assert [e.reason for e in events] == ["unusable"]


def test_the_lifespan_writes_one_audit_row_per_replacement(tmp_path: Path) -> None:
    """The audit record itself, through the store's existing hash-chained audit log, with the old
    and new fingerprints and expiry dates and no key material. Mutation: drop the lifespan call.
    Red: no row."""
    import functools

    from fastapi.testclient import TestClient

    from messagefoundry.api.app import create_managed_app

    event = GeneratedPairReplaced(
        reason="renewal",
        cert_file=str(tmp_path / _GENERATED_CERT_NAME),
        old_sha256="aa" * 32,
        old_not_after="2026-12-01T00:00:00+00:00",
        new_sha256="bb" * 32,
        new_not_after="2027-09-26T00:00:00+00:00",
    )
    app = create_managed_app(
        db_path=tmp_path / "managed.db",
        api_tls_replacements=[event],
        egress_settings=EgressSettings(deny_by_default=False),
    )
    with TestClient(app) as tc:
        store = app.state.engine.store
        rows = tc.portal.call(
            functools.partial(store.list_audit, action=GENERATED_PAIR_REPLACED, limit=10)
        )
    assert len(rows) == 1
    assert rows[0]["actor"] is None
    detail = json.loads(rows[0]["detail"])
    assert detail == {
        "reason": "renewal",
        "cert_file": event.cert_file,
        "old_sha256": "aa" * 32,
        "old_not_after": "2026-12-01T00:00:00+00:00",
        "new_sha256": "bb" * 32,
        "new_not_after": "2027-09-26T00:00:00+00:00",
    }


def test_the_lifespan_writes_no_audit_row_when_nothing_was_replaced(tmp_path: Path) -> None:
    """CONTROL for the row above: the ordinary start adds nothing to the audit log."""
    import functools

    from fastapi.testclient import TestClient

    from messagefoundry.api.app import create_managed_app

    app = create_managed_app(
        db_path=tmp_path / "managed.db", egress_settings=EgressSettings(deny_by_default=False)
    )
    with TestClient(app) as tc:
        store = app.state.engine.store
        rows = tc.portal.call(
            functools.partial(store.list_audit, action=GENERATED_PAIR_REPLACED, limit=10)
        )
    assert rows == []


# BACKLOG #1967: this file's serve fixtures test other gates, so they bound the two warn-only
# retention tiers that ship with no window (tests/conftest.py, bounded_warn_only_retention).
pytestmark = pytest.mark.usefixtures("bounded_warn_only_retention", "verified_log_forwarding")
