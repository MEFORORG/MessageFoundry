# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""The engine's minted TLS certificate is ECDSA P-384 with SHA-384 (docs/SERVICE.md says why).

Pins the primitive, the first-run mint the API serves (ADR 0172), and a real handshake between the
API listener's context and the apiclient's own client context on TLS 1.2 and TLS 1.3. On an
interpreter without ``set_server_sigalgs``/``set_groups`` (3.14) the signature scheme and group
narrowing is not applied, so there the handshake proves the suite pins and the certificate's
verification only."""

from __future__ import annotations

import ssl
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

from messagefoundry import pki
from messagefoundry.api.tls import build_api_ssl_context, ensure_api_tls_material
from messagefoundry.apiclient.client import _build_verify_context
from messagefoundry.config.settings import ApiSettings


def _assert_p384_sha384(cert_pem: bytes, key_pem: bytes) -> None:
    cert = x509.load_pem_x509_certificate(cert_pem)
    public = cert.public_key()
    assert isinstance(public, ec.EllipticCurvePublicKey)
    assert isinstance(public.curve, ec.SECP384R1)
    assert cert.signature_algorithm_oid == x509.SignatureAlgorithmOID.ECDSA_WITH_SHA384
    key = serialization.load_pem_private_key(key_pem, password=None)
    assert isinstance(key, ec.EllipticCurvePrivateKey)
    assert key.public_key() == public


def test_make_self_signed_mints_p384_signed_with_sha384() -> None:
    cert_pem, key_pem = pki.make_self_signed("127.0.0.1", ["localhost"], 365)
    _assert_p384_sha384(cert_pem, key_pem)
    # Renewal recognises only the engine's own shape; the new curve must still read as it.
    assert pki.read_self_signed_facts(cert_pem).engine_shaped


def test_the_first_run_api_mint_is_p384(tmp_path: Path) -> None:
    material = ensure_api_tls_material(ApiSettings(), state_dir=tmp_path)
    assert material is not None
    cert_path, key_path = material
    assert key_path is not None
    _assert_p384_sha384(Path(cert_path).read_bytes(), Path(key_path).read_bytes())


def _handshake(
    engine: ssl.SSLContext, client: ssl.SSLContext
) -> tuple[ssl.SSLObject, ssl.SSLObject]:
    """Drive an in-memory handshake to completion; an alert raises its ``ssl.SSLError``."""
    c_in, c_out, e_in, e_out = (ssl.MemoryBIO() for _ in range(4))
    c = client.wrap_bio(c_in, c_out, server_hostname="127.0.0.1")
    e = engine.wrap_bio(e_in, e_out, server_side=True)
    pending = {c, e}
    for _ in range(20):
        for end in list(pending):
            try:
                end.do_handshake()
            except ssl.SSLWantReadError:
                continue
            pending.discard(end)
        e_in.write(c_out.read())
        c_in.write(e_out.read())
        if not pending:
            break
    assert not pending, "the handshake did not complete"
    return c, e


def _write_minted(directory: Path) -> tuple[Path, bytes]:
    directory.mkdir()
    cert_pem, key_pem = pki.make_self_signed("127.0.0.1", ["localhost"], 365)
    (directory / "cert.pem").write_bytes(cert_pem)
    (directory / "key.pem").write_bytes(key_pem)
    return directory, cert_pem


_VERSIONS = [(ssl.TLSVersion.TLSv1_2, "TLSv1.2"), (ssl.TLSVersion.TLSv1_3, "TLSv1.3")]


@pytest.mark.parametrize(("version", "wanted"), _VERSIONS)
def test_the_apiclient_handshakes_with_the_minted_p384_certificate(
    tmp_path: Path, version: ssl.TLSVersion, wanted: str
) -> None:
    served, cert_pem = _write_minted(tmp_path / "served")
    # The API floor defaults to 1.3 (BACKLOG #8725), so the TLS 1.2 arm sets the operator's "1.2"
    # floor explicitly; the 1.3 arm keeps the default.
    floor = "1.2" if version is ssl.TLSVersion.TLSv1_2 else ApiSettings().tls_min_version
    engine = build_api_ssl_context(
        ApiSettings(
            tls_cert_file=str(served / "cert.pem"),
            tls_key_file=str(served / "key.pem"),
            tls_min_version=floor,
        )
    )
    # The apiclient's own context, pinned to the minted certificate as `--cacert` pins it, with
    # its hostname check on: a verify failure or a refused signature scheme fails the handshake.
    client = _build_verify_context(str(served / "cert.pem"), None, None)
    client.minimum_version = client.maximum_version = version
    c, e = _handshake(engine, client)
    assert c.version() == e.version() == wanted
    peer = c.getpeercert(binary_form=True)
    assert peer is not None
    assert x509.load_der_x509_certificate(peer) == x509.load_pem_x509_certificate(cert_pem)

    # Control: pinned to a DIFFERENT minted certificate, the same client refuses, so the success
    # above rests on verification and not on a context that checks nothing.
    other, _ = _write_minted(tmp_path / "other")
    stranger = _build_verify_context(str(other / "cert.pem"), None, None)
    stranger.minimum_version = stranger.maximum_version = version
    with pytest.raises(ssl.SSLCertVerificationError):
        _handshake(engine, stranger)
