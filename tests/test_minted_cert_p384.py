# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""The engine's self-signed certificate is minted on P-384 and signed with SHA-384 (BACKLOG #8726).

``pki.make_self_signed`` is the engine's mint; its callers include at least the API listener's
first-run pair (ADR 0172) and the ``cert self-signed`` verb. These tests read the key and the
signature off what it returns, then put the pair the engine's own first-run path mints through a
real in-memory handshake: the API listener's context on one side and the native API client's
pinned context on the other, at TLS 1.3 and at TLS 1.2.

Each TLS 1.2 arm sets ``tls_min_version="1.2"`` itself, so it does not depend on the default.

Controls: the curve reader is shown to read P-256 on a P-256 certificate, so the P-384 reading is
not a constant; and a client pinned to a different mint refuses the handshake, so a completed
handshake is the pin verifying, not a context that verifies nothing. All material is synthetic.
"""

from __future__ import annotations

import ssl
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

from messagefoundry import pki
from messagefoundry.api import tls as api_tls
from messagefoundry.apiclient.client import _build_verify_context
from messagefoundry.config.settings import ApiSettings
from tests._crl_pki import throwaway_ca

_HOST = "127.0.0.1"


def _curve_and_hash(cert_pem: bytes) -> tuple[str, str]:
    """The certificate's EC curve name and the hash its signature used."""
    cert = x509.load_pem_x509_certificate(cert_pem)
    public = cert.public_key()
    assert isinstance(public, ec.EllipticCurvePublicKey), type(public)
    algorithm = cert.signature_hash_algorithm
    assert algorithm is not None
    return public.curve.name, algorithm.name


def _mint_through_the_engine(tmp_path: Path, min_version: str) -> ApiSettings:
    """The pair the engine's first-run path mints, with settings that serve it."""
    api = ApiSettings(tls_min_version=min_version)
    material = api_tls.ensure_api_tls_material(api, state_dir=tmp_path)
    assert material is not None, "no operator certificate, so the engine must mint one"
    cert, key = material
    assert Path(cert).parent == tmp_path, "the pair came from somewhere other than the mint"
    return api.model_copy(update={"tls_cert_file": cert, "tls_key_file": key})


def _handshake(client: ssl.SSLContext, server: ssl.SSLContext) -> ssl.SSLObject:
    """A real TLS handshake in memory; the client's ``SSLObject``, or :class:`ssl.SSLError` from
    whichever side refuses."""
    c_in, c_out, s_in, s_out = (ssl.MemoryBIO() for _ in range(4))
    c = client.wrap_bio(c_in, c_out, server_hostname=_HOST)
    s = server.wrap_bio(s_in, s_out, server_side=True)
    done = {"c": False, "s": False}
    for _ in range(50):
        for name, obj in (("c", c), ("s", s)):
            if done[name]:
                continue
            try:
                obj.do_handshake()
                done[name] = True
            except ssl.SSLWantReadError:
                pass
        s_in.write(c_out.read())
        c_in.write(s_out.read())
        if done["c"] and done["s"]:
            return c
    raise AssertionError("handshake neither completed nor failed within 50 rounds")


def test_make_self_signed_mints_p384_signed_with_sha384() -> None:
    cert_pem, key_pem = pki.make_self_signed(_HOST, ["localhost"], 1)
    assert _curve_and_hash(cert_pem) == ("secp384r1", "sha384")
    key = serialization.load_pem_private_key(key_pem, password=None)
    cert = x509.load_pem_x509_certificate(cert_pem)
    assert key.public_key() == cert.public_key(), "the key PEM is not the certificate's key"


def test_control_the_curve_reader_reads_a_p256_certificate_as_p256() -> None:
    """Control for :func:`_curve_and_hash`: a P-256 / SHA-256 certificate does not read as P-384."""
    _, cert = throwaway_ca(_HOST)
    assert _curve_and_hash(pki.cert_to_pem(cert)) == ("secp256r1", "sha256")


@pytest.mark.parametrize(
    ("min_version", "client_max", "expected"),
    [
        ("1.2", ssl.TLSVersion.MAXIMUM_SUPPORTED, "TLSv1.3"),
        ("1.3", ssl.TLSVersion.MAXIMUM_SUPPORTED, "TLSv1.3"),
        ("1.2", ssl.TLSVersion.TLSv1_2, "TLSv1.2"),
    ],
    ids=["tls13-over-a-1.2-floor", "tls13-over-a-1.3-floor", "tls12"],
)
def test_the_api_client_handshakes_with_the_minted_pair(
    tmp_path: Path, min_version: str, client_max: ssl.TLSVersion, expected: str
) -> None:
    """The listener's own context serving the minted P-384 pair, against the native API client's
    context pinned to that certificate, completes at the expected version, and the certificate the
    client received on the wire is the P-384 / SHA-384 one."""
    serving = _mint_through_the_engine(tmp_path, min_version)
    assert serving.tls_cert_file is not None
    server = api_tls.build_api_ssl_context(serving)
    client = _build_verify_context(serving.tls_cert_file, None, None)
    client.maximum_version = client_max
    conn = _handshake(client, server)
    assert conn.version() == expected
    der = conn.getpeercert(binary_form=True)
    assert der is not None
    peer = x509.load_der_x509_certificate(der).public_bytes(serialization.Encoding.PEM)
    assert _curve_and_hash(peer) == ("secp384r1", "sha384")


@pytest.mark.parametrize(("group", "completes"), [("prime256v1", False), ("secp384r1", True)])
def test_a_tls12_client_must_offer_secp384r1(tmp_path: Path, group: str, completes: bool) -> None:
    """The interop cost of the curve, pinned so it is stated rather than found: at TLS 1.2 a
    client's supported groups also bound the server certificate's curve (RFC 8422 section 5.1),
    so a client offering only secp256r1 is refused by the P-384 identity. The secp384r1 row is
    the control: the same client, one group changed, completes."""
    serving = _mint_through_the_engine(tmp_path, "1.2")
    assert serving.tls_cert_file is not None
    server = api_tls.build_api_ssl_context(serving)
    client = _build_verify_context(serving.tls_cert_file, None, None)
    client.maximum_version = ssl.TLSVersion.TLSv1_2
    client.set_ecdh_curve(group)
    if completes:
        assert _handshake(client, server).version() == "TLSv1.2"
    else:
        with pytest.raises(ssl.SSLError) as refused:
            _handshake(client, server)
        assert refused.value.reason == "NO_SHARED_CIPHER", refused.value


@pytest.mark.parametrize("client_max", [ssl.TLSVersion.MAXIMUM_SUPPORTED, ssl.TLSVersion.TLSv1_2])
def test_control_a_client_pinned_to_another_mint_refuses(
    tmp_path: Path, client_max: ssl.TLSVersion
) -> None:
    """Negative control: the same client, pinned to a different P-384 mint, refuses the handshake,
    so the arms above complete because the pin verifies the served certificate."""
    serving = _mint_through_the_engine(tmp_path / "served", "1.2")
    other = _mint_through_the_engine(tmp_path / "other", "1.2")
    assert other.tls_cert_file is not None
    server = api_tls.build_api_ssl_context(serving)
    client = _build_verify_context(other.tls_cert_file, None, None)
    client.maximum_version = client_max
    with pytest.raises(ssl.SSLCertVerificationError):
        _handshake(client, server)
