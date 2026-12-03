# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""Private-key loaders refuse a weak passphrase wrap and floor the KDF (BACKLOG #1352, #1171).

Every weak fixture here is paired with an approved control that must still LOAD through the same
real loader. A refusal test with no such control passes against a loader that refuses everything.

The fixtures are built in memory from synthetic keys. ``cryptography`` writes the legacy PEM and its
own 2048-iteration PKCS#8 default. It cannot write PKCS#8 at a chosen iteration count or PRF (its
``encryption_builder`` serves only OpenSSH and PKCS#12), so ``tests/_approved_key_wrap.py`` assembles the
EncryptedPrivateKeyInfo DER itself from ``cryptography``'s PBKDF2 and AES-CBC primitives. The
approved control loading through OpenSSL and ``cryptography`` is what proves those files are real.
"""

from __future__ import annotations

import ast
import base64
import datetime
import os
import ssl
import sys
from collections.abc import Callable
from pathlib import Path
from typing import Any, NamedTuple

import pytest
from cryptography import x509
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.hazmat.primitives.serialization import pkcs12
from cryptography.x509.oid import NameOID

from messagefoundry import keywrap, pki
from messagefoundry.keywrap import KeyWrapRefused, key_wrap_refusal
from tests._approved_key_wrap import (
    AES256_CBC,
    PBES2,
    PBKDF2,
    PRF,
    SCRYPT,
    _pfx_parts,
    approved_pfx,
    cert_bag,
    data_part,
    encrypted_part,
    integer,
    octets,
    oid,
    pem,
    pfx_of,
    pkcs8_pem,
    pkcs12_bundle,
    seq,
    shrouded_key_bag,
    tlv,
    with_pbmac1,
    with_pkcs12_kdf_mac,
    without_mac,
)

_PASSPHRASE = "synthetic-test-passphrase"  # a fixture value, not a secret


def _pkcs8(key: ec.EllipticCurvePrivateKey, *, prf: str | None, iterations: int) -> bytes:
    return pkcs8_pem(key, _PASSPHRASE, prf=prf, iterations=iterations)


def _wrap_only(algorithm: bytes) -> bytes:
    """An EncryptedPrivateKeyInfo with ``algorithm`` and dummy ciphertext: enough for the checker,
    which reads only the wrap, for schemes no pinned library writes."""
    return seq(algorithm, octets(b"\x00" * 32))


# --- fixtures -----------------------------------------------------------------------------------


class Material(NamedTuple):
    key: ec.EllipticCurvePrivateKey
    cert_pem: bytes
    #: Each wrap in :data:`_WEAK`, plus ``"approved"``, built ONCE: a 600,000-iteration wrap costs a
    #: noticeable fraction of a second to write, and the parametrized tests reuse every one.
    wraps: dict[str, bytes]


@pytest.fixture(scope="module")
def material() -> Material:
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "keywrap.test")])
    now = datetime.datetime.now(datetime.UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=30))
        .sign(key, hashes.SHA256())
    )
    wraps = {wrap_id: build(key) for wrap_id, build, _ in _WEAK}
    wraps["approved"] = _pkcs8(key, prf="sha256", iterations=600_000)
    return Material(key, cert.public_bytes(serialization.Encoding.PEM), wraps)


def _legacy_pem(key: ec.EllipticCurvePrivateKey) -> bytes:
    return key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.TraditionalOpenSSL,
        serialization.BestAvailableEncryption(_PASSPHRASE.encode()),
    )


def _best_available_pkcs8(key: ec.EllipticCurvePrivateKey) -> bytes:
    return key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.BestAvailableEncryption(_PASSPHRASE.encode()),
    )


#: Weak wraps: (id, builder, a fragment the refusal must carry). Each one is DECRYPTABLE with the
#: fixture passphrase, so against the unfixed loaders it loads.
_WEAK: list[tuple[str, Callable[[ec.EllipticCurvePrivateKey], bytes], str]] = [
    ("legacy-proc-type-pem", _legacy_pem, "legacy OpenSSL PEM encryption"),
    ("pbes2-no-prf", lambda k: _pkcs8(k, prf=None, iterations=600_000), "prf field is absent"),
    ("pbes2-sha1-prf", lambda k: _pkcs8(k, prf="sha1", iterations=600_000), "PBKDF2-HMAC-SHA-1"),
    ("pbes2-sha224-prf", lambda k: _pkcs8(k, prf="sha224", iterations=600_000), "approved"),
    ("best-available-2048", _best_available_pkcs8, "2048 iterations"),
    ("sha256-one-under", lambda k: _pkcs8(k, prf="sha256", iterations=599_999), "599999"),
]

#: (wrap id, refusal fragment) for the parametrized loader tests.
_WEAK_CASES = [(wrap_id, why) for wrap_id, _, why in _WEAK]

#: The approved control, ``material.wraps["approved"]``, is PBKDF2-HMAC-SHA-256 at exactly the
#: 600,000 floor.


def _write(tmp_path: Path, name: str, data: bytes) -> str:
    path = tmp_path / name
    path.write_bytes(data)
    return str(path)


# --- the real loaders ---------------------------------------------------------------------------
#
# Each takes (cert path, key path or None for a combined PEM, passphrase or None) and runs the
# shipped loader. The password-less loaders take no passphrase argument at all.


def _api(cert: str, key: str | None, pw: str | None) -> object:
    from messagefoundry.api.tls import build_api_ssl_context
    from messagefoundry.config.settings import ApiSettings

    return build_api_ssl_context(
        ApiSettings(tls_cert_file=cert, tls_key_file=key, tls_key_password=pw)
    )


def _mllp_settings(cert: str, key: str | None, pw: str | None) -> dict[str, Any]:
    s: dict[str, Any] = {"tls": True, "tls_cert_file": cert, "host": "127.0.0.1"}
    if key is not None:
        s["tls_key_file"] = key
    if pw is not None:
        s["tls_key_password"] = pw
    return s


def _mllp_server(cert: str, key: str | None, pw: str | None) -> object:
    from messagefoundry.transports.mllp import _mllp_ssl_context

    return _mllp_ssl_context(_mllp_settings(cert, key, pw), server=True)


def _mllp_client(cert: str, key: str | None, pw: str | None) -> object:
    from messagefoundry.transports.mllp import _mllp_ssl_context

    return _mllp_ssl_context(_mllp_settings(cert, key, pw), server=False)


def _dicom_server(cert: str, key: str | None, pw: str | None) -> object:
    from messagefoundry.transports.dicom import _server_ssl_context

    return _server_ssl_context(_mllp_settings(cert, key, pw))


def _dicom_client(cert: str, key: str | None, pw: str | None) -> object:
    from messagefoundry.transports.dicom import _client_ssl_context

    return _client_ssl_context(_mllp_settings(cert, key, pw))


def _ftps(cert: str, key: str | None, pw: str | None) -> object:
    from messagefoundry.transports.remotefile import _ftps_ssl_context

    return _ftps_ssl_context(_mllp_settings(cert, key, pw))


def _soap(cert: str, key: str | None, pw: str | None) -> object:
    from messagefoundry.transports.soap import _client_cert_opener

    # SOAP requires both files; a combined PEM is named twice.
    return _client_cert_opener(cert, key if key is not None else cert, pw)


def _syslog(cert: str, key: str | None, pw: str | None) -> object:
    from messagefoundry.logging_setup import SyslogForward, _build_tls_context

    assert key is None and pw is None  # the forwarder takes a combined PEM and no passphrase
    return _build_tls_context(
        SyslogForward(host="127.0.0.1", protocol="tls", tls_verify=False, tls_client_cert=cert)
    )


def _apiclient(cert: str, key: str | None, pw: str | None) -> object:
    from messagefoundry.apiclient.client import _build_verify_context

    assert pw is None  # the client takes no passphrase
    return _build_verify_context(cert, cert, key)


def _signing(key_pem: bytes, pw: str | None) -> object:
    from messagefoundry.transports.signing import _load_private_key

    return _load_private_key("sign_private_key", key_pem.decode(), pw)


def _direct(key_path: str, pw: str | None) -> object:
    from messagefoundry.transports.direct import DirectDestination

    # The method reads only its arguments; `self` is never touched.
    loader: Any = DirectDestination._load_private_key
    return loader(None, key_path, pw)


#: The ssl sites that take a passphrase, by name.
_SSL_WITH_PASSPHRASE: dict[str, Callable[[str, str | None, str | None], object]] = {
    "api-listener": _api,
    "mllp-listener": _mllp_server,
    "mllp-client": _mllp_client,
    "dicom-scp": _dicom_server,
    "dicom-scu": _dicom_client,
    "ftps": _ftps,
    "soap-mtls": _soap,
}

#: The ssl sites that take no passphrase at all.
_SSL_WITHOUT_PASSPHRASE: dict[str, Callable[[str, str | None, str | None], object]] = {
    "syslog-forwarder": _syslog,
    "apiclient": _apiclient,
}


# --- weak wraps are refused, the approved control loads -----------------------------------------


@pytest.mark.parametrize(("wrap", "why"), _WEAK_CASES)
@pytest.mark.parametrize("site", sorted(_SSL_WITH_PASSPHRASE))
def test_an_ssl_loader_refuses_a_weak_wrap(
    tmp_path: Path, material: Material, site: str, wrap: str, why: str
) -> None:
    cert = _write(tmp_path, "cert.pem", material.cert_pem)
    key = _write(tmp_path, "key.pem", material.wraps[wrap])
    with pytest.raises(KeyWrapRefused, match=why):
        _SSL_WITH_PASSPHRASE[site](cert, key, _PASSPHRASE)


@pytest.mark.parametrize("site", sorted(_SSL_WITH_PASSPHRASE))
def test_an_ssl_loader_refuses_a_weak_wrap_in_a_combined_pem(
    tmp_path: Path, material: Material, site: str
) -> None:
    # No keyfile: OpenSSL reads the key out of the certificate file, so that file is checked.
    combined = _write(tmp_path, "both.pem", material.cert_pem + _legacy_pem(material.key))
    with pytest.raises(KeyWrapRefused, match="legacy OpenSSL PEM encryption"):
        _SSL_WITH_PASSPHRASE[site](combined, None, _PASSPHRASE)


@pytest.mark.parametrize("site", sorted(_SSL_WITH_PASSPHRASE))
def test_an_ssl_loader_still_loads_the_approved_wrap(
    tmp_path: Path, material: Material, site: str
) -> None:
    cert = _write(tmp_path, "cert.pem", material.cert_pem)
    key = _write(tmp_path, "key.pem", material.wraps["approved"])
    assert _SSL_WITH_PASSPHRASE[site](cert, key, _PASSPHRASE) is not None
    combined = _write(tmp_path, "both.pem", material.cert_pem + material.wraps["approved"])
    assert _SSL_WITH_PASSPHRASE[site](combined, None, _PASSPHRASE) is not None


@pytest.mark.parametrize("site", sorted(_SSL_WITH_PASSPHRASE))
def test_an_ssl_loader_still_loads_an_unencrypted_key(
    tmp_path: Path, material: Material, site: str
) -> None:
    plain = material.key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    cert = _write(tmp_path, "cert.pem", material.cert_pem)
    key = _write(tmp_path, "key.pem", plain)
    assert _SSL_WITH_PASSPHRASE[site](cert, key, None) is not None


class _Reached(Exception):
    """load_cert_chain was called: the key reached OpenSSL."""


@pytest.fixture
def spy_load_cert_chain(monkeypatch: pytest.MonkeyPatch) -> list[object]:
    """Stand in for ``load_cert_chain`` so an encrypted key with no passphrase can never reach
    OpenSSL's terminal prompt, even on code without the fix. Reaching it raises."""
    calls: list[object] = []

    def fake(self: ssl.SSLContext, *args: object, **kwargs: object) -> None:
        calls.append(args)
        raise _Reached

    monkeypatch.setattr(ssl.SSLContext, "load_cert_chain", fake)
    return calls


@pytest.mark.parametrize("site", sorted({**_SSL_WITH_PASSPHRASE, **_SSL_WITHOUT_PASSPHRASE}))
def test_an_encrypted_key_with_no_passphrase_never_reaches_openssl(
    tmp_path: Path, material: Material, site: str, spy_load_cert_chain: list[object]
) -> None:
    loaders = {**_SSL_WITH_PASSPHRASE, **_SSL_WITHOUT_PASSPHRASE}
    combined = _write(tmp_path, "both.pem", material.cert_pem + material.wraps["approved"])
    with pytest.raises(KeyWrapRefused, match="no passphrase is configured"):
        loaders[site](combined, None, None)
    assert spy_load_cert_chain == []


@pytest.mark.parametrize("empty", ["", b""])
def test_an_empty_passphrase_counts_as_none_given(
    tmp_path: Path, material: Material, empty: str | bytes, spy_load_cert_chain: list[object]
) -> None:
    # BACKLOG #6182: a Secret or env var set to "" means no passphrase. Before the fix "" counted
    # as given, so an encrypted key went past the refusal into OpenSSL.
    combined = _write(tmp_path, "both.pem", material.cert_pem + material.wraps["approved"])
    with pytest.raises(KeyWrapRefused, match="no passphrase is configured"):
        keywrap.load_checked_cert_chain(
            ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER),
            combined,
            None,
            empty,
            cert_setting="cert",
            key_setting="key",
            unlock_setting="key password",
        )
    assert spy_load_cert_chain == []


def test_a_key_wrapped_under_an_empty_passphrase_is_refused_and_says_why(
    tmp_path: Path, material: Material
) -> None:
    # The one input whose outcome #6182 flips: OpenSSL loads this key with "", and before the fix
    # so did load_checked_cert_chain. Its wrap protects nothing, so it is now refused, and the text
    # says the setting is empty rather than only "Set it".
    wrapped = pkcs8_pem(material.key, "", prf="sha256", iterations=600_000)
    combined = _write(tmp_path, "both.pem", material.cert_pem + wrapped)
    # Control: the fixture is a real encrypted key OpenSSL opens with the empty passphrase.
    ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER).load_cert_chain(combined, None, "")
    with pytest.raises(KeyWrapRefused, match="no passphrase is configured") as caught:
        keywrap.load_checked_cert_chain(
            ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER),
            combined,
            None,
            "",
            cert_setting="cert",
            key_setting="key",
            unlock_setting="key password",
        )
    assert "is set but empty" in str(caught.value)


def test_a_missing_passphrase_refusal_carries_no_empty_setting_note(
    tmp_path: Path, material: Material, spy_load_cert_chain: list[object]
) -> None:
    combined = _write(tmp_path, "both.pem", material.cert_pem + material.wraps["approved"])
    with pytest.raises(KeyWrapRefused, match="no passphrase is configured") as caught:
        keywrap.load_checked_cert_chain(
            ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER),
            combined,
            None,
            None,
            cert_setting="cert",
            key_setting="key",
            unlock_setting="key password",
        )
    assert "is set but empty" not in str(caught.value)


@pytest.mark.parametrize("site", sorted(_SSL_WITH_PASSPHRASE))
def test_an_ssl_loader_refuses_an_encrypted_key_with_an_empty_passphrase(
    tmp_path: Path, material: Material, site: str, spy_load_cert_chain: list[object]
) -> None:
    combined = _write(tmp_path, "both.pem", material.cert_pem + material.wraps["approved"])
    with pytest.raises(KeyWrapRefused, match="no passphrase is configured") as caught:
        _SSL_WITH_PASSPHRASE[site](combined, None, "")
    assert spy_load_cert_chain == []
    assert "is set but empty" in str(caught.value), site


def test_a_weak_wrap_with_an_empty_passphrase_names_the_empty_setting(
    tmp_path: Path, material: Material, spy_load_cert_chain: list[object]
) -> None:
    # Re-wrap advice alone would send the operator to a second refusal for the empty setting.
    combined = _write(tmp_path, "both.pem", material.cert_pem + _legacy_pem(material.key))
    with pytest.raises(KeyWrapRefused, match="legacy OpenSSL PEM encryption") as caught:
        keywrap.load_checked_cert_chain(
            ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER),
            combined,
            None,
            "",
            cert_setting="cert",
            key_setting="key",
            unlock_setting="key password",
        )
    assert "key password is set but empty" in str(caught.value)
    assert spy_load_cert_chain == []


@pytest.mark.parametrize("site", sorted(_SSL_WITH_PASSPHRASE))
def test_an_ssl_loader_still_loads_an_unencrypted_key_with_an_empty_passphrase(
    tmp_path: Path, material: Material, site: str
) -> None:
    plain = material.key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    cert = _write(tmp_path, "cert.pem", material.cert_pem)
    key = _write(tmp_path, "key.pem", plain)
    assert _SSL_WITH_PASSPHRASE[site](cert, key, "") is not None


@pytest.mark.parametrize("site", sorted(_SSL_WITHOUT_PASSPHRASE))
def test_a_passphrase_less_loader_refuses_a_weak_wrap(
    tmp_path: Path, material: Material, site: str, spy_load_cert_chain: list[object]
) -> None:
    # The spy, because a weak wrap here is ALSO an encrypted key with no passphrase: without the
    # check it would reach OpenSSL's terminal prompt and hang rather than fail.
    weak = _write(tmp_path, "weak.pem", material.cert_pem + _legacy_pem(material.key))
    with pytest.raises(KeyWrapRefused, match="legacy OpenSSL PEM encryption"):
        _SSL_WITHOUT_PASSPHRASE[site](weak, None, None)
    assert spy_load_cert_chain == []


@pytest.mark.parametrize("site", sorted(_SSL_WITHOUT_PASSPHRASE))
def test_a_passphrase_less_loader_still_loads_a_plain_key(
    tmp_path: Path, material: Material, site: str
) -> None:
    plain = material.key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    good = _write(tmp_path, "good.pem", material.cert_pem + plain)
    assert _SSL_WITHOUT_PASSPHRASE[site](good, None, None) is not None


@pytest.mark.parametrize(("wrap", "why"), _WEAK_CASES)
def test_the_signing_loader_refuses_a_weak_wrap(material: Material, wrap: str, why: str) -> None:
    from messagefoundry.transports.signing import SigningError

    with pytest.raises(SigningError, match=why):
        _signing(material.wraps[wrap], _PASSPHRASE)


def test_the_signing_loader_loads_the_approved_wrap_and_refuses_a_missing_passphrase(
    material: Material,
) -> None:
    from messagefoundry.transports.signing import SigningError

    approved = material.wraps["approved"]
    assert _signing(approved, _PASSPHRASE) is not None
    with pytest.raises(SigningError, match="Set sign_private_key_password"):
        _signing(approved, None)


@pytest.mark.parametrize(("wrap", "why"), _WEAK_CASES)
def test_the_direct_loader_refuses_a_weak_wrap(
    tmp_path: Path, material: Material, wrap: str, why: str
) -> None:
    key = _write(tmp_path, "key.pem", material.wraps[wrap])
    with pytest.raises(ValueError, match=why):
        _direct(key, _PASSPHRASE)


def test_the_direct_loader_refuses_a_weak_der_wrap_and_loads_the_approved_one(
    tmp_path: Path, material: Material
) -> None:
    weak = _write(tmp_path, "weak.der", _der_of(_best_available_pkcs8(material.key)))
    with pytest.raises(ValueError, match="2048 iterations"):
        _direct(weak, _PASSPHRASE)
    good_der = _write(tmp_path, "good.der", _der_of(material.wraps["approved"]))
    assert _direct(good_der, _PASSPHRASE) is not None
    good_pem = _write(tmp_path, "good.pem", material.wraps["approved"])
    assert _direct(good_pem, _PASSPHRASE) is not None


# --- the checker itself -------------------------------------------------------------------------


def _check(material: bytes, *, given: bool = True) -> str | None:
    return key_wrap_refusal(
        material, setting="the key", unlock_setting="its passphrase", passphrase_given=given
    )


def test_the_sha512_floor(material: Material) -> None:
    # 210,000 iterations, the Appendix C floor for HMAC-SHA-512.
    assert _check(_pkcs8(material.key, prf="sha512", iterations=210_000)) is None
    refusal = _check(_pkcs8(material.key, prf="sha512", iterations=209_999))
    assert refusal is not None and "209999" in refusal


def test_a_prf_outside_appendix_c_is_refused(material: Material) -> None:
    refusal = _check(_pkcs8(material.key, prf="sha384", iterations=600_000))
    assert refusal is not None and "HMAC-SHA-256 or HMAC-SHA-512" in refusal


def test_the_refusal_names_the_library_default_and_how_to_rewrap(material: Material) -> None:
    refusal = _check(_best_available_pkcs8(material.key))
    assert refusal is not None
    assert "BestAvailableEncryption and the openssl CLI" in refusal
    assert f"-v2prf hmacWithSHA256 -iter {600_000}" in refusal


@pytest.mark.parametrize(
    ("scheme", "why"),
    [
        (seq(oid("1.2.840.113549.1.5.3"), seq(octets(b"s" * 8), integer(2048))), "PBES1"),
        (seq(oid("1.2.840.113549.1.5.10"), seq(octets(b"s" * 8), integer(2048))), "PBES1"),
        (seq(oid("1.2.840.113549.1.12.1.3"), seq(octets(b"s" * 8), integer(2048))), "PKCS#12"),
        (seq(oid("1.2.840.113549.1.12.1.6"), seq(octets(b"s" * 8), integer(2048))), "PKCS#12"),
        (seq(oid("1.2.840.99999.1")), "does not recognise"),
    ],
)
def test_pbes1_pkcs12_and_unknown_schemes_are_refused(scheme: bytes, why: str) -> None:
    der = _wrap_only(scheme)
    for form in (der, pem(der)):
        refusal = _check(form)
        assert refusal is not None and why in refusal


def _scrypt_wrap(n: int, r: int, p: int) -> bytes:
    kdf = seq(oid(SCRYPT), seq(octets(b"s" * 16), integer(n), integer(r), integer(p)))
    return _wrap_only(seq(oid(PBES2), seq(kdf, seq(oid(AES256_CBC), octets(b"i" * 16)))))


@pytest.mark.parametrize(
    ("n", "r", "p", "approved"),
    [
        (1 << 17, 8, 1, True),
        (1 << 16, 8, 1, False),  # the openssl CLI's -scrypt default is 2^14, below this
        (1 << 16, 8, 2, True),
        (1 << 15, 8, 2, False),
        (1 << 15, 8, 3, True),
        (1 << 17, 4, 1, False),
    ],
)
def test_the_scrypt_floor(n: int, r: int, p: int, approved: bool) -> None:
    refusal = _check(_scrypt_wrap(n, r, p))
    assert (refusal is None) is approved, refusal


def test_an_unparseable_encrypted_key_is_refused_not_passed() -> None:
    # Three zero bytes: base64 that decodes, under the label, and no key structure at all.
    assert _check(pem(b"\x00\x00\x00")) is not None
    truncated_params = _wrap_only(seq(oid(PBES2), seq(seq(oid(PBKDF2)))))
    assert _check(pem(truncated_params)) is not None
    assert _check(truncated_params) is not None


def test_an_unencrypted_key_and_a_certificate_pass(material: Material) -> None:
    for fmt in (serialization.PrivateFormat.PKCS8, serialization.PrivateFormat.TraditionalOpenSSL):
        for enc in (serialization.Encoding.PEM, serialization.Encoding.DER):
            plain = material.key.private_bytes(enc, fmt, serialization.NoEncryption())
            assert _check(plain, given=False) is None
    assert _check(material.cert_pem, given=False) is None


def test_the_refusal_carries_no_key_bytes_or_passphrase(material: Material) -> None:
    pem = _legacy_pem(material.key)
    refusal = _check(pem)
    assert refusal is not None
    assert _PASSPHRASE not in refusal
    body = b"".join(pem.splitlines()[3:-1]).decode()
    for i in range(0, len(body) - 16, 16):
        assert body[i : i + 16] not in refusal


def test_a_missing_file_is_left_to_the_loader(tmp_path: Path) -> None:
    # Unchanged behaviour for a missing path: the loader raises its own error, not this module.
    keywrap.refuse_weak_key_file(
        tmp_path / "absent.pem",
        setting="k",
        unlock_setting=None,
        passphrase_given=False,
    )


def test_a_file_that_exists_but_cannot_be_read_is_refused_not_passed(tmp_path: Path) -> None:
    # A directory raises PermissionError on Windows and IsADirectoryError elsewhere: an OSError that
    # is not "no such file". Failing open there would let a loader read what this check could not.
    with pytest.raises(KeyWrapRefused, match="could not be read to check its wrap"):
        keywrap.refuse_weak_key_file(
            tmp_path, setting="k", unlock_setting=None, passphrase_given=False
        )


def test_an_oversize_key_file_is_refused(tmp_path: Path) -> None:
    big = tmp_path / "big.pem"
    big.write_bytes(b"x" * ((1 << 20) + 1))
    with pytest.raises(KeyWrapRefused, match="too large"):
        keywrap.refuse_weak_key_file(big, setting="k", unlock_setting=None, passphrase_given=False)


def test_garbled_pem_is_checked_in_linear_time() -> None:
    # A regex with a backreferenced lazy match rescanned to the end for every unmatched BEGIN line
    # (about 170 seconds on a file this size), and a per-line END-marker rebuild was quadratic in
    # label length times line count. The scanner makes one forward pass. The bound is generous so
    # a loaded runner does not flake it; the quadratic forms took minutes.
    import time

    # The BEGIN lines are assembled from parts so a secret scanner does not read them as a key.
    begin = b"-----" + b"BEGIN "
    size = 1 << 20
    garbled = (begin + b"ENCRYPTED PRIVATE KEY-----\n") * (size // 40)
    blank_run = begin + b"RSA PRIVATE KEY-----\n" + b"\n" * (size - 64) + b"-----END X-----\n"
    long_label = begin + b"A" * (size // 2) + b"\n" * (size // 2 - 64)
    many_headers = b"Proc-Type: 4,NONE " * (size // 20)
    # Every BEGIN before the one END has an inner BEGIN, so this drives the restart and the kept
    # END position (BACKLOG #5544); a rescan per BEGIN would make it quadratic.
    stacked = (begin + b"X-----\n") * (size // 20) + b"-----END X-----\n"
    for material in (garbled, blank_run, long_label, many_headers, stacked):
        started = time.monotonic()
        _check(material)
        assert time.monotonic() - started < 20.0
    # The check stops at 1 MiB, where a rescan of the rest per BEGIN still ends in seconds, so the
    # scanner is driven directly at sixteen times that: a rescan per BEGIN is then minutes.
    started = time.monotonic()
    assert keywrap._split_pem_blocks(stacked * 16)
    assert time.monotonic() - started < 20.0


def test_a_crafted_wrap_is_refused_not_raised() -> None:
    # Integers and OID arcs past any real value must come back as a refusal, never as a stray
    # exception from int-to-text conversion that would escape a loader's error contract.
    huge = seq(
        oid(SCRYPT), seq(octets(b"s" * 16), tlv(0x02, b"\x01" * 4096), integer(1), integer(1))
    )
    wrap = _wrap_only(seq(oid(PBES2), seq(huge, seq(oid(AES256_CBC), octets(b"i" * 16)))))
    long_arc = _wrap_only(seq(tlv(0x06, b"\x2a" + b"\xff" * 40 + b"\x01")))
    for der in (wrap, long_arc):
        for form in (der, pem(der)):
            assert _check(form) is not None


def test_a_weak_der_wrap_with_a_trailing_byte_is_refused(material: Material) -> None:
    weak_der = base64.b64decode(b"".join(material.wraps["best-available-2048"].splitlines()[1:-1]))
    trailing = _check(weak_der + b"\x00")
    assert trailing is not None and "2048 iterations" in trailing


@pytest.mark.parametrize("label", [b"X", b"PRIVATE KEY"])
def test_a_weak_der_wrap_followed_by_pem_markers_is_still_refused(
    material: Material, label: bytes
) -> None:
    # Assembled from parts, as _STRAY_BEGIN below is, so a secret scanner does not read a key here.
    markers = b"-----" + b"BEGIN " + label + b"-----\nAAAA\n-----" + b"END " + label + b"-----\n"
    # A BEGIN and an END marker after the DER key used to send the bytes down the PEM path alone,
    # where the DER key is no block, so the weak wrap passed unchecked. They are bytes after the
    # key, which a lenient DER reader ignores, as the trailing byte above is.
    refusal = _check(_der_of(material.wraps["best-available-2048"]) + markers)
    assert refusal is not None and "2048 iterations" in refusal
    # The control: the approved wrap in the same shape passes.
    assert _check(_der_of(material.wraps["approved"]) + markers) is None


def _reshape(pem_bytes: bytes, how: str) -> bytes:
    lines = pem_bytes.strip().split(b"\n")
    head, body, tail = lines[0], lines[1:-1], lines[-1]
    if how == "one-line":
        return head + b"".join(body) + tail
    if how == "text-before-begin":
        return b"note: " + pem_bytes
    if how == "base64-on-begin-line":
        return b"\n".join([head + body[0], *body[1:], tail]) + b"\n"
    if how == "base64-on-end-line":
        return b"\n".join([head, *body[:-1], body[-1] + tail]) + b"\n"
    if how == "text-after-end":
        return pem_bytes.rstrip() + b" trailing text\n"
    if how == "plain-private-key-label":
        return pem_bytes.replace(b"ENCRYPTED PRIVATE KEY", b"PRIVATE KEY")
    raise AssertionError(how)


@pytest.mark.parametrize(
    "how",
    [
        "one-line",
        "text-before-begin",
        "base64-on-begin-line",
        "base64-on-end-line",
        "text-after-end",
        "plain-private-key-label",
    ],
)
def test_a_reshaped_weak_pem_is_still_refused(material: Material, how: str) -> None:
    # Each shape was measured to load through cryptography's PEM reader or OpenSSL, so a checker
    # that reads only well-formed lines would wave the weak wrap through to a loader that opens it.
    refusal = _check(_reshape(material.wraps["best-available-2048"], how))
    assert refusal is not None and "2048 iterations" in refusal
    assert _check(_reshape(material.wraps["approved"], how)) is None


#: A stray BEGIN marker in front of a key, or inside it before its END (BACKLOG #5544). The marker
#: strings are assembled from parts so a secret scanner does not read a key block here.
_STRAY_BEGIN = b"-----" + b"BEGIN "
_PEM_END = b"-----" + b"END "


def _before_end(pem_bytes: bytes, insert: bytes) -> bytes:
    at = pem_bytes.index(_PEM_END)
    return pem_bytes[:at] + insert + pem_bytes[at:]


def _onto_last_line(pem_bytes: bytes, insert: bytes) -> bytes:
    at = pem_bytes.index(_PEM_END) - 1  # the newline that ends the last base64 line
    return pem_bytes[:at] + insert + pem_bytes[at:]


#: Shapes measured to LOAD through OpenSSL (``ssl.SSLContext.load_cert_chain``) with the weak key
#: and with the approved one. cryptography's PEM reader rejects every one, so a test through it
#: would show no gap. The last two carry no BEGIN at all: OpenSSL's base64 reader stops at the
#: first ``-``, so text after the base64 does not stop it loading the key.
_OPENSSL_LOADS_STRAY: dict[str, Callable[[bytes], bytes]] = {
    "comment-line-before": lambda p: b"# " + _STRAY_BEGIN + b"NOTE-----\n" + p,
    "comment-no-dashes-before": lambda p: b"# " + _STRAY_BEGIN + b"NOTE\n" + p,
    "no-dashes-before": lambda p: _STRAY_BEGIN + b"NOTE\n" + p,
    "own-line-inside": lambda p: _before_end(p, _STRAY_BEGIN + b"NOTE-----\n"),
    "no-dashes-inside": lambda p: _before_end(p, _STRAY_BEGIN + b"NOTE\n"),
    "key-label-inside": lambda p: _before_end(p, _STRAY_BEGIN + b"PRIVATE KEY-----\n"),
    "encrypted-label-inside": lambda p: _before_end(
        p, _STRAY_BEGIN + b"ENCRYPTED PRIVATE KEY-----\n"
    ),
    "encrypted-label-same-line": lambda p: _onto_last_line(
        p, _STRAY_BEGIN + b"ENCRYPTED PRIVATE KEY-----"
    ),
    "same-line-inside": lambda p: _onto_last_line(p, _STRAY_BEGIN + b"X-----"),
    "dash-text-inside": lambda p: _before_end(p, b"-x\n"),
    "dash-text-inside-plain-label": lambda p: _before_end(
        p.replace(b"ENCRYPTED PRIVATE KEY", b"PRIVATE KEY"), b"-x\n"
    ),
    # A label window that crosses the line end closes at the key's own END marker.
    "no-dashes-key-label-inside-then-a-block": lambda p: (
        _before_end(p, _STRAY_BEGIN + b"ENCRYPTED PRIVATE KEY\n")
        + _STRAY_BEGIN
        + b"NOTE-----\n"
        + _PEM_END
        + b"NOTE-----\n"
    ),
}
#: Every shape above, plus four no loader was seen to load, which are refused all the same.
_STRAY_SHAPES: dict[str, Callable[[bytes], bytes]] = {
    **_OPENSSL_LOADS_STRAY,
    "own-line-before": lambda p: _STRAY_BEGIN + b"NOTE-----\n" + p,
    "same-line-before": lambda p: b"# " + _STRAY_BEGIN + b"X-----" + p,
    "short-dashes-before": lambda p: _STRAY_BEGIN + b"X---" + p,
    "key-label-no-end-before": lambda p: _STRAY_BEGIN + b"RSA PRIVATE KEY-----\n" + p,
}
#: Shapes that put a "-" inside an ENCRYPTED PRIVATE KEY block, so the block's body, read from
#: its BEGIN to its END, is not base64. Such a block is refused whatever it holds, as it was before
#: stray BEGIN markers were read, so the approved key is refused too, although OpenSSL loads it.
_INSIDE_THE_ENCRYPTED_BLOCK = frozenset(
    {
        "own-line-inside",
        "no-dashes-inside",
        "key-label-inside",
        "encrypted-label-inside",
        "encrypted-label-same-line",
        "same-line-inside",
        "dash-text-inside",
        "no-dashes-key-label-inside-then-a-block",
    }
)
_UNREADABLE_TEXT = "cannot read to check its wrap"


@pytest.mark.parametrize("shape", sorted(_STRAY_SHAPES))
def test_a_weak_pem_with_a_stray_begin_marker_is_still_refused(
    material: Material, shape: str
) -> None:
    # A stray BEGIN in front used to pair with the key's own END, so the key read as one block
    # labelled NOTE (or as a key block whose body is not base64) and was skipped unchecked. A
    # stray one inside, or text after the base64, made the body read as not base64.
    reshape = _STRAY_SHAPES[shape]
    refusal = _check(reshape(material.wraps["best-available-2048"]))
    assert refusal is not None and "2048 iterations" in refusal
    approved = _check(reshape(material.wraps["approved"]))
    if shape in _INSIDE_THE_ENCRYPTED_BLOCK:
        assert approved is not None and _UNREADABLE_TEXT in approved
    else:
        assert approved is None


@pytest.mark.parametrize("shape", sorted(_OPENSSL_LOADS_STRAY))
def test_an_ssl_loader_refuses_a_weak_key_with_a_stray_begin_marker(
    tmp_path: Path, material: Material, shape: str
) -> None:
    cert = _write(tmp_path, "cert.pem", material.cert_pem)
    reshape = _OPENSSL_LOADS_STRAY[shape]
    weak = _write(tmp_path, "weak.pem", reshape(material.wraps["best-available-2048"]))
    with pytest.raises(KeyWrapRefused, match="2048 iterations"):
        _api(cert, weak, _PASSPHRASE)
    # OpenSSL itself loads the weak key in this shape, so the refusal above is the check's. A
    # stricter TLS library would refuse the shape itself, and there is then no gap to show.
    try:
        ssl.create_default_context(ssl.Purpose.CLIENT_AUTH).load_cert_chain(cert, weak, _PASSPHRASE)
    except ssl.SSLError:
        pytest.skip(f"{ssl.OPENSSL_VERSION} does not load this shape")
    approved = _write(tmp_path, "approved.pem", reshape(material.wraps["approved"]))
    if shape in _INSIDE_THE_ENCRYPTED_BLOCK:
        with pytest.raises(KeyWrapRefused, match=_UNREADABLE_TEXT):
            _api(cert, approved, _PASSPHRASE)
    else:
        assert _api(cert, approved, _PASSPHRASE) is not None


#: A stray ENCRYPTED BEGIN line inside an unencrypted key, before its END, with the text after it.
_STRAY_ENCRYPTED_INSIDE: dict[str, Callable[[bytes], bytes]] = {
    "encrypted-label-inside": _OPENSSL_LOADS_STRAY["encrypted-label-inside"],
    "encrypted-label-same-line": _OPENSSL_LOADS_STRAY["encrypted-label-same-line"],
    "encrypted-label-inside-then-base64": lambda p: _before_end(
        p, _STRAY_BEGIN + b"ENCRYPTED PRIVATE KEY-----\nQUJDRA==\n"
    ),
    "encrypted-label-inside-then-long-base64": lambda p: _before_end(
        p,
        _STRAY_BEGIN + b"ENCRYPTED PRIVATE KEY-----\n" + base64.b64encode(bytes(range(48))) + b"\n",
    ),
}


@pytest.mark.parametrize("shape", sorted(_STRAY_ENCRYPTED_INSIDE))
def test_an_unencrypted_key_with_a_stray_encrypted_begin_line_still_passes_and_loads(
    tmp_path: Path, material: Material, shape: str
) -> None:
    # The stray line opens a block with no key bytes, or with base64 that is no key. Read as an
    # encrypted key, it would refuse a plain key that OpenSSL loads, which nothing refused before
    # stray BEGIN markers were read.
    plain = material.key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    )
    key_bytes = _STRAY_ENCRYPTED_INSIDE[shape](plain)
    assert _check(key_bytes, given=False) is None
    cert = _write(tmp_path, "cert.pem", material.cert_pem)
    key = _write(tmp_path, "key.pem", key_bytes)
    assert _api(cert, key, None) is not None


def test_a_weak_key_with_a_garbled_line_behind_a_stray_begin_is_still_refused(
    tmp_path: Path, material: Material
) -> None:
    # Why the check still refuses a stray ENCRYPTED block whose body is not base64, even inside an
    # unencrypted key: OpenSSL drops a control byte at a line end, so it loads this weak key, and
    # behind a stray BEGIN comment only that block holds it.
    lines = material.wraps["best-available-2048"].split(b"\n")
    garbled = b"\n".join([lines[0], lines[1] + b"\x01", *lines[2:]])
    for key_bytes in (garbled, b"# " + _STRAY_BEGIN + b"NOTE-----\n" + garbled):
        refusal = _check(key_bytes)
        assert refusal is not None and _UNREADABLE_TEXT in refusal
    cert = _write(tmp_path, "cert.pem", material.cert_pem)
    weak = _write(tmp_path, "weak.pem", b"# " + _STRAY_BEGIN + b"NOTE-----\n" + garbled)
    try:
        ssl.create_default_context(ssl.Purpose.CLIENT_AUTH).load_cert_chain(cert, weak, _PASSPHRASE)
    except ssl.SSLError:
        pytest.skip(f"{ssl.OPENSSL_VERSION} does not load this shape")


@pytest.mark.parametrize(
    "body",
    [
        b"",
        b"\n",
        b"-\n",
        b"-x\n",
        b"-MIIB\n",
        b"\n-x\n",
    ],
)
def test_an_encrypted_block_with_nothing_before_a_dash_is_refused(body: bytes) -> None:
    # An ENCRYPTED PRIVATE KEY block holds an EncryptedPrivateKeyInfo or is refused: one with no
    # base64, or with a "-" first, is no key this check can read, whatever a loader makes of it.
    key_bytes = (
        _STRAY_BEGIN
        + b"ENCRYPTED PRIVATE KEY-----\n"
        + body
        + _PEM_END
        + b"ENCRYPTED PRIVATE KEY-----\n"
    )
    for given in (True, False):
        refusal = _check(key_bytes, given=given)
        assert refusal is not None and _UNREADABLE_TEXT in refusal


# --- BER forms of an EncryptedPrivateKeyInfo (BACKLOG #5543) ------------------------------------
#
# OpenSSL's decoder takes BER, so it decrypts an EncryptedPrivateKeyInfo in forms DER forbids,
# under a plain PRIVATE KEY label or as raw DER. cryptography's loaders reject them, so the loader
# tests drive OpenSSL. load_cert_chain reads PEM only; raw DER reaches the check through
# refuse_weak_key_file callers such as a database driver key.


def _der_of(pem_bytes: bytes) -> bytes:
    return base64.b64decode(b"".join(pem_bytes.strip().splitlines()[1:-1]))


def _long_length(tag: bytes, body: bytes) -> bytes:
    """A TLV whose length is written in five bytes, padded with leading zeros, which BER allows."""
    return tag + b"\x85" + len(body).to_bytes(5, "big") + body


def _to_ber(der: bytes, form: str) -> bytes:
    """``der``, a DER SEQUENCE, re-encoded in a BER form. The first three forms take any SEQUENCE;
    the rest take an EncryptedPrivateKeyInfo: an AlgorithmIdentifier, then the ciphertext."""
    outer = keywrap.read_der_tlv(der, 0, len(der))
    content = der[outer.start : outer.end]
    if form == "indefinite-outer":
        return b"\x30\x80" + content + b"\x00\x00"
    if form == "long-outer-length":
        return _long_length(b"\x30", content)
    if form == "high-tag-outer":
        return b"\x3f\x10" + seq(content)[1:]
    if form == "padded-high-tag-outer":
        return b"\x3f\x80\x80\x80\x10" + seq(content)[1:]
    if form == "both":
        return _to_ber(_to_ber(der, "constructed-octets"), "indefinite-outer")
    if form.endswith("-and-outer"):
        return _to_ber(_to_ber(der, form.removesuffix("-and-outer")), "indefinite-outer")
    first, second = keywrap.der_children(der, outer)
    algorithm, algorithm_body = der[outer.start : first.end], der[first.start : first.end]
    ciphertext = der[second.start : second.end]
    chunks = octets(ciphertext[:16]) + octets(ciphertext[16:])
    scheme, *params = keywrap.der_children(der, first)
    scheme_tlv = der[first.start : scheme.end]
    params_body = b"".join(der[t.start : t.end] for t in params)
    shapes = {
        "constructed-octets": seq(algorithm, b"\x24\x80" + chunks + b"\x00\x00"),
        "definite-constructed-octets": seq(algorithm, tlv(0x24, chunks)),
        "long-octets-length": seq(algorithm, _long_length(b"\x04", ciphertext)),
        "high-tag-algorithm": seq(b"\x3f\x10" + seq(algorithm_body)[1:], octets(ciphertext)),
        "padded-high-tag-algorithm": seq(
            b"\x3f\x80\x80\x80\x10" + seq(algorithm_body)[1:], octets(ciphertext)
        ),
        "high-tag-octets": seq(algorithm, b"\x1f\x04" + octets(ciphertext)[1:]),
        "indefinite-algorithm": seq(b"\x30\x80" + algorithm_body + b"\x00\x00", octets(ciphertext)),
        "indefinite-params": seq(
            seq(scheme_tlv + b"\x30\x80" + params_body + b"\x00\x00"), octets(ciphertext)
        ),
        "high-tag-scheme": seq(
            seq(b"\x1f\x06" + scheme_tlv[1:] + der[scheme.end : first.end]), octets(ciphertext)
        ),
    }
    return shapes[form]


#: Forms whose AlgorithmIdentifier is DER, so the check judges them on the wrap, whatever BER
#: the bytes around it use.
_JUDGED_BER_FORMS = [
    "indefinite-outer",
    "constructed-octets",
    "definite-constructed-octets",
    "both",
    "long-outer-length",
    "long-octets-length",
    "high-tag-outer",
    "padded-high-tag-outer",
    "high-tag-octets",
]
#: Forms whose AlgorithmIdentifier, or something inside it, is BER, which the check does not walk.
#: Each is refused as unreadable, the approved wrap with the weak.
_UNWALKED_BER_FORMS = [
    "high-tag-algorithm",
    "padded-high-tag-algorithm",
    "indefinite-algorithm",
    "indefinite-algorithm-and-outer",
    "indefinite-params-and-outer",
    "high-tag-scheme-and-outer",
]

#: What the refusal of an unwalked form says, and the remedy it gives a loader that takes a
#: passphrase: the encoding is not accepted, not the wrap weak.
_UNWALKED_TEXT = "BER that is not DER, or bytes cut short"
_UNWALKED_REMEDY = "Supply the whole key DER-encoded"


@pytest.mark.parametrize("form", _JUDGED_BER_FORMS)
def test_a_weak_ber_wrap_is_judged_under_any_label_and_as_raw_der(
    material: Material, form: str
) -> None:
    weak = _to_ber(_der_of(material.wraps["best-available-2048"]), form)
    approved = _to_ber(_der_of(material.wraps["approved"]), form)
    for shaped in (weak, pem(weak, "PRIVATE KEY"), pem(weak)):
        refusal = _check(shaped)
        assert refusal is not None and "2048 iterations" in refusal
    # The control: the approved wrap in the same BER form is judged on its wrap and passes, as raw
    # DER and under a plain label.
    for shaped in (approved, pem(approved, "PRIVATE KEY")):
        assert _check(shaped) is None
    # Under the ENCRYPTED label, bytes the DER reader cannot walk stay refused whatever the wrap,
    # as before BER was read, with the encoding remedy rather than a re-wrap.
    refusal = _check(pem(approved))
    assert refusal is not None and _UNWALKED_TEXT in refusal and _UNWALKED_REMEDY in refusal


@pytest.mark.parametrize("cut", [1, 7, 40])
def test_a_cut_short_encrypted_key_is_refused_under_the_encrypted_label(
    material: Material, cut: int
) -> None:
    # The AlgorithmIdentifier is whole and approved, and only the ciphertext is cut short. Under
    # the ENCRYPTED label that is refused, as bytes cut short. Under a plain label or as raw DER it
    # passes, as it always did: OpenSSL refuses the bytes itself, and the wrap named is approved.
    der = _der_of(material.wraps["approved"])
    short = der[: len(der) - cut]
    first = keywrap.der_children(der, keywrap.read_der_tlv(der, 0, len(der)))[0]
    assert len(short) > first.end  # the AlgorithmIdentifier survives the cut
    refusal = _check(pem(short))
    assert refusal is not None and _UNWALKED_TEXT in refusal and _UNWALKED_REMEDY in refusal
    assert _check(pem(short, "PRIVATE KEY")) is None
    assert _check(short) is None


@pytest.mark.parametrize("form", _UNWALKED_BER_FORMS)
def test_a_ber_wrap_the_check_cannot_walk_is_refused_not_passed(
    material: Material, form: str
) -> None:
    # A BER key that names a password-based scheme, in a form whose scheme this check cannot read,
    # is refused whatever its wrap rather than passed as an unencrypted key. The text says the
    # encoding is not accepted; it does not call the wrap weak or tell the operator to re-wrap.
    for wrap in ("best-available-2048", "approved"):
        ber = _to_ber(_der_of(material.wraps[wrap]), form)
        for shaped in (ber, pem(ber, "PRIVATE KEY"), pem(ber)):
            refusal = _check(shaped)
            assert refusal is not None and _UNWALKED_TEXT in refusal
            assert _UNWALKED_REMEDY in refusal and "Re-wrap" not in refusal
            # A loader that takes no passphrase gets its own remedy: an unencrypted key.
            no_pass = key_wrap_refusal(
                shaped, setting="the key", unlock_setting=None, passphrase_given=False
            )
            assert no_pass is not None and _UNWALKED_TEXT in no_pass
            assert "supply the key unencrypted" in no_pass and _UNWALKED_REMEDY not in no_pass


@pytest.mark.parametrize(
    ("form", "why"),
    [(form, "2048 iterations") for form in _JUDGED_BER_FORMS]
    + [(form, _UNWALKED_TEXT) for form in _UNWALKED_BER_FORMS],
)
def test_an_ssl_loader_refuses_a_weak_ber_wrap_under_a_plain_label(
    tmp_path: Path, material: Material, form: str, why: str
) -> None:
    cert = _write(tmp_path, "cert.pem", material.cert_pem)
    ber = _to_ber(_der_of(material.wraps["best-available-2048"]), form)
    weak = _write(tmp_path, "weak.pem", pem(ber, "PRIVATE KEY"))
    with pytest.raises(KeyWrapRefused, match=why):
        _api(cert, weak, _PASSPHRASE)
    # OpenSSL itself decrypts the weak key in this form, so the refusal above is the check's.
    try:
        ssl.create_default_context(ssl.Purpose.CLIENT_AUTH).load_cert_chain(cert, weak, _PASSPHRASE)
    except ssl.SSLError:
        pytest.skip(f"{ssl.OPENSSL_VERSION} does not load this form")
    if form in _JUDGED_BER_FORMS:
        approved_ber = _to_ber(_der_of(material.wraps["approved"]), form)
        approved = _write(tmp_path, "approved.pem", pem(approved_ber, "PRIVATE KEY"))
        assert _api(cert, approved, _PASSPHRASE) is not None


@pytest.mark.parametrize(
    "form", ["indefinite-outer", "long-outer-length", "high-tag-outer", "padded-high-tag-outer"]
)
def test_an_unencrypted_ber_key_still_passes_and_loads(
    tmp_path: Path, material: Material, form: str
) -> None:
    # The control for the inverted default: an unencrypted PrivateKeyInfo opens with an INTEGER,
    # so its BER forms are not refused, and OpenSSL still loads one through the real loader.
    plain = material.key.private_bytes(
        serialization.Encoding.DER, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    )
    ber = _to_ber(plain, form)
    assert _check(ber, given=False) is None
    assert _check(pem(ber, "PRIVATE KEY"), given=False) is None
    cert = _write(tmp_path, "cert.pem", material.cert_pem)
    key = _write(tmp_path, "key.pem", pem(ber, "PRIVATE KEY"))
    try:
        ssl.create_default_context(ssl.Purpose.CLIENT_AUTH).load_cert_chain(cert, key)
    except ssl.SSLError:
        pytest.skip(f"{ssl.OPENSSL_VERSION} does not load this form")
    assert _api(cert, key, None) is not None


def _not_keys(material: Material) -> dict[str, bytes]:
    """DER objects that hold no private key, each a SEQUENCE whose first element is a SEQUENCE."""
    csr = (
        x509.CertificateSigningRequestBuilder()
        .subject_name(x509.load_pem_x509_certificate(material.cert_pem).subject)
        .sign(material.key, hashes.SHA256())
    )
    return {
        "certificate": _der_of(material.cert_pem),
        "csr": csr.public_bytes(serialization.Encoding.DER),
        "public-key": material.key.public_key().public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
        ),
    }


@pytest.mark.parametrize(
    "form", ["indefinite-outer", "long-outer-length", "high-tag-outer", "padded-high-tag-outer"]
)
def test_a_ber_certificate_csr_or_public_key_is_left_to_the_loader(
    tmp_path: Path, material: Material, form: str
) -> None:
    # None of these names a password-based scheme, so the BER reader leaves them to the loader as
    # the DER reader always did. A database driver's sslcert is checked this way, as raw bytes.
    for name, der in _not_keys(material).items():
        ber = _to_ber(der, form)
        assert _check(ber, given=False) is None, name
        assert _check(ber) is None, name
        path = _write(tmp_path, f"{name}.der", ber)
        keywrap.refuse_weak_key_file(
            path, setting="sslcert", unlock_setting=None, passphrase_given=False
        )
    # The positive control: a weak wrap in the same BER form is still refused.
    weak = _to_ber(_der_of(material.wraps["best-available-2048"]), form)
    refusal = _check(weak, given=False)
    assert refusal is not None and "2048 iterations" in refusal


#: A BER PKCS#7 ContentInfo: SEQUENCE { OID data, [0] { OCTET STRING } }, all indefinite.
_BER_CONTENT_INFO = (
    b"\x30\x80\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x07\x01\xa0\x80\x04\x00\x00\x00\x00\x00"
)


#: id-ecPublicKey: a key-algorithm OID outside the password-based arcs.
_EC_PUBLIC_KEY = "1.2.840.10045.2.1"


def test_bytes_that_are_not_a_key_are_still_left_to_the_loader() -> None:
    # Truncated bytes, an empty BER SEQUENCE, a SEQUENCE that opens with an OID, a SEQUENCE whose
    # inner SEQUENCE names a scheme outside the password-based arcs, and text that starts with "0"
    # (0x30, the SEQUENCE tag) are not the EncryptedPrivateKeyInfo shape, so none is refused.
    for junk in (
        b"000",
        b"0000000000 is not a key\n",
        _to_ber(seq(seq(oid(_EC_PUBLIC_KEY)), octets(b"\x00")), "indefinite-algorithm-and-outer"),
        b"\x30\x80\x30\x80" + oid(PBES2)[:-1],  # a password-based scheme's OID, cut short
        b"\x30\x80",
        b"\x30\x80\x30",
        b"\x30\x80\x02\x01\x00\x00\x00",
        b"\x30\x05\x30",
        b"\x30\x80\x00\x00",
        b"\x3f\x80\x80",
        _BER_CONTENT_INFO,
    ):
        assert _check(junk, given=False) is None


@pytest.mark.parametrize("variant", ["crcrlf", "blank-after-begin", "space-line-after-begin"])
def test_a_reformatted_legacy_pem_is_still_refused(material: Material, variant: str) -> None:
    legacy = material.wraps["legacy-proc-type-pem"]
    if variant == "crcrlf":
        shaped = legacy.replace(b"\n", b"\r\r\n")
    else:
        first, rest = legacy.split(b"\n", 1)
        gap = b"\n" if variant == "blank-after-begin" else b" \n"
        shaped = first + b"\n" + gap + rest
    refusal = _check(shaped)
    assert refusal is not None and "legacy OpenSSL PEM encryption" in refusal


def test_whitespace_inside_a_base64_line_does_not_refuse_an_approved_key(
    material: Material,
) -> None:
    lines = material.wraps["approved"].split(b"\n")
    lines[1] = lines[1][:10] + b" \t" + lines[1][10:]
    assert _check(b"\n".join(lines)) is None


def test_der_containing_a_begin_marker_is_still_checked_as_der(material: Material) -> None:
    weak_der = base64.b64decode(b"".join(material.wraps["best-available-2048"].splitlines()[1:-1]))
    refusal = _check(weak_der + b"-----BEGIN ")
    assert refusal is not None and "2048 iterations" in refusal


def test_an_oversize_refusal_gives_no_rewrap_advice() -> None:
    refusal = key_wrap_refusal(
        b"x" * ((1 << 20) + 1), setting="k", unlock_setting="p", passphrase_given=True
    )
    assert refusal is not None and "too large" in refusal and "-topk8" not in refusal


def test_a_bytes_passphrase_reaches_the_connection_loader_unchanged(
    tmp_path: Path, material: Material
) -> None:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    cert = _write(tmp_path, "cert.pem", material.cert_pem)
    key = _write(tmp_path, "key.pem", material.wraps["approved"])
    keywrap.load_connection_cert_chain(ctx, cert, key, _PASSPHRASE.encode())


def test_a_passphrase_less_loader_is_told_to_decrypt_not_rewrap(material: Material) -> None:
    refusal = key_wrap_refusal(
        material.wraps["legacy-proc-type-pem"],
        setting="k",
        unlock_setting=None,
        passphrase_given=False,
    )
    assert refusal is not None
    assert "supply the key unencrypted" in refusal
    assert "-topk8" not in refusal


@pytest.mark.parametrize("site", sorted({**_SSL_WITH_PASSPHRASE, **_SSL_WITHOUT_PASSPHRASE}))
def test_the_empty_passphrase_backstop_still_stands_behind_the_check(
    tmp_path: Path, material: Material, site: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    # The file can change between the check's read and OpenSSL's, so the check is not the only
    # thing keeping an encrypted key off a terminal prompt. Disarm the check and prove that
    # load_cert_chain is handed an empty-passphrase CALLBACK, never None. Asserted through a spy
    # rather than a real load, so a regression fails here instead of hanging on the prompt.
    monkeypatch.setattr(keywrap, "refuse_weak_cert_chain_key", lambda *a, **k: None)
    seen: list[object] = []

    def spy(
        self: ssl.SSLContext, certfile: object, keyfile: object = None, password: object = None
    ) -> None:
        seen.append(password)
        raise _Reached

    monkeypatch.setattr(ssl.SSLContext, "load_cert_chain", spy)
    loaders = {**_SSL_WITH_PASSPHRASE, **_SSL_WITHOUT_PASSPHRASE}
    combined = _write(tmp_path, "both.pem", material.cert_pem + material.wraps["approved"])
    with pytest.raises(_Reached):
        loaders[site](combined, None, None)
    assert len(seen) == 1 and callable(seen[0]), seen
    assert seen[0]() == b""


def test_the_leaf_imports_only_the_standard_library() -> None:
    # apiclient imports this module, so it must stay a stdlib-only leaf.
    tree = ast.parse(Path(keywrap.__file__).read_text(encoding="utf-8"))
    imported: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.update(a.name for a in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            imported.add(node.module)
    assert imported, "the walk found no imports at all"
    outside = sorted(m for m in imported if m.split(".")[0] not in sys.stdlib_module_names)
    assert outside == [], outside


# --- phase 2: PKCS#12 bundles, SFTP keys and a database driver's client key ------------------


def _p12_cert(key: ec.EllipticCurvePrivateKey) -> x509.Certificate:
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "p12.test")])
    now = datetime.datetime.now(datetime.UTC)
    return (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(1)
        .not_valid_before(now)
        .not_valid_after(now + datetime.timedelta(days=1))
        .sign(key, hashes.SHA256())
    )


def _p12_refusal(pfx: bytes, *, given: bool = True) -> str | None:
    return keywrap.pkcs12_wrap_refusal(pfx, setting="s", unlock_setting="u", passphrase_given=given)


def _clear_bags(material: Material) -> bytes:
    """cryptography's NoEncryption bundle as written: unencrypted bags, and a PKCS#12-KDF MAC over
    SHA-256 under an empty passphrase."""
    cert = _p12_cert(material.key)
    return pkcs12.serialize_key_and_certificates(
        b"x", material.key, cert, None, serialization.NoEncryption()
    )


@pytest.mark.parametrize(
    ("mac", "why"),
    [
        ("md5", "MAC over MD5"),
        ("sha1", "MAC over SHA-1"),
        ("sha256", "rather than PBMAC1"),
        ("nopass-sha256", "rather than PBMAC1"),
        ("pbmac1-2048", "2048 iterations"),
        ("pbmac1-sha1", "PBKDF2-HMAC-SHA-1"),
    ],
)
def test_a_weak_mac_over_unencrypted_bags_is_refused(
    material: Material, mac: str, why: str
) -> None:
    # BACKLOG #1352. The MAC still derives its key from the passphrase when no bag is encrypted,
    # so it is judged the same way. "nopass-sha256" is cryptography's NoEncryption output as
    # written. The SHA-1 PBMAC1 case runs 2048 rounds: SHA-1 is refused whatever the count.
    clear = _clear_bags(material)
    pw = b"synthetic-pfx"
    if mac == "nopass-sha256":
        bundle = clear
    elif mac.startswith("pbmac1"):
        bundle = with_pbmac1(
            clear, pw, iterations=2048, prf="sha1" if mac.endswith("sha1") else "sha256"
        )
    else:
        bundle = with_pkcs12_kdf_mac(clear, pw, mac_hash=mac, iterations=2048)
    for given in (True, False):
        refusal = _p12_refusal(bundle, given=given)
        assert refusal is not None and why in refusal, (given, refusal)
        assert "-pbmac1_pbkdf2" in refusal and "no bag is encrypted" in refusal


def test_unencrypted_bags_pass_with_an_approved_mac_or_with_none(material: Material) -> None:
    # The controls for the refusals above, over the SAME clear bags: only the MacData differs.
    clear = _clear_bags(material)
    pbmac1 = with_pbmac1(clear, b"synthetic-pfx", iterations=600_000)
    assert _p12_refusal(pbmac1) is None
    # The MAC is keyed by the passphrase, so with none configured the check names the setting
    # rather than leaving cryptography to fail with a generic error.
    refusal = _p12_refusal(pbmac1, given=False)
    assert refusal is not None and "no passphrase is configured" in refusal
    # No MacData at all: nothing in the bundle is derived from a password, so there is no
    # derivation to judge, as with an unencrypted PEM key. No passphrase is needed either.
    assert _p12_refusal(without_mac(clear), given=False) is None


def test_the_clear_bag_note_is_only_on_a_clear_bag_refusal(material: Material) -> None:
    # The same PKCS#12-KDF MAC over SHA-256 on encrypted bags: refused, without the note that
    # says no bag is encrypted. The clear-bag arm is the control that the note exists at all.
    cert = _p12_cert(material.key)
    encrypted = _p12_refusal(pkcs12_bundle(material.key, cert, b"synthetic-pfx"))
    clear = _p12_refusal(_clear_bags(material))
    assert encrypted is not None and "rather than PBMAC1" in encrypted
    assert "no bag is encrypted" not in encrypted
    assert clear is not None and "no bag is encrypted" in clear


def test_a_clear_bag_refusal_says_the_problem_before_the_remedy(material: Material) -> None:
    # BACKLOG #2456. The reason, then "It is refused.", then the routes, and the no-MAC route says
    # the file then has no integrity check. The encrypted-bag arm offers no no-MAC route at all.
    clear = _p12_refusal(_clear_bags(material))
    assert clear is not None
    order = [
        "rather than PBMAC1",
        "It is refused.",
        "no bag is encrypted",
        "-pbmac1_pbkdf2",
        "-nomac",
    ]
    positions = [clear.index(part) for part in order]
    assert positions == sorted(positions), clear
    assert "no integrity check" in clear
    encrypted = _p12_refusal(pkcs12_bundle(material.key, _p12_cert(material.key), b"synthetic-pfx"))
    assert encrypted is not None and "-nomac" not in encrypted


def test_an_unreadable_mac_on_readable_bags_names_the_mac(material: Material) -> None:
    # BACKLOG #2456. The bags read, so the refusal names the MAC rather than the whole bundle. A
    # truncated bundle, which this reader cannot walk at all, is the control for the other text.
    head, _ = _pfx_parts(_clear_bags(material))
    bad_mac = seq(head, seq(integer(1)))
    refusal = _p12_refusal(bad_mac)
    assert refusal is not None and "carries a MAC this engine cannot read" in refusal
    assert "-nomac" in refusal  # the bags are clear, so the clear-bag routes apply
    whole = _p12_refusal(_clear_bags(material)[:-4])
    assert whole is not None and "is a PKCS#12 bundle this engine cannot read" in whole


def test_an_empty_passphrase_pbmac1_bundle_passes_only_at_the_floor(material: Material) -> None:
    # BACKLOG #2456. An empty passphrase is a passphrase. Given as one, a PBMAC1 MAC at the floor
    # passes; with none given, the refusal says how to give it. The PBMAC1 MAC under the floor, and
    # cryptography's NoEncryption MAC, both keyed by the empty passphrase, are still refused.
    clear = without_mac(_clear_bags(material))
    at_floor = with_pbmac1(clear, b"", iterations=600_000)
    assert _p12_refusal(at_floor, given=True) is None
    unset = _p12_refusal(at_floor, given=False)
    assert unset is not None and "set u to the empty string" in unset
    for weak in (with_pbmac1(clear, b"", iterations=2048), _clear_bags(material)):
        assert _p12_refusal(weak, given=True) is not None


def test_an_encrypted_pkcs12_bundle_with_no_mac_is_refused(material: Material) -> None:
    # The approved bundle is the control: the same bytes with only the MacData dropped must flip.
    approved = approved_pfx(material.key, _p12_cert(material.key), b"synthetic-pfx")
    assert _p12_refusal(approved) is None
    refusal = _p12_refusal(without_mac(approved))
    assert refusal is not None and "carries no MAC" in refusal


def test_a_pbmac1_mac_over_sha1_and_a_truncated_bundle_are_refused(material: Material) -> None:
    cert = _p12_cert(material.key)
    approved = approved_pfx(material.key, cert, b"synthetic-pfx")
    assert _p12_refusal(approved) is None
    sha1_prf = with_pbmac1(
        pkcs12_bundle(material.key, cert, b"synthetic-pfx"),
        b"synthetic-pfx",
        iterations=600_000,
        prf="sha1",
    )
    for bad, why in ((sha1_prf, "PBKDF2-HMAC-SHA-1"), (approved[:-4], "cannot read")):
        refusal = _p12_refusal(bad)
        assert refusal is not None and why in refusal


@pytest.mark.parametrize(
    ("prf", "key_length", "why"),
    [
        ("sha256", 1, "1-octet PBKDF2 key"),
        ("sha256", 31, "31-octet PBKDF2 key"),
        ("sha512", 32, "the HMAC's output size, 64 octets"),
        ("sha256", 48, "48-octet PBKDF2 key"),
        ("sha256", 65, "65-octet PBKDF2 key"),
        ("sha256", None, "omit keyLength"),
    ],
    ids=["one-octet", "one-short", "sha512-at-32", "sha256-at-48", "past-the-largest", "omitted"],
)
def test_a_pbmac1_mac_with_a_truncated_or_missing_key_length_is_refused(
    material: Material, prf: str, key_length: int | None, why: str
) -> None:
    # BACKLOG #5377. RFC 9579 section 5: keyLength MUST be present and SHOULD be the HMAC's output
    # size. Everything else about these bundles is at the floor, so the key length is what refuses.
    clear = pkcs12_bundle(material.key, _p12_cert(material.key), b"synthetic-pfx")
    bundle = with_pbmac1(
        clear,
        b"synthetic-pfx",
        iterations=600_000 if prf == "sha256" else 210_000,
        prf=prf,
        key_length=key_length,
        omit_key_length=key_length is None,
    )
    refusal = _p12_refusal(bundle)
    assert refusal is not None and why in refusal and "-pbmac1_pbkdf2" in refusal


@pytest.mark.parametrize(
    "fields",
    [
        pytest.param((integer(1), integer(32)), id="repeated-key-length"),
        pytest.param(
            (seq(oid(PRF["sha256"][0]), tlv(0x05, b"")), integer(32)), id="prf-before-key-length"
        ),
    ],
)
def test_pbkdf2_params_out_of_order_or_repeated_are_malformed(fields: tuple[bytes, ...]) -> None:
    # BACKLOG #5377: keyLength decides the PBMAC1 check, so it is read only in RFC 8018's place,
    # once. A last-copy-wins reading would pass [salt, iter, 1, 32] on the 32.
    def read(*extras: bytes) -> object:
        block = seq(octets(b"s" * 16), integer(600_000), *extras)
        return keywrap._pbkdf2_fields(block, keywrap._read_tlv(block, 0, len(block)))

    # Positive control: the same fields in RFC 8018 order, once each, parse.
    parsed = read(integer(32), seq(oid(PRF["sha256"][0]), tlv(0x05, b"")))
    assert isinstance(parsed, keywrap._Pbkdf2)
    assert parsed.key_length == 32 and parsed.prf == PRF["sha256"][0]
    with pytest.raises(keywrap._Malformed):
        read(*fields)


@pytest.mark.parametrize(
    ("key_length", "passes"),
    [(32, True), (64, False)],
    ids=["keyed-at-hmac-size", "keyed-at-prf-size"],
)
def test_rfc9579_a2_shape_is_judged_by_the_hmac_not_the_prf(
    material: Material, key_length: int, passes: bool
) -> None:
    # BACKLOG #5377, RFC 9579 test vector A.2's shape: PBKDF2 over HMAC-SHA-512, a MAC over
    # HMAC-SHA-256, keyLength 32. The keyLength rule follows the MAC's HMAC, so 32 passes and the
    # PRF's own 64 is refused.
    clear = pkcs12_bundle(material.key, _p12_cert(material.key), b"synthetic-pfx")
    bundle = with_pbmac1(
        clear,
        b"synthetic-pfx",
        iterations=210_000,
        prf="sha512",
        mac="sha256",
        key_length=key_length,
    )
    refusal = _p12_refusal(bundle)
    if passes:
        assert refusal is None
    else:
        assert refusal is not None and "32 octets" in refusal


@pytest.mark.parametrize(("prf", "iterations"), [("sha256", 600_000), ("sha512", 210_000)])
def test_a_pbmac1_mac_keyed_at_the_hmac_output_size_passes(
    material: Material, prf: str, iterations: int
) -> None:
    # The control for the refusals above: the same bundle with keyLength at the HMAC's output size.
    clear = pkcs12_bundle(material.key, _p12_cert(material.key), b"synthetic-pfx")
    assert (
        _p12_refusal(with_pbmac1(clear, b"synthetic-pfx", iterations=iterations, prf=prf)) is None
    )


# --- PKCS#12 key bags inside an encrypted part (BACKLOG #1352) ---------------------------------
#
# The check that reads a bundle's outside cannot see a key bag inside an EncryptedData part: that
# part needs the passphrase to open. `pki.load_pkcs12` now opens each such part itself, after the
# outside passes, and holds every key bag in it to the same floor before cryptography decrypts the
# key. Why the part is opened rather than refused is recorded in keywrap, beside
# pkcs12_encrypted_parts.

_P12_PASSPHRASES = [pytest.param(b"synthetic-pfx", id="passphrase"), pytest.param(b"", id="empty")]

#: A PKCS#12 PBE wrap, the SHA-1 PKCS#12 derivation (pbeWithSHAAnd3-KeyTripleDES-CBC). The checker
#: reads only the wrap, so the ciphertext is a placeholder.
_PKCS12_PBE_WRAP = _wrap_only(
    seq(oid("1.2.840.113549.1.12.1.3"), seq(octets(b"s" * 8), integer(2048)))
)


def _epki_der(key: ec.EllipticCurvePrivateKey, passphrase: bytes, *, iterations: int) -> bytes:
    """The DER EncryptedPrivateKeyInfo of a PBKDF2 wrap: HMAC-SHA-256 at 2048 (the library
    default, under the floor) or HMAC-SHA-512 at anything else."""
    prf = "sha256" if iterations == 2048 else "sha512"
    text = pkcs8_pem(key, passphrase, prf=prf, iterations=iterations)
    return base64.b64decode(b"".join(text.splitlines()[1:-1]))


def _key_bag(material: Material, kind: str, passphrase: bytes) -> bytes:
    if kind == "pkcs12-pbe":
        return shrouded_key_bag(_PKCS12_PBE_WRAP)
    iterations = {"pbkdf2-2048": 2048, "strong": 210_000}[kind]
    return shrouded_key_bag(_epki_der(material.key, passphrase, iterations=iterations))


def _nested(material: Material, kind: str, passphrase: bytes) -> bytes:
    """A bundle whose certificate and ``kind`` key bag sit together in one AES-256-CBC
    EncryptedData part at the PBKDF2 floor, with a PBMAC1 MAC at the floor: its outside passes."""
    bags = (cert_bag(_p12_cert(material.key)), _key_bag(material, kind, passphrase))
    return pfx_of(
        encrypted_part(*bags, passphrase=passphrase, iterations=210_000), passphrase=passphrase
    )


class _Loaded(Exception):
    """cryptography's PKCS#12 loader was reached."""


@pytest.fixture
def spy_p12_load(monkeypatch: pytest.MonkeyPatch) -> None:
    def reached(*_: object) -> None:
        raise _Loaded

    monkeypatch.setattr("messagefoundry.pki.pkcs12.load_key_and_certificates", reached)


@pytest.mark.parametrize("kind", ["pbkdf2-2048", "pkcs12-pbe"])
@pytest.mark.parametrize("passphrase", _P12_PASSPHRASES)
def test_a_weak_key_bag_in_a_clear_part_is_refused(
    material: Material, kind: str, passphrase: bytes, spy_p12_load: None
) -> None:
    # The control for the nested cases below: the same weak bag, in a clear Data part, was refused
    # before this change by the outside check alone, and still is.
    bags = (cert_bag(_p12_cert(material.key)), _key_bag(material, kind, passphrase))
    bundle = pfx_of(data_part(*bags), passphrase=passphrase)
    refusal = _p12_refusal(bundle)
    assert refusal is not None and "holds a private key that" in refusal, refusal
    with pytest.raises(KeyWrapRefused, match="holds a private key that"):
        pki.load_pkcs12(bundle, passphrase)


@pytest.mark.parametrize(
    ("kind", "why"),
    [
        ("pbkdf2-2048", "PBKDF2-HMAC-SHA-256 at 2048 iterations"),
        ("pkcs12-pbe", "PKCS#12 PBE scheme"),
    ],
)
@pytest.mark.parametrize("passphrase", _P12_PASSPHRASES)
def test_a_weak_key_bag_inside_an_encrypted_part_is_refused_before_it_loads(
    material: Material, kind: str, why: str, passphrase: bytes, spy_p12_load: None
) -> None:
    bundle = _nested(material, kind, passphrase)
    # The outside check alone still passes it: reaching the bag takes the passphrase.
    assert _p12_refusal(bundle) is None
    with pytest.raises(KeyWrapRefused) as refused:
        pki.load_pkcs12(bundle, passphrase)
    text = str(refused.value)
    assert "has an encrypted part that holds a private key that" in text and why in text, text
    assert "-pbmac1_pbkdf2" in text  # the re-export remedy
    if passphrase:
        assert passphrase.decode() not in text


@pytest.mark.parametrize("passphrase", _P12_PASSPHRASES)
def test_the_nested_weak_bag_is_real_so_the_gap_was_real(
    material: Material, passphrase: bytes
) -> None:
    # Without the inner check, cryptography opens the nested 2048-iteration key: the refusal above
    # stops a load that would otherwise succeed, not one that fails anyway.
    key, cert, _ = pkcs12.load_key_and_certificates(
        _nested(material, "pbkdf2-2048", passphrase), passphrase
    )
    assert key is not None and cert is not None


@pytest.mark.parametrize("passphrase", _P12_PASSPHRASES)
def test_a_strong_key_bag_inside_an_encrypted_part_still_loads(
    material: Material, passphrase: bytes
) -> None:
    # The positive control. It also proves the inner decryption keys PBES2 off the passphrase's
    # own bytes, empty or not: any other reading fails to decrypt and the load raises.
    key, cert, _ = pki.load_pkcs12(_nested(material, "strong", passphrase), passphrase)
    assert key is not None and cert is not None


def test_the_reexport_shape_with_the_certificate_in_an_encrypted_part_still_loads(
    material: Material,
) -> None:
    # The certificate in an AES-256-CBC EncryptedData part, the key in a shrouded bag in a clear
    # part: the SHAPE OpenSSL 3's export writes. Its default parameters (2048 iterations and a
    # PKCS#12-KDF MAC) are refused for other reasons; at the floor, which is what the re-export
    # command the refusals give writes, the bundle must keep loading once the part is opened.
    passphrase = b"synthetic-pfx"
    bundle = approved_pfx(material.key, _p12_cert(material.key), passphrase)
    key, cert, _ = pki.load_pkcs12(bundle, passphrase)
    assert key is not None and cert is not None


@pytest.mark.parametrize(
    ("variant", "why"),
    [
        ("des-ede3-cbc", "a content cipher other than AES-CBC"),
        ("scrypt", "a key derivation other than PBKDF2"),
        ("not-data", "a content type other than Data"),
        ("keylength", "a PBKDF2 key length that does not match its cipher"),
    ],
)
def test_an_encrypted_part_this_engine_does_not_open_is_refused(
    material: Material, variant: str, why: str, spy_p12_load: None
) -> None:
    # Fail closed: a part whose keys cannot be reached is refused, not handed to cryptography
    # unchecked. Every one passes the outside check, which judges only the derivation.
    passphrase = b"synthetic-pfx"
    bags = (cert_bag(_p12_cert(material.key)), _key_bag(material, "strong", passphrase))
    build: dict[str, Any] = {"passphrase": passphrase, "iterations": 210_000}
    if variant == "scrypt":
        scrypt = seq(oid(SCRYPT), seq(octets(b"s" * 16), integer(1 << 17), integer(8), integer(1)))
        build["kdf"] = scrypt
    elif variant == "des-ede3-cbc":
        build["cipher"] = ("1.2.840.113549.3.7", 24)
    elif variant == "not-data":
        build["content_type"] = "1.2.840.113549.1.7.2"  # signedData
    else:
        build["key_length_field"] = 16  # AES-256-CBC wants 32
    bundle = pfx_of(encrypted_part(*bags, **build), passphrase=passphrase)
    assert _p12_refusal(bundle) is None
    with pytest.raises(KeyWrapRefused) as refused:
        pki.load_pkcs12(bundle, passphrase)
    assert why in str(refused.value) and "does not open it" in str(refused.value)
    _assert_no_chain(refused.value)


def test_an_encrypted_part_that_does_not_parse_is_refused_by_both_steps(
    material: Material,
) -> None:
    # A constructed [0] for the ciphertext is BER. Both steps read EncryptedData through one
    # reader, so both refuse it as unreadable rather than one passing what the other cannot read.
    passphrase = b"synthetic-pfx"
    part = encrypted_part(
        cert_bag(_p12_cert(material.key)),
        passphrase=passphrase,
        iterations=210_000,
        content_tag=0xA0,
    )
    bundle = pfx_of(part, passphrase=passphrase)
    outside = _p12_refusal(bundle)
    assert outside is not None and "cannot read" in outside
    with pytest.raises(KeyWrapRefused, match="cannot read") as refused:
        keywrap.pkcs12_encrypted_parts(bundle, setting="s")
    _assert_no_chain(refused.value)


@pytest.mark.parametrize(
    ("cipher", "key_length_field"),
    [
        pytest.param(("2.16.840.1.101.3.4.1.2", 16), None, id="aes-128-cbc"),
        pytest.param(("2.16.840.1.101.3.4.1.22", 24), None, id="aes-192-cbc"),
        pytest.param((AES256_CBC, 32), 32, id="aes-256-cbc-with-keylength"),
    ],
)
def test_every_aes_cbc_part_size_still_loads(
    material: Material, cipher: tuple[str, int], key_length_field: int | None
) -> None:
    # Positive controls for each cipher the hand-over accepts, and for a keyLength that agrees
    # with its cipher. Each loads through cryptography, so the key sizes are the real ones.
    passphrase = b"synthetic-pfx"
    bags = (cert_bag(_p12_cert(material.key)), _key_bag(material, "strong", passphrase))
    part = encrypted_part(
        *bags,
        passphrase=passphrase,
        iterations=210_000,
        cipher=cipher,
        key_length_field=key_length_field,
    )
    key, cert, _ = pki.load_pkcs12(pfx_of(part, passphrase=passphrase), passphrase)
    assert key is not None and cert is not None


def test_the_hand_over_judges_the_floor_itself(material: Material) -> None:
    # A part under the floor is refused by the outside check, and by the hand-over too, so a
    # caller that skipped the outside check still cannot derive under the floor.
    passphrase = b"synthetic-pfx"
    part = encrypted_part(cert_bag(_p12_cert(material.key)), passphrase=passphrase, iterations=2048)
    bundle = pfx_of(part, passphrase=passphrase)
    outside = _p12_refusal(bundle)
    assert outside is not None and "2048 iterations" in outside
    with pytest.raises(
        KeyWrapRefused, match="has an encrypted part that is wrapped with .* 2048"
    ) as refused:
        keywrap.pkcs12_encrypted_parts(bundle, setting="s")
    _assert_no_chain(refused.value)


def test_a_wrong_passphrase_on_an_encrypted_part_fails_without_echoing_it(
    material: Material, spy_p12_load: None
) -> None:
    bundle = _nested(material, "strong", b"synthetic-pfx")
    with pytest.raises(ValueError) as failed:
        pki.load_pkcs12(bundle, b"not-the-passphrase")
    assert "not-the-passphrase" not in str(failed.value)
    assert "synthetic-pfx" not in str(failed.value)


def test_pki_can_derive_with_every_prf_keywrap_hands_it() -> None:
    # keywrap hands over a part only under a PRF OID its floor table approves; pki must map each
    # one, or a new row there would fail every import with a generic error.
    assert keywrap.PBKDF2_MIN_ITERATIONS and set(pki._PART_PRF) == set(
        keywrap.PBKDF2_MIN_ITERATIONS
    )


def test_decrypted_contents_that_do_not_parse_point_at_the_passphrase() -> None:
    # A wrong passphrase that leaves valid padding lands here, so the text names the setting to
    # check and does not tell the operator to re-export a bundle that may be fine.
    with pytest.raises(KeyWrapRefused) as refused:
        keywrap.refuse_weak_pkcs12_contents(b"\x30\x05\x01", setting="s", unlock_setting="U")
    text = str(refused.value)
    assert "can read" in text and "check U" in text and "Re-export" not in text
    _assert_no_chain(refused.value)


def _assert_no_chain(refusal: BaseException) -> None:
    # The refusals are raised after their handlers end, so both chain links are empty and nothing
    # is left for a chain walker (BACKLOG #1796). This pins the chain only: the refusal's own
    # traceback still reaches the frames that hold the bundle or the decrypted contents.
    assert refusal.__cause__ is None and refusal.__context__ is None


def _rsa_pem(bits: int, fmt: serialization.PrivateFormat, *, encrypted: bool = False) -> str:
    key = rsa.generate_private_key(public_exponent=65537, key_size=bits)
    encryption: serialization.KeySerializationEncryption = (
        serialization.BestAvailableEncryption(_PASSPHRASE.encode())
        if encrypted
        else serialization.NoEncryption()
    )
    return key.private_bytes(serialization.Encoding.PEM, fmt, encryption).decode()


def _ssh_string(raw: bytes, pos: int) -> tuple[bytes, int]:
    length = int.from_bytes(raw[pos : pos + 4], "big")
    return raw[pos + 4 : pos + 4 + length], pos + 4 + length


def _ssh_field(value: bytes) -> bytes:
    return len(value).to_bytes(4, "big") + value


def _openssh_encrypted_by_hand() -> str:
    """An OpenSSH-format key whose header says aes256-ctr under bcrypt, built without bcrypt.

    cryptography writes an encrypted OpenSSH key only when the ``bcrypt`` package is installed, and
    it arrives only with the ``sftp`` extra, which an interpreter may lack. This takes a
    real unencrypted key and rewrites its header to the openssh-key-v1 encrypted shape, with the
    private section replaced by opaque bytes of the padded length. ``ssh_key_encrypted`` reads only
    the header, so this exercises the same branch a real encrypted key does."""
    pem_lines = _rsa_pem(2048, serialization.PrivateFormat.OpenSSH).splitlines()
    header, footer = pem_lines[0], pem_lines[-1]
    body = "".join(pem_lines[1:-1])
    raw = base64.b64decode(body)
    magic = b"openssh-key-v1\x00"
    assert raw.startswith(magic)
    pos = len(magic)
    for _ in range(3):  # ciphername, kdfname, kdfoptions
        _, pos = _ssh_string(raw, pos)
    nkeys, pos = raw[pos : pos + 4], pos + 4
    public, pos = _ssh_string(raw, pos)
    private, _ = _ssh_string(raw, pos)
    sealed = os.urandom(-(-len(private) // 16) * 16)
    kdf_options = _ssh_field(os.urandom(16)) + (16).to_bytes(4, "big")
    blob = (
        magic
        + _ssh_field(b"aes256-ctr")
        + _ssh_field(b"bcrypt")
        + _ssh_field(kdf_options)
        + nkeys
        + _ssh_field(public)
        + _ssh_field(sealed)
    )
    text = base64.b64encode(blob).decode()
    lines = [text[i : i + 70] for i in range(0, len(text), 70)]
    return "\n".join([header, *lines, footer, ""])


@pytest.fixture(scope="module")
def sftp_keys() -> dict[str, str]:
    legacy = serialization.PrivateFormat.TraditionalOpenSSL
    openssh = serialization.PrivateFormat.OpenSSH
    try:
        openssh_encrypted = _rsa_pem(2048, openssh, encrypted=True)
    except UnsupportedAlgorithm:  # no bcrypt: the sftp extra is not installed
        openssh_encrypted = _openssh_encrypted_by_hand()
    return {
        "plain-2048": _rsa_pem(2048, legacy),
        "plain-1024": _rsa_pem(1024, legacy),
        "legacy-encrypted": _rsa_pem(2048, legacy, encrypted=True),
        "openssh-encrypted": openssh_encrypted,
        "openssh-plain": _rsa_pem(2048, openssh),
    }


def test_the_hand_built_openssh_key_reads_as_encrypted_and_its_plain_twin_does_not() -> None:
    # The control for the fallback above: the same parser must say False for the unencrypted key
    # the fallback starts from, or a True here proves nothing.
    plain = _rsa_pem(2048, serialization.PrivateFormat.OpenSSH)
    assert keywrap.ssh_key_encrypted(plain.encode()) is False
    assert keywrap.ssh_key_encrypted(_openssh_encrypted_by_hand().encode()) is True


def _sftp(key: str, key_password: str | None = None) -> Any:
    from messagefoundry.transports.remotefile import _SftpClient

    settings: dict[str, Any] = {"host": "sftp.example.test", "private_key": key}
    if key_password is not None:
        settings["key_password"] = key_password
    return _SftpClient(settings)


@pytest.mark.parametrize(
    ("which", "key_password", "why"),
    [
        ("plain-2048", _PASSPHRASE, "key_password is refused"),
        ("legacy-encrypted", _PASSPHRASE, "key_password is refused"),
        ("legacy-encrypted", None, "private_key is encrypted"),
        ("openssh-encrypted", None, "private_key is encrypted"),
    ],
)
def test_the_sftp_connector_refuses_a_passphrase_or_an_encrypted_key(
    sftp_keys: dict[str, str], which: str, key_password: str | None, why: str
) -> None:
    with pytest.raises(ValueError, match=why) as caught:
        _sftp(sftp_keys[which], key_password)
    assert _PASSPHRASE not in str(caught.value)


@pytest.mark.parametrize("which", ["plain-2048", "openssh-plain"])
def test_the_sftp_connector_still_builds_with_an_unencrypted_key(
    sftp_keys: dict[str, str], which: str
) -> None:
    assert _sftp(sftp_keys[which]) is not None


#: Stray BEGIN lines measured to let paramiko, the SFTP connector's key loader, load the OpenSSH
#: key behind them (BACKLOG #5544).
_PARAMIKO_LOADS_BEHIND: dict[str, str] = {
    "comment-line": "# " + _STRAY_BEGIN.decode() + "NOTE-----\n",
    "comment-no-dashes": "# " + _STRAY_BEGIN.decode() + "NOTE\n",
    "no-dashes": _STRAY_BEGIN.decode() + "NOTE\n",
    "own-line": _STRAY_BEGIN.decode() + "NOTE-----\n",
}


@pytest.mark.parametrize("prefix", sorted(_PARAMIKO_LOADS_BEHIND))
def test_the_sftp_connector_refuses_an_encrypted_openssh_key_behind_a_stray_begin_marker(
    sftp_keys: dict[str, str], prefix: str
) -> None:
    stray = _PARAMIKO_LOADS_BEHIND[prefix]
    encrypted = stray + sftp_keys["openssh-encrypted"]
    assert keywrap.ssh_key_encrypted(encrypted.encode()) is True
    with pytest.raises(ValueError, match="private_key is encrypted"):
        _sftp(encrypted)
    # A stray BEGIN inside the key, before its END, still reads as encrypted too.
    inside = _before_end(sftp_keys["openssh-encrypted"].encode(), _STRAY_BEGIN + b"NOTE-----\n")
    assert keywrap.ssh_key_encrypted(inside) is True
    # The control: the plain key behind the same line builds, and the connector's loader opens it.
    client = _sftp(stray + sftp_keys["openssh-plain"])
    paramiko = pytest.importorskip("paramiko")
    assert client._load_key(paramiko).get_bits() == 2048


_OPENSSH_BEGIN = _STRAY_BEGIN + b"OPENSSH PRIVATE KEY-----\n"


def _after_begin_line(pem_bytes: bytes, insert: bytes) -> bytes:
    at = pem_bytes.index(b"\n") + 1
    return pem_bytes[:at] + insert + pem_bytes[at:]


def test_an_openssh_block_that_cannot_be_read_still_reads_as_encrypted(
    sftp_keys: dict[str, str],
) -> None:
    # An unreadable OpenSSH block reads as encrypted, so it is refused rather than passed: one
    # with no key bytes, and one whose body, read from its BEGIN to its END, is not base64. That
    # holds when a stray BEGIN line sits right after the key's own, and when a stray line with
    # the key's own label sits in front of an unencrypted key.
    empty = _OPENSSH_BEGIN + _PEM_END + b"OPENSSH PRIVATE KEY-----\n"
    encrypted = sftp_keys["openssh-encrypted"].encode()
    plain = sftp_keys["openssh-plain"].encode()
    for key_bytes in (
        empty,
        _after_begin_line(encrypted, _STRAY_BEGIN + b"NOTE-----\n"),
        _after_begin_line(encrypted, _OPENSSH_BEGIN),
        b"# " + _OPENSSH_BEGIN + plain,
    ):
        assert keywrap.ssh_key_encrypted(key_bytes) is True
    with pytest.raises(ValueError, match="private_key is encrypted"):
        _sftp(empty.decode())
    # The control: the unencrypted key alone does not read as encrypted.
    assert keywrap.ssh_key_encrypted(plain) is False


@pytest.mark.parametrize("which", ["plain-1024", "plain-1024-openssh"])
def test_an_sftp_rsa_key_under_2048_bits_is_refused_at_construction(
    sftp_keys: dict[str, str], which: str
) -> None:
    # Refused before any connect, so `check` reports it; no paramiko needed. The 2048-bit keys
    # building in the test above are the control.
    key = (
        _rsa_pem(1024, serialization.PrivateFormat.OpenSSH)
        if which == "plain-1024-openssh"
        else sftp_keys[which]
    )
    with pytest.raises(ValueError, match="RSA-1024, below the 2048-bit floor"):
        _sftp(key)


def test_the_sftp_key_has_a_2048_bit_rsa_floor(sftp_keys: dict[str, str]) -> None:
    paramiko = pytest.importorskip("paramiko")
    from messagefoundry.transports.remotefile import _RemoteError

    client = _sftp(sftp_keys["plain-2048"])
    assert client._load_key(paramiko).get_bits() == 2048
    # Construction refuses a 1024-bit key it can size (the test above), so reaching this backstop
    # takes a client built on a good key and then handed a short one.
    client._private_key = sftp_keys["plain-1024"]
    with pytest.raises(_RemoteError, match="RSA-1024, below the 2048-bit floor"):
        client._load_key(paramiko)


def _odbc(tmp_path: Path, key_bytes: bytes | None, sslpassword: str | None) -> str:
    from messagefoundry.transports.database import _build_odbc_dsn

    params: dict[str, str] = {"SSLmode": "verify-full"}
    if key_bytes is not None:
        params["sslkey"] = _write(tmp_path, "client.key", key_bytes)
    if sslpassword is not None:
        params["sslpassword"] = sslpassword
    settings = {
        "dialect": "generic",
        "odbc_driver": "PostgreSQL Unicode",
        "server": "db.test",
        "odbc_params": params,
    }
    return _build_odbc_dsn(settings)


@pytest.mark.parametrize(("wrap", "why"), _WEAK_CASES)
def test_a_database_driver_key_with_a_weak_wrap_is_refused(
    tmp_path: Path, material: Material, wrap: str, why: str
) -> None:
    with pytest.raises(KeyWrapRefused, match=why):
        _odbc(tmp_path, material.wraps[wrap], _PASSPHRASE)


def test_a_database_driver_key_needs_its_sslpassword_and_passes_when_approved(
    tmp_path: Path, material: Material
) -> None:
    with pytest.raises(KeyWrapRefused, match="Set odbc_params sslpassword"):
        _odbc(tmp_path, material.wraps["approved"], None)
    assert "sslkey=" in _odbc(tmp_path, material.wraps["approved"], _PASSPHRASE)
    assert "sslkey=" not in _odbc(tmp_path, None, None)


@pytest.mark.parametrize("spelling", ["pqopt", "PQOPT", "PqOpt"])
def test_a_driver_key_passed_through_pqopt_is_refused(
    tmp_path: Path, material: Material, spelling: str
) -> None:
    # BACKLOG #2423. psqlODBC hands pqopt to libpq whole, so a key named there would reach the
    # driver without the wrap check. pqopt is refused outright, before any key file is read. The
    # control is the same weak key under bare sslkey, which the wrap check refuses.
    from messagefoundry.transports.database import _build_odbc_dsn

    weak = _write(tmp_path, "client.key", material.wraps["best-available-2048"])
    settings = {
        "dialect": "generic",
        "odbc_driver": "PostgreSQL Unicode",
        "server": "db.test",
        "odbc_params": {"SSLmode": "verify-full", spelling: f"sslkey={weak}"},
    }
    with pytest.raises(ValueError, match="must not set") as refused:
        _build_odbc_dsn(settings)
    assert not isinstance(refused.value, KeyWrapRefused)
    assert weak not in str(refused.value)
    settings["odbc_params"] = {"SSLmode": "verify-full", "sslkey": weak, "sslpassword": _PASSPHRASE}
    with pytest.raises(KeyWrapRefused, match="2048 iterations"):
        _build_odbc_dsn(settings)


@pytest.mark.parametrize("keyword", ["sslkey", "sslpassword"])
def test_a_driver_key_keyword_given_twice_in_different_case_is_refused(
    tmp_path: Path, material: Material, keyword: str
) -> None:
    # The driver reads one copy and the check would read the other, so neither is trusted.
    from messagefoundry.transports.database import _build_odbc_dsn

    path = _write(tmp_path, "client.key", material.wraps["approved"])
    params = {"sslkey": path, "sslpassword": _PASSPHRASE, keyword.upper(): "other"}
    settings = {
        "dialect": "generic",
        "odbc_driver": "PostgreSQL Unicode",
        "server": "db.test",
        "odbc_params": params,
    }
    with pytest.raises(ValueError, match=f"names {keyword} more than once"):
        _build_odbc_dsn(settings)
    del params[keyword.upper()]
    assert "sslkey=" in _build_odbc_dsn(settings)
