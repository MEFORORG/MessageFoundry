# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""BACKLOG #1142, slice 2 (ASVS 6.7.1): the bytes the anchor check reads are the bytes the TLS
context loads.

Before this slice both consumers checked one read of the anchor file and then loaded the file again
by path: ``build_idp_opener`` through ``create_default_context(cafile=)``, and
``build_api_ssl_context`` through ``load_verify_locations(cafile=)``. A file swapped between the two
reads was trusted with no pin, ACL or path check. Now both load ``cadata=`` built from the checked
bytes. The AD bind followed in BACKLOG #2034: ldap3 gets the checked bytes as ``ca_certs_data``
rather than the path it read again on every bind.

What this file proves, and the instrument for each:

* **The swap.** The file is replaced with a second CA in the gap between the check's read and the
  load, by wrapping the path check, which runs after the read. The built context must hold the
  checked CA, and a real handshake must verify the checked CA's server and refuse the swapped one.
* **The control for the swap.** The same swap, then a ``cafile=`` load, must pick up the swapped CA.
  Without it, a swap that never happened would make the first test pass for the wrong reason.
* **Equivalence.** ``cadata=`` and ``cafile=`` over the same PEM must verify the right CA and refuse
  a wrong one, in real handshakes, client side and server side.
* **The text conversion.** ``cadata=`` takes ASCII only, so the conversion is pinned case by case.
* **The verify row.** ``fed.idp_tls`` for an anchored IdP, by verdict.
"""

from __future__ import annotations

import datetime
import hashlib
import ssl
import urllib.request
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any, NamedTuple

import ldap3
import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from messagefoundry.api.tls import build_api_ssl_context
from messagefoundry.auth import trust_anchors as ta
from messagefoundry.auth.anchor_path import PathVerdict
from messagefoundry.auth.ldap import LdapAuthenticator
from messagefoundry.auth.oidc_http import build_idp_opener
from messagefoundry.auth.trust_anchors import AnchorSpec, TrustAnchorError, anchor_cadata
from messagefoundry.config.models import ConnectorType, Source
from messagefoundry.config.settings import ApiSettings, EgressSettings, ServiceSettings
from messagefoundry.config.tls_policy import HopPosture, active_hop_posture, urllib_handler_context
from messagefoundry.store.base import Row
from messagefoundry.transports.dicom import _server_ssl_context
from messagefoundry.transports.http_listener import HttpSource
from messagefoundry.transports.mllp import MLLPSource, _mllp_ssl_context
from messagefoundry.verify.federation import run_federation_checks
from messagefoundry.verify.model import Status
from tests.test_tls_cipher_assertion_sites import _ad_settings, _context_ldap3_builds

_NB = datetime.datetime(2020, 1, 1, tzinfo=datetime.UTC)
_NA = datetime.datetime(2040, 1, 1, tzinfo=datetime.UTC)
_SPEC = AnchorSpec("t", "[t].ca", "t.pem")
#: A row where the text drops a byte-order mark loads only on an OpenSSL whose mark rule was
#: measured; on an older one it refuses, which the version-patching test below holds.
_MEASURED_MARK_RULE = pytest.mark.skipif(
    ssl.OPENSSL_VERSION_INFO < ta._MARK_RULE_MEASURED_FROM,
    reason="this OpenSSL is older than the one whose byte-order-mark rule was measured",
)


# --- a tiny PKI: two unrelated CAs, each with a localhost leaf, RFC 5280-conformant -----------------


@dataclass(frozen=True)
class _Ca:
    name: str
    pem: bytes
    cert: str  # the leaf, a file path
    key: str  # the leaf's key, a file path


def _ku() -> x509.KeyUsage:
    return x509.KeyUsage(
        digital_signature=True,
        key_cert_sign=True,
        crl_sign=True,
        content_commitment=False,
        key_encipherment=False,
        data_encipherment=False,
        key_agreement=False,
        encipher_only=False,
        decipher_only=False,
    )


def _make_ca(d: Path, cn: str) -> _Ca:
    """A CA and a ``localhost`` leaf for server and client auth. SKI, AKI and KeyUsage are present
    because the contexts under test turn on ``VERIFY_X509_STRICT``."""
    ca_key = ec.generate_private_key(ec.SECP256R1())
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    ca = (
        x509.CertificateBuilder()
        .subject_name(ca_name)
        .issuer_name(ca_name)
        .public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(_NB)
        .not_valid_after(_NA)
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key()), False)
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()), False
        )
        .add_extension(_ku(), critical=True)
        .sign(ca_key, hashes.SHA256())
    )
    leaf_key = ec.generate_private_key(ec.SECP256R1())
    leaf = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")]))
        .issuer_name(ca_name)
        .public_key(leaf_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(_NB)
        .not_valid_after(_NA)
        .add_extension(x509.SubjectAlternativeName([x509.DNSName("localhost")]), False)
        .add_extension(
            x509.ExtendedKeyUsage(
                [ExtendedKeyUsageOID.SERVER_AUTH, ExtendedKeyUsageOID.CLIENT_AUTH]
            ),
            False,
        )
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(leaf_key.public_key()), False)
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()), False
        )
        .sign(ca_key, hashes.SHA256())
    )
    cert, key = d / f"{cn}-leaf.pem", d / f"{cn}-leaf-key.pem"
    cert.write_bytes(leaf.public_bytes(serialization.Encoding.PEM))
    key.write_bytes(
        leaf_key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    return _Ca(cn, ca.public_bytes(serialization.Encoding.PEM), str(cert), str(key))


@pytest.fixture(scope="module")
def cas(tmp_path_factory: pytest.TempPathFactory) -> tuple[_Ca, _Ca]:
    """``good`` is the anchor the operator pinned; ``evil`` is what an attacker swaps in."""
    d = tmp_path_factory.mktemp("pki")
    return _make_ca(d, "good-ca"), _make_ca(d, "evil-ca")


# --- the handshake instrument ----------------------------------------------------------------------


def _handshake(client: ssl.SSLContext, server: ssl.SSLContext) -> None:
    """Drive a real TLS handshake between two contexts in memory. Raises :class:`ssl.SSLError` from
    whichever side refuses. No socket and no thread: two ``MemoryBIO`` pairs pumped until both sides
    report done."""
    c_in, c_out, s_in, s_out = (ssl.MemoryBIO() for _ in range(4))
    c = client.wrap_bio(c_in, c_out, server_hostname="localhost")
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
            return
    raise AssertionError("handshake neither completed nor failed within 50 rounds")


def _server(leaf_of: _Ca) -> ssl.SSLContext:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(leaf_of.cert, leaf_of.key)
    return ctx


def _mtls_client(leaf_of: _Ca, trusting: _Ca) -> ssl.SSLContext:
    """A TLS 1.2 client presenting ``leaf_of``'s leaf. TLS 1.2 so the server's verdict on the client
    certificate lands inside the handshake."""
    ctx = ssl.create_default_context(cadata=trusting.pem.decode("ascii"))
    ctx.maximum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(leaf_of.cert, leaf_of.key)
    return ctx


def _https_context(opener: urllib.request.OpenerDirector) -> ssl.SSLContext:
    """The context inside ``opener``'s one ``HTTPSHandler``."""
    handlers: list[urllib.request.BaseHandler] = opener.handlers  # type: ignore[attr-defined]
    handler = next(h for h in handlers if isinstance(h, urllib.request.HTTPSHandler))
    return urllib_handler_context(handler, connector="test")


def _subjects(ctx: ssl.SSLContext) -> list[str]:
    """The common name of every anchor ``ctx`` holds."""
    names: list[str] = []
    for cert in ctx.get_ca_certs():
        subject: Any = cert["subject"]
        names += [value for rdn in subject for key, value in rdn if key == "commonName"]
    return names


def _api(tmp_path: Path, cas: tuple[_Ca, _Ca], anchor: Path, pin: str | None) -> ApiSettings:
    good, _ = cas
    return ApiSettings(
        tls_cert_file=good.cert,
        tls_key_file=good.key,
        tls_client_ca_file=str(anchor),
        tls_client_ca_pin=pin,
        tls_min_version="1.2",  # the client is TLS 1.2 (see _mtls_client); the default is 1.3
    )


@pytest.fixture
def swap_after_check(monkeypatch: pytest.MonkeyPatch) -> Callable[[Path, bytes], None]:
    """Arm a swap: the next anchor check replaces ``path`` with ``evil`` AFTER it has read the file.

    The path check runs after the read inside ``evaluate_anchor``, so wrapping it lands the swap in
    the exact gap a second read by path would fall into. It also pins the ACL and path verdicts to
    clean, so the result does not depend on this machine's ACLs."""

    def arm(path: Path, evil: bytes) -> None:
        def swapped(anchor: str) -> PathVerdict:
            path.write_bytes(evil)
            return PathVerdict(ok=True)

        monkeypatch.setattr(ta, "anchor_path_verdict", swapped)
        monkeypatch.setattr(ta, "dacl_is_owner_only", lambda _p: True)

    return arm


# --- the swap: the loaded bytes are the checked bytes ------------------------------------------------


def test_the_idp_opener_loads_the_checked_bytes_not_the_swapped_file(
    tmp_path: Path, cas: tuple[_Ca, _Ca], swap_after_check: Callable[[Path, bytes], None]
) -> None:
    good, evil = cas
    anchor = tmp_path / "idp-ca.pem"
    anchor.write_bytes(good.pem)
    swap_after_check(anchor, evil.pem)

    ctx = _https_context(build_idp_opener(str(anchor), pin=hashlib.sha256(good.pem).hexdigest()))

    assert anchor.read_bytes() == evil.pem  # the swap happened
    assert _subjects(ctx) == ["good-ca"]
    _handshake(ctx, _server(good))
    with pytest.raises(ssl.SSLCertVerificationError):
        _handshake(ctx, _server(evil))


def test_the_api_client_ca_loads_the_checked_bytes_not_the_swapped_file(
    tmp_path: Path, cas: tuple[_Ca, _Ca], swap_after_check: Callable[[Path, bytes], None]
) -> None:
    good, evil = cas
    anchor = tmp_path / "client-ca.pem"
    anchor.write_bytes(good.pem)
    swap_after_check(anchor, evil.pem)

    ctx = build_api_ssl_context(
        _api(tmp_path, cas, anchor, hashlib.sha256(good.pem).hexdigest()), enforcing=True
    )

    assert anchor.read_bytes() == evil.pem  # the swap happened
    assert _subjects(ctx) == ["good-ca"]
    _handshake(_mtls_client(good, trusting=good), ctx)
    with pytest.raises(ssl.SSLError):
        _handshake(_mtls_client(evil, trusting=good), ctx)


def _ad_auth(anchor: Path, pin: str | None, *, enforcing: bool = True) -> LdapAuthenticator:
    """An LDAPS ``LdapAuthenticator`` anchored at ``anchor``. Its constructor runs the check."""
    settings = _ad_settings(ad_tls_ca_cert_file=str(anchor), ad_tls_ca_cert_pin=pin)
    return LdapAuthenticator(settings, enforcing=enforcing)


def test_the_ad_bind_loads_the_checked_bytes_not_the_swapped_file(
    tmp_path: Path, cas: tuple[_Ca, _Ca], swap_after_check: Callable[[Path, bytes], None]
) -> None:
    """BACKLOG #2034. ldap3 used to get the path and read it again on every bind, so a file swapped
    after the check was trusted by every later bind. The swap lands in the check itself, and the
    anchor stays swapped for every bind after it: each bind must still trust only the checked CA."""
    good, evil = cas
    anchor = tmp_path / "ad-ca.pem"
    anchor.write_bytes(good.pem)
    swap_after_check(anchor, evil.pem)

    auth = _ad_auth(anchor, hashlib.sha256(good.pem).hexdigest())

    assert anchor.read_bytes() == evil.pem  # the swap happened, and it persists for every bind
    for _bind in range(2):  # the service-account bind and the user bind each build a Server
        tls = auth._server().tls
        assert tls.ca_certs_file is None  # the bind never names the path to ldap3
        ctx = _context_ldap3_builds(tls)
        assert _subjects(ctx) == ["good-ca"]
        _handshake(ctx, _server(good))
        with pytest.raises(ssl.SSLCertVerificationError):
            _handshake(ctx, _server(evil))


def test_control_the_old_ad_bind_by_path_picks_up_the_swap(
    tmp_path: Path, cas: tuple[_Ca, _Ca], swap_after_check: Callable[[Path, bytes], None]
) -> None:
    """The ldap3 load BACKLOG #2034 removed, run after the same swap: ``Tls(ca_certs_file=)`` trusts
    the attacker's CA under a pin that matched the operator's. Without this, the test above could
    pass because no swap reached ldap3 at all."""
    good, evil = cas
    anchor = tmp_path / "ad-ca.pem"
    anchor.write_bytes(good.pem)
    swap_after_check(anchor, evil.pem)
    _ad_auth(anchor, hashlib.sha256(good.pem).hexdigest())

    ctx = _context_ldap3_builds(ldap3.Tls(validate=ssl.CERT_REQUIRED, ca_certs_file=str(anchor)))

    assert _subjects(ctx) == ["evil-ca"]
    _handshake(ctx, _server(evil))


def test_control_a_second_read_by_path_picks_up_the_swap(
    tmp_path: Path, cas: tuple[_Ca, _Ca], swap_after_check: Callable[[Path, bytes], None]
) -> None:
    """The load this slice removed, run after the same swap. It trusts the attacker's CA under a pin
    that matched the operator's, which is the defect. If this stops holding, the swap tests above no
    longer discriminate."""
    good, evil = cas
    anchor = tmp_path / "idp-ca.pem"
    anchor.write_bytes(good.pem)
    swap_after_check(anchor, evil.pem)

    ta.enforce_anchor(
        AnchorSpec("oidc", "[x]", str(anchor), hashlib.sha256(good.pem).hexdigest()),
        enforcing=True,
    )
    ctx = ssl.create_default_context(cafile=str(anchor))

    assert _subjects(ctx) == ["evil-ca"]
    _handshake(ctx, _server(evil))


def test_a_pin_mismatch_still_refuses_both_consumers(tmp_path: Path, cas: tuple[_Ca, _Ca]) -> None:
    good, evil = cas
    anchor = tmp_path / "ca.pem"
    anchor.write_bytes(evil.pem)
    pin = hashlib.sha256(good.pem).hexdigest()
    with pytest.raises(TrustAnchorError, match="does not match its configured SHA-256 pin"):
        build_idp_opener(str(anchor), pin=pin, enforcing=False)
    with pytest.raises(TrustAnchorError, match="does not match its configured SHA-256 pin"):
        build_api_ssl_context(_api(tmp_path, cas, anchor, pin), enforcing=False)
    # The AD bind checks at construction since BACKLOG #2034, and a mismatch refuses at warn too.
    with pytest.raises(TrustAnchorError, match="does not match its configured SHA-256 pin"):
        _ad_auth(anchor, pin, enforcing=False)


# --- equivalence: cadata= sets the same trust as cafile= ---------------------------------------------


@pytest.mark.parametrize("how", ["cafile", "cadata"])
def test_client_side_trust_is_the_same_for_cafile_and_cadata(
    how: str, tmp_path: Path, cas: tuple[_Ca, _Ca]
) -> None:
    good, evil = cas
    anchor = tmp_path / "ca.pem"
    anchor.write_bytes(good.pem)
    if how == "cafile":
        ctx = ssl.create_default_context(cafile=str(anchor))
    else:
        ctx = ssl.create_default_context(cadata=good.pem.decode("ascii"))
    assert len(ctx.get_ca_certs()) == 1  # pinned-only: the OS store is not added
    _handshake(ctx, _server(good))
    with pytest.raises(ssl.SSLCertVerificationError):
        _handshake(ctx, _server(evil))


@pytest.mark.parametrize("how", ["cafile", "cadata"])
def test_server_side_trust_is_the_same_for_cafile_and_cadata(
    how: str, tmp_path: Path, cas: tuple[_Ca, _Ca]
) -> None:
    good, evil = cas
    anchor = tmp_path / "ca.pem"
    anchor.write_bytes(good.pem)
    ctx = _server(good)
    if how == "cafile":
        ctx.load_verify_locations(cafile=str(anchor))
    else:
        ctx.load_verify_locations(cadata=good.pem.decode("ascii"))
    ctx.verify_mode = ssl.CERT_REQUIRED
    _handshake(_mtls_client(good, trusting=good), ctx)
    with pytest.raises(ssl.SSLError):
        _handshake(_mtls_client(evil, trusting=good), ctx)


def test_the_built_idp_opener_verifies_the_anchor_and_refuses_another_ca(
    tmp_path: Path, cas: tuple[_Ca, _Ca]
) -> None:
    good, evil = cas
    anchor = tmp_path / "idp-ca.pem"
    anchor.write_bytes(good.pem)
    ctx = _https_context(build_idp_opener(str(anchor), enforcing=False))
    assert len(ctx.get_ca_certs()) == 1
    _handshake(ctx, _server(good))
    with pytest.raises(ssl.SSLCertVerificationError):
        _handshake(ctx, _server(evil))


def test_the_built_api_context_admits_the_anchor_and_refuses_another_ca(
    tmp_path: Path, cas: tuple[_Ca, _Ca]
) -> None:
    good, evil = cas
    anchor = tmp_path / "client-ca.pem"
    anchor.write_bytes(good.pem)
    ctx = build_api_ssl_context(_api(tmp_path, cas, anchor, None), enforcing=False)
    _handshake(_mtls_client(good, trusting=good), ctx)
    with pytest.raises(ssl.SSLError):
        _handshake(_mtls_client(evil, trusting=good), ctx)


# --- the text conversion ------------------------------------------------------------------------------


def test_plain_ascii_pem_passes_through_unchanged(cas: tuple[_Ca, _Ca]) -> None:
    good, _ = cas
    assert anchor_cadata(good.pem, _SPEC) == good.pem.decode("ascii")
    crlf = good.pem.replace(b"\n", b"\r\n")
    assert anchor_cadata(crlf, _SPEC) == crlf.decode("ascii")


@pytest.mark.parametrize(
    "wrap",
    [
        pytest.param(
            lambda pem: b"\xef\xbb\xbf" + pem,
            id="utf-8 byte-order mark",
            marks=_MEASURED_MARK_RULE,
        ),
        pytest.param(
            lambda pem: b"Bag Attributes\n    friendlyName: M\xc3\xbcller CA\n" + pem,
            id="non-ASCII comment above the block",
        ),
        pytest.param(lambda pem: pem + b"trailer \xc3\xa9\n", id="non-ASCII trailer"),
    ],
)
def test_text_that_cafile_reads_also_loads_as_cadata(
    wrap: Callable[[bytes], bytes], tmp_path: Path, cas: tuple[_Ca, _Ca]
) -> None:
    """``cafile=`` reads each of these, and ``cadata=`` refuses each raw. The conversion must load
    the same certificates ``cafile=`` does."""
    good, _ = cas
    data = wrap(good.pem)
    anchor = tmp_path / "ca.pem"
    anchor.write_bytes(data)
    with pytest.raises(TypeError, match="ASCII"):
        ssl.create_default_context(cadata=data.decode("latin-1"))  # the raw text does not load
    by_file = ssl.create_default_context(cafile=str(anchor))
    by_data = ssl.create_default_context(cadata=anchor_cadata(data, _SPEC))
    assert by_data.get_ca_certs() == by_file.get_ca_certs()
    assert _subjects(by_data) == ["good-ca"]


_BOM = b"\xef\xbb\xbf"
_E_ACUTE = b"caf\xc3\xa9"
_LONG = b"#" * 254  # what puts a BEGIN mid-line where OpenSSL's reader still finds it
_STRAY_END = b"-----END CERTIFICATE-----"


class _Refused(NamedTuple):
    """``anchor_cadata`` refuses this file with ``why``, and ``cafile=`` loads ``by_file``, or
    refuses it too when that is None."""

    by_file: list[str] | None
    why: str = "non-ASCII byte inside a PEM block"


_NO_BLOCK = "holds no PEM block"


def _non_ascii_mid_body(pem: bytes) -> bytes:
    lines = pem.splitlines(keepends=True)
    return b"".join([*lines[:3], _E_ACUTE + b"\n", *lines[3:]])


def _non_ascii_after_begin(pem: bytes) -> bytes:
    """No byte of the added line is base64. Measured, ``cafile=`` reads this block, and it refuses
    the same block with :data:`_E_ACUTE` on that line."""
    return pem.replace(b"-----\n", b"-----\n\xc3\xa9\n", 1)


def _mark_in_body(pem: bytes) -> bytes:
    return pem.replace(b"-----\n", b"-----\n" + _BOM, 1)


def _trusted(pem: bytes) -> bytes:
    return pem.replace(b"BEGIN CERTIFICATE", b"BEGIN TRUSTED CERTIFICATE").replace(
        b"END CERTIFICATE", b"END TRUSTED CERTIFICATE"
    )


@pytest.mark.parametrize(
    ("shape", "expected"),
    [
        # A lone CR does not end a line in OpenSSL's reader, so the BEGIN behind one is hidden.
        pytest.param(lambda a, b: a + _E_ACUTE + b"\r" + b, ["good-ca"], id="non-ASCII, lone CR"),
        pytest.param(
            lambda a, b: _E_ACUTE + b"\r" + b, _Refused(None, _NO_BLOCK), id="first line, lone CR"
        ),
        pytest.param(
            lambda a, b: a.rstrip(b"\n") + b"\r" + _BOM + b, _Refused(None), id="END, lone CR, mark"
        ),
        pytest.param(lambda a, b: a + b"cafe\r" + b, ["good-ca"], id="ASCII, lone CR"),
        pytest.param(
            lambda a, b: a + _E_ACUTE + b"\n" + b, ["evil-ca", "good-ca"], id="non-ASCII, LF"
        ),
        pytest.param(
            lambda a, b: a + _E_ACUTE + b"\r\n" + b, ["evil-ca", "good-ca"], id="non-ASCII, CRLF"
        ),
        pytest.param(
            lambda a, b: a + b"#\r" + _E_ACUTE + b"\n" + b,
            ["evil-ca", "good-ca"],
            id="lone CR inside a non-ASCII line",
        ),
        # A non-ASCII byte in a block OpenSSL reads refuses, whether its BEGIN starts a line or
        # OpenSSL finds it mid-line. The two controls with a BEGIN at a line start read the same.
        pytest.param(
            lambda a, b: a + _LONG + _non_ascii_mid_body(b), _Refused(None), id="long, mid-body"
        ),
        pytest.param(
            lambda a, b: a + _non_ascii_mid_body(b), _Refused(None), id="line start, mid-body"
        ),
        pytest.param(
            lambda a, b: a + _LONG + _non_ascii_after_begin(b),
            _Refused(["evil-ca", "good-ca"]),
            id="long, first line of the body",
        ),
        pytest.param(
            lambda a, b: a + _non_ascii_after_begin(b),
            _Refused(["evil-ca", "good-ca"]),
            id="line start, first line of the body",
        ),
        pytest.param(
            lambda a, b: a + _STRAY_END + _LONG[len(_STRAY_END) :] + _non_ascii_mid_body(b),
            _Refused(None),
            id="stray END, long, mid-body",
        ),
        pytest.param(
            lambda a, b: b"# -----BEGIN goes here\n" + _E_ACUTE + b"\n" + a,
            ["good-ca"],
            id="comment holding a BEGIN, then non-ASCII",
        ),
        # OpenSSL drops a mark only after an END that closed a block it was reading.
        pytest.param(
            lambda a, b: a + _STRAY_END + b"\n" + _BOM + b, ["good-ca"], id="stray END, then mark"
        ),
        pytest.param(
            lambda a, b: b"x\n" + _BOM + a + _BOM + b,
            _Refused(None, _NO_BLOCK),
            id="mark hides a block, and a mark after that block's END",
        ),
        pytest.param(
            lambda a, b: a + _STRAY_END + _LONG[len(_STRAY_END) :] + _mark_in_body(b),
            _Refused(None),
            id="END and BEGIN on one line, mark on the next",
        ),
        # A TRUSTED block OpenSSL reads mid-line refuses, as one at a line start does.
        pytest.param(
            lambda a, b: a + _LONG + _trusted(b),
            _Refused(["evil-ca", "good-ca"], "trusted-certificate"),
            id="long, TRUSTED block",
        ),
        pytest.param(
            lambda a, b: a + _LONG[1:] + b"\r" + _trusted(b),
            _Refused(["evil-ca", "good-ca"], "trusted-certificate"),
            id="long, lone CR, TRUSTED block",
        ),
        pytest.param(
            lambda a, b: a + _trusted(b),
            _Refused(["evil-ca", "good-ca"], "trusted-certificate"),
            id="line start, TRUSTED block",
        ),
        # vault BACKLOG #5518, lone-CR shapes. The first puts a TRUSTED BEGIN mid-line behind a lone
        # CR, and the second ends every line of a TRUSTED block in a lone CR. Both are refused by
        # anchor_cadata's whole-file TRUSTED check before its line scan runs, so they hold that
        # check, not the scan. The third ends every line of a plain block in a lone CR, which
        # cafile= hides and cadata= must not show; it does reach the scan. All three also held
        # under the old splitlines scan, so none of them guards the LF-only splitter: the row
        # "non-ASCII, lone CR" above is the one that does.
        pytest.param(
            lambda a, b: a + b"x\r" + _trusted(b),
            _Refused(["good-ca"], "trusted-certificate"),
            id="short, lone CR, TRUSTED block",
        ),
        pytest.param(
            lambda a, b: a + _trusted(b).replace(b"\n", b"\r"),
            _Refused(["good-ca"], "trusted-certificate"),
            id="TRUSTED block, every line ended by a lone CR",
        ),
        pytest.param(
            lambda a, b: a + b.replace(b"\n", b"\r"),
            ["good-ca"],
            id="block, every line ended by a lone CR",
        ),
        pytest.param(lambda a, b: a + _LONG + b, ["evil-ca", "good-ca"], id="long, ASCII"),
        pytest.param(
            lambda a, b: a + _LONG + b + _E_ACUTE + b"\n",
            ["evil-ca", "good-ca"],
            id="long, its END, then non-ASCII",
        ),
        pytest.param(
            lambda a, b: _BOM + a, ["good-ca"], id="mark at file start", marks=_MEASURED_MARK_RULE
        ),
        pytest.param(
            lambda a, b: _BOM + a + _BOM + b,
            ["evil-ca", "good-ca"],
            id="mark after END (copy a+b)",
            marks=_MEASURED_MARK_RULE,
        ),
        pytest.param(lambda a, b: a + _BOM + b"x\n" + b, ["evil-ca", "good-ca"], id="mark on text"),
        pytest.param(lambda a, b: a + b"\n" + _BOM + b, ["good-ca"], id="mark after blank line"),
        pytest.param(lambda a, b: a + b"x\n" + _BOM + b, ["good-ca"], id="mark after comment"),
        pytest.param(
            lambda a, b: b"\n" + _BOM + a, _Refused(None, _NO_BLOCK), id="blank line, then mark"
        ),
        pytest.param(
            lambda a, b: b"hello\n" + _BOM + a, _Refused(None, _NO_BLOCK), id="comment, then mark"
        ),
    ],
)
def test_a_byte_order_mark_hides_or_shows_exactly_the_blocks_cafile_does(
    shape: Callable[[bytes, bytes], bytes],
    expected: list[str] | _Refused,
    tmp_path: Path,
    cas: tuple[_Ca, _Ca],
) -> None:
    """OpenSSL drops a byte-order mark only at the start of the file and of the read after the one
    that ended a block; elsewhere the mark hides the block behind it. Stripping it anywhere would
    trust a certificate ``cafile=`` never loaded, which is how round two of this slice's QA found it. Each case is held
    against ``cafile=`` itself, so the expectation is OpenSSL's, not this module's.

    The same holds for the rest of the text ``anchor_cadata`` builds: in these rows it must not show
    OpenSSL a block ``cafile=`` never read, and a block OpenSSL reads must not lose a line. A row
    where it refuses rather than follow ``cafile=`` is :class:`_Refused`. This holds these shapes
    only."""
    good, evil = cas
    data = shape(good.pem, evil.pem)
    anchor = tmp_path / "bundle.pem"
    anchor.write_bytes(data)
    if isinstance(expected, _Refused):
        if expected.by_file is None:
            with pytest.raises(ssl.SSLError):
                ssl.create_default_context(cafile=str(anchor))
        else:
            by_file = ssl.create_default_context(cafile=str(anchor))
            assert sorted(_subjects(by_file)) == expected.by_file
        with pytest.raises(TrustAnchorError, match=expected.why):
            anchor_cadata(data, _SPEC)
        return
    by_file = ssl.create_default_context(cafile=str(anchor))
    by_data = ssl.create_default_context(cadata=anchor_cadata(data, _SPEC))
    assert sorted(_subjects(by_file)) == expected
    assert sorted(_subjects(by_data)) == expected


@pytest.mark.parametrize(
    "data",
    [
        pytest.param(b"", id="empty file"),
        pytest.param(b"\xef\xbb\xbf", id="byte-order mark only"),
        pytest.param(b"# M\xc3\xbcller\n", id="non-ASCII comment only"),
        pytest.param(b"no certificate here\n", id="ASCII text only"),
    ],
)
def test_an_anchor_with_no_pem_block_refuses(data: bytes, tmp_path: Path) -> None:
    """``create_default_context`` tests ``cadata`` for truth, so an empty string would load the whole
    OS store: an empty anchor file would fail OPEN. ``cafile=`` refused one, and so must this."""
    assert len(ssl.create_default_context(cadata="").get_ca_certs()) > 1  # the hazard, measured
    with pytest.raises(TrustAnchorError, match="holds no PEM block"):
        anchor_cadata(data, _SPEC)
    anchor = tmp_path / "idp-ca.pem"
    anchor.write_bytes(data)
    with pytest.raises(TrustAnchorError, match="holds no PEM block"):
        build_idp_opener(str(anchor), enforcing=False)


def test_a_non_ascii_byte_inside_a_block_refuses(cas: tuple[_Ca, _Ca]) -> None:
    good, _ = cas
    lines = good.pem.split(b"\n")
    lines[2] = lines[2][:10] + b"\xc3\xbc" + lines[2][10:]
    with pytest.raises(TrustAnchorError, match="non-ASCII byte inside a PEM block"):
        anchor_cadata(b"\n".join(lines), _SPEC)


def test_a_trusted_certificate_block_refuses_rather_than_vanishing(cas: tuple[_Ca, _Ca]) -> None:
    """``cafile=`` reads a TRUSTED CERTIFICATE block and ``cadata=`` skips it silently, so beside a
    plain block it would drop out of the trust set without a word. The conversion refuses and names
    the re-export."""
    good, evil = cas
    trusted = _trusted(evil.pem)
    with pytest.raises(TrustAnchorError, match="trusted-certificate"):
        anchor_cadata(good.pem + trusted, _SPEC)
    # The control: raw, cadata= keeps the plain block and drops the trusted one, with no error.
    assert _subjects(ssl.create_default_context(cadata=(good.pem + trusted).decode())) == [
        "good-ca"
    ]


# --- the text keeps the file's bytes in place (BACKLOG #5229) ----------------------------------------


def _as_query(data: bytes) -> str:
    """``data`` with each byte at or above 0x80 as ``?``, every other byte as it is."""
    return "".join(chr(byte) if byte < 0x80 else "?" for byte in data)


def _line_feeds(text: bytes | str) -> list[int]:
    return [at for at, char in enumerate(text) if char in (10, "\n")]


_IN_PLACE = [
    pytest.param(lambda a, b: a, True, id="one block"),
    pytest.param(lambda a, b: b"# issued for testing\n" + a, True, id="ASCII comment above"),
    pytest.param(lambda a, b: b"# one\n" + a + b"# two\r\n" + b, True, id="two blocks, comments"),
    pytest.param(lambda a, b: b"# M\xc3\xbcller CA\n" + a, True, id="non-ASCII comment above"),
    pytest.param(lambda a, b: a + b"# caf\xc3\xa9\n" + b, True, id="non-ASCII comment between"),
    pytest.param(lambda a, b: a + b"trailer \xc3\xa9\n", True, id="non-ASCII trailer"),
    pytest.param(lambda a, b: _BOM + a, False, id="mark at file start", marks=_MEASURED_MARK_RULE),
    pytest.param(
        lambda a, b: _BOM + a + _BOM + b,
        False,
        id="mark after END (copy a+b)",
        marks=_MEASURED_MARK_RULE,
    ),
]


@pytest.mark.parametrize(("shape", "no_mark"), _IN_PLACE)
def test_the_text_keeps_every_offset_and_loads_what_cafile_loads(
    shape: Callable[[bytes, bytes], bytes], no_mark: bool, tmp_path: Path, cas: tuple[_Ca, _Ca]
) -> None:
    """The text is as long as the file and has its LFs where the file has them, so OpenSSL reads
    both in the same pieces. A byte at or above 0x80 becomes ``?`` where it stands. A mark OpenSSL
    drops is dropped from the text too, with the read padded so nothing after it moves, so in the
    rows holding a mark only the length and the LFs are compared. In every row the text must load
    exactly the certificates ``cafile=`` loads from the same bytes."""
    good, evil = cas
    data = shape(good.pem, evil.pem)
    text = anchor_cadata(data, _SPEC)
    assert len(text) == len(data)
    assert _line_feeds(text) == _line_feeds(data)
    if no_mark:
        assert text == _as_query(data)
    anchor = tmp_path / "bundle.pem"
    anchor.write_bytes(data)
    by_file = ssl.create_default_context(cafile=str(anchor))
    by_data = ssl.create_default_context(cadata=text)
    assert by_data.get_ca_certs() == by_file.get_ca_certs()
    assert by_data.get_ca_certs()  # the control: a row that loads nothing would compare equal


@pytest.mark.parametrize(
    "shape",
    [
        pytest.param(lambda a, b: a, id="one block"),
        pytest.param(lambda a, b: a + b, id="two blocks"),
        pytest.param(lambda a, b: b"Bag Attributes\n    friendlyName: Test CA\n" + a, id="comment"),
        pytest.param(lambda a, b: (b"# x\n" + a + b).replace(b"\n", b"\r\n"), id="CRLF, comment"),
    ],
)
def test_an_ascii_file_is_handed_on_unchanged(
    shape: Callable[[bytes, bytes], bytes], cas: tuple[_Ca, _Ca]
) -> None:
    good, evil = cas
    data = shape(good.pem, evil.pem)
    assert anchor_cadata(data, _SPEC) == data.decode("ascii")


def _in_the_body(pem: bytes, extra: bytes) -> bytes:
    lines = pem.split(b"\n")
    lines[2] = lines[2][:10] + extra + lines[2][10:]
    return b"\n".join(lines)


@pytest.mark.parametrize(
    "shape",
    [
        pytest.param(_in_the_body, id="inside the block"),
        pytest.param(lambda pem, extra: pem + b"# a" + extra + b"b\n", id="after the block"),
    ],
)
def test_a_nul_byte_refuses(shape: Callable[[bytes, bytes], bytes], cas: tuple[_Ca, _Ca]) -> None:
    """A PEM file holds no NUL, so one refuses wherever it is. The control is the same file
    without the NUL, which loads, so the refusal is the NUL's and not the shape's."""
    good, _ = cas
    assert anchor_cadata(shape(good.pem, b""), _SPEC)  # the control
    with pytest.raises(TrustAnchorError, match="NUL byte") as refused:
        anchor_cadata(shape(good.pem, b"\0"), _SPEC)
    assert refused.value.scope == "nul"


def test_a_nul_byte_beside_a_private_key_still_names_the_key(cas: tuple[_Ca, _Ca]) -> None:
    """The NUL refusal runs after the key check, so a file holding both names the key."""
    good, _ = cas
    data = good.pem + Path(good.key).read_bytes() + b"# a\0b\n"
    with pytest.raises(TrustAnchorError) as refused:
        anchor_cadata(data, _SPEC)
    assert refused.value.scope == "private_key"


def test_a_block_the_load_stops_at_refuses_as_cafile_does(
    tmp_path: Path, cas: tuple[_Ca, _Ca]
) -> None:
    """A block holding a header line and data OpenSSL cannot use stops the ``cadata=`` load there
    without an error, keeping the certificate before it, while ``cafile=`` refuses the whole file.
    The check refuses it too. The control: the certificate alone loads."""
    good, _ = cas
    damaged = b"-----BEGIN EXAMPLE DATA-----\nName: value\nAAAA\n-----END EXAMPLE DATA-----\n"
    data = good.pem + damaged
    anchor = tmp_path / "ca.pem"
    anchor.write_bytes(data)
    with pytest.raises(ssl.SSLError):
        ssl.create_default_context(cafile=str(anchor))
    assert _subjects(ssl.create_default_context(cadata=data.decode())) == ["good-ca"]  # the gap
    with pytest.raises(TrustAnchorError, match="stops reading") as refused:
        anchor_cadata(data, _SPEC)
    assert refused.value.scope == "unloadable"
    assert anchor_cadata(good.pem, _SPEC)


#: A PEM block with no data, under a label ``cadata=`` reads as a certificate and one it skips,
#: and with CRLF line ends.
_EMPTY_BLOCKS = [
    pytest.param(b"-----BEGIN CERTIFICATE-----\n-----END CERTIFICATE-----\n", id="certificate"),
    pytest.param(
        b"-----BEGIN CERTIFICATE-----\r\n-----END CERTIFICATE-----\r\n", id="certificate-crlf"
    ),
    pytest.param(b"-----BEGIN X509 CRL-----\n-----END X509 CRL-----\n", id="crl"),
]


def _well_formed_crl() -> bytes:
    """A parseable CRL from a throwaway issuer, for the control: ``cadata=`` skips it."""
    key = ec.generate_private_key(ec.SECP256R1())
    crl = (
        x509.CertificateRevocationListBuilder()
        .issuer_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "crl-issuer")]))
        .last_update(_NB)
        .next_update(_NA)
        .sign(key, hashes.SHA256())
    )
    return crl.public_bytes(serialization.Encoding.PEM)


@pytest.mark.parametrize("empty", _EMPTY_BLOCKS)
@pytest.mark.parametrize("where", ["between", "after", "before"])
def test_an_empty_pem_block_refuses_wherever_it_sits(
    tmp_path: Path, cas: tuple[_Ca, _Ca], empty: bytes, where: str
) -> None:
    """A PEM block with no data, behind at least one certificate, stops the ``cadata=`` load
    without an error: between two certificates the second never loads, and the load reports
    success. ``cafile=`` refuses the file in every position, and so does the check, naming it.
    Behind a certificate the read-to-end check finds the stop
    (:func:`~messagefoundry.auth.trust_anchors._reads_to_the_end`, BACKLOG #5229). In front of
    every certificate ``cadata=`` itself raises, and the check refuses with the error's text. That
    text is CPython's, not OpenSSL's: ``_ssl.c`` raises ``no start line: cadata does not contain a
    certificate`` whenever a PEM ``cadata=`` load adds no certificate, with no OpenSSL library or
    reason on the error (measured on CPython 3.14.7 with OpenSSL 3.5.7, where an empty block, a
    block of bad base64 and text with no PEM block at all each raise that same text). Both fixture
    CAs stand for legitimate anchors here. The controls are in the next test.

    Not marked :data:`_MEASURED_MARK_RULE`, unlike the byte-order-mark rows. That mark exists
    because :func:`~messagefoundry.auth.trust_anchors.anchor_cadata` itself refuses a dropped mark
    below the OpenSSL version it names, so those rows load on one version and refuse on another.
    This refusal has no version branch: the read-to-end probe runs on every OpenSSL version.
    What is version-bound here is what this test records of the libraries: the gap, that
    ``cadata=`` stops without an error, measured on OpenSSL 3.5.7, and in the ``before`` rows
    CPython's message text, measured on 3.14.7. If a later OpenSSL raises instead, or a later
    CPython rewords the message, this test fails rather than skips, so the refusal's text and the
    docs that describe the gap are read again."""
    first, second = cas
    data = {"between": first.pem + empty + second.pem, "after": first.pem + second.pem + empty}
    data["before"] = empty + first.pem + second.pem
    anchor = tmp_path / "ca.pem"
    anchor.write_bytes(data[where])
    with pytest.raises(ssl.SSLError):
        ssl.create_default_context(cafile=str(anchor))
    text = data[where].decode()
    if where == "before":
        with pytest.raises(ssl.SSLError, match="no start line"):
            ssl.create_default_context(cadata=text)
        refusal, reason = "cannot load", "no start line"
    else:  # the gap: no error, and what loaded is all the caller learns
        loaded = sorted(_subjects(ssl.create_default_context(cadata=text)))
        assert loaded == ([first.name] if where == "between" else sorted([first.name, second.name]))
        refusal, reason = "stops reading", "Remove or repair the block"
    with pytest.raises(TrustAnchorError, match=refusal) as refused:
        anchor_cadata(data[where], _SPEC)
    assert refused.value.scope == "unloadable"
    assert repr(_SPEC.path) in str(refused.value)
    assert reason in str(refused.value)


@pytest.mark.parametrize("middle", ["nothing", "a well-formed CRL"])
def test_two_certificates_load_both_with_no_empty_block_between(
    tmp_path: Path, cas: tuple[_Ca, _Ca], middle: str
) -> None:
    """The controls for the empty-block refusal above, under the same checks: the two
    certificates with nothing between them, or a well-formed CRL, which ``cadata=`` skips, load
    both by path, and the check passes them and returns text that loads both."""
    first, second = cas
    data = first.pem + (_well_formed_crl() if middle != "nothing" else b"") + second.pem
    anchor = tmp_path / "ca.pem"
    anchor.write_bytes(data)
    both = sorted([first.name, second.name])
    assert sorted(_subjects(ssl.create_default_context(cafile=str(anchor)))) == both
    assert sorted(_subjects(ssl.create_default_context(cadata=anchor_cadata(data, _SPEC)))) == both


def test_a_read_to_end_load_that_raises_refuses_naming_the_error(
    monkeypatch: pytest.MonkeyPatch, cas: tuple[_Ca, _Ca]
) -> None:
    """Where the load with the probe appended raises, the refusal says so and carries OpenSSL's
    reason, rather than saying the load stopped without an error. The load is forced to raise, so
    no input shape is needed. The control: the same file loads without the forced error."""
    good, _ = cas
    assert anchor_cadata(good.pem, _SPEC)  # the control
    real = ssl.SSLContext.load_verify_locations

    def load(
        self: ssl.SSLContext,
        cafile: str | None = None,
        capath: str | None = None,
        cadata: str | bytes | None = None,
    ) -> None:
        if isinstance(cadata, str) and cadata.endswith(ta._READ_TO_END_PROBE):
            raise ssl.SSLError(1, "forced probe failure")
        real(self, cafile, capath, cadata)

    monkeypatch.setattr(ssl.SSLContext, "load_verify_locations", load)
    with pytest.raises(
        TrustAnchorError, match=r"raised an error \(.*forced probe failure\)"
    ) as refused:
        anchor_cadata(good.pem, _SPEC)
    assert "without an error" not in str(refused.value)
    assert refused.value.scope == "unloadable"


def test_a_file_holding_the_read_to_end_probe_refuses(cas: tuple[_Ca, _Ca]) -> None:
    """The check appends a throwaway certificate and looks for it after the load. In a file that
    already holds that certificate, the certificate shows whether or not the load reached the end,
    and OpenSSL may or may not count it twice, so neither its presence nor the count would tell.
    Such a file refuses first, naming the certificate, with or without a damaged block."""
    good, _ = cas
    probe = ta._READ_TO_END_PROBE.encode("ascii")
    damaged = b"-----BEGIN EXAMPLE DATA-----\nName: value\nAAAA\n-----END EXAMPLE DATA-----\n"
    data = good.pem + probe + damaged
    assert len(_subjects(ssl.create_default_context(cadata=data.decode()))) == 2  # the premise
    for refused_data in (data, good.pem + probe):
        with pytest.raises(TrustAnchorError, match="never trusted, so remove it") as refused:
            anchor_cadata(refused_data, _SPEC)
        assert refused.value.scope == "holds_probe"


@pytest.mark.parametrize(
    ("version", "refuses"),
    [
        pytest.param((1, 1, 1, 23, 15), True, id="OpenSSL 1.1.1"),
        pytest.param((3, 0, 0, 0, 15), True, id="OpenSSL 3.0.0"),
        pytest.param((3, 4, 99, 99, 15), True, id="OpenSSL 3.4, newest patch"),
        pytest.param((3, 5, 0, 0, 15), False, id="OpenSSL 3.5.0"),
    ],
)
def test_a_mark_the_text_would_drop_refuses_below_openssl_3_5(
    version: tuple[int, ...],
    refuses: bool,
    cas: tuple[_Ca, _Ca],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Where the text drops a mark follows OpenSSL's reader as measured on 3.5, so on an older
    OpenSSL a file where the text would drop one in front of a BEGIN refuses rather than show
    OpenSSL a block it may keep hidden."""
    good, _ = cas
    monkeypatch.setattr(ssl, "OPENSSL_VERSION_INFO", version)
    if not refuses:
        assert anchor_cadata(_BOM + good.pem, _SPEC)
        return
    with pytest.raises(TrustAnchorError, match="byte-order mark") as refused:
        anchor_cadata(_BOM + good.pem, _SPEC)
    assert refused.value.scope == "byte_order_mark"
    assert anchor_cadata(good.pem, _SPEC)  # the control: no mark, no refusal


def test_a_non_ascii_byte_on_a_begin_line_refuses(cas: tuple[_Ca, _Ca]) -> None:
    """A non-ASCII byte on a ``-----BEGIN `` line refuses, beside a clean block as well."""
    good, evil = cas
    data = good.pem.replace(b"BEGIN CERTIFICATE", b"BEGIN CERTIFIC\xc3\xa9ATE", 1) + evil.pem
    with pytest.raises(TrustAnchorError, match="non-ASCII byte") as refused:
        anchor_cadata(data, _SPEC)
    assert refused.value.scope == "non_ascii"


def test_a_begin_line_without_its_closing_dashes_opens_no_block() -> None:
    """OpenSSL opens a block only on a line that starts ``-----BEGIN `` and ends ``-----``, and
    the text follows it, so a file whose only such line lacks the dashes holds no block."""
    with pytest.raises(TrustAnchorError, match="holds no PEM block"):
        anchor_cadata(b"-----BEGIN not a block\n", _SPEC)


# --- the verify row, anchored -------------------------------------------------------------------------


def _fed_settings(
    anchor: Path | None, pin: str | None = None, crl: str | None = None, **security: Any
) -> ServiceSettings:
    auth: dict[str, Any] = {
        "oidc_enabled": True,
        "oidc_issuer": "https://idp.example",
        "oidc_client_id": "mefor-console",
        "oidc_client_secret": "shhh",
        "oidc_authorization_endpoint": "https://idp.example/authorize",
        "oidc_token_endpoint": "https://idp.example/token",
        "oidc_jwks_uri": "https://idp.example/jwks",
        "oidc_allowed_endpoints": ["idp.example"],
        "ad_enabled": True,
        "ad_server": "ldaps://x",
        "ad_user_search_base": "DC=x",
        "ad_bind_dn": "CN=svc,DC=x",
        "ad_bind_password": "x",
        "ad_domain": "corp.example",
    }
    if anchor is not None:
        auth["oidc_tls_ca_cert_file"] = str(anchor)
    if pin is not None:
        auth["oidc_tls_ca_cert_pin"] = pin
    if crl is not None:
        auth["oidc_tls_crl_file"] = crl
    return ServiceSettings.model_validate(
        {"auth": auth, "api": {"public_origin": "https://ops.example"}, "security": security}
    )


def _tls_row(settings: ServiceSettings) -> Any:
    return next(r for r in run_federation_checks(settings) if r.id == "fed.idp_tls")


@pytest.fixture
def anchored(tmp_path: Path, cas: tuple[_Ca, _Ca]) -> Path:
    anchor = tmp_path / "idp-ca.pem"
    anchor.write_bytes(cas[0].pem)
    return anchor


def _verdicts(monkeypatch: pytest.MonkeyPatch, *, acl: bool | None, path: bool | None) -> None:
    monkeypatch.setattr(ta, "dacl_is_owner_only", lambda _p: acl)
    monkeypatch.setattr(
        ta, "anchor_path_verdict", lambda _p: PathVerdict(ok=path, engine="DOMAIN\\svc-check")
    )


def test_verify_passes_a_clean_anchor_and_names_the_account_it_ran_as(
    anchored: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _verdicts(monkeypatch, acl=True, path=True)
    row = _tls_row(_fed_settings(anchored))
    assert row.status is Status.PASS
    assert "DOMAIN\\svc-check" in row.detail
    assert "not as the service account" in row.detail
    assert "acl=owner-only" in row.evidence


_UNJUDGED = [(None, True), (True, None), (None, None)]


@pytest.mark.parametrize(("acl", "path"), _UNJUDGED)
def test_verify_fails_an_anchor_it_could_not_judge_at_enforce(
    acl: bool | None, path: bool | None, anchored: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """BACKLOG #1142, slice 3: the engine now refuses this anchor at enforce, so verify says FAIL
    and passes on the fix, pin setting included. It was MANUAL while the engine loaded it."""
    _verdicts(monkeypatch, acl=acl, path=path)
    row = _tls_row(_fed_settings(anchored))
    assert row.status is Status.FAIL
    assert "set [auth].oidc_tls_ca_cert_pin to" in row.detail


@pytest.mark.parametrize(("acl", "path"), _UNJUDGED)
def test_verify_asks_a_person_about_an_unjudged_anchor_a_pin_lets_through(
    acl: bool | None, path: bool | None, anchored: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The pin escape, and the warn dial: the engine loads the anchor, but nobody judged its ACL or
    path, so a person must confirm it. Never PASS."""
    _verdicts(monkeypatch, acl=acl, path=path)
    pin = hashlib.sha256(anchored.read_bytes()).hexdigest()
    for settings in (_fed_settings(anchored, pin=pin), _fed_settings(anchored, enforcement="warn")):
        row = _tls_row(settings)
        assert row.status is Status.MANUAL
        assert "not as the service account" in row.detail


@pytest.mark.parametrize(("acl", "path"), [(False, True), (True, False)])
def test_verify_fails_an_anchor_the_engine_refuses_at_enforce(
    acl: bool | None, path: bool | None, anchored: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _verdicts(monkeypatch, acl=acl, path=path)
    assert _tls_row(_fed_settings(anchored)).status is Status.FAIL


@pytest.mark.parametrize(("acl", "path"), [(False, True), (True, False)])
def test_verify_asks_a_person_about_an_anchor_warn_mode_loads(
    acl: bool | None, path: bool | None, anchored: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _verdicts(monkeypatch, acl=acl, path=path)
    row = _tls_row(_fed_settings(anchored, enforcement="warn"))
    assert row.status is Status.MANUAL


def test_verify_fails_a_pin_mismatch(
    anchored: Path, cas: tuple[_Ca, _Ca], monkeypatch: pytest.MonkeyPatch
) -> None:
    """The row now passes the configured pin, as the engine does. It used to build the opener
    without it, so a pin the engine would refuse on read as PASS here."""
    _verdicts(monkeypatch, acl=True, path=True)
    row = _tls_row(_fed_settings(anchored, pin=hashlib.sha256(cas[1].pem).hexdigest()))
    assert row.status is Status.FAIL
    assert "pin" in row.detail


def test_verify_fails_an_empty_anchor_rather_than_passing_the_os_store(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """An empty anchor built an opener over the whole OS store in round one of this slice, and the
    row called it PASS, pinned. It must refuse, as the engine does."""
    _verdicts(monkeypatch, acl=True, path=True)
    anchor = tmp_path / "empty.pem"
    anchor.write_bytes(b"")
    row = _tls_row(_fed_settings(anchor))
    assert row.status is Status.FAIL
    assert "holds no PEM block" in row.detail


def test_verify_fails_a_crl_file_the_engine_refuses(
    anchored: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The row passes [auth].oidc_tls_crl_file, as AuthService does. It used to leave it out, so a
    CRL file that refuses engine startup read as PASS here.

    The file EXISTS but holds no CRL. A missing path no longer reaches this row: the settings load
    refuses it first, naming [auth].oidc_tls_crl_file (BACKLOG #1997)."""
    _verdicts(monkeypatch, acl=True, path=True)
    not_a_crl = tmp_path / "not-a-crl.pem"
    not_a_crl.write_text("placeholder, no X509 CRL block\n", encoding="utf-8")
    row = _tls_row(_fed_settings(anchored, crl=str(not_a_crl)))
    assert row.status is Status.FAIL
    assert "no CRL found" in row.detail


# --- the per-connection inbound CAs (BACKLOG #1142, slice 3) -----------------------------------------


def _inbound(good: _Ca, anchor: Path, pin: str | None = None) -> dict[str, Any]:
    """An inbound listener's settings with mTLS on: tls plus tls_ca_file, which is what makes its
    server context require a peer certificate."""
    s: dict[str, Any] = {
        "tls": True,
        "tls_cert_file": good.cert,
        "tls_key_file": good.key,
        "tls_ca_file": str(anchor),
    }
    if pin is not None:
        s["tls_ca_pin"] = pin
    return s


def _mllp_server(s: dict[str, Any], name: str = "adt-in") -> ssl.SSLContext:
    ctx = _mllp_ssl_context(s, server=True, name=name)
    assert ctx is not None
    return ctx


def _dicom_server(s: dict[str, Any], name: str = "pacs-in") -> ssl.SSLContext:
    ctx = _server_ssl_context(s, name=name)
    assert ctx is not None
    return ctx


_INBOUND_BUILDERS = [
    pytest.param(_mllp_server, id="mllp-and-http-listener"),
    pytest.param(_dicom_server, id="dicom-scp"),
]


@pytest.mark.parametrize("build", _INBOUND_BUILDERS)
def test_an_inbound_ca_loads_the_checked_bytes_not_the_swapped_file(
    build: Callable[[dict[str, Any]], ssl.SSLContext],
    tmp_path: Path,
    cas: tuple[_Ca, _Ca],
    swap_after_check: Callable[[Path, bytes], None],
) -> None:
    """The slice 2 swap, on the three inbound listeners. The HTTP listener builds its context with
    the MLLP builder, so the first case covers it. Red under a revert to ``cafile=``: the context
    would hold the swapped CA and admit the attacker's client."""
    good, evil = cas
    anchor = tmp_path / "peer-ca.pem"
    anchor.write_bytes(good.pem)
    swap_after_check(anchor, evil.pem)

    ctx = build(_inbound(good, anchor, pin=hashlib.sha256(good.pem).hexdigest()))

    assert anchor.read_bytes() == evil.pem  # the swap happened
    assert ctx.verify_mode is ssl.CERT_REQUIRED
    assert _subjects(ctx) == ["good-ca"]
    _handshake(_mtls_client(good, trusting=good), ctx)
    with pytest.raises(ssl.SSLError):
        _handshake(_mtls_client(evil, trusting=good), ctx)


@pytest.mark.parametrize("build", _INBOUND_BUILDERS)
def test_an_inbound_ca_pin_mismatch_refuses_at_either_dial(
    build: Callable[[dict[str, Any]], ssl.SSLContext], tmp_path: Path, cas: tuple[_Ca, _Ca]
) -> None:
    good, evil = cas
    anchor = tmp_path / "peer-ca.pem"
    anchor.write_bytes(evil.pem)
    for enforcing in (True, False):
        with (
            active_hop_posture(HopPosture(enforcing=enforcing)),
            pytest.raises(TrustAnchorError, match="does not match its configured SHA-256 pin"),
        ):
            build(_inbound(good, anchor, pin=hashlib.sha256(good.pem).hexdigest()))


@pytest.mark.parametrize("build", _INBOUND_BUILDERS)
def test_an_unjudged_inbound_ca_follows_the_construction_posture(
    build: Callable[[dict[str, Any]], ssl.SSLContext],
    tmp_path: Path,
    cas: tuple[_Ca, _Ca],
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """An ACL the engine could not read. Enforcing posture: refused, naming the connection's pin
    setting. No posture (a direct build): refused too, as every posture-keyed cell fails closed.
    Warn posture: loads with a warning. A matching pin: loads at enforce."""
    good, _ = cas
    anchor = tmp_path / "peer-ca.pem"
    anchor.write_bytes(good.pem)
    _verdicts(monkeypatch, acl=None, path=True)
    s = _inbound(good, anchor)
    with active_hop_posture(HopPosture(enforcing=True)), pytest.raises(TrustAnchorError) as err:
        build(s)
    assert "set inbound connection '" in str(err.value) and "' tls_ca_pin to" in str(err.value)
    with pytest.raises(TrustAnchorError, match="could not settle"):
        build(s)  # no posture stamped
    with active_hop_posture(HopPosture(enforcing=False)):
        assert _subjects(build(s)) == ["good-ca"]
    assert "using it anyway" in caplog.text
    pinned = _inbound(good, anchor, pin=hashlib.sha256(good.pem).hexdigest())
    with active_hop_posture(HopPosture(enforcing=True)):
        assert _subjects(build(pinned)) == ["good-ca"]


def test_the_inbound_sources_name_their_ca_after_the_connection(
    tmp_path: Path, cas: tuple[_Ca, _Ca], monkeypatch: pytest.MonkeyPatch
) -> None:
    """MLLPSource and HttpSource hand their own name to the builder, so the refusal names the
    connection an operator has to fix."""
    good, _ = cas
    anchor = tmp_path / "peer-ca.pem"
    anchor.write_bytes(good.pem)
    _verdicts(monkeypatch, acl=None, path=True)
    settings = {**_inbound(good, anchor), "port": 2575, "host": "127.0.0.1"}
    with pytest.raises(TrustAnchorError, match="inbound connection 'adt-in' tls_ca_file"):
        MLLPSource(Source(type=ConnectorType.MLLP, name="adt-in", settings=settings))
    with pytest.raises(TrustAnchorError, match="inbound connection 'orders-in' tls_ca_file"):
        HttpSource(Source(type=ConnectorType.HTTP, name="orders-in", settings=settings))


# --- QA round two: the connection-test route follows the dial and echoes no path (BACKLOG #1142) ---


async def _post_test(
    tmp_path: Path, settings: dict[str, Any], *, enforcing: bool
) -> tuple[Any, Sequence[Row]]:
    """POST /connections/IB/test on an engine at the given dial. Returns the response and the
    connection_test audit rows."""
    import httpx

    from messagefoundry.api import create_app
    from messagefoundry.config.wiring import ConnectionSpec, InboundConnection, Registry
    from messagefoundry.pipeline import Engine

    reg = Registry()
    reg.add_inbound(
        InboundConnection("IB", ConnectionSpec(ConnectorType.MLLP, settings), router="r")
    )
    reg.add_router("r", lambda m: [])
    engine = await Engine.create(
        tmp_path / f"route-{enforcing}.db",
        hop_posture=HopPosture(enforcing=enforcing),
        egress_settings=EgressSettings(deny_by_default=False),
    )
    try:
        engine.add_registry(reg)
        transport = httpx.ASGITransport(app=create_app(engine, allow_no_auth=True))
        async with httpx.AsyncClient(transport=transport, base_url="http://t") as client:
            r = await client.post("/connections/IB/test")
        rows = await engine.store.list_audit(action="connection_test", limit=10)
    finally:
        await engine.stop()
    return r, rows


async def test_the_connection_test_follows_the_warn_dial(
    tmp_path: Path, cas: tuple[_Ca, _Ca], monkeypatch: pytest.MonkeyPatch
) -> None:
    """An ACL the engine could not read. The live listener serves under warn, so the test must build
    too: an MLLP listener then answers "not supported", not a refused build. Red under: the build
    left unstamped, which enforced and reported a serving listener as failed. The control is the
    same config at enforce, which refuses."""
    good, _ = cas
    anchor = tmp_path / "peer-ca.pem"
    anchor.write_bytes(good.pem)
    _verdicts(monkeypatch, acl=None, path=True)
    settings = {**_inbound(good, anchor), "port": 2575}

    r, _ = await _post_test(tmp_path, settings, enforcing=False)
    assert r.status_code == 200, r.text
    assert r.json()["supported"] is False, r.text  # built; a listener has nothing to dial

    r, _ = await _post_test(tmp_path, settings, enforcing=True)
    assert r.json()["supported"] is True and r.json()["success"] is False
    assert r.json()["detail"] == "trust anchor refused; see the server log"


async def test_the_connection_test_echoes_no_anchor_path_or_hash(
    tmp_path: Path, cas: tuple[_Ca, _Ca], caplog: pytest.LogCaptureFixture
) -> None:
    """A pin mismatch refuses at either dial, and its text names the CA's path and SHA-256. The
    caller and the audit row get a fixed line; the operator log gets the text. Red under: the route
    returning safe_text(str(exc)), which carried both."""
    good, evil = cas
    anchor = tmp_path / "peer-ca.pem"
    anchor.write_bytes(evil.pem)
    loaded = hashlib.sha256(evil.pem).hexdigest()
    settings = {
        **_inbound(good, anchor, pin=hashlib.sha256(good.pem).hexdigest()),
        "port": 2575,
    }

    for enforcing in (False, True):
        caplog.clear()
        r, rows = await _post_test(tmp_path, settings, enforcing=enforcing)
        body = r.json()
        assert body["success"] is False
        assert body["detail"] == "trust anchor refused; see the server log"
        for text in (r.text, rows[0]["detail"]):
            assert "peer-ca.pem" not in text and tmp_path.name not in text
            assert loaded not in text
        # The detail is not lost: the operator log carries the path and the hash.
        assert "peer-ca.pem" in caplog.text and loaded in caplog.text


async def test_the_connection_test_echoes_no_path_for_a_missing_ca(
    tmp_path: Path, cas: tuple[_Ca, _Ca]
) -> None:
    """A CA file that is gone raises OSError from the read, whose text names the path. The inbound
    builder turns it into a TrustAnchorError, so the route redacts it too."""
    good, _ = cas
    anchor = tmp_path / "gone-ca.pem"
    r, rows = await _post_test(tmp_path, {**_inbound(good, anchor), "port": 2575}, enforcing=False)
    assert r.json()["detail"] == "trust anchor refused; see the server log"
    for text in (r.text, rows[0]["detail"]):
        assert "gone-ca.pem" not in text and tmp_path.name not in text
