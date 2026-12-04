# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""BACKLOG #300: the approved AEAD suites are the DEFAULT TLS 1.2 list on every context the engine builds.

Two owner rulings allowed it, and the ADR 0188 amendment records both. The interop rationale for the
six CBC-SHA2 suites the interpreter enables reaches only MLLP and DICOM (2026-08-22, BACKLOG #1170),
and on 2026-09-23 the owner removed them from MLLP and DICOM as well, with no peer census run.

What this file proves, per hop, and why each instrument is there:

* **A real handshake.** Each hop's BUILT context is driven through an in-memory TLS handshake
  against a peer that offers only a CBC-SHA2 suite (must fail) and against one that offers only an
  AEAD suite (must succeed). A suite-list read would show what the context offers; only a handshake
  shows what it refuses. The peers are capped at TLS 1.2, because TLS 1.3 is AEAD-only and out of
  ``set_ciphers``' reach, so a TLS 1.3 handshake would succeed for a reason unrelated to this change.
* **The control.** The same CBC-only peer handshakes cleanly with an UNTOUCHED stock context of the
  same shape. Without it, a peer that could not handshake with anybody would make every refusal
  below pass for the wrong reason.
* **The order.** Nothing checked suite ORDER before this item. Each hop's TLS 1.2 list must equal
  ``APPROVED_TLS12_SUITES`` as a list, and that tuple's order must follow a stated rule.
* **The copies.** ``apiclient/client.py`` and ``ide/src/engineClient.ts`` cannot import the engine's
  tuple, so each carries a copy, pinned here to it, order included.
* **The call sites.** Every engine module that asserts a suite list must also narrow one, counted the
  same way ``tests/test_tls_policy.py`` counts the assertion against the key-exchange pin.
* **No AES-128 (owner ruling R4 of 2026-09-26, BACKLOG #2042).** Each hop refuses a TLS 1.2 peer
  offering only AES-128-GCM, against the same stock-context control. At TLS 1.3 the engine narrows
  through ``set_ciphersuites`` where the interpreter has it; CPython 3.14 does not, so that branch
  is driven here with a stand-in context, and the 3.14 residual is measured as a recorded gap.
"""

from __future__ import annotations

import ast
import datetime
import re
import ssl
import subprocess
import sys
import urllib.request
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from messagefoundry import tls_sigalgs
from messagefoundry.api.tls import build_api_ssl_context
from messagefoundry.apiclient import client as apiclient
from messagefoundry.auth.oidc_http import build_idp_opener
from messagefoundry.config import tls_policy
from messagefoundry.config.settings import ApiSettings, EgressSettings, StoreBackend, StoreSettings
from messagefoundry.config.tls_policy import (
    APPROVED_TLS12_SUITES,
    APPROVED_TLS13_SUITES,
    TrustAnchor,
    build_smtp_tls_context,
    narrow_tls13_suites,
    narrow_to_approved_suites,
    urllib_handler_context,
)
from messagefoundry.config.wiring import Http, build_inbound_connection
from messagefoundry.logging_setup import SyslogForward, _build_tls_context
from messagefoundry.pipeline import alert_sinks
from messagefoundry.pipeline.wiring_runner import _source_config
from messagefoundry.store import postgres
from messagefoundry.transports import dicom, mllp, remotefile, rest, soap
from messagefoundry.transports.base import build_source
from messagefoundry.transports.http_listener import HttpSource
from messagefoundry.tray import probe as tray_probe
from messagefoundry.verify.smoke import live_smoke_ssl_context
from tests._ast_sites import call_sites
from tests._py315_tripwires import PY315_TLS_TRIPWIRE

_ROOT = Path(__file__).resolve().parent.parent

#: One CBC-SHA2 suite and one AEAD suite the ECDSA test certificate can serve. Both are in the
#: interpreter's default list on every supported build, which is what makes the control meaningful.
#: ``AEAD_ONLY`` was ``ECDHE-ECDSA-AES128-GCM-SHA256`` until owner ruling R4 of 2026-09-26 (BACKLOG
#: #2042) took the AES-128-GCM suites out; that suite is now ``AES128_GCM_ONLY``, a peer to REFUSE.
CBC_ONLY = "ECDHE-ECDSA-AES128-SHA256"
AEAD_ONLY = "ECDHE-ECDSA-AES256-GCM-SHA384"
AES128_GCM_ONLY = "ECDHE-ECDSA-AES128-GCM-SHA256"

#: The suite names this build's interpreter default offers, read once for the two markers below.
_DEFAULT_SUITE_NAMES = {str(c["name"]) for c in ssl.create_default_context().get_ciphers()}

#: Whether this build's interpreter default offers the AES-128-GCM suite. The R4 controls need it,
#: for the reason the CBC controls need ``_DEFAULT_OFFERS_MORE`` below.
_needs_default_aes128 = pytest.mark.skipif(
    AES128_GCM_ONLY not in _DEFAULT_SUITE_NAMES,
    reason="this build's default does not offer the AES-128-GCM suite",
)

#: Whether this build's interpreter default offers the CBC-only peer's suite. The CBC controls below
#: need it: on a build whose default lacks it, a stock context cannot talk to a CBC-only peer either,
#: and "the narrowing did it" cannot be shown. They SKIP there rather than fail, because the product
#: is still correct on such a build; only the control is unavailable. This read "anything beyond the
#: approved list" until ruling R4, when the three AES-128-GCM suites began to count as "beyond".
_DEFAULT_OFFERS_MORE = CBC_ONLY in _DEFAULT_SUITE_NAMES
_needs_wider_default = pytest.mark.skipif(
    not _DEFAULT_OFFERS_MORE, reason="this build's default does not offer the CBC-SHA2 suite"
)

_NB = datetime.datetime(2020, 1, 1, tzinfo=datetime.UTC)
_NA = datetime.datetime(2040, 1, 1, tzinfo=datetime.UTC)


# --- a tiny PKI: one CA and one localhost leaf, RFC 5280-conformant for VERIFY_X509_STRICT ---------


@dataclass(frozen=True)
class _Pki:
    ca: str
    cert: str
    key: str


def _write_key(path: Path, key: ec.EllipticCurvePrivateKey) -> None:
    path.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )


@pytest.fixture(scope="module")
def pki(tmp_path_factory: pytest.TempPathFactory) -> _Pki:
    """A CA and a ``localhost`` leaf it signs. SKI, AKI and KeyUsage are present because
    ``harden_verify_flags`` turns on ``VERIFY_X509_STRICT``, which refuses a chain without them."""
    d = tmp_path_factory.mktemp("pki")
    ca_key = ec.generate_private_key(ec.SECP256R1())
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "BACKLOG 300 test CA")])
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
    ca_path, cert_path, key_path = d / "ca.pem", d / "leaf.pem", d / "leaf-key.pem"
    ca_path.write_bytes(ca.public_bytes(serialization.Encoding.PEM))
    cert_path.write_bytes(leaf.public_bytes(serialization.Encoding.PEM))
    _write_key(key_path, leaf_key)
    return _Pki(ca=str(ca_path), cert=str(cert_path), key=str(key_path))


# --- the handshake instrument ----------------------------------------------------------------------


def _handshake(client: ssl.SSLContext, server: ssl.SSLContext) -> str:
    """Drive a real TLS handshake between two contexts in memory; return the negotiated suite.

    Raises :class:`ssl.SSLError` from whichever side gives up. No socket, no port, no thread: two
    ``MemoryBIO`` pairs pumped until both sides report done."""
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
            cipher = c.cipher()
            assert cipher is not None
            return cipher[0]
    raise AssertionError("handshake neither completed nor failed within 50 rounds")


def _peer_server(pki: _Pki, suites: str) -> ssl.SSLContext:
    """A TLS 1.2-only server offering exactly ``suites``, presenting the leaf."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.maximum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(pki.cert, pki.key)
    ctx.set_ciphers(suites)
    return ctx


def _peer_client(pki: _Pki, suites: str) -> ssl.SSLContext:
    """A TLS 1.2-only client offering exactly ``suites``, trusting the test CA."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.maximum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_verify_locations(pki.ca)
    ctx.set_ciphers(suites)
    return ctx


def _tls13(ctx: ssl.SSLContext) -> list[str]:
    """The TLS 1.3 suites ``ctx`` offers, in its preference order."""
    return [str(c["name"]) for c in ctx.get_ciphers() if c["protocol"] == "TLSv1.3"]


def _tls12(ctx: ssl.SSLContext) -> list[str]:
    """The TLS 1.2 suites ``ctx`` offers, in its preference order (TLS 1.3 is outside the claim)."""
    return [str(c["name"]) for c in ctx.get_ciphers() if c["protocol"] != "TLSv1.3"]


def _https_context(opener: urllib.request.OpenerDirector) -> ssl.SSLContext:
    """The context inside ``opener``'s one ``HTTPSHandler``."""
    handlers: list[urllib.request.BaseHandler] = opener.handlers  # type: ignore[attr-defined]
    handler = next(h for h in handlers if isinstance(h, urllib.request.HTTPSHandler))
    return urllib_handler_context(handler, connector="test")


def _trusting(ctx: ssl.SSLContext, pki: _Pki) -> ssl.SSLContext:
    """Add the test CA to a FRESH hop context whose own anchor is the OS store. Adding a root does
    not touch the suite list, which is the only thing under test."""
    ctx.load_verify_locations(pki.ca)
    return ctx


# --- every hop, built exactly as its connector builds it ------------------------------------------

#: Client-side hops: each builder returns the context the connector would hand to its handshake.
CLIENT_HOPS: dict[str, Callable[[_Pki], ssl.SSLContext]] = {
    "SMTP (EMAIL / DIRECT / alert email)": lambda p: build_smtp_tls_context(
        host="localhost", cell="test SMTP", ca_file=p.ca
    ),
    "HTTP family, default anchor": lambda p: _trusting(
        _https_context(rest._no_redirect_opener()), p
    ),
    "HTTP family, pinned anchor": lambda p: _https_context(
        rest._no_redirect_opener(trust_anchor=TrustAnchor(cafile=p.ca, load_system_roots=False))
    ),
    "HTTP family, augment anchor": lambda p: _https_context(
        rest._no_redirect_opener(trust_anchor=TrustAnchor(cafile=p.ca, load_system_roots=True))
    ),
    "HTTP family, verification disabled": lambda p: _https_context(rest._insecure_opener()),
    "HTTP family, expired-certificate tolerance": lambda p: _https_context(
        rest._expiry_relaxed_opener(
            "localhost", trust_anchor=TrustAnchor(cafile=p.ca, load_system_roots=False)
        )
    ),
    "SOAP, mutual TLS": lambda p: _https_context(
        soap._client_cert_opener(
            p.cert, p.key, None, trust_anchor=TrustAnchor(cafile=p.ca, load_system_roots=False)
        )
    ),
    "alert webhook": lambda p: _trusting(
        _https_context(alert_sinks._build_no_redirect_opener()), p
    ),
    "OIDC identity provider": lambda p: _https_context(build_idp_opener(p.ca, enforcing=False)),
    "syslog TLS forwarder": lambda p: _build_tls_context(
        SyslogForward(host="localhost", protocol="tls", tls_ca_file=p.ca)
    ),
    "FTPS": lambda p: remotefile._ftps_ssl_context({"host": "localhost", "tls_ca_file": p.ca}),
    "Postgres store, pinned CA": lambda p: postgres._build_ssl(
        StoreSettings(
            backend=StoreBackend.POSTGRES,
            server="localhost",
            database="mefor",
            username="mefor",
            ssl_root_cert=p.ca,
        )
    ),
    "Postgres store, system trust": lambda p: _trusting(
        postgres._build_ssl(
            StoreSettings(
                backend=StoreBackend.POSTGRES,
                server="localhost",
                database="mefor",
                username="mefor",
            )
        ),
        p,
    ),
    "verify live smoke": lambda p: live_smoke_ssl_context(ca_file=p.ca),
    "apiclient (pinned cacert)": lambda p: apiclient._build_verify_context(p.ca, None, None),
    "tray probe (pinned cacert)": lambda p: _tray_verify(p.ca),
    "MLLP destination": lambda p: _built(
        mllp._mllp_ssl_context(
            {"tls": True, "host": "localhost", "tls_ca_file": p.ca}, server=False
        )
    ),
    "DICOM destination": lambda p: _built(
        dicom._client_ssl_context({"tls": True, "host": "localhost", "tls_ca_file": p.ca})
    ),
    # The factory LdapAuthenticator builds, which NarrowedTls calls for each connection (#2494).
    "LDAPS (AD bind)": lambda p: tls_policy.assert_ldap3_tls_suites(
        validate=ssl.CERT_REQUIRED, ca_certs_data=Path(p.ca).read_text(), connector="LDAPS (test)"
    )(),
}


def _built(ctx: ssl.SSLContext | None) -> ssl.SSLContext:
    assert ctx is not None, "tls=true must build a context"
    return ctx


def _tray_verify(cacert: str | None) -> ssl.SSLContext:
    """The context the tray probe client verifies with, through its real seam, ``build_verify``."""
    verify = tray_probe.build_verify("https://localhost:8765", cacert)
    assert isinstance(verify, ssl.SSLContext), "an https URL must build a context"
    return verify


def _listener_settings(p: _Pki) -> dict[str, Any]:
    return {"tls": True, "tls_cert_file": p.cert, "tls_key_file": p.key}


def _http_listener(p: _Pki) -> ssl.SSLContext:
    ic = build_inbound_connection(
        "IB_HTTP_300",
        Http(port=0, tls=True, tls_cert_file=p.cert, tls_key_file=p.key),
        router="r",
    )
    source = build_source(
        _source_config(ic, "127.0.0.1", {}), egress=EgressSettings(deny_by_default=False)
    )
    assert isinstance(source, HttpSource)
    return _built(source._ssl)


#: Server-side hops: each builder returns the context the listener would serve with.
SERVER_HOPS: dict[str, Callable[[_Pki], ssl.SSLContext]] = {
    # The 1.2 floor, so the TLS 1.2 suite readings below reach this listener; the default 1.3 floor
    # would refuse every 1.2-only peer before a suite is chosen.
    "API / UI listener": lambda p: build_api_ssl_context(
        ApiSettings(tls_cert_file=p.cert, tls_key_file=p.key, tls_min_version="1.2")
    ),
    "MLLP listener": lambda p: _built(mllp._mllp_ssl_context(_listener_settings(p), server=True)),
    "DICOM listener": lambda p: _built(dicom._server_ssl_context(_listener_settings(p))),
    "HTTP listener": _http_listener,
}


# --- the controls: the CBC-only peers are real, and a stock context still talks to them ------------


@_needs_wider_default
def test_control_a_stock_client_context_handshakes_with_the_cbc_only_server(pki: _Pki) -> None:
    """CONTROL for every client refusal below. The untouched interpreter default still offers
    ``CBC_ONLY``, so this handshake completes on it. If it failed, every refusal below would be
    explained by a broken peer rather than by the narrowing."""
    stock = ssl.create_default_context(cafile=pki.ca)
    assert _handshake(stock, _peer_server(pki, CBC_ONLY)) == CBC_ONLY


@_needs_wider_default
def test_control_a_stock_server_context_handshakes_with_the_cbc_only_client(pki: _Pki) -> None:
    """CONTROL for every server refusal below, the same argument from the other side."""
    stock = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    stock.load_cert_chain(pki.cert, pki.key)
    assert _handshake(_peer_client(pki, CBC_ONLY), stock) == CBC_ONLY


# --- per hop: refuses CBC-only, accepts AEAD, offers the approved list in order --------------------


@_needs_wider_default
@pytest.mark.parametrize("hop", sorted(CLIENT_HOPS))
def test_client_hop_refuses_a_cbc_only_server(hop: str, pki: _Pki) -> None:
    with pytest.raises(ssl.SSLError):
        _handshake(CLIENT_HOPS[hop](pki), _peer_server(pki, CBC_ONLY))


@pytest.mark.parametrize("hop", sorted(CLIENT_HOPS))
def test_client_hop_accepts_an_aead_server(hop: str, pki: _Pki) -> None:
    """The positive half. A refusal alone is also what a context that refused EVERYTHING would do."""
    assert _handshake(CLIENT_HOPS[hop](pki), _peer_server(pki, AEAD_ONLY)) == AEAD_ONLY


@_needs_wider_default
@pytest.mark.parametrize("hop", sorted(SERVER_HOPS))
def test_server_hop_refuses_a_cbc_only_client(hop: str, pki: _Pki) -> None:
    with pytest.raises(ssl.SSLError):
        _handshake(_peer_client(pki, CBC_ONLY), SERVER_HOPS[hop](pki))


@pytest.mark.parametrize("hop", sorted(SERVER_HOPS))
def test_server_hop_accepts_an_aead_client(hop: str, pki: _Pki) -> None:
    assert _handshake(_peer_client(pki, AEAD_ONLY), SERVER_HOPS[hop](pki)) == AEAD_ONLY


# --- owner ruling R4 (BACKLOG #2042): a TLS 1.2 peer offering only AES-128-GCM is refused ---------


@_needs_default_aes128
def test_control_a_stock_client_context_handshakes_with_the_aes128_only_server(pki: _Pki) -> None:
    """CONTROL for every AES-128 client refusal below. The untouched default still offers
    ``AES128_GCM_ONLY``, so this completes. Without it a broken peer would explain each refusal."""
    stock = ssl.create_default_context(cafile=pki.ca)
    assert _handshake(stock, _peer_server(pki, AES128_GCM_ONLY)) == AES128_GCM_ONLY


@_needs_default_aes128
def test_control_a_stock_server_context_handshakes_with_the_aes128_only_client(pki: _Pki) -> None:
    """CONTROL for every AES-128 server refusal below, the same argument from the other side."""
    stock = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    stock.load_cert_chain(pki.cert, pki.key)
    assert _handshake(_peer_client(pki, AES128_GCM_ONLY), stock) == AES128_GCM_ONLY


@_needs_default_aes128
@pytest.mark.parametrize("hop", sorted(CLIENT_HOPS))
def test_client_hop_refuses_an_aes128_gcm_only_server(hop: str, pki: _Pki) -> None:
    with pytest.raises(ssl.SSLError):
        _handshake(CLIENT_HOPS[hop](pki), _peer_server(pki, AES128_GCM_ONLY))


@_needs_default_aes128
@pytest.mark.parametrize("hop", sorted(SERVER_HOPS))
def test_server_hop_refuses_an_aes128_gcm_only_client(hop: str, pki: _Pki) -> None:
    with pytest.raises(ssl.SSLError):
        _handshake(_peer_client(pki, AES128_GCM_ONLY), SERVER_HOPS[hop](pki))


def test_no_approved_suite_is_aes128_at_either_version() -> None:
    """R4 as a list property, with a control that the pattern can match at all."""
    pattern = re.compile(r"AES128|AES_128")
    assert pattern.search(AES128_GCM_ONLY) and pattern.search("TLS_AES_128_GCM_SHA256"), "control"
    offenders = [n for n in APPROVED_TLS12_SUITES + APPROVED_TLS13_SUITES if pattern.search(n)]
    assert not offenders, offenders


# --- TLS 1.3: narrowed where the interpreter allows it, a recorded gap where it does not ----------


class _Tls13CapableContext(ssl.SSLContext):
    """A stand-in for a CPython 3.15 context: a real context that also has ``set_ciphersuites``.
    It records the argument instead of applying it, so the branch 3.14 cannot reach runs here."""

    tls13_calls: list[str]

    def set_ciphersuites(self, suites: str) -> None:
        self.tls13_calls = [*getattr(self, "tls13_calls", []), suites]


def test_narrow_tls13_suites_applies_the_approved_tls13_list_where_the_method_exists() -> None:
    ctx = _Tls13CapableContext(ssl.PROTOCOL_TLS_CLIENT)
    assert narrow_tls13_suites(ctx) is True
    assert ctx.tls13_calls == ["TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256"]


def test_narrow_to_approved_suites_narrows_tls13_where_the_method_exists() -> None:
    ctx = _Tls13CapableContext(ssl.PROTOCOL_TLS_SERVER)
    narrow_to_approved_suites(ctx)
    assert ctx.tls13_calls == [":".join(APPROVED_TLS13_SUITES)]
    assert _tls12(ctx) == list(APPROVED_TLS12_SUITES), "the TLS 1.2 half still applies"


def test_narrow_tls13_suites_reports_nothing_done_without_the_method() -> None:
    """The 3.14 branch. ``False`` is the report: a no-op must never read back as a narrowing."""

    class _NoMethod:
        pass

    assert narrow_tls13_suites(_NoMethod()) is False  # type: ignore[arg-type]


@PY315_TLS_TRIPWIRE
def test_the_tls13_aes128_residual_is_measured_as_the_recorded_gap() -> None:
    """RECORDED GAP of ruling R4, measured rather than restated, and a TRIPWIRE.

    Asserted UNCONDITIONALLY, as the key-exchange tripwire in ``test_tls_policy.py`` is: a ``skipif``
    on the interpreter would go quiet on exactly the day the gap closes. On the first interpreter
    with ``set_ciphersuites`` this goes red. That is the signal to replace it with a real TLS 1.3
    handshake against a peer offering only ``TLS_AES_128_GCM_SHA256``, with a stock control, and to
    re-derive the ``narrow_tls13_suites`` docstring and the ADR 0188 amendment of 2026-09-26."""
    assert not hasattr(ssl.SSLContext, "set_ciphersuites"), (
        "set_ciphersuites exists here: the R4 TLS 1.3 gap may be closed. Prove it by handshake and "
        "re-derive the docs named in this test's docstring."
    )
    stock = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    assert narrow_tls13_suites(ctx) is False
    narrow_to_approved_suites(ctx)
    # Measured RELATIVE to a stock context, not as "AES-128 is present": an OpenSSL config file can
    # remove the suite process-wide (see narrow_tls13_suites), and a host that did must not read red.
    assert _tls13(ctx) == _tls13(stock), "narrowing changed TLS 1.3 without set_ciphersuites"
    assert "TLS_AES_128_GCM_SHA256" in tls_policy._APPROVED_TLS_SUITES


def test_the_allow_list_admits_tls13_aes128_only_where_it_cannot_be_removed() -> None:
    """The admission is tied to the missing method, so 3.15 drops it with no code change."""
    removable = hasattr(ssl.SSLContext, "set_ciphersuites")
    assert ("TLS_AES_128_GCM_SHA256" in tls_policy._APPROVED_TLS_SUITES) is (not removable)
    assert set(APPROVED_TLS13_SUITES) <= tls_policy._APPROVED_TLS_SUITES


def test_every_operator_cipher_branch_narrows_tls13_too(
    pki: _Pki, monkeypatch: pytest.MonkeyPatch
) -> None:
    """An operator string reaches TLS 1.2 only, so the two seams that apply one go through
    ``apply_operator_tls_ciphers``, which narrows TLS 1.3 after it. So does the validator's probe,
    which models an engine context. The spy records which context each narrowing reached.

    The spy still narrows, through the real function. Where the narrowing acts, the allow-list drops
    TLS 1.3 AES-128, so a spy that skipped it left the validator's probe holding that suite and the
    settings below were refused (measured on the 3.15 canary)."""
    seen: list[ssl.SSLContext] = []

    def spy(ctx: ssl.SSLContext) -> bool:
        seen.append(ctx)
        return narrow_tls13_suites(ctx)  # the name imported above, so never this spy

    monkeypatch.setattr(tls_policy, "narrow_tls13_suites", spy)
    one = "ECDHE-ECDSA-AES256-GCM-SHA384"
    api = ApiSettings(tls_cert_file=pki.cert, tls_key_file=pki.key, tls_ciphers=one)
    seen.clear()  # constructing the settings may run the validator; only the build is measured
    built = build_api_ssl_context(api)
    assert seen == [built], "the API listener's operator branch did not narrow its own context"
    if narrow_tls13_suites(ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)):  # where the narrowing acts
        assert _tls13(built) == list(APPROVED_TLS13_SUITES), (
            "the narrowing did not survive the build"
        )
    seen.clear()
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    tls_policy.apply_connection_tls_ciphers(ctx, {"tls_ciphers": one}, connector="MLLP test")
    assert len(seen) == 2 and seen[1] is ctx, "the probe, then the connection's own context"
    seen.clear()
    tls_policy.validate_tls_ciphers(one)
    assert len(seen) == 1, seen


def test_no_engine_module_applies_a_cipher_string_outside_the_policy_module() -> None:
    """The structural half of the test above. Outside ``tls_policy.py`` only three modules call
    ``set_ciphers``: the apiclient and the tray probe, which may not import ``config/`` and so apply
    their pinned copies of the approved list, and the TLS floor probe, which deliberately hardens
    nothing. A new seam that applies an operator string must go through
    ``apply_operator_tls_ciphers``, or it keeps TLS 1.3 AES-128 where the interpreter could drop it.
    The allowed set doubles as the control: the scan must find all three, or it found nothing."""
    allowed = {
        "messagefoundry/apiclient/client.py",
        "messagefoundry/config/tls_probe.py",
        "messagefoundry/tray/probe.py",
    }
    found = set()
    for path in sorted((_ROOT / "messagefoundry").rglob("*.py")):
        rel = path.relative_to(_ROOT).as_posix()
        if rel == "messagefoundry/config/tls_policy.py":
            continue
        if call_sites(ast.parse(path.read_text(encoding="utf-8")), "set_ciphers"):
            found.add(rel)
    assert found == allowed, f"set_ciphers outside tls_policy.py: {sorted(found ^ allowed)}"


@pytest.mark.parametrize("hop", sorted(CLIENT_HOPS | SERVER_HOPS))
def test_every_hop_offers_the_approved_list_in_order(hop: str, pki: _Pki) -> None:
    """The ORDER check (BACKLOG #300). A list comparison, so a reordered default fails here even
    when every suite in it is approved."""
    ctx = (CLIENT_HOPS | SERVER_HOPS)[hop](pki)
    assert _tls12(ctx) == list(APPROVED_TLS12_SUITES), f"{hop}: {_tls12(ctx)}"


def test_the_shared_module_level_openers_are_narrowed_too() -> None:
    """The two openers built once and shared by every connection that needs no extra
    handler. The per-hop tests build FRESH ones so they can add a trust root without touching shared
    state; this reads the shared objects themselves."""
    for opener in (rest._shared_no_redirect_opener(), alert_sinks._shared_no_redirect_opener()):
        assert _tls12(_https_context(opener)) == list(APPROVED_TLS12_SUITES)


def test_the_apiclient_os_trust_store_branch_is_narrowed_too() -> None:
    """``cacert=None`` takes the ``truststore`` branch, which verifies against the OS store, so no
    test certificate can complete a handshake there. The suite list is the claim, so read that."""
    pytest.importorskip("truststore")
    assert _tls12(apiclient._build_verify_context(None, None, None)) == list(APPROVED_TLS12_SUITES)


def test_the_tray_os_trust_store_branch_is_narrowed_too() -> None:
    """The tray probe's ``truststore`` branch, read as the apiclient's is above (owner ruling R3 of
    2026-09-27). Its pinned branch is a ``CLIENT_HOPS`` row, so the handshakes cover it."""
    pytest.importorskip("truststore")
    ctx = _tray_verify(None)
    assert "truststore" in type(ctx).__module__, "control: this must be the OS-store branch"
    assert _tls12(ctx) == list(APPROVED_TLS12_SUITES)


def test_an_operator_api_tls_ciphers_still_wins_over_the_default(pki: _Pki) -> None:
    """The narrowed default is only the DEFAULT: a configured ``[api].tls_ciphers`` is applied as
    written, so the listener must offer that one suite and nothing else at TLS 1.2."""
    one = "ECDHE-ECDSA-AES256-GCM-SHA384"
    ctx = build_api_ssl_context(
        ApiSettings(tls_cert_file=pki.cert, tls_key_file=pki.key, tls_ciphers=one)
    )
    assert _tls12(ctx) == [one]


# --- the order rule, and the claim that narrowing never reorders ---------------------------------


def _rank(name: str) -> tuple[int, int]:
    """ECDHE before DHE; within one key exchange AES-256-GCM, then ChaCha20. AES-128-GCM sat
    between the two until owner ruling R4 of 2026-09-26 removed it.

    A suite of any other kind has NO rank and fails here, so a later change that adds one must state
    where it belongs in the rule rather than sort into place by default."""
    kx = 0 if name.startswith("ECDHE-") else 1
    if "AES256-GCM" in name:
        return kx, 0
    if "CHACHA20-POLY1305" in name:
        return kx, 1
    raise AssertionError(f"{name} has no place in the stated order rule; extend _rank first")


def test_the_approved_order_follows_the_stated_rule() -> None:
    assert list(APPROVED_TLS12_SUITES) == sorted(APPROVED_TLS12_SUITES, key=_rank)
    assert len(set(APPROVED_TLS12_SUITES)) == len(APPROVED_TLS12_SUITES), "a suite is listed twice"


def test_the_rank_rule_can_reject_a_wrong_order() -> None:
    """CONTROL for the test above: a sort-equality check is vacuous if every order sorts to itself."""
    swapped = list(APPROVED_TLS12_SUITES)
    swapped[0], swapped[-1] = swapped[-1], swapped[0]
    assert swapped != sorted(swapped, key=_rank)


def test_the_rank_rule_refuses_a_suite_it_cannot_place() -> None:
    """CONTROL: the removed AES-128-GCM suite, re-added, cannot sort into place unnoticed."""
    with pytest.raises(AssertionError, match="no place"):
        _rank(AES128_GCM_ONLY)


@_needs_wider_default
def test_narrowing_removes_suites_and_never_reorders_the_ones_it_keeps() -> None:
    """The tuple's comment claims it IS the interpreter default's order with the six CBC-SHA2 suites
    taken out. Measured against the local default rather than restated, because the default list is
    a property of the linked OpenSSL."""
    default = _tls12(ssl.create_default_context())
    kept = [n for n in default if n in APPROVED_TLS12_SUITES]
    assert kept == list(APPROVED_TLS12_SUITES)
    assert set(default) - set(APPROVED_TLS12_SUITES), "control: the default must offer more"


# --- narrow_to_approved_suites carries the security level over; it neither raises nor lowers it ----


@pytest.mark.parametrize("level", [1, 2, 3])
def test_narrowing_keeps_the_context_security_level(level: int) -> None:
    """A regression guard, and on OpenSSL 3.5.7 not a discriminating one: a bare cipher string was
    measured to keep the level there too, so this passes with or without the ``@SECLEVEL`` prefix.
    It exists for a build where a bare string resets the level."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.set_ciphers(f"@SECLEVEL={level}:ALL")
    assert ctx.security_level == level, "control: the level did not take before narrowing"
    narrow_to_approved_suites(ctx)
    assert ctx.security_level == level


# --- the two client copies of the tuple ------------------------------------------------------------


def test_the_apiclient_copy_matches_the_engine_tuple() -> None:
    """``apiclient/`` may not import ``config/`` (CLAUDE.md section 4), so it keeps a copy."""
    assert apiclient._APPROVED_TLS12_SUITES == APPROVED_TLS12_SUITES


def test_a_tray_suite_list_the_build_refuses_is_not_blamed_on_the_pin() -> None:
    """``build_verify`` and ``load_pin`` read an ``ssl.SSLError`` as an unloadable certificate, so
    a refused suite list must surface as its own ``RuntimeError``, as the engine's does."""

    class _Refusing(ssl.SSLContext):
        def set_ciphers(self, cipherlist: str) -> None:
            raise ssl.SSLError("no cipher match")

    with pytest.raises(RuntimeError, match="approved TLS suites"):
        tray_probe._narrow_to_approved_suites(_Refusing(ssl.PROTOCOL_TLS_CLIENT))


def test_the_tray_copies_match_the_engine_tuples() -> None:
    """``tray/`` is stdlib plus httpx (ADR 0113) and ``tests/test_dependency_boundaries.py`` refuses
    a tray that loads ``messagefoundry.config``, so the probe keeps copies. This test may import
    both, because it is not the tray."""
    assert tray_probe._APPROVED_TLS12_SUITES == APPROVED_TLS12_SUITES
    assert tray_probe._APPROVED_TLS13_SUITES == APPROVED_TLS13_SUITES


def test_the_ide_copy_matches_the_engine_tuple() -> None:
    """``ide/src/engineClient.ts`` is TypeScript and cannot read the tuple at all. Read the array
    literal out of the source and compare it, order included."""
    text = (_ROOT / "ide" / "src" / "engineClient.ts").read_text(encoding="utf-8")
    match = re.search(r"export const TLS_12_SUITES: readonly string\[\] = \[(.*?)\];", text, re.S)
    assert match, "TLS_12_SUITES array literal not found in ide/src/engineClient.ts"
    names = re.findall(r'"([^"]+)"', match.group(1))
    assert tuple(names) == APPROVED_TLS12_SUITES


def test_the_tls13_copies_match_the_engine_tuple() -> None:
    """Ruling R4 gave the engine a TLS 1.3 tuple, and both clients carry a copy. The IDE's takes
    effect on plain Node and not under the desktop's Electron; ``engineClient.ts`` records both."""
    assert apiclient._APPROVED_TLS13_SUITES == APPROVED_TLS13_SUITES
    text = (_ROOT / "ide" / "src" / "engineClient.ts").read_text(encoding="utf-8")
    match = re.search(r"export const TLS_13_SUITES: readonly string\[\] = \[(.*?)\];", text, re.S)
    assert match, "TLS_13_SUITES array literal not found in ide/src/engineClient.ts"
    assert tuple(re.findall(r'"([^"]+)"', match.group(1))) == APPROVED_TLS13_SUITES


def test_the_apiclient_narrows_tls13_where_the_method_exists(
    monkeypatch: pytest.MonkeyPatch, pki: _Pki
) -> None:
    """The apiclient cannot import ``narrow_tls13_suites``, so its own branch is driven here with
    the stand-in context, on the pinned-``cacert`` branch."""
    made: list[_Tls13CapableContext] = []

    def fake_default_context(*, cafile: str) -> ssl.SSLContext:
        ctx = _Tls13CapableContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.load_verify_locations(cafile)
        made.append(ctx)
        return ctx

    monkeypatch.setattr(ssl, "create_default_context", fake_default_context)
    apiclient._build_verify_context(pki.ca, None, None)
    assert [c.tls13_calls for c in made] == [[":".join(APPROVED_TLS13_SUITES)]]


@pytest.mark.parametrize("narrow", ["engine", "apiclient", "tray"])
def test_both_tls13_narrowings_reach_the_inner_truststore_context(narrow: str) -> None:
    """The default branch builds a ``truststore.SSLContext``, which forwards only the methods it
    names, and ``set_ciphersuites`` is not one. The narrowing must reach the INNER context that
    performs the handshake. Driven by putting the stand-in in the inner slot. The outer wrapper is a
    real ``ssl.SSLContext``, so its inherited method would have succeeded silently on 3.15."""
    truststore = pytest.importorskip("truststore")
    ctx = truststore.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    assert hasattr(ctx, "_ctx"), "truststore moved its inner context; re-derive both narrowings"
    inner = _Tls13CapableContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx._ctx = inner
    if narrow == "tray":
        # The tray's one helper narrows both halves and returns the context, not a bool.
        assert tray_probe._narrow_to_approved_suites(ctx) is ctx
    else:
        fn = narrow_tls13_suites if narrow == "engine" else apiclient._narrow_tls13
        assert fn(ctx) is True
    assert inner.tls13_calls == [":".join(APPROVED_TLS13_SUITES)]


def test_an_engine_tls13_list_the_build_refuses_is_not_blamed_on_the_operator() -> None:
    """A build whose ``set_ciphersuites`` refuses the approved list raises RuntimeError naming the
    engine's list, so ``apply_connection_tls_ciphers`` cannot report it as a bad ``tls_ciphers``."""

    class _Refusing(ssl.SSLContext):
        def set_ciphersuites(self, suites: str) -> None:
            raise ssl.SSLError("no cipher match")

    with pytest.raises(RuntimeError, match="approved TLS 1.3 suites"):
        narrow_tls13_suites(_Refusing(ssl.PROTOCOL_TLS_CLIENT))


class _RefusesTls13(ssl.SSLContext):
    """A 3.15-shaped context whose OpenSSL refuses the engine's TLS 1.3 list (BACKLOG #2484)."""

    def set_ciphersuites(self, suites: str) -> None:
        raise ssl.SSLError("no cipher match")


_OPERATOR_STRING = APPROVED_TLS12_SUITES[0]


@pytest.mark.parametrize("wrapper", ["default", "operator"])
def test_a_refused_engine_tls13_list_is_a_config_refusal_naming_the_list_and_openssl(
    wrapper: str,
) -> None:
    """Both wrappers turn the narrower's RuntimeError into a ValueError, so every seam reports a
    named configuration refusal rather than an unhandled error at start (BACKLOG #2484)."""
    ctx = _RefusesTls13(ssl.PROTOCOL_TLS_SERVER)
    # Caught as the base a seam catches, then checked for the class, so each half can fail.
    with pytest.raises(ValueError) as caught:
        if wrapper == "default":
            narrow_to_approved_suites(ctx)
        else:
            tls_policy.apply_operator_tls_ciphers(ctx, _OPERATOR_STRING)
    assert isinstance(caught.value, tls_policy.EngineTlsListRefused)
    message = str(caught.value)
    assert ssl.OPENSSL_VERSION in message
    assert all(name in message for name in APPROVED_TLS13_SUITES), message
    assert isinstance(caught.value.__cause__, RuntimeError)


@pytest.mark.parametrize("settings", [{}, {"tls_ciphers": _OPERATOR_STRING}])
def test_a_refused_engine_list_on_a_connection_names_it_without_blaming_its_string(
    settings: dict[str, str],
) -> None:
    """Set or unset, the refusal names the connection and is never "tls_ciphers rejected"."""
    with pytest.raises(tls_policy.EngineTlsListRefused) as caught:
        tls_policy.apply_connection_tls_ciphers(
            _RefusesTls13(ssl.PROTOCOL_TLS_CLIENT), settings, connector="MLLP destination"
        )
    message = str(caught.value)
    assert message.startswith("MLLP destination: ")
    assert "tls_ciphers rejected" not in message
    assert ssl.OPENSSL_VERSION in message


def test_a_refused_engine_list_at_settings_load_is_a_validation_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """``[api].tls_ciphers`` is validated on a probe the stub cannot reach, so the narrower itself
    is made to refuse. Settings load must report it as a ValueError, not crash."""

    def refuse(ctx: ssl.SSLContext) -> bool:
        raise tls_sigalgs.NarrowerRefused(
            "this OpenSSL refused the engine's approved TLS 1.3 suites"
        )

    monkeypatch.setattr(tls_policy, "narrow_tls13_suites", refuse)
    with pytest.raises(ValueError, match=re.escape(ssl.OPENSSL_VERSION)):
        ApiSettings(tls_ciphers=_OPERATOR_STRING)
    # The proxy declaration is not blamed for the engine's list either.
    with pytest.raises(tls_policy.EngineTlsListRefused) as caught:
        tls_policy.validate_proxy_tls_posture(min_version=None, ciphers=_OPERATOR_STRING)
    assert "proxy_tls_ciphers rejected" not in str(caught.value)


def test_only_the_narrowers_own_refusal_is_relabelled(monkeypatch: pytest.MonkeyPatch) -> None:
    """Any other RuntimeError, such as a NotImplementedError, is not an OpenSSL list refusal."""

    def broken(ctx: ssl.SSLContext) -> bool:
        raise NotImplementedError("not this build")

    monkeypatch.setattr(tls_policy, "narrow_tls13_suites", broken)
    with pytest.raises(NotImplementedError):
        narrow_to_approved_suites(ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT))


#: Run in a fresh interpreter, because the defect is at import and this process imported both
#: modules long ago. The narrower refuses before either module is imported, as a refusing OpenSSL
#: build would from the start.
_IMPORT_UNDER_A_REFUSING_NARROWER = """
from messagefoundry import tls_sigalgs
from messagefoundry.config import tls_policy


def refuse(ctx):
    raise tls_sigalgs.NarrowerRefused("stub: this OpenSSL refused the engine's TLS 1.3 suites")


tls_policy.narrow_tls13_suites = refuse
from messagefoundry.config.models import ConnectorType, Destination
from messagefoundry.config.wiring import Rest
from messagefoundry.pipeline import alert_sinks
from messagefoundry.transports import ai_broker, build_destination, rest
from tests._egress_policy import permitting

_WARN = tls_policy.HopPosture(enforcing=False)
_REST = Rest(url="https://partner.example.test/x").settings


def _rest_destination():
    with tls_policy.active_hop_posture(_WARN):
        build_destination(
            Destination(name="OB_REST", type=ConnectorType.REST, settings=_REST),
            egress=permitting(_REST),
        )


uses = {
    "rest": rest._shared_no_redirect_opener,
    "alert_sinks": alert_sinks._shared_no_redirect_opener,
    "rest destination": _rest_destination,
    "webhook build": lambda: alert_sinks.WebhookTransport(
        "https://hooks.example.test/x", posture=_WARN
    ),
    "ai broker": lambda: ai_broker.AiBroker(
        endpoint="https://ai.example.test/v1",
        api_key="k",
        allowed_endpoints=["ai.example.test"],
        posture=_WARN,
    ),
}
for name, use in uses.items():
    for _ in range(2):  # a refused build caches nothing, so the second use is refused too
        try:
            use()
        except ValueError as exc:
            print("refused", name, type(exc).__name__, tls_policy.ssl.OPENSSL_VERSION in str(exc))
        else:
            raise SystemExit(name + " built an opener the narrower refused")
"""


def test_a_refused_engine_list_is_a_refusal_at_first_use_not_an_import_failure() -> None:
    """BACKLOG #2484 step 3. Both shared no-redirect openers were built at import, so on an OpenSSL
    that refuses the engine's list, importing ``transports.rest`` or ``pipeline.alert_sinks`` raised.
    They are built on first use now: both modules import, each getter raises the named
    configuration refusal, and so does building a REST destination or a webhook sink, so the
    start is refused rather than each POST. The AI broker raises its own error type, which its
    route answers. Measured red on the parent commit: the import raised ``EngineTlsListRefused``
    and the child exited 1."""
    result = subprocess.run(
        [sys.executable, "-c", _IMPORT_UNDER_A_REFUSING_NARROWER],
        cwd=_ROOT,  # sys.path[0] for -c, so the child imports THIS tree, and its tests package
        capture_output=True,
        text=True,
        check=False,
        timeout=120,
    )
    assert result.returncode == 0, result.stderr
    refused = "EngineTlsListRefused"
    expected = [
        ("rest", refused),
        ("alert_sinks", refused),
        ("rest destination", refused),
        ("webhook build", refused),
        ("ai broker", "AiBrokerError"),
    ]
    assert result.stdout.splitlines() == [
        f"refused {name} {cls} True" for name, cls in expected for _ in (1, 2)
    ], result.stdout


class _RefusesTls12(ssl.SSLContext):
    """A context whose OpenSSL refuses the engine's TLS 1.2 list."""

    def set_ciphers(self, cipherlist: str, /) -> None:
        raise ssl.SSLError("No cipher can be selected.")


@pytest.mark.parametrize("settings", [{}, {"tls_ciphers": _OPERATOR_STRING}])
def test_a_refused_engine_tls12_list_is_a_config_refusal_too(settings: dict[str, str]) -> None:
    """With ``tls_ciphers`` unset, the engine's TLS 1.2 list is the one applied, so its refusal is
    the engine's and must not read as "tls_ciphers rejected". With it set, set_ciphers is the
    operator's string and the refusal stays theirs."""
    with pytest.raises(ValueError) as caught:
        tls_policy.apply_connection_tls_ciphers(
            _RefusesTls12(ssl.PROTOCOL_TLS_CLIENT), settings, connector="MLLP destination"
        )
    message = str(caught.value)
    assert message.startswith("MLLP destination: ")
    if settings:
        assert "tls_ciphers rejected" in message
    else:
        assert isinstance(caught.value, tls_policy.EngineTlsListRefused)
        assert "tls_ciphers rejected" not in message
        assert all(name in message for name in APPROVED_TLS12_SUITES), message


@pytest.mark.parametrize("fault_type", [ValueError, ssl.SSLError])
def test_an_unset_ciphers_narrow_never_blames_the_operator_string(
    fault_type: type[Exception], monkeypatch: pytest.MonkeyPatch
) -> None:
    """BACKLOG #3096 item 1. With ``tls_ciphers`` unset there is no operator string, so a fault in
    the engine's own narrow must not read as "tls_ciphers rejected". It still names the connector,
    and an SSLError still arrives as the ValueError a seam reports. It is latent: the narrow raises
    only EngineTlsListRefused today. The stub raises a plain error to prove the arm."""

    fault = fault_type("a fault in the narrow")

    def broken(ctx: ssl.SSLContext) -> None:
        raise fault

    monkeypatch.setattr(tls_policy, "narrow_to_approved_suites", broken)
    with pytest.raises(ValueError) as caught:
        tls_policy.apply_connection_tls_ciphers(
            ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT), {}, connector="MLLP destination"
        )
    message = str(caught.value)
    assert message.startswith("MLLP destination: "), message
    assert "a fault in the narrow" in message
    assert "tls_ciphers rejected" not in message
    assert caught.value.__cause__ is fault


def test_the_library_seam_still_names_its_connector_on_a_refused_engine_list() -> None:
    """The ldap3 and hvac seam caught RuntimeError before #2484; it now catches the new class."""
    with pytest.raises(ValueError, match="^LDAP: the LDAPS hop cannot be narrowed") as caught:
        tls_policy._narrow_library_context(
            _RefusesTls13(ssl.PROTOCOL_TLS_CLIENT), connector="LDAP", hop="the LDAPS hop"
        )
    assert isinstance(caught.value, tls_policy.EngineTlsListRefused)
    assert isinstance(caught.value.__cause__, tls_policy.EngineTlsListRefused)


@pytest.mark.parametrize(
    ("seam", "build"),
    [
        (
            "LDAPS",
            lambda: tls_policy.assert_ldap3_tls_suites(
                validate=ssl.CERT_REQUIRED, ca_certs_data=None, connector="LDAPS"
            ),
        ),
        ("Vault", lambda: tls_policy.assert_hvac_tls_suites({}, connector="Vault")),
    ],
)
def test_a_refused_tls12_list_through_a_library_seam_names_its_hop(
    seam: str, build: Callable[[], object], monkeypatch: pytest.MonkeyPatch
) -> None:
    """BACKLOG #3096 item 2. The test above drives a TLS 1.3 refusal into the shared helper. This
    one refuses the TLS 1.2 list on the CLASS, so the seam's own factory meets it on a real build."""
    monkeypatch.setattr(ssl.SSLContext, "set_ciphers", _RefusesTls12.set_ciphers)
    with pytest.raises(ValueError) as caught:
        build()
    assert isinstance(caught.value, tls_policy.EngineTlsListRefused)
    message = str(caught.value)
    assert message.startswith(f"{seam}: the {seam} TLS context cannot be narrowed."), message
    assert "approved TLS 1.2 suites" in message
    assert ssl.OPENSSL_VERSION in message


# --- the call-site count: every engine module that asserts a suite list narrows one -----------------


def _call_counts() -> dict[str, tuple[int, int]]:
    """``{module: (assertions, narrowings)}`` for every engine module outside ``tls_policy.py``,
    counted as real call nodes by ``tests/_ast_sites.call_sites``, so a docstring or comment that
    names a function cannot stand in for a call."""
    counts: dict[str, tuple[int, int]] = {}
    for path in sorted((_ROOT / "messagefoundry").rglob("*.py")):
        if path.name == "tls_policy.py":
            continue
        tree = ast.parse(path.read_text(encoding="utf-8"))
        asserts = len(call_sites(tree, "harden_cipher_suites", bare_only=True))
        narrows = sum(
            len(call_sites(tree, name, bare_only=True))
            for name in ("narrow_to_approved_suites", "apply_connection_tls_ciphers")
        )
        counts[path.relative_to(_ROOT).as_posix()] = (asserts, narrows)
    return counts


def test_every_module_that_asserts_a_suite_list_also_narrows_one() -> None:
    """Call-site coverage, counted per file like the key-exchange guard in ``test_tls_policy.py``.

    ``harden_cipher_suites`` asserts and never narrows, by design, so a NEW context builder could
    assert on the interpreter's list, CBC-SHA2 included, and pass every other test. Each assertion
    must be matched by a narrowing: ``narrow_to_approved_suites`` directly, or
    ``apply_connection_tls_ciphers`` (at least MLLP / DICOM / FTPS), which narrows when no operator
    string is set.
    ``tls_policy.py`` is excluded, as in that guard: it defines the functions, and its own ldap3 and
    hvac assertions narrow and then hold the context to the approved list themselves (owner ruling
    2026-09-27), which ``tests/test_tls_cipher_assertion_sites.py`` covers.
    """
    counts = _call_counts()
    problems = [f"{m}: {a} assert, {n} narrow" for m, (a, n) in counts.items() if a > n]
    assert not problems, (
        f"module(s) assert a TLS suite list without narrowing it to the approved default "
        f"(BACKLOG #300): {problems}. Call narrow_to_approved_suites(ctx) before "
        f"harden_cipher_suites."
    )
    # Liveness receipt: a scan that found no call at all would pass over nothing.
    narrows = sum(n for _, n in counts.values())
    assert narrows >= 10, f"expected the known narrowing sites, found {narrows}"
