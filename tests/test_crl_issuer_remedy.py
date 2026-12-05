# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""Engine PR 3638 finding (a): a CRL whose issuer name ``cryptography`` cannot parse stays refused,
and the refusal names its remedy.

The engine cannot judge such a CRL, so a start and a running-hop reload refuse the file. The refusal
used to carry only ``cryptography``'s parse error, which names no remedy. Each case here builds the
issuer value as raw bytes, so the CRL carries what a partner's file could carry: ``cryptography``
refuses to write such a value itself. All material is synthetic and minted here. No PHI.
"""

from __future__ import annotations

import datetime
import time

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.name import _ASN1Type
from cryptography.x509.oid import NameOID

from messagefoundry.config.tls_policy import judge_crl_bytes
from messagefoundry.pki import judge_every_crl
from tests._approved_key_wrap import pem

_NOW = datetime.datetime.now(datetime.UTC)
_DAY = datetime.timedelta(days=1)

#: The remedy sentence, pinned as the refusal prints it.
_REMEDY = (
    "The CRL's issuer name does not parse: reissue the CRL with an issuer name whose every value "
    "is a valid string of a type that allows it, such as a UTF8String holding valid UTF-8, and "
    "reissue the CA certificate the same way where its subject holds the same value"
)


def _crl_pem(kind: _ASN1Type, raw: bytes, *, delta: bool = False) -> bytes:
    """A CRL whose issuer is one common name of string type ``kind`` holding the bytes ``raw``.

    It is built with a conforming stand-in of the same length, whose bytes are then swapped for
    ``raw``. The signature then no longer verifies, which no check here reads."""
    stand_in = "a" * len(raw)
    issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, stand_in, kind)])
    builder = (
        x509.CertificateRevocationListBuilder()
        .issuer_name(issuer)
        .last_update(_NOW - _DAY)
        .next_update(_NOW + _DAY)
    )
    if delta:
        builder = builder.add_extension(x509.DeltaCRLIndicator(1), critical=True)
    der = builder.sign(ec.generate_private_key(ec.SECP256R1()), hashes.SHA256()).public_bytes(
        serialization.Encoding.DER
    )
    header = bytes([kind.value, len(raw)])
    assert der.count(header + stand_in.encode("ascii")) == 1
    return pem(der.replace(header + stand_in.encode("ascii"), header + raw), "X509 CRL")


@pytest.mark.parametrize(
    ("kind", "raw"),
    [
        # Refused while ``cryptography`` loads the CRL, measured on 50.0.2.
        pytest.param(_ASN1Type.PrintableString, b"a&b", id="printable-ampersand"),
        # Refused only when the issuer is read, after the load, measured on 50.0.2.
        pytest.param(_ASN1Type.T61String, b"a\xe9b", id="t61-latin1-byte"),
        pytest.param(_ASN1Type.IA5String, b"a\xe9b", id="ia5-latin1-byte"),
        pytest.param(_ASN1Type.VisibleString, b"a\xe9b", id="visible-latin1-byte"),
        # Latin-1 bytes re-tagged as UTF8String without re-encoding, which the remedy warns of.
        pytest.param(_ASN1Type.UTF8String, b"a\xe9b", id="utf8-latin1-byte"),
    ],
)
def test_an_unparseable_issuer_refusal_names_the_remedy(kind: _ASN1Type, raw: bytes) -> None:
    """Red before the fix: the refusal ended at ``cryptography``'s parse error. The CRL is still
    refused, as one block that cannot be judged, and the remedy follows the error."""
    with pytest.raises(ValueError) as refused:
        judge_every_crl(_crl_pem(kind, raw), now=time.time(), refuse_unread_extensions=True)
    text = str(refused.value)
    assert text.startswith("CRL block 1 of 1 cannot be judged: "), text
    assert text.endswith(f". {_REMEDY}"), text


def test_a_start_refusal_carries_the_remedy_after_the_setting() -> None:
    """The judgment a start and a reload share leads the same text with the setting it names."""
    crl = _crl_pem(_ASN1Type.T61String, b"a\xe9b")
    with pytest.raises(ValueError) as refused:
        judge_crl_bytes(crl, label="[tls].crl_file", now=time.time())
    text = str(refused.value)
    assert text.startswith("[tls].crl_file: CRL block 1 of 1 cannot be judged: "), text
    assert text.endswith(f". {_REMEDY}"), text


def test_another_refusal_does_not_name_the_issuer_remedy() -> None:
    """Only the issuer's parse takes the remedy. A delta CRL whose issuer is read only after the
    delta check is refused as a delta CRL first, with no issuer remedy, so the refusal reports the
    first fault the engine meets."""
    crl = _crl_pem(_ASN1Type.T61String, b"a\xe9b", delta=True)
    with pytest.raises(ValueError, match="it is a delta CRL") as refused:
        judge_every_crl(crl, now=time.time(), refuse_unread_extensions=True)
    assert _REMEDY not in str(refused.value), refused.value


def test_a_name_fault_outside_the_issuer_does_not_name_the_issuer_remedy() -> None:
    """The negative control for the load-time marker: a name in the authority key identifier whose
    value fails as the issuer's would raises with the same ``cryptography`` location text, measured
    on 50.0.2. It is read only after the load, so it takes no issuer remedy."""
    stand_in = x509.Name(
        [x509.NameAttribute(NameOID.COMMON_NAME, "aaa", _ASN1Type.PrintableString)]
    )
    akid = x509.AuthorityKeyIdentifier(None, [x509.DirectoryName(stand_in)], 1)
    der = (
        x509.CertificateRevocationListBuilder()
        .issuer_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Synthetic CA")]))
        .last_update(_NOW - _DAY)
        .next_update(_NOW + _DAY)
        .add_extension(akid, critical=False)
        .sign(ec.generate_private_key(ec.SECP256R1()), hashes.SHA256())
        .public_bytes(serialization.Encoding.DER)
    )
    assert der.count(b"\x13\x03aaa") == 1
    crl = pem(der.replace(b"\x13\x03aaa", b"\x13\x03a&b"), "X509 CRL")
    with pytest.raises(ValueError, match="AttributeTypeValue::value") as refused:
        judge_every_crl(crl, now=time.time(), refuse_unread_extensions=True)
    assert _REMEDY not in str(refused.value), refused.value


def test_a_conforming_issuer_is_judged() -> None:
    """The control: the same build with conforming bytes is judged, so the refusals above are the
    issuer's."""
    judged = judge_every_crl(
        _crl_pem(_ASN1Type.T61String, b"abc"), now=time.time(), refuse_unread_extensions=True
    )
    assert [facts.issuer for facts, _ in judged] == ["CN=abc"]
