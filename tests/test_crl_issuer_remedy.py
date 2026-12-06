# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""Engine PR 3638 finding (a): a CRL whose issuer name ``cryptography`` cannot parse stays refused,
and the refusal names its remedy.

The engine cannot judge such a CRL, so a start and a running-hop reload refuse the file. The refusal
used to carry only ``cryptography``'s parse error, which names no remedy. Each case here builds the
issuer value as raw bytes, so the CRL carries what a partner's file could carry: ``cryptography``
refuses to write such a value itself. All material is synthetic, minted here or by
``tests/test_crl_reload.py``. No PHI.
"""

from __future__ import annotations

import datetime
import ssl
import time
from collections.abc import Callable
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.name import _ASN1Type
from cryptography.x509.oid import NameOID

from messagefoundry import pki as pki_module
from messagefoundry.config.loaded_crls import held_crl_copies
from messagefoundry.config.tls_policy import crl_label, harden_crl_check, judge_crl_bytes
from messagefoundry.pipeline.cert_expiry import _ca_file_crl_refusal
from messagefoundry.pki import judge_every_crl
from tests import test_crl_reload as _reload_suite
from tests._approved_key_wrap import pem
from tests.test_crl_reload import _Pki, _reload

# The reload suite's fixtures, bound here by name so pytest finds them in this module too: an
# empty registry and pass state per test, and one CA with a leaf and a CRL file.
_fresh_registry = _reload_suite._fresh_registry
pki = _reload_suite.pki

_NOW = datetime.datetime.now(datetime.UTC)
_DAY = datetime.timedelta(days=1)

#: The remedy sentence, pinned as the refusal prints it.
_REMEDY = (
    "The CRL's issuer name does not parse: reissue the CRL with an issuer name whose every value "
    "is a valid string of a type that allows it, such as a UTF8String holding valid UTF-8, and "
    "reissue the CA certificate the same way where its subject holds the same value"
)


def _crl_pem(
    kind: _ASN1Type, raw: bytes, *, delta: bool = False, as_tag: _ASN1Type | None = None
) -> bytes:
    """A CRL whose issuer is one common name of string type ``kind`` holding the bytes ``raw``,
    tagged ``as_tag`` instead where one is given.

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
    swapped = bytes([(kind if as_tag is None else as_tag).value, len(raw)]) + raw
    return pem(der.replace(header + stand_in.encode("ascii"), swapped), "X509 CRL")


def _bit_string_crl_pem() -> bytes:
    """A CRL whose issuer's common name is a BIT STRING (no unused bits, then ``aa``), which
    ``cryptography`` 50.0.2 refuses with a ``TypeError`` on the first issuer read, not at load."""
    return _crl_pem(_ASN1Type.PrintableString, b"\x00aa", as_tag=_ASN1Type.BitString)


def _assert_names_the_remedy(refused: pytest.ExceptionInfo[ValueError], lead: str = "") -> str:
    """Assert the refusal is one block that cannot be judged, led by ``lead``, and ends in the
    remedy; return its text."""
    text = str(refused.value)
    assert text.startswith(f"{lead}CRL block 1 of 1 cannot be judged: "), text
    assert text.endswith(f". {_REMEDY}"), text
    return text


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
    _assert_names_the_remedy(refused)


def test_a_start_refusal_carries_the_remedy_after_the_setting() -> None:
    """The judgment a start and a reload share leads the same text with the setting it names."""
    crl = _crl_pem(_ASN1Type.T61String, b"a\xe9b")
    with pytest.raises(ValueError) as refused:
        judge_crl_bytes(crl, label="[tls].crl_file", now=time.time())
    _assert_names_the_remedy(refused, "[tls].crl_file: ")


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


def test_a_load_fault_without_the_marker_does_not_name_the_issuer_remedy() -> None:
    """The negative control for the load-time catch's condition: a block that fails to load for a
    reason that does not name ``AttributeTypeValue::value`` leaves without the remedy. Red if that
    catch adds the remedy to every load error."""
    crl = pem(b"\x30\x03\x02\x01\x00", "X509 CRL")  # a DER SEQUENCE that is no CRL
    with pytest.raises(ValueError, match="CRL block 1 of 1 cannot be judged: ") as refused:
        judge_every_crl(crl, now=time.time(), refuse_unread_extensions=True)
    assert _REMEDY not in str(refused.value), refused.value


@pytest.mark.parametrize(
    ("swapped", "error"),
    [
        pytest.param(b"\x14\x03a\xe9b", ValueError, id="t61-latin1-byte"),
        pytest.param(b"\x03\x03\x00aa", TypeError, id="bit-string"),
    ],
)
def test_an_akid_repeating_the_bad_issuer_value_leaves_without_the_remedy(
    swapped: bytes, error: type[Exception]
) -> None:
    """What docs/CONFIGURATION.md says of a CRL whose authority key identifier repeats the issuer's
    bad value: the engine reads that name first, so the refusal carries ``cryptography``'s error
    alone, and for a BIT STRING it is a bare ``TypeError``, measured on 50.0.2. Red once the engine
    names the remedy for it, when that paragraph needs changing."""
    issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "aaa", _ASN1Type.PrintableString)])
    akid = x509.AuthorityKeyIdentifier(None, [x509.DirectoryName(issuer)], 1)
    der = (
        x509.CertificateRevocationListBuilder()
        .issuer_name(issuer)
        .last_update(_NOW - _DAY)
        .next_update(_NOW + _DAY)
        .add_extension(akid, critical=False)
        .sign(ec.generate_private_key(ec.SECP256R1()), hashes.SHA256())
        .public_bytes(serialization.Encoding.DER)
    )
    assert der.count(b"\x13\x03aaa") == 2
    crl = pem(der.replace(b"\x13\x03aaa", swapped), "X509 CRL")
    with pytest.raises(error) as refused:
        judge_every_crl(crl, now=time.time(), refuse_unread_extensions=True)
    assert type(refused.value) is error, refused.value
    assert _REMEDY not in str(refused.value), refused.value


def test_a_start_refuses_a_bit_string_issuer_with_the_label_and_the_remedy(tmp_path: Path) -> None:
    """Red before the fix: ``cryptography``'s ``TypeError`` left the start unlabelled and without
    the remedy. Through the start's own loader, on a file, as a CRL setting reaches it."""
    crl = tmp_path / "issuer-bit-string.crl"
    crl.write_bytes(_bit_string_crl_pem())
    label = crl_label(str(crl), "[tls].crl_file")
    with pytest.raises(ValueError) as refused:
        harden_crl_check(
            ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT), str(crl), setting="[tls].crl_file"
        )
    text = _assert_names_the_remedy(refused, f"{label}: ")
    # cryptography's own text ends in a full stop here, and the remedy joins it with one.
    assert ".." not in text, text


def test_a_reload_of_a_bit_string_issuer_is_a_file_to_fix(pki: _Pki) -> None:
    """Red before the fix: the reload classed the ``TypeError`` ``retry``, whose remedy says a
    restart applies the file, while a start refuses it. Now it is ``fix_file``, as a start's
    refusal is, and the running hop keeps the copy it holds."""
    hop = pki.outbound_hop()
    (old,) = held_crl_copies(pki.crl)
    pki.crl.write_bytes(_bit_string_crl_pem())

    outcome = _reload(pki)

    assert outcome is not None and outcome.refusal is not None, outcome
    assert (outcome.reloaded, outcome.remedy_class) == (0, "fix_file"), outcome
    assert _REMEDY in outcome.refusal.reason, outcome.refusal.reason
    assert held_crl_copies(pki.crl) == [old]  # the hop keeps the copy it held
    del hop  # held weakly by the registry, so alive until here


@pytest.mark.parametrize("error", [ValueError, TypeError])
def test_a_next_update_fault_does_not_name_the_issuer_remedy(
    monkeypatch: pytest.MonkeyPatch, error: type[Exception]
) -> None:
    """The negative control for the issuer read: only that read takes the remedy, so a fault from
    the ``nextUpdate`` handling after it leaves without it. Each case turns red if the remedy's
    catch is widened to hold that handling again, the ValueError case under a ValueError catch and
    the TypeError case under the TypeError one."""

    def fails(_when: datetime.datetime, _now: float) -> int:
        raise error("synthetic nextUpdate fault")

    crl = _crl_pem(_ASN1Type.T61String, b"abc")
    monkeypatch.setattr(pki_module, "_days_until", fails)
    with pytest.raises(error, match="synthetic nextUpdate fault") as refused:
        judge_every_crl(crl, now=time.time(), refuse_unread_extensions=True)
    assert _REMEDY not in str(refused.value), refused.value


@pytest.mark.parametrize(
    ("error_text", "lead"),
    [
        pytest.param("bad value.", "bad value. ", id="one-stop-dropped"),
        pytest.param("bad value...", "bad value... ", id="ellipsis-kept"),
        pytest.param("bad value", "bad value. ", id="no-stop-added"),
        pytest.param("", "", id="empty-remedy-alone"),
    ],
)
def test_the_remedy_joins_the_error_with_one_full_stop(error_text: str, lead: str) -> None:
    """One full stop joins the error and the remedy, an ellipsis keeps its dots, and an empty
    error leaves the remedy alone rather than a stray stop before it."""
    assert str(pki_module._issuer_refusal(ValueError(error_text))) == f"{lead}{_REMEDY}"


@pytest.mark.parametrize(
    "crl_pem",
    [
        pytest.param(lambda: _crl_pem(_ASN1Type.T61String, b"a\xe9b"), id="t61-latin1-byte"),
        pytest.param(_bit_string_crl_pem, id="bit-string"),
    ],
)
def test_the_ca_file_scan_reports_an_unparseable_issuer_as_unjudged(
    crl_pem: Callable[[], bytes],
) -> None:
    """The expiry scan's check of a CRL in a CA file, which runs where a hop holds an older copy
    of that file's CRLs, reports either fault as a CRL the engine cannot judge. Before the fix the
    bit-string case raised a ``TypeError`` out of that check instead."""
    outcome = _ca_file_crl_refusal(
        crl_pem(), time.time(), None, ca_file_only=True, on_unchecked=lambda: None
    )
    assert outcome is not None, outcome
    assert outcome[0] == "whose CA file now holds a CRL the engine cannot judge", outcome


def test_a_conforming_issuer_is_judged() -> None:
    """The control: the same build with conforming bytes is judged, so the refusals above are the
    issuer's."""
    judged = judge_every_crl(
        _crl_pem(_ASN1Type.T61String, b"abc"), now=time.time(), refuse_unread_extensions=True
    )
    assert [facts.issuer for facts, _ in judged] == ["CN=abc"]
