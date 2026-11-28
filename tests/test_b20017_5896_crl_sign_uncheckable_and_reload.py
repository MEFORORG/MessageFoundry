# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""Vault BACKLOG #5896, steps 3 and 4: the cRLSign rule a whole-chain start applies now also
covers a CRL whose signature the engine cannot check, and the running-hop reload applies it.

* Step 3, the uncheckable half: a SHA-1 CRL from an RSA CA whose key usage lacks cRLSign read
  ``uncheckable``, and ``without_crl_sign`` was set only for ``verified``, so a whole-chain start
  loaded it. OpenSSL checks the issuer's key usage before the signature, so every handshake that
  CRL judges fails on the key usage, whatever the digest.
* Step 4: the reload in ``pipeline/crl_reload.py`` loaded, into a whole-chain hop, a CRL from a CA
  without cRLSign that a start of that hop refuses.

Each control is OpenSSL itself, or the same shape from a CA that carries cRLSign. All material is
synthetic and minted here.
"""

from __future__ import annotations

import gc
import ssl
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, rsa

from messagefoundry.config.tls_policy import harden_crl_check
from messagefoundry.pipeline.crl_reload import FIX, ReloadOutcome, reload_replaced_crls
from messagefoundry.pki import NO_CRL_SIGN, NO_CRL_SIGN_UNCHECKED, judge_crl_signatures
from tests.test_b616_5896_crl_scope_critical_crl_sign import (
    _DAY,
    _NAME,
    _NOW,
    _PEM,
    _SETTING,
    _ku,
    _Pki,
)
from tests.test_b616_5896_crl_scope_critical_crl_sign import _crl as _first
from tests.test_crl_reload import _fresh_registry, _key_pem, _leaf
from tests.test_crl_signature_at_start import _SHA1_WITH_RSA, _ders, _hop, _raw_hop, _resigned
from tests.test_trust_anchor_byte_binding import _handshake

__all__ = ["_fresh_registry"]  # autouse: each test starts with an empty reload registry


class _RsaPki:
    """An RSA root, with or without cRLSign, a leaf it issued, and a SHA-1 CRL it signed."""

    def __init__(self, tmp_path: Path, *, crl_sign: bool) -> None:
        self.key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        ca = (
            x509.CertificateBuilder()
            .subject_name(_NAME)
            .issuer_name(_NAME)
            .public_key(self.key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(_NOW - _DAY)
            .not_valid_after(_NOW + 365 * _DAY)
            .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(self.key.public_key()), False)
            .add_extension(_ku(crl_sign=crl_sign), critical=True)
            .sign(self.key, hashes.SHA256())
        )
        self.ca_file = tmp_path / "ca.pem"
        self.ca_file.write_bytes(ca.public_bytes(_PEM))
        leaf, leaf_key = _leaf(_NAME, self.key)
        (tmp_path / "leaf.pem").write_bytes(leaf.public_bytes(_PEM))
        (tmp_path / "leaf-key.pem").write_bytes(_key_pem(leaf_key))
        self.crl = tmp_path / "crl.pem"
        self.crl.write_bytes(self.sha1_crl())
        self.tmp = tmp_path

    def sha1_crl(self, *, number: int = 1) -> bytes:
        """A SHA-1 CRL from this CA that names its key; a higher ``number`` is issued later and
        lasts longer, so it supersedes a lower one."""
        sha256 = (
            x509.CertificateRevocationListBuilder()
            .issuer_name(_NAME)
            .last_update(_NOW - _DAY / number)
            .next_update(_NOW + 7 * number * _DAY)
            .add_extension(
                x509.AuthorityKeyIdentifier.from_issuer_public_key(self.key.public_key()), False
            )
            .add_extension(x509.CRLNumber(number), False)
            .sign(self.key, hashes.SHA256())
            .public_bytes(_PEM)
        )
        # The builder refuses SHA-1, so the sibling file's helper re-signs it by hand.
        return _resigned(sha256, self.key, _SHA1_WITH_RSA, hashes.SHA1())

    def server(self) -> ssl.SSLContext:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(self.tmp / "leaf.pem", self.tmp / "leaf-key.pem")
        return ctx


def test_an_uncheckable_crl_from_a_ca_without_crl_sign_refuses_a_whole_chain_start(
    tmp_path: Path,
) -> None:
    pki = _RsaPki(tmp_path, crl_sign=False)
    [signature] = judge_crl_signatures(pki.crl.read_bytes(), _ders(pki.ca_file))
    assert signature.state == "uncheckable" and signature.without_crl_sign

    whole_chain = ssl.create_default_context(cafile=str(pki.ca_file))
    with pytest.raises(ValueError, match="does not include cRLSign") as refused:
        harden_crl_check(whole_chain, str(pki.crl), setting=_SETTING, chain=True)
    text = str(refused.value)
    assert NO_CRL_SIGN_UNCHECKED in text and text.startswith(_SETTING)
    # The engine did not check the signature, so it does not say the CA signed the CRL.
    assert NO_CRL_SIGN not in text

    # Control: OpenSSL loads it on a whole-chain check, and the handshake fails on the key
    # usage, not the digest.
    raw = _raw_hop(pki.ca_file, pki.crl)
    raw.verify_flags |= ssl.VERIFY_CRL_CHECK_CHAIN
    with pytest.raises(ssl.SSLError, match="(?i)key ?usage"):
        _handshake(raw, pki.server())


def test_an_uncheckable_crl_from_a_ca_with_crl_sign_is_not_flagged(tmp_path: Path) -> None:
    """Control: the same SHA-1 CRL from a CA that carries cRLSign stays ``uncheckable`` alone."""
    pki = _RsaPki(tmp_path, crl_sign=True)
    [signature] = judge_crl_signatures(pki.crl.read_bytes(), _ders(pki.ca_file))
    assert signature.state == "uncheckable" and not signature.without_crl_sign


def _chain_hop(pki: _Pki, crl: Path) -> ssl.SSLContext:
    """An outbound hop built on a leaf check, which loads a CRL from a CA without cRLSign with a
    WARNING, then turned to a whole-chain check. A whole-chain start refuses that CRL, so this
    held copy is synthetic: it stands for one held from before the rule, to reach the reload."""
    hop = pki.hop(crl)
    hop.verify_flags |= ssl.VERIFY_CRL_CHECK_CHAIN
    return hop


def _superseding(key: ec.EllipticCurvePrivateKey) -> bytes:
    """A CRL from ``key`` that supersedes the sibling file's ``_crl``: issued later, lasting longer,
    so the reload takes it as a refresh rather than refusing it for that."""
    return (
        x509.CertificateRevocationListBuilder()
        .issuer_name(_NAME)
        .last_update(_NOW - _DAY / 2)
        .next_update(_NOW + 30 * _DAY)
        .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(key.public_key()), False)
        .add_extension(x509.CRLNumber(2), False)
        .sign(key, hashes.SHA256())
        .public_bytes(_PEM)
    )


def _reload_outcome(crl: Path) -> ReloadOutcome:
    gc.collect()
    [outcome] = [o for o in reload_replaced_crls() if Path(o.path) == crl.resolve()]
    return outcome


@pytest.mark.parametrize("crl_sign", [False, True])
def test_the_reload_applies_the_crl_sign_rule_to_a_whole_chain_hop(
    tmp_path: Path, crl_sign: bool
) -> None:
    pki = _Pki(tmp_path, crl_sign=crl_sign)
    crl = pki.crl_file(_first(pki.key))
    hop = _chain_hop(pki, crl)
    stats = hop.cert_store_stats()
    crl.write_bytes(_superseding(pki.key))

    outcome = _reload_outcome(crl)

    if crl_sign:  # control: the same replacement from a CA with cRLSign loads live
        assert outcome.refusal is None and outcome.reloaded == 1
        return
    refusal = outcome.refusal
    assert refusal is not None and refusal.remedy == FIX and outcome.reloaded == 0
    assert NO_CRL_SIGN in refusal.reason and "Reissue that CA with cRLSign" in refusal.reason
    assert hop.cert_store_stats() == stats  # the held copy is kept


def test_the_reload_still_loads_that_crl_into_a_leaf_hop(tmp_path: Path) -> None:
    """Control: a leaf hop is never judged by its root's own CRL, so a start loads it with a
    WARNING, and the reload loads its replacement."""
    pki = _Pki(tmp_path, crl_sign=False)
    crl = pki.crl_file(_first(pki.key))
    hop = pki.hop(crl)
    crl.write_bytes(_superseding(pki.key))

    outcome = _reload_outcome(crl)

    assert outcome.refusal is None and outcome.reloaded == 1
    assert not hop.verify_flags & ssl.VERIFY_CRL_CHECK_CHAIN & ~ssl.VERIFY_CRL_CHECK_LEAF


def test_the_reload_refuses_an_uncheckable_crl_from_a_ca_without_crl_sign_on_a_chain_hop(
    tmp_path: Path,
) -> None:
    """Steps 3 and 4 together: the reload refuses it as a file to fix, in the words for a
    signature it could not check, not with the uncheckable hold-back's restart advice."""
    pki = _RsaPki(tmp_path, crl_sign=False)
    hop = _hop(pki.ca_file, pki.crl)
    hop.verify_flags |= ssl.VERIFY_CRL_CHECK_CHAIN
    pki.crl.write_bytes(pki.sha1_crl(number=2))

    outcome = _reload_outcome(pki.crl)

    refusal = outcome.refusal
    assert refusal is not None and refusal.remedy == FIX and outcome.reloaded == 0
    assert NO_CRL_SIGN_UNCHECKED in refusal.reason and NO_CRL_SIGN not in refusal.reason
