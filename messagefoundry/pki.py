# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""PKI helpers (BACKLOG #71/#72): PKCS#12 import, read-only cert inventory, self-signed placeholders.

The single first-party home for the ``cryptography`` PKI primitives the ``cert`` CLI group relies on —
so *all* of that command's crypto lives in one inventoried module (ASVS 11.1.3), and neither
``__main__.py`` nor ``pipeline/cert_expiry.py`` has to import ``cryptography`` directly. It reads only
**public** certificate facts (subject/issuer/notAfter/SAN/days); on import it deserializes a private key
in order to re-serialize it to PEM, but it **never** logs, prints, or embeds key or passphrase material
in a return value or an exception — the caller writes the key PEM with tight permissions.

Pure and side-effect-free (no engine state, I/O, or DB): it takes/returns bytes and small dataclasses so
``pipeline/cert_expiry.py`` can share its single load/notAfter/days path via :func:`read_cert_facts`.
"""

from __future__ import annotations

import datetime
import functools
import ipaddress
import logging
import os
import ssl
import string
from collections import Counter
from collections.abc import Iterable, Iterator, Mapping, Set
from dataclasses import dataclass
from typing import Any, Literal, NamedTuple

from cryptography import x509
from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes, padding, serialization
from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed448, ed25519, rsa
from cryptography.hazmat.primitives.asymmetric import padding as asymmetric_padding
from cryptography.hazmat.primitives.asymmetric.types import PrivateKeyTypes
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives.serialization import pkcs12
from cryptography.utils import CryptographyDeprecationWarning
from cryptography.x509.oid import CRLEntryExtensionOID, ExtendedKeyUsageOID, ExtensionOID, NameOID

from messagefoundry.keywrap import (
    DerTlv,
    MalformedDer,
    Pkcs12EncryptedPart,
    der_children,
    pkcs12_encrypted_parts,
    read_der_tlv,
    refuse_weak_pkcs12,
    refuse_weak_pkcs12_contents,
)

__all__ = [
    "CertFacts",
    "CrlBlock",
    "CrlFacts",
    "CrlIssuerKey",
    "CrlSignature",
    "CrlSignatureFinding",
    "NO_CRL_SIGN",
    "NO_CRL_SIGN_UNCHECKED",
    "PROVEN_BAD_SIGNATURE",
    "UNCONFIRMED_SIGNATURE",
    "UNLISTED_SIGNATURE",
    "crl_signature_finding",
    "no_crl_sign",
    "no_crl_sign_finding",
    "judge_crl_signatures",
    "judge_every_crl",
    "quoted_issuer",
    "peer_othernames_intact",
    "san_othernames_intact",
    "read_crl_facts",
    "read_soonest_crl_facts",
    "crl_pem_blocks",
    "soonest_crl",
    "ca_chain_to_pem",
    "cert_to_pem",
    "key_to_pem",
    "load_pinned_server_certificate",
    "PIN_FILE_MAX_BYTES",
    "PinRefused",
    "oversized_pin_reason",
    "pinned_server_certificate",
    "read_pinned_server_certificate",
    "unreadable_pin_reason",
    "load_pkcs12",
    "make_self_signed",
    "read_cert_facts",
    "read_self_signed_facts",
    "ec_curve_name",
    "SelfSignedFacts",
    "canonical_dn",
    "IssuerIndex",
]

_log = logging.getLogger(__name__)

# Day math shared with pipeline/cert_expiry.py's expiry monitor — keep the convention identical.
_SECONDS_PER_DAY = 86_400


@dataclass(frozen=True)
class CertFacts:
    """Read-only public facts about one certificate (never any private material).

    ``days_remaining`` is negative once the cert is expired (``expired`` is exactly ``days_remaining <
    0``, the same convention as :class:`~messagefoundry.pipeline.cert_expiry.CertCheck`); ``sans`` is the
    list of DNS names **and IP addresses** in the SubjectAlternativeName, in certificate order (empty
    when the cert carries none)."""

    subject: str
    issuer: str
    not_after_iso: str
    sans: list[str]
    days_remaining: int
    expired: bool


def load_pkcs12(
    pfx_bytes: bytes, password: bytes | None
) -> tuple[PrivateKeyTypes | None, x509.Certificate | None, list[x509.Certificate]]:
    """Parse a PKCS#12/.pfx bundle into ``(private_key, leaf_cert, additional_cas)``.

    Thin wrapper over ``cryptography``'s loader. ``password`` is the bundle passphrase (``None`` for an
    unencrypted bundle with no MAC, ``b""`` for an empty passphrase, BACKLOG #2456); it is
    used only to decrypt here and is never logged or returned. A wrong
    password / malformed bundle raises ``ValueError`` from ``cryptography`` — the CLI scrubs that so the
    passphrase can never leak into stderr/logs.

    Before anything decrypts it, the bundle's MAC and bag encryption are checked (BACKLOG #1352,
    #1171). At least these raise :class:`~messagefoundry.keywrap.KeyWrapRefused`, whose text is
    safe to show: a weak or unreadable wrap; a MAC, even over unencrypted bags, that is not PBMAC1
    or is a PBMAC1 MAC off the terms :func:`~messagefoundry.keywrap.pkcs12_wrap_refusal` lists,
    such as one under the PBKDF2 floor or with a keyLength that is absent or not its HMAC's output
    size; and a bundle that is encrypted or carries a MAC with no passphrase.

    Then each encrypted part is opened here and the key bags inside it get the same check, before
    ``cryptography`` decrypts any key (BACKLOG #1352; why the part is opened rather than refused is
    recorded beside :func:`~messagefoundry.keywrap.pkcs12_encrypted_parts`). A wrong passphrase
    usually fails that decryption with a ``ValueError``, as it would in ``cryptography``; about
    once in 256 tries it leaves valid padding, and the refusal then tells the operator to check
    ``MEFOR_PFX_PASSWORD``."""
    setting, unlock_setting = "the --pfx bundle", "MEFOR_PFX_PASSWORD"
    refuse_weak_pkcs12(
        pfx_bytes,
        setting=setting,
        unlock_setting=unlock_setting,
        passphrase_given=password is not None,
    )
    # With no passphrase the check above has already refused any bundle with an encrypted part.
    if password is not None:
        for part in pkcs12_encrypted_parts(pfx_bytes, setting=setting):
            refuse_weak_pkcs12_contents(
                _decrypt_part(part, password), setting=setting, unlock_setting=unlock_setting
            )
    key, cert, cas = pkcs12.load_key_and_certificates(pfx_bytes, password)
    return key, cert, list(cas)


#: The PBKDF2 PRFs a PKCS#12 part may use, by OID. ``keywrap`` hands over only the ones its floor
#: table approves; a test pins this map to that table's keys.
_PART_PRF: dict[str, type[hashes.SHA256] | type[hashes.SHA512]] = {
    "1.2.840.113549.2.9": hashes.SHA256,  # hmacWithSHA256
    "1.2.840.113549.2.11": hashes.SHA512,  # hmacWithSHA512
}


def _decrypt_part(part: Pkcs12EncryptedPart, password: bytes) -> bytes:
    """The SafeContents inside one PBES2 AES-CBC part. PBES2 inside PKCS#12 is keyed by the
    passphrase's own bytes, not the BMPString the PKCS#12 KDF uses. Raises ``ValueError`` when the
    ciphertext or its padding is wrong, which is what a wrong passphrase usually gives."""
    derived = PBKDF2HMAC(
        algorithm=_PART_PRF[part.prf](),
        length=part.key_length,
        salt=part.salt,
        iterations=part.iterations,
    ).derive(password)
    decryptor = Cipher(algorithms.AES(derived), modes.CBC(part.iv)).decryptor()
    padded = decryptor.update(part.ciphertext) + decryptor.finalize()
    unpadder = padding.PKCS7(algorithms.AES.block_size).unpadder()
    return unpadder.update(padded) + unpadder.finalize()


def cert_to_pem(cert: x509.Certificate) -> bytes:
    """Serialize a certificate to PEM (public material — safe to write world-readable)."""
    return cert.public_bytes(serialization.Encoding.PEM)


def ca_chain_to_pem(cas: list[x509.Certificate]) -> bytes:
    """Concatenate CA certificates into a single PEM chain (public material)."""
    return b"".join(c.public_bytes(serialization.Encoding.PEM) for c in cas)


def key_to_pem(key: PrivateKeyTypes) -> bytes:
    """Serialize a private key to **unencrypted** PKCS#8 PEM.

    Secret material — the caller MUST persist the result through
    ``restricted_file.write_restricted_file`` (the CLI's ``_write_private_key``), never log it, and
    never place it in an exception."""
    return key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )


@dataclass(frozen=True)
class CrlFacts:
    """Read-only public facts about one certificate revocation list (BACKLOG #1005).

    The revocation sibling of :class:`CertFacts`, and it keeps that class's conventions exactly:
    ``days_remaining`` is negative once the CRL is past ``nextUpdate``, and ``expired`` is precisely
    ``days_remaining < 0``. Same ``86_400`` s/day arithmetic as the expiry monitor.

    **Why a CRL's expiry is an AVAILABILITY fact and not a security one.** Past ``nextUpdate``
    OpenSSL refuses EVERY client presenting a certificate under that issuer, not merely revoked
    ones -- measured on CPython 3.14.6 / OpenSSL 3.5.7, verify error 12 ``CRL has expired``. So a
    CRL nobody refreshed converts a PKI housekeeping lapse into a total interface outage whose
    first symptom is every partner dropping at once. That is why this is read at construction and
    alarmed on before expiry, rather than discovered at a partner handshake."""

    issuer: str
    next_update_iso: str
    days_remaining: int

    @property
    def expired(self) -> bool:
        return self.days_remaining < 0

    def at(self, now: float) -> CrlFacts:
        """These facts with ``days_remaining`` evaluated at ``now`` instead of when they were read.

        For a CRL a live TLS context loaded earlier (BACKLOG #299): its ``nextUpdate`` is fixed, but
        the days left to it are not."""
        nxt = datetime.datetime.fromisoformat(self.next_update_iso)
        return CrlFacts(self.issuer, self.next_update_iso, _days_until(nxt, now))


def _days_until(when: datetime.datetime, now: float) -> int:
    """Whole days from ``now`` to ``when``, negative once past; certificates and CRLs share it."""
    return int((when.timestamp() - now) // _SECONDS_PER_DAY)


def read_crl_facts(pem: bytes, *, now: float) -> CrlFacts:
    """Parse a PEM CRL into its public inventory facts, evaluated at ``now`` (epoch seconds).

    Tolerates certificate blocks in the same file: the FIRST ``X509 CRL`` block is read and any
    certificate blocks are skipped. So this judges one CRL, never a whole file: a file-level caller
    wants :func:`judge_every_crl` or :func:`read_soonest_crl_facts`. ``harden_crl_check`` is
    stricter again, and refuses a file whose certificates the hop does not already trust (BACKLOG
    #1890).

    Raises ``ValueError`` when the bytes carry no CRL at all -- a configured-but-CRL-less file must
    never degrade to "revocation checking silently off"."""
    crl, nxt = _parse_first_crl(pem)
    return _crl_facts(crl.issuer.rfc4514_string(), nxt, now)


def _parse_first_crl(
    pem: bytes,
) -> tuple[x509.CertificateRevocationList, datetime.datetime]:
    """The first ``X509 CRL`` block of ``pem`` that OpenSSL would load (:func:`_crl_blocks`),
    parsed, with its ``nextUpdate``."""
    block = next(_crl_blocks(pem), None)
    if block is None:
        raise ValueError(_NO_CRL)
    if _CRL_END not in block:
        raise ValueError("truncated CRL: an 'X509 CRL' block opened but never closed")
    crl = x509.load_pem_x509_crl(block)
    nxt = crl.next_update_utc
    if nxt is None:
        # RFC 5280 makes nextUpdate optional, but OpenSSL treats a CRL without one as never
        # expiring, which would silence the freshness control entirely. Refuse rather than
        # inherit an unbounded lifetime.
        raise ValueError("the CRL carries no nextUpdate, so its freshness cannot be checked")
    return crl, nxt


def _crl_facts(issuer: str, nxt: datetime.datetime, now: float) -> CrlFacts:
    return CrlFacts(
        issuer=issuer,
        next_update_iso=nxt.isoformat(),
        days_remaining=_days_until(nxt, now),
    )


def read_soonest_crl_facts(pem: bytes, *, now: float) -> CrlFacts:
    """The facts of the CRL in ``pem`` whose ``nextUpdate`` comes SOONEST (BACKLOG #299).

    A CRL file may hold one CRL per issuer -- ``[tls].crl_file`` is documented that way -- and
    OpenSSL loads every one of them. So the file fails a handshake as soon as ANY of its CRLs
    lapses, and a freshness check that read only the first block would stay silent while a later
    issuer's CRL had already expired. This reads every ``X509 CRL`` block OpenSSL would load
    (:func:`_crl_blocks`) and returns the one that expires first.

    Each block is judged on its own by :func:`read_crl_facts`. A block that cannot be judged (no
    ``nextUpdate``, or unparseable) is skipped, so one such block cannot hide a sibling that is about
    to lapse. Only when NO block can be judged does this raise, with the first block's
    ``ValueError`` -- the same error :func:`read_crl_facts` gives for that file."""
    found: list[CrlFacts] = []
    first_error: ValueError | None = None
    for block in _crl_blocks(pem):
        try:
            found.append(read_crl_facts(block, now=now))
        except ValueError as exc:
            first_error = first_error or exc
    if found:
        return soonest_crl(found)
    if first_error is not None:
        raise first_error
    raise ValueError(_NO_CRL)


@dataclass(frozen=True)
class CrlBlock:
    """One CRL in a file, in the terms OpenSSL uses to choose between CRLs (BACKLOG #299).

    A running context can only gain CRLs. For one issuer, OpenSSL first scores each CRL it holds,
    and a CRL scores lower when it is out of time, when its scope (the Issuing Distribution Point)
    or its Authority Key Identifier does not fit, or when it carries a critical extension OpenSSL
    does not handle. Among equal scores it takes the latest ``thisUpdate``. So ``selection`` holds
    the scope, the key identifier and the critical extension OIDs, and two CRLs score alike only when
    those match. ``fingerprint`` is the SHA-256 of the CRL's DER, so an unchanged CRL is recognised
    however its PEM is wrapped.

    ``issuer`` is the name as text, for a message. ``issuer_key`` is the name as
    :func:`_crl_issuer_key` gives it, and every grouping by issuer uses it, never the text (vault
    BACKLOG #3755). It has no default, so no block can group by a key nobody computed."""

    issuer: str
    issuer_key: CrlIssuerKey
    this_update: datetime.datetime
    next_update: datetime.datetime
    fingerprint: bytes
    selection: tuple[bytes | None, bytes | None, frozenset[str]] = (None, None, frozenset())


#: Appended to the refusal of a CRL whose issuer name ``cryptography`` cannot parse, so the
#: refusal names its remedy (engine PR 3638 finding (a)). Such a CRL stays refused: the engine
#: cannot judge it. It names valid UTF-8 because re-tagging a T61String's Latin-1 bytes as a
#: UTF8String, without re-encoding them, fails the same way. It names the CA certificate because a
#: CA usually copies its own subject into the CRLs it issues.
_ISSUER_REMEDY = (
    "The CRL's issuer name does not parse: reissue the CRL with an issuer name whose every value "
    "is a valid string of a type that allows it, such as a UTF8String holding valid UTF-8, and "
    "reissue the CA certificate the same way where its subject holds the same value"
)

#: Where ``cryptography`` locates a name value that fails while it loads a CRL, measured on 50.0.2
#: for a PrintableString holding ``&``. The text does not name the issuer. On 50.0.2 the issuer is
#: the only name parsed at load, so it marks an issuer fault there; the code does not check that,
#: and a release that parses another name at load could give that name's fault the remedy. A test
#: with such a name in the authority key identifier pins it. A miss only leaves the remedy off; the
#: CRL is refused either way.
_NAME_VALUE_AT_LOAD = "AttributeTypeValue::value"


def _issuer_refusal(exc: Exception) -> ValueError:
    """The refusal for ``exc``, an issuer name ``cryptography`` cannot parse: its text, then
    :data:`_ISSUER_REMEDY`. One full stop that ends ``exc``'s own text is dropped, so one joins
    them, and an empty text leaves the remedy alone."""
    text = str(exc).removesuffix(".")
    return ValueError(f"{text}. {_ISSUER_REMEDY}" if text else _ISSUER_REMEDY)


def judge_every_crl(
    pem: bytes,
    *,
    now: float,
    refuse_unread_extensions: bool = False,
    refuse_fail_closed: bool = True,
) -> list[tuple[CrlFacts, CrlBlock]]:
    """The facts and the :class:`CrlBlock` of EVERY CRL in ``pem``, in file order, refusing any block
    it cannot judge. One parse per block.

    **Extensions ``cryptography`` cannot read raise as it raised them, unless
    ``refuse_unread_extensions``** (:data:`_UNREAD_EXTENSIONS`; vault BACKLOG #3506). With it, such
    a block refuses by name, as a ``ValueError``, like any other block that cannot be judged. A
    start and the running-hop reload pass it. The expiry scan's check of a CRL in a CA file does
    not, so what it reports for such a CRL is what it reported before #3506: a hold on engine PR
    2566 (vault row #4532) found that that check reported it, by the ``ValueError``, as one to
    replace before a restart, a report it had not made before. ``docs/CONFIGURATION.md``, under
    ``[cert_monitor]``, says what it reports.

    The strict sibling of :func:`read_soonest_crl_facts`, for a context load (``harden_crl_check``)
    and the running-hop reload (BACKLOG #299). The monitor skips a block it cannot judge so one bad
    block cannot hide a sibling that is about to lapse. A context load must not skip it: OpenSSL
    loads that block too, and a CRL with no ``nextUpdate`` is one OpenSSL treats as never expiring.
    So here any such block raises, naming its position, and a file with no CRL raises as
    :func:`read_crl_facts` does. So does a BEGIN marker :func:`_crl_blocks` does not count. That is
    a model of OpenSSL, not a proof, so a load still counts what OpenSSL took
    (:func:`messagefoundry.config.tls_policy.crl_scratch_context`). A block whose issuer name
    ``cryptography`` refuses raises that error, as a ``ValueError``, followed by
    :data:`_ISSUER_REMEDY` in two cases: a ``ValueError`` at load that names
    :data:`_NAME_VALUE_AT_LOAD`, and a ``ValueError`` or ``TypeError`` from the first issuer read.
    A load error naming another location leaves without it.

    **A delta CRL refuses too.** The engine turns on no extended or delta CRL support, so OpenSSL
    loses a revocation from a base-plus-delta file whichever delta rule it has. The rule changed
    upstream in openssl/openssl PR 31044, "Reject delta CRLs as complete CRL candidates", released
    in at least 3.0.22, 3.4.7, 3.5.8, 3.6.4 and 4.0.2. Before it, OpenSSL uses a newer delta as if
    it were complete, so revocations only the base CRL lists are dropped. After it, OpenSSL sets
    the delta aside, so revocations only the delta lists are dropped. Give the setting base CRLs
    only.

    **So do two shapes OpenSSL fails closed on** (vault BACKLOG #5896): a CRL whose Issuing
    Distribution Point means OpenSSL never judges a certificate by it (:func:`_out_of_scope`),
    and one carrying a critical extension OpenSSL does not handle, on the CRL or on an entry
    whose extensions ``cryptography`` reads (:func:`_unhandled_critical`; an entry whose
    extensions do not read is skipped), which refuses every peer OpenSSL judges by it. Both started
    clean before, and the handshake error does not name the file.

    **Both are skipped where ``refuse_fail_closed`` is False.** A start and the running-hop reload
    keep the default. The expiry scan's check of a CRL in a CA file passes False, so it judges
    those CRLs as it did before #5896, and a start can refuse a CA file that scan passed."""
    blocks = list(_crl_blocks(pem))
    # Refused, never skipped, even when the uncounted marker is only text in a comment line and
    # OpenSSL loads the file (vault BACKLOG #2866, decided 2026-10-12). Two reasons. The engine
    # cannot tell a comment from a CRL the operator meant to load: skipped, a CRL typed after a
    # space would be reported as applied while the hop still checks the old one. And
    # :func:`_crl_blocks` is a model with a measured miss, which its docstring records, so an
    # uncounted marker may be a CRL OpenSSL loads unjudged. A load counts what OpenSSL took, and
    # that count is the backstop; this check does not lean on it.
    if len(blocks) != pem.count(_CRL_BEGIN):
        raise ValueError(
            "it has a '-----BEGIN X509 CRL-----' marker that does not start a line. If that is a "
            "CRL, OpenSSL can skip it as written. If it is text in a comment, the engine "
            "cannot tell it from a CRL the file is meant to hold. Either one refuses the file. "
            "Put each CRL's marker first on its line, after a line feed: no space, tab or other "
            "text before it, and no line that ends in a carriage return alone. Take the marker "
            "text out of any comment"
        )
    if not blocks:
        raise ValueError(_NO_CRL)
    judged: list[tuple[CrlFacts, CrlBlock]] = []
    for index, block in enumerate(blocks, start=1):
        where = f"CRL block {index} of {len(blocks)}"
        try:
            try:
                crl, nxt = _parse_first_crl(block)
            except ValueError as exc:
                if _NAME_VALUE_AT_LOAD in str(exc):
                    raise _issuer_refusal(exc) from exc
                raise
            try:
                extensions = _crl_extensions(crl)
            except _UNREAD_EXTENSIONS as exc:
                if not refuse_unread_extensions:
                    raise
                raise ValueError(
                    f"its extensions do not read ({type(exc).__name__}: {exc})"
                ) from exc
            if _is_delta_crl(extensions):
                raise ValueError(
                    "it is a delta CRL, and the engine turns on no delta CRL support, so OpenSSL "
                    "loses revocations under either delta rule. Before openssl/openssl PR 31044 it "
                    "can read a newer delta as a complete CRL and lose the base CRL's revocations. "
                    "From that fix on it rejects a delta as a complete CRL and loses the delta's "
                    "revocations. Give base CRLs only"
                )
            if refuse_fail_closed and (why := _out_of_scope(extensions)) is not None:
                raise ValueError(why)
            fingerprint = crl.fingerprint(hashes.SHA256())
            if (
                refuse_fail_closed
                and (critical := _unhandled_critical(crl, extensions, fingerprint)) is not None
            ):
                raise ValueError(
                    f"it carries the critical extension {critical}, which OpenSSL does not "
                    "handle, so OpenSSL refuses every peer it judges by this CRL with "
                    "'unhandled critical CRL extension'. Give a CRL whose only critical "
                    "extensions are the issuing distribution point and the authority key "
                    "identifier, and whose entries' only critical extension is the certificate "
                    "issuer. This CRL refuses the whole file, even beside a usable CRL from the "
                    "same issuer: where the file holds one, remove this CRL"
                )
            # The issuer is first read here, after the checks above, and only this read takes the
            # remedy. ``cryptography`` decodes some issuer values only on it: a string it cannot
            # decode raises ValueError, and a BIT STRING value under an attribute other than
            # x500UniqueIdentifier raises TypeError, which must not leave unlabelled.
            try:
                name = crl.issuer
                issuer = name.rfc4514_string()
            except (ValueError, TypeError) as exc:
                raise _issuer_refusal(exc) from exc
            judged.append(
                (
                    _crl_facts(issuer, nxt, now),
                    CrlBlock(
                        issuer=issuer,
                        issuer_key=_crl_issuer_key(name),
                        this_update=crl.last_update_utc,
                        next_update=nxt,
                        fingerprint=fingerprint,
                        selection=_selection(extensions),
                    ),
                )
            )
        except ValueError as exc:
            raise ValueError(f"{where} cannot be judged: {exc}") from exc
    return judged


#: The CRL extensions OpenSSL handles when one is critical, read from its ``crl_cb``: any other
#: critical CRL extension sets ``EXFLAG_CRITICAL``, and the handshake then refuses every peer the
#: CRL judges (vault BACKLOG #5896). A delta CRL Indicator is handled there too, but
#: :func:`judge_every_crl` refuses a delta CRL before this is asked.
_HANDLED_CRITICAL = frozenset(
    {
        ExtensionOID.ISSUING_DISTRIBUTION_POINT,
        ExtensionOID.AUTHORITY_KEY_IDENTIFIER,
        ExtensionOID.DELTA_CRL_INDICATOR,
    }
)


def _out_of_scope(read: _CrlExtensions) -> str | None:
    """Why OpenSSL would never judge a certificate by the CRL ``read`` came from, read from its
    Issuing Distribution Point, or ``None`` (vault BACKLOG #5896, RFC 5280 section 5.2.5).

    The engine turns on no extended CRL support, so OpenSSL scores a reason-partitioned or an
    indirect CRL zero and never uses it, and it puts a CRL of attribute certificates only out of
    scope for every certificate. Such a CRL is never of use, and where it is its issuer's only
    CRL each peer under that issuer is refused with an error that does not name the file.

    **A CRL of CA certificates only, an ARL, is not refused**, nor one of user certificates only.
    Each is in scope for some certificates, and which ones a hop judges by it depends on the
    chain: a root's ARL beside its intermediate's full CRL passes a whole-chain check, measured
    by review on CPython 3.14 with OpenSSL 3.5.7. This has no chain to judge them against."""
    try:
        idp = read.extensions.get_extension_for_class(x509.IssuingDistributionPoint).value
    except x509.ExtensionNotFound:
        return None
    if idp.only_contains_attribute_certs:
        shape = "covers attribute certificates only"
    elif idp.only_some_reasons is not None:
        shape = "covers only some revocation reasons"
    elif idp.indirect_crl:
        shape = "is an indirect CRL"
    else:
        return None
    return (
        f"its issuing distribution point says it {shape}, and the engine turns on no extended "
        "CRL support, so OpenSSL never judges a certificate by it, and refuses each peer whose "
        "issuer has no other CRL. Give a base CRL whose issuing distribution point, if it has "
        "one, does not do that. This CRL refuses the whole file, even beside a usable CRL from "
        "the same issuer: where the file holds one, remove this CRL"
    )


#: :func:`_unhandled_critical`'s verdict on a CRL's entries, by the SHA-256 of its DER. A hop
#: such as the PostgreSQL store builds a context per connection, and reading every entry of a
#: long CRL each time would cost that much per connection. Bounded, and cleared when full.
_ENTRY_VERDICTS: dict[bytes, str | None] = {}
_ENTRY_VERDICTS_MAX = 256
_UNKEPT = object()


def _unhandled_critical(
    crl: x509.CertificateRevocationList, read: _CrlExtensions, fingerprint: bytes
) -> str | None:
    """Where the CRL ``read`` came from carries a critical extension OpenSSL does not handle, on
    the CRL or on one of its entries, as the extension's dotted OID, or ``None`` (vault BACKLOG
    #5896, RFC 5280 sections 5.2 and 5.3). OpenSSL then refuses every peer it judges by the CRL.

    On an entry, OpenSSL handles only the certificate issuer extension. Reading every entry costs
    time on a long CRL: measured 2026-11-18 on Windows, CPython 3.14, about 31 ms for 20,000
    entries that each carry a reason code. So the entries' verdict is kept by ``fingerprint``.
    **An entry whose extensions ``cryptography`` cannot read, at least a duplicate extension or a
    reason code it does not know, gives no verdict, and the check goes on to the next entry**:
    this adds a diagnosis, and such a CRL loaded before it. OpenSSL still refuses a critical
    extension it meets there."""
    for ext in read.extensions:
        if ext.critical and ext.oid not in _HANDLED_CRITICAL:
            return str(ext.oid.dotted_string)
    # One read, never ``in`` then ``[]``: another thread may clear the cache between the two.
    if (kept := _ENTRY_VERDICTS.get(fingerprint, _UNKEPT)) is not _UNKEPT:
        return kept  # type: ignore[return-value]
    verdict: str | None = None
    for entry in crl:
        try:
            extensions = entry.extensions
        except (ValueError, x509.DuplicateExtension, *_UNREAD_EXTENSIONS):
            continue  # this entry gives no verdict; a later one still may
        found = next(
            (
                ext
                for ext in extensions
                if ext.critical and ext.oid != CRLEntryExtensionOID.CERTIFICATE_ISSUER
            ),
            None,
        )
        if found is not None:
            verdict = f"{found.oid.dotted_string} on a revoked entry"
            break
    if len(_ENTRY_VERDICTS) >= _ENTRY_VERDICTS_MAX:
        _ENTRY_VERDICTS.clear()
    _ENTRY_VERDICTS[fingerprint] = verdict
    return verdict


def _selection(
    read: _CrlExtensions,
) -> tuple[bytes | None, bytes | None, frozenset[str]]:
    """What OpenSSL scores a CRL on besides time and issuer; :class:`CrlBlock` says why."""
    scope: bytes | None = None
    critical: set[str] = set()
    for ext in read.extensions:
        if ext.critical:
            critical.add(ext.oid.dotted_string)
        if isinstance(ext.value, x509.IssuingDistributionPoint):
            scope = ext.value.public_bytes()
    # The whole AKID: OpenSSL matches its issuer and serial to the CA too, when present. Its
    # bytes as the CRL carries them, since ``read.extensions`` can hold a rewritten serial.
    key_id = None if read.akid is None else read.akid.der
    return scope, key_id, frozenset(critical)


#: What a hop's CA list says about one CRL's signature. :class:`CrlSignature` gives each meaning.
CrlSignatureState = Literal["verified", "bad", "uncheckable", "unproven", "unlisted"]


@dataclass(frozen=True)
class CrlSignature:
    """What a hop's CA list says about the signature of one CRL in a file (vault BACKLOG #2905).

    ``where`` names the block and its issuer, for a message. ``state`` is one of five. A CA "fits"
    when its subject is the CRL's issuer name by :func:`_issuer_name_key` and it fits the CRL's
    Authority Key Identifier (:func:`_akid_fit`). That name test folds the case of ASCII letters,
    as OpenSSL's name comparison does, and is exact otherwise (vault BACKLOG #3543). Before it
    folded case, a listed CA whose name differed from the issuer's only in ASCII letter case read
    ``unlisted`` here, while OpenSSL took it for the issuer and judged peers by the CRL. Measured
    2026-10-13 on CPython 3.14.6 with OpenSSL 3.5.7: such a CRL, badly signed and naming that CA's
    key, started with the warning and then failed its handshake with ``CRL signature failure``.
    OpenSSL's comparison is looser than this one in at least one more way, which
    :func:`_issuer_name_key` names, so every text that describes ``unlisted`` must stay true of
    a CA OpenSSL takes for the issuer and this test does not.

    Where the CRL's key identifier equals some fitting CA's Subject Key Identifier, the CRL
    **names** that CA, and only the named CAs are judged; otherwise every fitting CA is. A
    fitting CA with no Subject Key Identifier then counts for nothing, whether its key verifies
    the CRL, does not, or cannot be checked (vault BACKLOG #4159, the reading of #2905 item 1
    decided 2026-10-26). Why, and the residuals where that refuses at start a CRL a handshake
    could pass, are stated once, in
    ``docs/CONFIGURATION.md``, in the paragraph that starts "Why a CA with no subject key
    identifier counts for nothing there".

    * ``verified``: a CA that is judged verifies the CRL.
    * ``bad``: **proven** badly signed. The CRL names a fitting CA, and every named CA was checked
      and its key does not verify the CRL. The CRL names that key, and that key did not sign it.
    * ``uncheckable``: no judged CA verifies, and some judged CA could not be checked: one the CRL
      names, or, where it names none, any fitting CA. "Cannot check" is not "does not verify"
      (:func:`_verifies`). It covers at least an RSA signature over SHA-1 that a judged CA did
      make, which a start loads with a warning and the reload holds back until a restart, except
      where :attr:`without_crl_sign` refuses it on a whole-chain hop; a
      forged one that names a listed CA's key of the signature's kind is ``bad``.
      ``docs/CONFIGURATION.md`` states that trade-off, in the bullet on a signature the engine
      cannot check.
    * ``unproven``: every fitting CA was checked and none verifies, but the CRL names none of them
      by key identifier. A CRL with no key identifier fits every CA of that name. So a CA that
      renewed its key reads this way, while the peer's own chain may still carry the CA that
      signed the CRL. That is read from OpenSSL's source, which takes a CRL's issuer from the
      peer's chain. It is not measured for every chain shape.
    * ``unlisted``: no listed CA fits. An intermediate the peer sends in its handshake is never in
      the list, so this is the usual answer for that intermediate's CRL."""

    where: str
    state: CrlSignatureState
    #: True for a ``verified`` CRL whose every judged CA that verifies it carries a key usage
    #: without ``cRLSign``, and for an ``uncheckable`` one whose every judged CA the engine could
    #: not check does (vault BACKLOG #5896, RFC 5280 section 6.3.3). OpenSSL checks the issuer's
    #: key usage before the signature, so it then refuses every peer it judges by the CRL with
    #: 'key usage does not include CRL signing', whether or not the engine could check the
    #: signature. :func:`no_crl_sign` gives the words for each state.
    without_crl_sign: bool = False


def judge_crl_signatures(pem: bytes, ca_ders: Iterable[bytes]) -> Iterator[CrlSignature]:
    """The :class:`CrlSignature` of each CRL in ``pem`` against the CAs in ``ca_ders``, in file
    order, one at a time (vault BACKLOG #2905).

    OpenSSL checks a CRL's signature at the handshake, not when it loads the file. This is the
    engine's own check, for at least a start (``harden_crl_check``), the running-hop reload
    (:func:`crl_signature_finding`) and the expiry scan's check of a CRL in a CA file (BACKLOG
    #3512). A CA that ``cryptography`` cannot read is ignored
    (:data:`_UNREADABLE_CA`): it cannot be shown to be an issuer, and a trust store may hold one
    that OpenSSL loads. Before vault BACKLOG #2905 such a CA raised out of the reload's check,
    which then retried every pass. ``pem`` must be bytes :func:`judge_every_crl` accepted; a
    block that does not parse raises ``ValueError``."""
    cas: list[_ListedCa] = []
    for der in ca_ders:
        try:
            cas.append(_listed_ca(der))
        except _UNREADABLE_CA:
            continue
    blocks = list(_crl_blocks(pem))
    for index, block in enumerate(blocks, start=1):
        crl = x509.load_pem_x509_crl(block)
        issuer = quoted_issuer(crl.issuer.rfc4514_string())
        state = _signature_state(crl, cas)
        yield CrlSignature(
            f"CRL block {index} of {len(blocks)} (issuer {issuer})",
            state,
            without_crl_sign=state in ("verified", "uncheckable")
            and _signed_without_crl_sign(crl, cas, state),
        )


#: The most characters of a CRL's quoted issuer name the signature check and the running-hop
#: reload put in a message (vault BACKLOG #3506). A name has no length bound of its own, and each
#: message that quotes it goes to the log or an exception.
_ISSUER_SHOWN = 200


def quoted_issuer(issuer: str) -> str:
    """``issuer`` quoted with ``repr``, whole, or cut so the quoted form holds at most
    :data:`_ISSUER_SHOWN` characters, escapes included. The note on how long the name is stays
    outside the quotes."""
    quoted = repr(issuer)
    if len(quoted) <= _ISSUER_SHOWN:
        return quoted
    # Cut the name, not its quoted form, so the quotes close and no escape is split.
    kept = _ISSUER_SHOWN
    while len(quoted := repr(issuer[:kept])) > _ISSUER_SHOWN:
        kept -= 1
    return f"{quoted}... (cut: the name is {len(issuer)} characters)"


def san_othernames_intact(leaf_der: bytes | None) -> bool:
    """Whether every otherName in ``leaf_der``'s subjectAltName is one ``ssl`` can report whole
    (BACKLOG #4907). The caller records the answer under ``credential.OTHERNAMES_INTACT_KEY``.

    ``ssl.getpeercert()`` reports an otherName as the text OpenSSL prints for it, and that text
    stops at the value's first NUL (``credential.OTHERNAMES_INTACT_KEY`` has the measurement). So
    this is ``False`` when any otherName value, read as one DER TLV, cannot be read, does not fill
    the value exactly, or holds a zero byte in its content. It is also ``False`` when there is no
    DER, or the certificate or its subjectAltName cannot be read. Fail-closed: a zero byte inside a
    constructed value, or in a BMPString, counts too, though ``ssl`` reports either as
    ``othername:<unsupported>`` (measured), which names no one. That can only drop this
    certificate's otherNames, never admit one. ``True`` when there is no subjectAltName."""
    if not leaf_der:
        return False
    try:
        san = (
            x509.load_der_x509_certificate(leaf_der)
            .extensions.get_extension_for_class(x509.SubjectAlternativeName)
            .value
        )
        values = [name.value for name in san.get_values_for_type(x509.OtherName)]
    except x509.ExtensionNotFound:
        return True
    except (*_UNREADABLE_CA, x509.DuplicateExtension):
        return False
    for value in values:
        try:
            tlv = read_der_tlv(value, 0, len(value))
        except MalformedDer:
            return False
        if tlv.end != len(value) or 0 in value[tlv.start : tlv.end]:
            return False
    return True


def peer_othernames_intact(ssl_object: Any) -> bool:
    """:func:`san_othernames_intact` for the peer certificate of a TLS connection's ``ssl_object``.

    Never raises. Deliberately broad, as each caller's verified-issuer read beside it is: this runs
    on an unauthenticated path, where an escaping exception would skip the caller's audited
    refusal. A fault yields ``False``, which can only drop the peer's otherNames, and is logged by
    its type alone, since a certificate field can name a person."""
    try:
        return san_othernames_intact(ssl_object.getpeercert(binary_form=True))
    except Exception as exc:
        _log.warning(
            "could not read a peer certificate's otherNames; none of them is matched: %s",
            type(exc).__name__,
        )
        return False


def peer_subject(ssl_object: Any) -> str | None:
    """The RFC 4514 subject of a TLS connection's peer certificate, read from its DER, or ``None``
    when there is none or it cannot be read (vault BACKLOG #2607, the intake context).

    It runs after the listener admitted the peer, and the subject only names the peer, it decides
    nothing, so a certificate that cannot be read stores the message without it rather than drop
    it: ``ssl.SSLError``, and what ``cryptography`` raises for a certificate it cannot read, the
    :data:`_UNREADABLE_CA` tuple, which holds ``ValueError`` (a handshake not done is one too).
    An ``ssl_object`` with no ``getpeercert`` reads as no certificate. Any other exception is a
    defect and raises. A fault is logged by its type alone, since a subject can name a person."""
    getpeercert = getattr(ssl_object, "getpeercert", None)
    if getpeercert is None:
        return None
    try:
        der = getpeercert(binary_form=True)
        if not der:
            return None
        # A SAN-only leaf has an empty subject, which names nobody, so it reads as none.
        return x509.load_der_x509_certificate(der).subject.rfc4514_string() or None
    except (*_UNREADABLE_CA, ssl.SSLError) as exc:  # the tuple is defined below; read at call
        _log.warning(
            "could not read a peer certificate's subject; the message is stored without it: %s",
            type(exc).__name__,
        )
        return None


#: What ``cryptography`` raises, at least, for CRL extensions it cannot read, beside a duplicate
#: extension, which :func:`_crl_extensions` refuses itself: a general name it does not support,
#: such as an x400Address, and, where warnings are errors, a deprecation it warns of. Neither is a
#: ``ValueError``. :func:`judge_every_crl` says who refuses these by name (vault BACKLOG #3506).
_UNREAD_EXTENSIONS = (x509.UnsupportedGeneralNameType, CryptographyDeprecationWarning)

#: What ``cryptography`` raises for a CA certificate it cannot read, at least. A CA that raises
#: one is skipped by :func:`judge_crl_signatures`, alone. ``InvalidVersion`` comes from the
#: parse, and ``UnsupportedGeneralNameType`` from reading extensions; neither is a ``ValueError``.
#: ``CryptographyDeprecationWarning`` is raised only where warnings are errors. A CA whose serial
#: number is not positive no longer raises it, because :func:`_listed_ca` reads that CA without
#: the warning, and nor does a CRL whose Authority Key Identifier carries such a serial
#: (:func:`_crl_extensions`). It stays here for any other deprecation the parse warns of, so such
#: a CA is skipped alone rather than ending the whole judgment (vault BACKLOG #3506).
#: :func:`_signature_state` reads a CRL whose own extensions raise one of these as ``unlisted``.
#: :class:`IssuerIndex` also refuses a file holding a CA that raises one, and its ``issuer_of``
#: names no issuer for a client LEAF that raises one, so narrowing this tuple reaches both (BACKLOG
#: #4948). So does :func:`_signed_by`, which reads a CA whose authority key identifier match
#: raises one as not having signed that CRL, failing closed (vault BACKLOG #5627).
_UNREADABLE_CA = (ValueError, x509.InvalidVersion, *_UNREAD_EXTENSIONS)

#: One name as :func:`_issuer_name_key` compares it: per RDN, in order, the sorted attributes.
_NameKey = tuple[tuple[tuple[str, bool, str | bytes], ...], ...]


@dataclass(frozen=True)
class _ListedCa:
    """One CA from a hop's list, as :func:`_signature_state` reads it. ``serial`` is the serial
    number the certificate carries. ``cert`` can be a copy with its serial numbers rewritten
    (:func:`_listed_ca` says when), so it is read for its names, extensions and key only, never
    for its serial, its fingerprint or as the CA's identity."""

    name: _NameKey
    cert: x509.Certificate
    serial: int


def _listed_ca(der: bytes) -> _ListedCa:
    """The CA certificate ``der``, read for :func:`judge_crl_signatures` (vault BACKLOG #3506).

    **A serial number that is not positive is read without ``cryptography``'s warning.** At
    least some system roots carry serial 0, and some of those name it again in their own
    Authority Key Identifier. ``cryptography`` warns when it parses such a CA, when it reads the
    serial, and when it reads that extension, and where warnings are errors the warning is raised
    instead. That CA was then skipped, so a forged CRL naming its key read ``unlisted`` and loaded
    with a warning. Silencing the warning needs a change to the process's warning filters, and a
    start and a reload can run this on two threads at once. So instead the first byte of each
    such serial is rewritten to ``0x01`` in a copy of the bytes, which keeps the length and makes
    the number positive, and the copy is parsed. The real serial is kept in
    :attr:`_ListedCa.serial` for the Authority Key Identifier match. The copy's own signature is
    then wrong, which nothing here reads: the check uses the subject, the issuer, the Subject Key
    Identifier and the public key, and those bytes are unchanged. A serial that is not minimally
    encoded is left as it is, so the parse refuses it as before. ``cryptography`` says it will
    refuse such a serial outright in a later release; this reads the CA all the same."""
    spans = _der_serial_spans(der)
    if spans is None:  # not that shape: the parse judges it, and reads its serial
        ca = x509.load_der_x509_certificate(der)
        return _ListedCa(_issuer_name_key(ca.subject), ca, ca.serial_number)
    serial = int.from_bytes(der[slice(*spans[0])], "big", signed=True)
    ca = x509.load_der_x509_certificate(_positive_copy(der, spans))
    return _ListedCa(_issuer_name_key(ca.subject), ca, serial)


def _positive_copy(der: bytes, spans: list[tuple[int, int]]) -> bytes:
    """``der`` with the first byte of each INTEGER in ``spans`` that :func:`_not_positive` holds
    set to ``0x01``: the same length, and a positive number. The one rewrite rule the CA side
    (:func:`_listed_ca`) and the CRL side (:func:`_crl_extensions`) share."""
    for start, end in spans:
        if _not_positive(der[start:end]):
            der = der[:start] + b"\x01" + der[start + 1 :]
    return der


def _not_positive(content: bytes) -> bool:
    """Whether the INTEGER content ``content`` is zero, or negative and minimally encoded. A
    non-minimal one is left for the parse to refuse."""
    return content == b"\x00" or (
        content[0] >= 0x80 and not (content[0] == 0xFF and len(content) > 1 and content[1] >= 0x80)
    )


#: The Authority Key Identifier's OID, ``id-ce-authorityKeyIdentifier``, as the content of its
#: DER encoding.
_AKID_OID = bytes.fromhex("551d23")


def _der_serial_spans(der: bytes) -> list[tuple[int, int]] | None:
    """Where the serial numbers sit in the certificate ``der``, as content spans: its own first,
    then any its own Authority Key Identifier carries. ``None`` when the bytes do not have that
    shape; the parse then judges them. A TBSCertificate starts with an optional explicit
    version, tag ``[0]``, and then the serial, an INTEGER. Its extensions are under tag ``[3]``,
    and an Authority Key Identifier carries a serial under tag ``[2]``."""
    try:
        fields = _tbs_fields(der)
        if fields and fields[0].tag == 0xA0:
            fields = fields[1:]
        if not fields:
            return None
        serial = fields[0]
        if serial.tag != 0x02 or serial.start == serial.end:
            return None
        spans = [(serial.start, serial.end)]
        for field in fields:
            if field.tag == 0xA3:
                for value in _akid_values(der, field.start, field.end):
                    spans += _akid_serials(der, value)
    except MalformedDer:
        return None
    return spans


def _tbs_fields(der: bytes) -> list[DerTlv] | None:
    """The fields of the signed part of the certificate or CRL ``der``: a SEQUENCE whose first
    element, the TBSCertificate or TBSCertList, is a SEQUENCE. ``None`` when the bytes do not
    have that shape. Raises :class:`MalformedDer` when they do not parse as DER."""
    outer = read_der_tlv(der, 0, len(der))
    tbs = read_der_tlv(der, outer.start, outer.end)
    if (outer.tag, tbs.tag) != (0x30, 0x30):
        return None
    return der_children(der, tbs)


def _akid_values(der: bytes, start: int, end: int) -> list[tuple[int, int]]:
    """Where each Authority Key Identifier sits in the explicitly tagged extensions whose content
    is ``der[start:end]``, a certificate's ``[3]`` or a CRL's ``[0]``, as the content span of its
    ``extnValue``. Raises :class:`MalformedDer` when the bytes do not have that shape."""
    found: list[tuple[int, int]] = []
    for extension in der_children(der, read_der_tlv(der, start, end)):
        parts = der_children(der, extension)
        if len(parts) >= 2 and der[parts[0].start : parts[0].end] == _AKID_OID:
            found.append((parts[-1].start, parts[-1].end))
    return found


def _akid_serials(der: bytes, value: tuple[int, int]) -> list[tuple[int, int]]:
    """The content spans of the serial, tag ``[2]``, in the Authority Key Identifier whose
    ``extnValue`` content is ``value``. Raises :class:`MalformedDer` when the bytes do not parse."""
    akid = read_der_tlv(der, *value)
    return [
        (part.start, part.end)
        for part in der_children(der, akid)
        if part.tag == 0x82 and part.start < part.end
    ]


@dataclass(frozen=True)
class _CrlAkid:
    """A CRL's own Authority Key Identifier, read once per CRL for :func:`_akid_fit` (vault
    BACKLOG #3506). ``serial`` is the serial the CRL carries, ``issuers`` the directory names it
    carries in :func:`_issuer_name_key` form, and ``der`` its value. ``der`` is the bytes the CRL
    carries wherever :func:`_crl_akid_spans` finds them, and ``cryptography``'s encoding of the
    value only where it does not."""

    key_identifier: bytes | None
    serial: int | None
    issuers: frozenset[_NameKey]
    der: bytes


@dataclass(frozen=True)
class _CrlExtensions:
    """A CRL's extensions, as :func:`_crl_extensions` reads them. ``extensions`` can come from a
    copy with its Authority Key Identifier's serial rewritten, so the AKID is read from ``akid``,
    never from ``extensions``. ``akid`` is ``None`` when the CRL carries none."""

    extensions: x509.Extensions
    akid: _CrlAkid | None


def _crl_extensions(crl: x509.CertificateRevocationList) -> _CrlExtensions:
    """``crl``'s extensions, read without ``cryptography``'s warning about a serial number that is
    not positive (vault BACKLOG #3506). **It encodes the CRL's DER again**, which costs more than
    the parse on a long CRL: measured 2026-10-27 on Windows, CPython 3.14, ``cryptography``
    50.0.2, about 28 ms for a 2.9 MB CRL of 100,000 entries, against about 16 ms to parse it.
    :func:`judge_every_crl` pays that for every CRL, beside the encode its fingerprint takes.
    :func:`_signature_state` pays it only for a CRL some listed CA is named for.

    A CRL's Authority Key Identifier can carry its CA's serial, and a CRL from a root with serial
    0 can carry 0 there. ``cryptography`` warns when it reads that extension, and where warnings
    are errors the warning is raised instead: a start then failed with that raw warning, and the
    signature check read such a CRL as ``unlisted``. So the serial is rewritten in a copy of the
    DER (:func:`_positive_copy`), as :func:`_listed_ca` does for a CA, and the copy's extensions
    are read. The CRL itself is left as it is, so its signature and fingerprint are read from the
    real bytes, and the AKID's serial and encoding are taken from them too. A serial that is not
    minimally encoded is left for the parse to refuse.

    **Raises ``ValueError`` for a duplicate extension**, so :func:`judge_every_crl` refuses the
    block by name. Other extensions ``cryptography`` cannot read raise as it raised them
    (:data:`_UNREAD_EXTENSIONS`), and :func:`judge_every_crl` says which callers refuse those by
    name."""
    der = crl.public_bytes(serialization.Encoding.DER)
    found = _crl_akid_spans(der)
    copy = der if found is None else _positive_copy(der, found[1])
    try:
        extensions = crl.extensions if copy == der else x509.load_der_x509_crl(copy).extensions
        akid = extensions.get_extension_for_class(x509.AuthorityKeyIdentifier).value
    except x509.ExtensionNotFound:
        return _CrlExtensions(extensions, None)
    except x509.DuplicateExtension as exc:
        raise ValueError(f"the CRL carries a duplicate extension: {exc}") from exc
    serial = akid.authority_cert_serial_number
    raw = akid.public_bytes()
    if found is not None:
        value, serials = found
        raw = der[slice(*value)]
        if copy != der:  # the parsed serial is the copy's
            serial = int.from_bytes(der[slice(*serials[0])], "big", signed=True)
    issuers = frozenset(
        _issuer_name_key(name.value)
        for name in akid.authority_cert_issuer or ()
        if isinstance(name, x509.DirectoryName)
    )
    return _CrlExtensions(extensions, _CrlAkid(akid.key_identifier, serial, issuers, raw))


def _crl_akid_spans(der: bytes) -> tuple[tuple[int, int], list[tuple[int, int]]] | None:
    """Where the CRL ``der``'s own Authority Key Identifier sits, as the content span of its
    ``extnValue``, and the content spans of the serials it carries. ``None`` when it carries
    none, carries more than one, or the bytes do not have that shape; the parse then judges
    them. A TBSCertList's extensions are under tag ``[0]``."""
    try:
        fields = _tbs_fields(der)
        if fields is None:
            return None
        values = [
            value
            for field in fields
            if field.tag == 0xA0
            for value in _akid_values(der, field.start, field.end)
        ]
        if len(values) != 1:
            return None
        return values[0], _akid_serials(der, values[0])
    except MalformedDer:
        return None


#: The 26 ASCII capitals to their lower case, and no other character.
_ASCII_FOLD = str.maketrans(string.ascii_uppercase, string.ascii_lowercase)


def _issuer_name_key(name: x509.Name) -> _NameKey:
    """``name`` in the form :func:`_signature_state` compares a CRL issuer with a CA subject in
    (vault BACKLOG #3543).

    It is ``cryptography``'s own comparison with one change: **the case of ASCII letters is
    folded**, because OpenSSL folds it. OpenSSL compares names by a canonical form. For letters,
    that form lowers ``A`` to ``Z`` and leaves every other letter as it is; it treats white space
    and string types in ways of its own, as the last paragraph says. So a listed CA named
    ``CN=Partner CA`` is the issuer of a CRL from ``CN=PARTNER CA``. Matched exactly, that CA
    read as unlisted, so a badly signed CRL naming its key started with a warning and failed at
    the handshake.

    **Nothing else is loosened, and RFC 5280 is not followed where it reaches further.** Its
    name matching folds case beyond ASCII and maps characters (LDAP StringPrep). OpenSSL does
    neither, and a match looser than OpenSSL's would refuse a start for a CRL OpenSSL never
    judges that CA's peers by. So a letter outside ASCII is compared exactly, as OpenSSL compares
    it. Attributes in one RDN are compared as a multiset, as both do.

    **Where this still differs from OpenSSL, at least.** OpenSSL is looser about white space: it
    drops it around a value, measured on OpenSSL 3.5.7, and by its source collapses a run of it
    to one space. This does not, so a CA whose name differs only there reads ``unlisted``, the
    warning arm, while OpenSSL judges its peers by the CRL. Folding that too would close the same
    gap for spacing; it is left open on purpose, as a change of its own. This is looser about
    string type: ``cryptography`` ignores it, while OpenSSL ignores it only for the text types
    (UTF8String, PrintableString, T61String, IA5String, VisibleString, BMPString,
    UniversalString), by its source. So a value in another type, such as a NumericString, can
    match here where OpenSSL sees another name, and a start can refuse a CRL OpenSSL would not
    judge that CA's peers by. That fails closed, at a start, and names the file."""
    return tuple(tuple(sorted(map(_attribute_key, rdn))) for rdn in name.rdns)


def _attribute_key(attribute: x509.NameAttribute[str | bytes]) -> tuple[str, bool, str | bytes]:
    """One attribute as :func:`_issuer_name_key` compares it. The flag keeps a ``bytes`` value
    (``x500UniqueIdentifier``) from being ordered against a ``str`` one."""
    value = attribute.value
    folded = value.translate(_ASCII_FOLD) if isinstance(value, str) else value
    return attribute.oid.dotted_string, isinstance(value, bytes), folded


#: One issuer name as :func:`_crl_issuer_key` gives it: per RDN, in order, the sorted attributes,
#: each its OID, a string tag (0 for text) and its value.
CrlIssuerKey = tuple[tuple[tuple[str, int, str | bytes], ...], ...]

#: The ASN.1 tags of the string types OpenSSL compares as text (``ASN1_MASK_CANON`` in its
#: source): UTF8String, PrintableString, T61String, IA5String, VisibleString, UniversalString
#: and BMPString.
_OPENSSL_TEXT_TAGS = frozenset({12, 19, 20, 22, 26, 28, 30})

#: The text types OpenSSL reads one byte to a character, as Latin-1: PrintableString,
#: T61String, IA5String and VisibleString. ``cryptography`` decodes their bytes as UTF-8.
_OPENSSL_LATIN1_TAGS = frozenset({19, 20, 22, 26})


def _crl_issuer_key(name: x509.Name) -> CrlIssuerKey:
    """``name`` as :class:`CrlBlock` groups CRLs by issuer (vault BACKLOG #3755).

    OpenSSL compares names by a canonical form, and this follows it in at least three ways. A
    value in a text type has its ASCII letter case folded, and its text type is dropped. A value
    in a one-byte text type, such as a T61String, is read as Latin-1, as OpenSSL reads it.
    A value in any other type keeps its type and is compared exactly, because OpenSSL does not
    fold it. So ``CN=Partner CA`` and ``CN=PARTNER CA`` are one issuer. A case change outside
    ASCII, or in a NumericString, is another issuer.

    Grouped by the exact text before, a replacement CRL whose issuer differed only in ASCII case
    was refused as superseding nothing. Grouped looser than OpenSSL, a reload records a file as
    applied while the hop goes on checking the CRL it held. Folding case in a NumericString did
    that, and so did taking ``cryptography``'s UTF-8 reading of a T61String.

    **Where this still differs from OpenSSL, at least.** White space is compared exactly, as
    :func:`_issuer_name_key` records. Two names OpenSSL takes for one issuer then group apart.
    That gap is safe: a reload asks for a restart, and a start can refuse a future CRL beside a
    current one.

    **It reads a private attribute.** The string type comes from ``cryptography``'s
    ``NameAttribute._type``. If a release drops it, every CRL is refused. A start and a reload
    name that cause. The expiry monitor's check of a CA file says only that it cannot judge the
    CRL. The namesake warning's self-signed read (:func:`_self_issued`) can no longer compare
    names: a CA with a namesake, in which no other fault is found and whose own authority key
    identifier is missing or carries no key identifier, gets the warning that the engine cannot
    compare them. Comparing the exact text instead would reopen the T61String gap with no sign.

    **Latin-1 here covers UTF-8 bytes only.** A one-byte text type whose bytes are not valid
    UTF-8 already fails ``cryptography``'s parse, so the file is refused. A certificate's issuer,
    which :func:`_strict_ca_faults` reads, is parsed only when it is read, so there the read raises
    and the caller handles it: the certificate itself loads."""
    return tuple(tuple(sorted(map(_crl_attribute_key, rdn))) for rdn in name.rdns)


def _crl_attribute_key(attribute: x509.NameAttribute[str | bytes]) -> tuple[str, int, str | bytes]:
    """One attribute as :func:`_crl_issuer_key` compares it. One tag holds one value type, so a
    ``bytes`` value is never ordered against a ``str`` one."""
    kind = getattr(attribute, "_type", None)
    tag = getattr(kind, "value", kind)
    if not isinstance(tag, int):
        raise ValueError(
            "the installed cryptography package no longer exposes the string type of an issuer "
            "name, so the engine cannot group CRLs by issuer as OpenSSL does. This is an engine "
            "defect, not a fault in the file"
        )
    value = attribute.value
    if tag in _OPENSSL_TEXT_TAGS and isinstance(value, str):
        if tag in _OPENSSL_LATIN1_TAGS:
            # Never ``encode("latin-1")``: it raises above U+00FF, so it would refuse a valid CRL.
            value = value.encode("utf-8").decode("latin-1")
        return attribute.oid.dotted_string, 0, value.translate(_ASCII_FOLD)
    return attribute.oid.dotted_string, tag, value


def _judged_cas(
    crl: x509.CertificateRevocationList, cas: list[_ListedCa]
) -> tuple[list[x509.Certificate], bool]:
    """The CAs of ``cas`` that :func:`_signature_state` judges ``crl`` by, and whether the CRL
    names their key. Empty when no listed CA fits, the ``unlisted`` state."""
    issuer = _issuer_name_key(crl.issuer)
    named_cas = [ca for ca in cas if ca.name == issuer]
    if not named_cas:
        return [], False  # the usual case for an intermediate's CRL: its extensions go unread
    try:
        akid = _crl_extensions(crl).akid  # once per CRL, not once per CA
    except _UNREADABLE_CA:
        return [], False  # its extensions do not read: no CA is shown to fit
    fitting: list[x509.Certificate] = []
    named: list[x509.Certificate] = []  # the fitting CAs whose key the CRL names
    for ca in named_cas:
        try:
            names_key = _akid_fit(akid, ca)
        except _UNREADABLE_CA:
            continue  # the CA's extensions or its issuer name do not read: not shown to fit
        if names_key is not None:
            fitting.append(ca.cert)
            if names_key:
                named.append(ca.cert)
    # Where the CRL names a key, _akid_fit drops a CA whose identifier differs, so a fitting CA it
    # does not name carries none. Only the named CAs are tried then, whatever the other's key
    # would say, and whatever the CA-file order (vault BACKLOG #4159); CrlSignature says why.
    return (named, True) if named else (fitting, False)


def _signature_state(
    crl: x509.CertificateRevocationList, cas: list[_ListedCa]
) -> CrlSignatureState:
    """Which :class:`CrlSignature` state ``cas`` gives ``crl``."""
    judged, named = _judged_cas(crl, cas)
    if not judged:
        return "unlisted"
    unchecked = False
    for cert in judged:
        answer = _verifies(crl, cert)
        if answer:
            return "verified"
        unchecked = unchecked or answer is None
    if unchecked:
        return "uncheckable"
    return "bad" if named else "unproven"


def _may_sign_crls(ca: x509.Certificate) -> bool:
    """False only when ``ca`` carries a key usage extension without ``cRLSign``, the case OpenSSL
    refuses; a CA with no key usage, or one whose key usage does not read, is not proven unable."""
    try:
        return ca.extensions.get_extension_for_class(x509.KeyUsage).value.crl_sign
    except (x509.ExtensionNotFound, x509.DuplicateExtension, *_UNREADABLE_CA):
        return True


def _signed_without_crl_sign(
    crl: x509.CertificateRevocationList, cas: list[_ListedCa], state: CrlSignatureState
) -> bool:
    """Whether ``crl``, in ``state`` ``verified`` or ``uncheckable``, has some judged CA that may
    have signed it and every such CA may not sign CRLs (:attr:`CrlSignature.without_crl_sign`).
    For ``verified`` those are the CAs whose key verifies it; for ``uncheckable``, which no judged
    CA verifies, the CAs the engine could not check, since a CA proven not to have signed it is
    not its signer. Only where a listed CA of the CRL's issuer name may not sign CRLs are the
    judged CAs found and their signatures checked again, so a CA list whose CAs of that name all
    carry ``cRLSign``, or no key usage, pays only the name comparison."""
    issuer = _issuer_name_key(crl.issuer)
    if all(_may_sign_crls(ca.cert) for ca in cas if ca.name == issuer):
        return False
    judged, _ = _judged_cas(crl, cas)
    signs: bool | None = True if state == "verified" else None
    signers = [ca for ca in judged if _verifies(crl, ca) is signs]
    return bool(signers) and not any(map(_may_sign_crls, signers))


#: Why a CRL reads :class:`CrlSignature` state ``unlisted``, for a start's warning and a reload's
#: refusal alike. It says what the engine did, not what the CA list holds: a listed CA whose name
#: differs from the issuer's only in white space reads ``unlisted`` too, and OpenSSL can still use
#: that CA (:func:`_issuer_name_key` says why).
UNLISTED_SIGNATURE = (
    "the engine matched it to no CA certificate this hop lists (it compares the issuer name "
    "with the case of ASCII letters folded, as OpenSSL does, and white space exactly, and then "
    "the CRL's authority key identifier, where it carries one)"
)

#: Why the engine could not confirm a CRL's signature against a CA it matched, by
#: :class:`CrlSignature` state, for a start's warning and a reload's refusal alike, so the two
#: cannot drift apart (vault BACKLOG #3506). ``unlisted`` has its own words,
#: :data:`UNLISTED_SIGNATURE`.
UNCONFIRMED_SIGNATURE: dict[CrlSignatureState, str] = {
    "unproven": (
        "a listed CA has that name, ASCII letter case aside, and its key does not "
        "verify the CRL, but the CRL does not "
        "name that CA's key, so a renewed CA key could explain it"
    ),
    "uncheckable": (
        "the engine cannot check its signature with the key of a listed CA that fits it and whose "
        "key the CRL names by key identifier or, where it names no such CA's key, with the key of "
        "some listed CA that fits it"
    ),
}

#: What a whole-chain build's refusal, and a leaf build's WARNING, say of a CRL whose
#: :attr:`CrlSignature.without_crl_sign` is set, after the block (vault BACKLOG #5896).
NO_CRL_SIGN = (
    "is signed by a CA certificate this hop trusts whose key usage does not include cRLSign. A "
    "handshake whose chain runs through that CA and that OpenSSL judges by this CRL fails with "
    "'key usage does not include CRL signing'"
)

#: :data:`NO_CRL_SIGN`'s words for a CRL in state ``uncheckable``, whose signature the engine
#: could not check, so it does not say the CA signed it (vault BACKLOG #5896).
NO_CRL_SIGN_UNCHECKED = (
    "fits a CA certificate this hop trusts whose key usage does not include cRLSign, and the "
    "engine cannot check its signature with that CA's key. OpenSSL checks that key usage before "
    "the signature, so a handshake whose chain runs through that CA and that OpenSSL judges by "
    "this CRL fails with 'key usage does not include CRL signing'"
)


def no_crl_sign(signature: CrlSignature) -> str:
    """What a refusal, a warning or a reload says of ``signature``, one whose
    :attr:`CrlSignature.without_crl_sign` is set, after the block."""
    return NO_CRL_SIGN if signature.state == "verified" else NO_CRL_SIGN_UNCHECKED


def no_crl_sign_finding(pem: bytes, ca_ders: Iterable[bytes]) -> CrlSignatureFinding | None:
    """The first CRL in ``pem`` whose :attr:`CrlSignature.without_crl_sign` is set against the
    CAs in ``ca_ders``, as a :class:`CrlSignatureFinding`, or ``None`` (vault BACKLOG #5896). The
    running-hop reload asks this of a whole-chain hop, where a start refuses that CRL, so the two
    apply one rule. It judges the blocks as :func:`judge_crl_signatures` does. Where that judgment
    fails part way, it logs a WARNING and answers from the blocks judged before the failure. The
    reload asks it only after :func:`crl_signature_finding` returned, so a failure that one
    raises still reaches the reload as a retry, where a start would refuse on a cRLSign block
    judged before it."""
    try:
        for signature in judge_crl_signatures(pem, ca_ders):
            if signature.without_crl_sign:
                why = f"{signature.where} {no_crl_sign(signature)}"
                return CrlSignatureFinding(why, signature.state)
    except Exception:  # not a verdict; a start's check catches it as broadly
        _log.warning("cRLSign check: the CRL signature judgment failed part way", exc_info=True)
    return None


#: What a start's refusal and a reload's refusal say of a CRL in state ``bad``, after the block
#: or the CRL it names, so the two cannot drift apart (vault BACKLOG #3506).
PROVEN_BAD_SIGNATURE = (
    "names the key of a CA certificate this hop trusts, and that key does not verify the CRL's "
    "signature. A handshake whose chain runs through that CA and that OpenSSL judges by this CRL "
    "fails with 'CRL signature failure'"
)


@dataclass(frozen=True)
class CrlSignatureFinding:
    """What a hop's CA list says against one CRL of a file, the one
    :func:`crl_signature_finding` reports (vault BACKLOG #3506), or the one
    :func:`no_crl_sign_finding` reports. ``state`` is the block's :class:`CrlSignature` state,
    never ``verified`` from :func:`crl_signature_finding`, and ``why`` names the block and says
    what was found, for a message."""

    why: str
    state: CrlSignatureState


def _finding(signature: CrlSignature) -> CrlSignatureFinding:
    """The :class:`CrlSignatureFinding` for ``signature``, in the words a start uses too."""
    if signature.state == "bad":
        why = f"the CRL {PROVEN_BAD_SIGNATURE}"
    elif signature.state == "unlisted":
        why = UNLISTED_SIGNATURE
    else:
        why = (
            f"the engine could not confirm its signature: {UNCONFIRMED_SIGNATURE[signature.state]}"
        )
    return CrlSignatureFinding(f"{signature.where}: {why}", signature.state)


def crl_signature_finding(pem: bytes, ca_ders: Iterable[bytes]) -> CrlSignatureFinding | None:
    """The :class:`CrlSignatureFinding` that holds the CRLs in ``pem`` back against the CAs in
    ``ca_ders``, or ``None`` when each CRL is verified (vault BACKLOG #3506).

    The running-hop reload calls this before a live load, because a load cannot be undone
    (BACKLOG #299), and OpenSSL checks a CRL's signature only at the handshake. So OpenSSL itself
    loads a CRL with the right issuer name and Authority Key Identifier but a bad signature, and
    then every handshake it judges fails with ``CRL signature failure``.

    It reads the blocks in file order and returns at the first one that a listed CA fits and no CA
    judged verifies (:class:`CrlSignature` says which CAs are judged): state ``bad``, ``unproven``
    or ``uncheckable``. It judges no block after that one,
    so a stronger finding later in the file is not reported. A block no listed CA fits,
    ``unlisted``, does not stop it: the first such block is reported only when the file holds no
    block of those three states. That is the walk the reload made before vault BACKLOG #3506, so
    it looks at the same blocks. What changed is that the state is kept, so the reload can tell a
    CRL proven badly signed, a file to fix, from one it could not confirm, which can be right, as
    after a CA renews its key. Before #3506 the reload read one flag that folded those three
    states together.

    **It does not judge cRLSign**, which a start refuses on a whole-chain hop and only warns of
    on a leaf hop (vault BACKLOG #5896, :attr:`CrlSignature.without_crl_sign`): a verified CRL
    from such a CA reads as no finding here. The reload asks :func:`no_crl_sign_finding` of a
    whole-chain hop for that.

    **Otherwise it holds back more than a start refuses (vault BACKLOG #2905).** A start refuses only
    ``bad``, the proven case, and loads ``unproven`` and ``uncheckable`` with a warning. So the
    reload holds back some files that a start would load, at least a genuine SHA-1 CRL from a
    judged CA, whose revocations then wait for a restart (the ``uncheckable`` state says why).

    An error the check raises on a block it reaches is raised, even after an ``unlisted`` block,
    and the reload then refuses that hop with ``retry``. A CA that does not parse is ignored.
    ``pem`` must be bytes :func:`judge_every_crl` accepted; a block that does not parse raises
    ``ValueError``."""
    unlisted: CrlSignature | None = None
    for signature in judge_crl_signatures(pem, ca_ders):
        if signature.state == "verified":
            continue
        if signature.state != "unlisted":
            return _finding(signature)
        # Go on: a block a listed CA fits and does not verify is the finding to report.
        unlisted = unlisted or signature
    return None if unlisted is None else _finding(unlisted)


def _akid_fit(akid: _CrlAkid | None, listed: _ListedCa) -> bool | None:
    """How the CA ``listed`` fits a CRL's Authority Key Identifier ``akid``, the way OpenSSL's
    ``X509_check_akid`` matches one: each part the AKID carries must match the CA. ``None`` when
    it does not fit.

    When it fits, the answer is whether the CRL **names the CA's key**: the AKID carries a key
    identifier, the CA carries a Subject Key Identifier, and the two are equal. A CRL with no
    AKID or no key identifier fits, and so does a CA with no Subject Key Identifier, but none of
    those names the key.

    **A CA whose extensions do not read, where the AKID needs them, raises** ``ValueError``, or
    another of :data:`_UNREADABLE_CA`, rather than reading as ruled out: OpenSSL skips the key
    identifier check where it reads no identifier, so the CRL may still be one it judges that
    CA's peers by. The serial number and the issuer name are matched first, so a CRL they rule
    the CA out of never reads its extensions. :func:`_signature_state` reads such a CA as not
    fitting that CRL, as it read ``None`` before, and :func:`_signed_by` as not having signed it
    (vault BACKLOG #5627)."""
    if akid is None:
        return False
    ca = listed.cert
    if akid.serial is not None and akid.serial != listed.serial:
        return None
    # By the name test the issuer match uses, since OpenSSL compares this name by the same
    # canonical form. OpenSSL reads only the first directory name here; any one counts here,
    # as it did before vault BACKLOG #3543.
    if akid.issuers and _issuer_name_key(ca.issuer) not in akid.issuers:
        return None
    names_key = False
    if akid.key_identifier is not None:
        try:
            ski = ca.extensions.get_extension_for_class(x509.SubjectKeyIdentifier).value.digest
        except x509.ExtensionNotFound:
            ski = None
        except x509.DuplicateExtension as exc:
            raise ValueError(f"the CA's extensions do not read: {exc}") from exc
        if ski is not None:
            if ski != akid.key_identifier:
                return None
            names_key = True
    return names_key


def _verifies(crl: x509.CertificateRevocationList, ca: x509.Certificate) -> bool | None:
    """Whether ``ca``'s key verifies ``crl``: True, False when it is **proven** not to, and
    ``None`` when the engine cannot check (vault BACKLOG #2905).

    ``is_signature_valid`` answers False for a signature it cannot check as well as for one that
    fails, because it turns every error inside its own verification into False. So a False from
    it is not proof. The key is then asked directly (:func:`_verify_with`), and only its
    ``InvalidSignature`` counts as proof. Everything else is ``None``, "cannot check": a key or an
    algorithm ``cryptography`` does not support, a key of another kind than the signature, and a
    ``ValueError`` or ``TypeError`` from either call.

    **So is a signature the key accepts after ``is_signature_valid`` refused it**: the key accepts
    it, and the library's digest policy refuses it. Measured 2026-10-27 with ``cryptography``
    50.0.2 and OpenSSL 3.5.7: an RSA PKCS1v15 signature over SHA-1 that the CA did make reads
    ``None`` that way, and a forged one reads False. So a genuine SHA-1 CRL from a judged CA
    (:class:`CrlSignature`) reads ``uncheckable``: a start warns, and the running-hop reload
    holds it back, except on a whole-chain hop where :attr:`CrlSignature.without_crl_sign` refuses
    it. A forged one that names the CA's key still reads ``bad``. That is a
    trade-off; its cost and what it avoids are in ``docs/CONFIGURATION.md``, in the bullet on a
    signature the engine cannot check (vault BACKLOG #4159)."""
    try:
        key = ca.public_key()
        if crl.is_signature_valid(key):  # type: ignore[arg-type]
            return True
        _verify_with(key, crl)
    except InvalidSignature:
        return False
    except (ValueError, TypeError, UnsupportedAlgorithm):
        return None
    return None  # the key accepts what ``is_signature_valid`` refused, as for SHA-1 above


_DSA_SIGNATURES = frozenset(
    {
        x509.SignatureAlgorithmOID.DSA_WITH_SHA1,
        x509.SignatureAlgorithmOID.DSA_WITH_SHA224,
        x509.SignatureAlgorithmOID.DSA_WITH_SHA256,
        x509.SignatureAlgorithmOID.DSA_WITH_SHA384,
        x509.SignatureAlgorithmOID.DSA_WITH_SHA512,
    }
)


def _verify_with(key: object, crl: x509.CertificateRevocationList) -> None:
    """Verify ``crl``'s signature with ``key`` itself. Raises ``InvalidSignature`` when it fails,
    and ``UnsupportedAlgorithm`` when the key and the signature are not a pair this can check."""
    signature, signed = crl.signature, crl.tbs_certlist_bytes
    params = crl.signature_algorithm_parameters
    digest = crl.signature_hash_algorithm
    algorithm = crl.signature_algorithm_oid
    if (
        isinstance(key, rsa.RSAPublicKey)
        and digest is not None
        and isinstance(params, asymmetric_padding.PKCS1v15 | asymmetric_padding.PSS)
    ):
        key.verify(signature, signed, params, digest)
    elif isinstance(key, ec.EllipticCurvePublicKey) and isinstance(params, ec.ECDSA):
        key.verify(signature, signed, params)
    elif (
        isinstance(key, ed25519.Ed25519PublicKey)
        and algorithm == x509.SignatureAlgorithmOID.ED25519
    ) or (isinstance(key, ed448.Ed448PublicKey) and algorithm == x509.SignatureAlgorithmOID.ED448):
        key.verify(signature, signed)
    elif isinstance(key, dsa.DSAPublicKey) and digest is not None and algorithm in _DSA_SIGNATURES:
        key.verify(signature, signed, digest)
    else:
        raise UnsupportedAlgorithm(
            "the CA key and the CRL's signature are not a pair this can check"
        )


def _is_delta_crl(read: _CrlExtensions) -> bool:
    """Whether the CRL ``read`` came from carries a Delta CRL Indicator (RFC 5280 section 5.2.4).
    A duplicate extension already refused in :func:`_crl_extensions`."""
    return any(isinstance(ext.value, x509.DeltaCRLIndicator) for ext in read.extensions)


def soonest_crl(facts: list[CrlFacts]) -> CrlFacts:
    """The CRL in ``facts`` whose ``nextUpdate`` comes first. ``facts`` must not be empty.

    Every CRL counts, a superseded copy of an issuer's CRL included, so a stale copy left beside
    its replacement is judged stale. That can refuse a file OpenSSL would work with, and the fix is
    to remove the stale copy. The alternative, the latest ``nextUpdate`` per issuer, was measured to
    be worse: an older CRL with a longer window then stands in for a newer one that has lapsed, and
    OpenSSL falls back to the older CRL, which lacks the newer revocations."""
    return min(facts, key=lambda f: datetime.datetime.fromisoformat(f.next_update_iso))


_CRL_BEGIN = b"-----BEGIN X509 CRL-----"
_CRL_END = b"-----END X509 CRL-----"
_NO_CRL = "no CRL found in the supplied PEM (expected an 'X509 CRL' block)"


_UTF8_BOM = b"\xef\xbb\xbf"


def _begins_line(pem: bytes, at: int) -> bool:
    """Whether offset ``at`` of ``pem`` starts a line as OpenSSL reads one: the file's start or just
    after a LF, with at most one UTF-8 byte order mark before it."""
    if pem[at - len(_UTF8_BOM) : at] == _UTF8_BOM:
        at -= len(_UTF8_BOM)
    return at == 0 or pem[at - 1 : at] == b"\n"


def crl_pem_blocks(pem: bytes) -> list[bytes]:
    """Each ``X509 CRL`` block in ``pem`` that OpenSSL would load, in file order (:func:`_crl_blocks`
    says which). For a caller that must find or compare the CRLs inside a file that also holds
    certificates, such as a CA bundle (vault BACKLOG #2319)."""
    return list(_crl_blocks(pem))


def cas_without_own_crl(ca_ders: Iterable[bytes], crl_pem: bytes) -> list[tuple[str, int]]:
    """Each CA in ``ca_ders`` that ``crl_pem`` gives no CRL of its own, as its subject in RFC 4514
    form and its certificate's serial number (vault BACKLOG #5627). Under a whole-chain CRL check
    OpenSSL needs a loaded CA's own CRL for every certificate it issued, a leaf or an intermediate
    a client sends, so without it every client under that CA is refused.

    **A CA's candidates are the CRLs OpenSSL may judge its clients by**: those that carry its
    name and that its authority key identifier does not rule out (:func:`_akid_fit`). OpenSSL
    finds a CRL by name, so a CRL the CA's key signed under another name is no candidate. The
    name is compared by :func:`_openssl_name_key`, the engine's model of OpenSSL's comparison,
    white space folded, so a CRL whose issuer differs only in white space is a candidate, though
    :func:`_signature_state` reads it ``unlisted``. **A CA has a CRL of its own when it has at
    least one candidate and signed every one** (:func:`_signed_by`). Every one, since OpenSSL
    picks among them by its own score and by date: in a rollover that keeps the name under a new
    key, a CRL that names no key is a candidate for both CAs and one of them did not sign it.
    That is stricter than OpenSSL where the CA's own CRL would win the pick. Raises
    ``ValueError`` naming which file did not parse."""
    try:
        crls = [
            (crl, _openssl_name_key(crl.issuer), _crl_extensions(crl).akid)
            for crl in map(x509.load_pem_x509_crl, _crl_blocks(crl_pem))
        ]
    except _UNREADABLE_CA as exc:
        raise ValueError(f"a CRL block does not parse: {exc}") from exc
    missing: list[tuple[str, int]] = []
    for der in ca_ders:
        try:
            ca = _listed_ca(der)
            name = _openssl_name_key(ca.cert.subject)
        except _UNREADABLE_CA as exc:
            raise ValueError(f"a loaded client CA does not parse: {exc}") from exc
        verdicts = [
            verdict
            for crl, crl_name, akid in crls
            if crl_name == name and (verdict := _signed_by(crl, akid, ca)) is not None
        ]
        if not verdicts or not all(verdicts):
            missing.append((ca.cert.subject.rfc4514_string(), ca.serial))
    return missing


def cas_not_reaching_a_root(ca_ders: Iterable[bytes]) -> list[str]:
    """Each CA in ``ca_ders`` with no path through ``ca_ders`` to a self-signed root also in it,
    named with its serial number, sorted (vault BACKLOG #5511). Each link needs the issuer's key
    to verify the CA's signature, so a CA whose signature cannot be checked, or that does not
    parse, is listed too, failing closed."""
    named = []
    pending = []
    for index, der in enumerate(ca_ders, 1):
        try:
            pending.append(x509.load_der_x509_certificate(der))
        except _UNREADABLE_CA:
            named.append(f"CA certificate {index}, which does not parse")
    rooted = [cert for cert in pending if _directly_issued(cert, cert)]
    pending = [cert for cert in pending if cert not in rooted]
    # A fixed point: each pass roots every pending CA that a rooted CA issued.
    while reached := [c for c in pending if any(_directly_issued(c, r) for r in rooted)]:
        rooted.extend(reached)
        pending = [cert for cert in pending if cert not in reached]
    named.extend(
        f"{quoted_issuer(cert.subject.rfc4514_string())} (serial number {cert.serial_number:#x})"
        for cert in pending
    )
    return sorted(named)


#: The CA setting an outbound whole-chain hop loads its CAs from, as a refusal names it.
_OUTBOUND_CA_SETTINGS = (
    "such as a connection's tls_ca_file, [alerts].email_tls_ca_file, or "
    "[tls].internal_ca_file under trust_anchor_mode = 'pinned'"
)

#: The no-partner-TLS case of an outbound whole-chain refusal (vault BACKLOG #5511): a connection
#: whose url is http, or a REST connection with ech_egress, sending through its ech_sidecar, makes
#: no TLS connection of the engine's own to the partner, yet the engine still builds an https handler for it from its trust
#: anchor, so the same rules apply. This refusal and the rooted-CA refusals in tls_policy carry it.
OUTBOUND_NO_PARTNER_TLS_CASE = (
    "A connection with an http url, or a REST connection with ech_egress, sending through its "
    "ech_sidecar, makes no TLS connection of the engine's own to the partner, so no CRL is checked against the partner "
    "there, but the engine still builds an https handler for that connection from its trust "
    "anchor, and these rules apply to it"
)


class OwnCrlChainHop(NamedTuple):
    """The settings of a hop in :data:`OWN_CRL_CHAIN_HOPS`, besides its CRL setting."""

    chain: str  # the opt-in whole-chain setting
    ca: str  # the CA setting whose CAs the start rule reads


#: The server-auth hops with a CRL setting of their own and an opt-in whole-chain check (vault
#: BACKLOG #5511): each hop's CRL setting, mapped to its chain setting and to the CA setting the
#: start rule reads its CAs from. Each chain setting is refused at load without both files, and
#: each builder refuses it with no CA, so the CAs come from the operator's own CA file and never
#: from the OS trust store.
OWN_CRL_CHAIN_HOPS: Mapping[str, OwnCrlChainHop] = {
    "[auth].oidc_tls_crl_file": OwnCrlChainHop(
        "[auth].oidc_tls_crl_check_chain", "[auth].oidc_tls_ca_cert_file"
    ),
    "[auth].ad_tls_crl_file": OwnCrlChainHop(
        "[auth].ad_tls_crl_check_chain", "[auth].ad_tls_ca_cert_file"
    ),
}


def own_crl_reason(
    ca_ders: Iterable[bytes],
    crl_pem: bytes,
    *,
    outbound: bool = False,
    setting: str | None = None,
) -> str | None:
    """Why a whole-chain CRL check on a hop listing ``ca_ders`` refuses ``crl_pem``, after the
    setting or the file, or ``None`` when every CA has a CRL of its own (vault BACKLOG #5627,
    #5511). A start and the running-hop reload both ask this, so the rule and its words are one.
    ``outbound`` words it for an outbound hop under ``[tls].crl_check_chain``, which on a hop
    that sends over TLS checks a server's chain against CAs from its own CA setting. A ``setting``
    in :data:`OWN_CRL_CHAIN_HOPS` words it for that hop's server chain, naming its own chain and
    CA settings, whatever ``outbound`` says."""
    try:
        missing = cas_without_own_crl(ca_ders, crl_pem)
    except ValueError as exc:
        own = OWN_CRL_CHAIN_HOPS.get(setting) if setting is not None else None
        if own is not None:
            return (
                f"it could not be checked against the CAs the hop loaded from {own.ca}: "
                f"{str(exc).replace('loaded client CA', 'loaded CA')}"
            )
        if outbound:
            return (
                "it could not be checked against the CAs the hop loaded from its CA setting, "
                f"{_OUTBOUND_CA_SETTINGS}: {str(exc).replace('loaded client CA', 'loaded CA')}"
            )
        return (
            "it could not be checked against the client CAs the hop loaded from its client-CA "
            f"setting, such as tls_ca_file or [api].tls_client_ca_file: {exc}"
        )
    return own_crl_refusal(missing, outbound=outbound, setting=setting) if missing else None


def own_crl_refusal(
    missing: Iterable[tuple[str, int]], *, outbound: bool = False, setting: str | None = None
) -> str:
    """What a start and the running-hop reload say of the CAs :func:`cas_without_own_crl` found,
    after the setting or the file, so the two cannot drift apart (vault BACKLOG #5627). Each CA is
    named with its serial number, since two CAs can share a name, in one order whatever order the
    caller read them in. ``outbound`` and ``setting`` are :func:`own_crl_reason`'s."""
    named = ", ".join(
        f"{quoted_issuer(subject)} (serial number {serial:#x})"
        for subject, serial in sorted(missing)
    )
    own = OWN_CRL_CHAIN_HOPS.get(setting) if setting is not None else None
    if own is not None:
        who = f"the CA(s) {named}, loaded from {own.ca},"
        peers = "servers"
        checked = f"{own.chain} checks the whole server chain against this file"
        http_case = ""
    elif outbound:
        who = f"the CA(s) {named}, loaded from this hop's CA setting ({_OUTBOUND_CA_SETTINGS}),"
        peers = "servers"
        checked = (
            "[tls].crl_check_chain checks the whole server chain against this file on a hop "
            "that sends to its server over TLS"
        )
        http_case = f"{OUTBOUND_NO_PARTNER_TLS_CASE}. "
    else:
        who = f"the loaded client CA(s) {named}"
        peers = "clients"
        checked = "The whole client chain is checked against this file"
        http_case = ""
    return (
        f"{who} have no CRL of their own in it. Each needs a CRL that "
        "carries its name and that its key signed, and every other CRL under its name that it "
        f"fits must be signed by it too, since OpenSSL may judge its {peers} by any of them. "
        f"{checked}, so every {peers[:-1]} under such a CA would "
        f"be refused. {http_case}Add each one's CRL. Where two loaded CAs share a name, give each CRL an "
        "authority key identifier that rules the other CA out: one naming the signing CA's key "
        "separates two CAs that each carry a subject key identifier, and one naming the signing "
        "CA's issuer and serial number separates two CAs unless they share both. A CA with no "
        "subject key identifier fits every CRL whose authority key identifier names a key alone, "
        "so beside another CA of its name it stays refused until that CA's CRLs also name their "
        "signer's issuer and serial number, or it is reissued with a subject key identifier. A "
        "CRL under a CA's name also counts as not its own where the engine cannot read the CA's "
        "certificate well enough to match that CRL's authority key identifier against it: "
        "reissue such a CA"
    )


def _signed_by(
    crl: x509.CertificateRevocationList, akid: _CrlAkid | None, ca: _ListedCa
) -> bool | None:
    """Whether ``ca``, which carries ``crl``'s issuer name, signed it: ``None`` when the CRL's
    Authority Key Identifier ``akid`` rules the CA out (:func:`_akid_fit`), so the CRL is no
    candidate for it.

    **A CA whose AKID fit raises one of** :data:`_UNREADABLE_CA` **is False, fail closed**, as
    :func:`_signature_state` credits such a CA with no CRL. The engine cannot rule the CRL out as
    a candidate OpenSSL may judge the CA's clients by, nor show it is the CA's own, so whatever the
    CA's key says, the CA has no CRL of its own.

    Otherwise True when the CA's key verifies the CRL, or when the engine cannot check the
    signature and the CRL names the CA's key by key identifier, which a start loads with a warning
    (``uncheckable``). A signature that cannot be checked proves nothing where no key is named,
    since a key of another kind than the signature cannot check it either, so that is False."""
    try:
        names_key = _akid_fit(akid, ca)
    except _UNREADABLE_CA:
        return False
    if names_key is None:
        return None
    verified = _verifies(crl, ca.cert)
    return verified is True or (verified is None and names_key)


def _crl_blocks(pem: bytes) -> Iterator[bytes]:
    """Yield each ``X509 CRL`` PEM block in ``pem`` whose BEGIN marker starts a line, in file order.

    **OpenSSL skips a block whose BEGIN marker does not start a line** (BACKLOG #299). This is the
    one place that measurement is recorded. On CPython 3.14.6 / OpenSSL 3.5.7, through
    ``load_verify_locations(cafile=)``, at least these were measured. Skipped: a marker after a
    space, a tab, other text, a lone CR, or two byte order marks. Loaded: a marker after one UTF-8
    byte order mark at a line start, trailing spaces on the BEGIN line, and CRLF line ends. A parser
    that counted a skipped block would judge a CRL the context never holds.

    This models that rule; it is not OpenSSL's reader. OpenSSL splits a line longer than its buffer,
    so a marker after 254 bytes of text on one line was measured to load. Such a file is refused
    here, which fails closed. The authority is what OpenSSL loads, which
    :func:`messagefoundry.config.tls_policy.crl_scratch_context` counts."""
    start = pem.find(_CRL_BEGIN)
    while start >= 0:
        if _begins_line(pem, start):
            stop = pem.find(_CRL_END, start)
            # Slice to this block's own bounds: a copy of the rest of the file per block grows with
            # file size times block count. A truncated last block keeps the tail, so it still raises.
            yield pem[start:] if stop < 0 else pem[start : stop + len(_CRL_END)]
        start = pem.find(_CRL_BEGIN, start + len(_CRL_BEGIN))


def _load_one_certificate(data: bytes) -> x509.Certificate:
    """The certificate in ``data``, PEM or DER. A PEM file is read for its first certificate block,
    as ``load_pem_x509_certificate`` does. Raises ``ValueError`` when ``data`` holds none."""
    if b"-----BEGIN" in data:
        return x509.load_pem_x509_certificate(data)
    return x509.load_der_x509_certificate(data)


class PinRefused(ValueError):
    """Why a SQL Server pin file can never match the server's certificate. Its text is the engine's
    own and names no part of the file, unlike a ``ValueError`` from ``cryptography``'s parser.
    ``scope`` is a fixed word naming the check that refused, for an audit row that carries no
    path or text (vault BACKLOG #3714). It has a default so a copy or an unpickle, which calls
    the class with the text alone and then restores ``scope``, works as before."""

    def __init__(self, text: str, *, scope: str = "pin_refused") -> None:
        super().__init__(text)
        self.scope = scope


class PinReason(str):
    """A reason :func:`pinned_server_certificate` returns, with ``scope``, the fixed word naming
    the check that refused (vault BACKLOG #3714). ``scope`` has a default for the same reason as
    :class:`PinRefused`'s."""

    scope: str

    def __new__(cls, text: str, scope: str = "pin_refused") -> PinReason:
        reason = super().__new__(cls, text)
        reason.scope = scope
        return reason


def _signs_certificates(cert: x509.Certificate) -> bool:
    """True when the certificate is marked as an issuer: ``keyUsage`` with ``keyCertSign``, or a
    CA that another CA issued. A self-signed ``CA:TRUE`` certificate with no ``keyCertSign`` is what
    ``openssl req -x509`` makes by default for a server, and a server can present it, so it is not
    treated as an issuer here."""
    try:
        if cert.extensions.get_extension_for_class(x509.KeyUsage).value.key_cert_sign:
            return True
    except x509.ExtensionNotFound:
        pass
    return cert.subject != cert.issuer


def load_pinned_server_certificate(data: bytes) -> x509.Certificate:
    """The one server certificate a SQL Server ``[store].ssl_root_cert`` pin names, PEM or DER.

    The ODBC ``ServerCertificate`` pin is an exact match against the certificate the server presents
    (vault BACKLOG #2223). A file holding several certificates, or a CA certificate that signs
    others, is refused here with a reason rather than by the driver at every connect. Raises
    :class:`PinRefused` for those, and ``cryptography``'s own errors for a file that does not parse.

    **A file with an encryption header is refused too (BACKLOG #3090).** The ODBC driver reads the
    pin file itself, with its own TLS library, and a ``Proc-Type: 4,ENCRYPTED`` block can send a
    TLS library to a password prompt. ``cryptography``'s parser does not stop it. Measured with
    cryptography 50.0.2: a valid certificate block carrying the two RFC 1421 headers parses, and so
    does a certificate followed by an encrypted key block. So the text goes through the check
    ``anchor_cadata`` uses first. The refusal names no part of the file.

    **A file with a private-key label is refused too (BACKLOG #3745).** ``cryptography``'s parser
    reads the certificate and skips a key block beside it, so a key of any label would sit in a
    file the engine treats as public trust material. It goes through the check ``anchor_cadata``
    uses, after the header check."""
    # Lazy: auth.trust_anchors imports far more than this module needs at import time.
    from messagefoundry.auth.trust_anchors import (
        ENCRYPTION_HEADER_SCOPE,
        PRIVATE_KEY_SCOPE,
        has_encryption_header_bytes,
        has_private_key_label_bytes,
    )

    if has_encryption_header_bytes(data):
        raise PinRefused(
            f"it {ENCRYPTION_HEADER_SCOPE}. The ODBC driver loads this file with its own TLS "
            "library, which can wait for a password on an encrypted block; name the server's "
            "certificate without encryption headers",
            scope="encryption_header",
        )
    if has_private_key_label_bytes(data):
        raise PinRefused(
            f"it {PRIVATE_KEY_SCOPE}. The pin is the server's public certificate, so a private "
            "key does not belong in it; name a file holding only that certificate",
            scope="private_key",
        )
    if b"-----BEGIN" in data:
        certs = x509.load_pem_x509_certificates(data)  # ValueError when the file holds none
        if len(certs) != 1:
            raise PinRefused(
                f"it holds {len(certs)} certificates; the SQL Server pin must be exactly one, the "
                "server's own certificate",
                scope="certificate_count",
            )
        cert = certs[0]
    else:
        cert = x509.load_der_x509_certificate(data)
    try:
        constraints = cert.extensions.get_extension_for_class(x509.BasicConstraints).value
    except x509.ExtensionNotFound:
        return cert
    if constraints.ca and _signs_certificates(cert):
        raise PinRefused(
            "it is a CA certificate (basicConstraints CA:TRUE, used to sign certificates); the SQL "
            "Server pin is an exact match, so name the server's own certificate, or trust the CA "
            "through the machine store instead",
            scope="ca_certificate",
        )
    return cert


def read_pinned_server_certificate(path: str) -> x509.Certificate | str:
    """The certificate a SQL Server pin file names, or why it is not usable, as a phrase that
    completes a sentence starting with the setting and the path (vault BACKLOG #2223).

    A reason string rather than an exception, so a caller raises its own refusal outside any
    handler. The phrase holds at least an OS error's ``strerror``, a :class:`PinRefused` reason,
    the size refusal, or the type name of a parser error, never the parser's text or the file's
    bytes.

    It reads at most :data:`PIN_FILE_MAX_BYTES` and one byte more, so a huge or endless file is
    refused as too large rather than read whole (BACKLOG #3714)."""
    try:
        with open(path, "rb") as fh:
            data = fh.read(PIN_FILE_MAX_BYTES + 1)
    except (OSError, ValueError, TypeError) as exc:  # what open() raises for a bad path
        return unreadable_pin_reason(exc)
    return pinned_server_certificate(data)


#: The largest SQL Server pin file the engine accepts (BACKLOG #3714). A pin is one certificate,
#: a few KiB. :func:`read_pinned_server_certificate` reads at most this plus one byte. The pin's
#: trust-anchor checks read the whole file. The store open refuses a longer file, judged on the
#: size on disk, then on the bytes those checks read. A settings check warns about
#: one instead (``messagefoundry.auth.trust_anchors`` module item 11). At least the expiry monitor
#: and ``cert inventory`` read the file with no cap.
PIN_FILE_MAX_BYTES = 1 << 20

_TOO_LARGE = f"is not a usable SQL Server pin: it is larger than {PIN_FILE_MAX_BYTES} bytes"


def oversized_pin_reason(path: str) -> str | None:
    """The reason a pin file is too large to read, from its size on disk, or ``None``. For a
    caller that judges the size before it reads, as the store open does. A file
    that cannot be stat'ed gives ``None``: the read that follows reports it. A file whose size
    the OS does not report, such as a FIFO or a device, passes here. The store open's read that
    follows goes through :func:`~messagefoundry.auth.trust_anchors.read_if_regular`, which
    refuses anything but a regular file; on Windows its own stat opens the path first, as its
    docstring says."""
    try:
        size = os.stat(path).st_size
    except (OSError, ValueError, TypeError):
        return None
    return _TOO_LARGE if size > PIN_FILE_MAX_BYTES else None


def unreadable_pin_reason(exc: OSError | ValueError | TypeError) -> str:
    """The phrase for a pin file that could not be opened, in the shape of
    :func:`read_pinned_server_certificate`'s reasons. An ``OSError`` gives its ``strerror``; a
    ``ValueError`` or ``TypeError`` is a path ``open()`` will not take, such as one holding a NUL.
    Neither names the path's bytes."""
    if isinstance(exc, OSError):
        return f"could not be read: {exc.strerror or type(exc).__name__}"
    return f"could not be read: the path is not usable ({type(exc).__name__})"


def pinned_server_certificate(
    data: bytes, *, raise_memory_error: bool = False
) -> x509.Certificate | PinReason:
    """:func:`read_pinned_server_certificate` over bytes already read, for a caller that has read
    the file once for another check (vault BACKLOG #3714). Bytes past
    :data:`PIN_FILE_MAX_BYTES` are refused as too large, so the cap judges the bytes in hand.

    ``raise_memory_error`` re-raises a ``MemoryError`` from the parse rather than returning it as
    a reason, for a caller that must not record it as a verdict on the file."""
    if len(data) > PIN_FILE_MAX_BYTES:
        return PinReason(_TOO_LARGE, "oversize")
    reason: PinReason
    try:
        return load_pinned_server_certificate(data)
    except PinRefused as exc:
        reason = PinReason(f"is not a usable SQL Server pin: {exc}", exc.scope)
    except MemoryError:
        # Not a verdict on the file: the parse ran out of memory (vault BACKLOG #4203).
        if raise_memory_error:
            raise
        reason = PinReason("could not be loaded (out of memory)", "out_of_memory")
    except Exception as exc:  # cryptography's ValueError, DuplicateExtension and the like
        reason = PinReason(
            f"is not a usable SQL Server pin: it is not a certificate ({type(exc).__name__})",
            "not_a_certificate",
        )
    return reason


def read_cert_facts(pem: bytes, *, now: float) -> CertFacts:
    """Parse a PEM certificate into its public inventory facts, evaluated at ``now`` (epoch seconds).

    The single load / notAfter / days-remaining path shared by the ``cert inventory`` CLI and
    :meth:`~messagefoundry.pipeline.cert_expiry.CertExpiryRunner._inspect` (``86_400`` s/day, matching
    the expiry monitor). Reads only the public certificate — never a private key. Raises ``ValueError``
    (from ``cryptography``) if ``pem`` is not a parseable certificate; the caller handles that.

    ``notAfter``/``days_remaining`` are the monitor-critical facts and must parse (a bad PEM raises
    ``ValueError`` at load). ``subject``/``issuer``/``sans`` are **best-effort enrichment**: a cert with
    a malformed Name or a duplicate/unsupported extension — where ``cryptography`` raises
    ``DuplicateExtension``/``UnsupportedGeneralNameType``, which subclass ``Exception``, **not**
    ``ValueError`` — must not sink a cert whose ``notAfter`` parsed fine. Otherwise ``cert inventory``
    would crash on such a cert and the expiry monitor would silently DROP a cert it used to watch.

    A DER file is read too, because the SQL Server store pin may be one (vault BACKLOG #2223)."""
    cert = _load_one_certificate(pem)
    not_after = cert.not_valid_after_utc  # tz-aware UTC (cryptography >= 42)
    days_remaining = _days_until(not_after, now)
    try:
        subject = cert.subject.rfc4514_string()
    except Exception:
        subject = "(subject unavailable)"
    try:
        issuer = cert.issuer.rfc4514_string()
    except Exception:
        issuer = "(issuer unavailable)"
    try:
        san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        # Both name types, in certificate order. Reading DNSName alone silently under-reports a
        # certificate whose names are IP addresses — which is every certificate minted for the
        # shipped loopback defaults (BACKLOG #1179).
        sans = [
            str(g.value)
            for g in san
            if isinstance(g, (x509.DNSName, x509.IPAddress))  # noqa: UP038 - x509 names, not a union
        ]
    except Exception:
        # No SAN extension (ExtensionNotFound), or a malformed/duplicate/unsupported one
        # (DuplicateExtension / UnsupportedGeneralNameType — Exception subclasses, not ValueError).
        # Best-effort: report no SANs rather than propagating (see the note above).
        sans = []
    return CertFacts(
        subject=subject,
        issuer=issuer,
        not_after_iso=not_after.isoformat(),
        sans=sans,
        days_remaining=days_remaining,
        expired=days_remaining < 0,
    )


@dataclass(frozen=True)
class SelfSignedFacts:
    """The public facts that decide whether an engine-generated certificate is due for renewal, and
    that identify it in the audit record of a replacement (BACKLOG #1276). Never any private material.

    ``engine_shaped`` is the shape :func:`make_self_signed` produces: subject equal to issuer, a
    signature that verifies under the certificate's OWN key, and basic constraints present with
    ``CA=false``. A certificate that fails any of those was not minted by the engine, so the engine
    has no business replacing it, whatever file it sits in."""

    #: SHA-256 over the DER certificate, lowercase hex: the fingerprint a client pins.
    sha256: str
    not_before: float  # epoch seconds
    not_after: float  # epoch seconds
    not_after_iso: str
    engine_shaped: bool


def read_self_signed_facts(pem: bytes) -> SelfSignedFacts:
    """Parse a PEM certificate into :class:`SelfSignedFacts`. Raises ``ValueError`` when ``pem`` is
    not a parseable certificate. Reads only the public certificate, never a key."""
    cert = x509.load_pem_x509_certificate(pem)
    try:
        constraints = cert.extensions.get_extension_for_class(x509.BasicConstraints).value
        engine_shaped = not constraints.ca and cert.subject == cert.issuer
        if engine_shaped:
            # Raises unless the certificate's own key signed it: a certificate merely NAMING itself
            # as issuer is not self-signed, and is not the engine's.
            cert.verify_directly_issued_by(cert)
    except (
        x509.ExtensionNotFound,
        x509.DuplicateExtension,
        InvalidSignature,
        UnsupportedAlgorithm,
        ValueError,
        TypeError,
    ):
        # No or a duplicated basic-constraints extension, a signature the key does not verify, or
        # a key or algorithm the verifier does not support. Each means "not the engine's shape".
        engine_shaped = False
    return SelfSignedFacts(
        sha256=cert.fingerprint(hashes.SHA256()).hex(),
        not_before=cert.not_valid_before_utc.timestamp(),
        not_after=cert.not_valid_after_utc.timestamp(),
        not_after_iso=cert.not_valid_after_utc.isoformat(),
        engine_shaped=engine_shaped,
    )


def ec_curve_name(pem: bytes) -> str | None:
    """The EC curve of the first certificate in ``pem``, such as ``secp384r1``, or ``None`` when its
    key is not EC. Raises ``ValueError`` when ``pem`` is not a parseable certificate, or carries a
    key cryptography cannot load. Reads only the public certificate, never a key."""
    cert = x509.load_pem_x509_certificate(pem)
    try:
        public = cert.public_key()
    except UnsupportedAlgorithm as exc:
        raise ValueError(f"the certificate's key cannot be read: {exc}") from exc
    return public.curve.name if isinstance(public, ec.EllipticCurvePublicKey) else None


def _general_names(names: list[str]) -> list[x509.GeneralName]:
    """Classify each SAN string: an IP literal becomes ``iPAddress``, anything else ``DNSName``.

    ``ip_address`` is the classifier rather than a regex because it is the same parser the verifier
    ultimately compares against, and it accepts exactly the literals that can appear in a URL host —
    IPv4, IPv6, and the zero-padded and compressed spellings of each."""
    out: list[x509.GeneralName] = []
    for n in names:
        try:
            out.append(x509.IPAddress(ipaddress.ip_address(n)))
        except ValueError:
            out.append(x509.DNSName(n))  # not an IP literal, so it is a hostname
    return out


def san_names(pem: bytes, name: str, *, ignore_trailing_dot: bool = False) -> bool:
    """True when the certificate's SubjectAlternativeName holds ``name`` (BACKLOG #5973).

    ``name`` is classified as :func:`make_self_signed` classifies it (:func:`_general_names`), so a
    certificate that function minted for ``name`` always answers ``True``. An IP is compared by
    address without an IPv6 zone, which a SAN cannot carry; a DNS name without regard to case, but
    with its trailing dot, because Python's hostname verification keeps it, which the tray, the CLI
    and the harness use: a client dialling ``localhost.`` refuses a certificate naming only
    ``localhost``, and the reverse (measured with ``ssl`` and ``httpx``; another TLS stack may
    ignore the dot, and then this answer is only stricter than it needs). ``False`` when the
    certificate has no readable SAN; ``True`` when ``name`` cannot be classified at all, so a
    caller deciding whether to replace the certificate never replaces it over a name the mint
    would refuse too. Raises ``ValueError`` when ``pem`` is not a parseable
    certificate. Reads only the public certificate.

    ``ignore_trailing_dot`` compares DNS names without a trailing dot, the rule before #8291
    item 1. The API's generated-pair re-mint uses it to tell a re-mint caused by the dot alone,
    whose old key it keeps (``messagefoundry.api.tls``).
    """
    cert = x509.load_pem_x509_certificate(pem)
    try:
        held = list(cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value)
    except (
        x509.ExtensionNotFound,
        x509.DuplicateExtension,
        x509.UnsupportedGeneralNameType,
        ValueError,
    ):
        return False
    try:
        (wanted,) = _general_names([name])
    except ValueError:
        return True
    if isinstance(wanted, x509.IPAddress):
        address = ipaddress.ip_address(str(wanted.value).split("%", 1)[0])
        return any(isinstance(g, x509.IPAddress) and g.value == address for g in held)

    def spelled(dns: str) -> str:
        return dns.rstrip(".").lower() if ignore_trailing_dot else dns.lower()

    dns = spelled(str(wanted.value))
    return any(isinstance(g, x509.DNSName) and spelled(g.value) == dns for g in held)


def make_self_signed(cn: str, sans: list[str], days: int) -> tuple[bytes, bytes]:
    """Mint a self-signed EC P-384 cert + key, a TLS PLACEHOLDER. Returns ``(cert_pem, key_pem)``.

    Self-issued (subject == issuer), signed ECDSA with SHA-384, basic-constraints CA=false, and a
    SubjectAlternativeName covering ``cn`` plus every name in ``sans`` (``cn`` first, de-duplicated,
    order-stable). Valid from one minute ago (clock-skew slack) for ``days`` days. The returned key
    PEM is unencrypted PKCS#8 — the caller MUST persist it through the CLI's ``_write_private_key``.

    **P-384, and SHA-384 for the certificate's own signature (BACKLOG #8726).** P-256 with SHA-256
    is not broken; P-384 with SHA-384 is the ECDSA pairing the CNSA 1.0 suite allows. This sets
    the certificate only. At least these are NOT set here and did not change with it: the key
    exchange groups, the cipher suites, the hash a TLS 1.2 handshake signature uses (the server's
    preference order picks it from the peer's offer, so a TLS 1.2 peer that offers
    ``ecdsa_secp256r1_sha256`` still gets it, even listed after the SHA-384 scheme), and any
    certificate the engine verifies rather than mints. At least these costs came with the curve,
    measured on the API listener: a TLS 1.2 client whose supported groups name secp256r1 but not
    secp384r1 is refused (RFC 8422 section 5.1); a TLS 1.3 client whose ECDSA signature schemes
    omit ``ecdsa_secp384r1_sha384`` is refused, since TLS 1.3 binds the scheme to the curve; and
    each full handshake's ECDSA sign costs more than twenty times the CPU of P-256's, on the event
    loop that serves the listener. A pair minted earlier keeps its curve until it is replaced:
    ``api/tls.py`` reuses a generated pair whatever its curve.

    **The pair is a PLACEHOLDER TO BE REPLACED, not an endorsed production terminator.** A
    self-signed certificate has no chain of trust: strictly better than cleartext, strictly worse
    than an operator-supplied chain. Its callers include the engine's own API listener, which
    serves one on first run when no ``[api].tls_cert_file`` is set and no upstream terminator is
    declared (``messagefoundry.api.tls``, ADR 0172), and the ``cert self-signed`` CLI verb. The
    load-test harness (``harness/load/tlsmat.py``) and the e2e smoke harness
    (``harness/e2e_smoke.py``) also call it and write their pairs with plain writes, not through
    ``_write_private_key``.

    **An IP literal becomes an** ``iPAddress`` **entry, not a** ``DNSName``. Hostname verification for
    an IP-literal URL matches only against ``iPAddress``; a DNS entry spelling the same characters
    does not satisfy it. This is load-bearing rather than pedantic here — ``[api].host`` binds
    ``127.0.0.1`` and every shipped first-party client defaults to the IP LITERAL ``127.0.0.1:8765``,
    so a DNS-only certificate could not verify against a single one of them (BACKLOG #1179). The
    scheme those clients default to is a separate question that is still moving -- the VS Code
    extension went to ``https://`` under BACKLOG #1695 -- and naming it here would go stale; the HOST
    is what this paragraph rests on."""
    key = ec.generate_private_key(ec.SECP384R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    names = list(dict.fromkeys([cn, *sans]))  # CN first, de-duped, order preserved
    now = datetime.datetime.now(datetime.UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=1))
        .not_valid_after(now + datetime.timedelta(days=days))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(x509.SubjectAlternativeName(_general_names(names)), critical=False)
        .sign(key, hashes.SHA384())
    )
    return cert_to_pem(cert), key_to_pem(key)


# --- mTLS issuer identity (BACKLOG #2237) -----------------------------------------------------------

#: The nine attribute names cryptography's renderer writes by name. It writes every other attribute,
#: ``E``/``EMAILADDRESS``/``SERIALNUMBER`` included, as a dotted OID.
_RENDERED_TYPES = frozenset({"CN", "L", "ST", "O", "OU", "C", "STREET", "DC", "UID"})
#: Characters RFC 4514 section 2.4 has the renderer escape anywhere in a value.
_ALWAYS_ESCAPED = frozenset('\\,+;<>"')


def _has_rendered_shape(text: str) -> bool:
    """Whether ``text`` has the exact shape cryptography's renderer writes (RFC 4514 section 2.4).

    ``TYPE=value`` pairs joined by ``,`` or ``+``. TYPE is one of :data:`_RENDERED_TYPES` or a dotted
    OID. A value may be empty (``OU=``); otherwise ``\\`` escapes one character, none of
    :data:`_ALWAYS_ESCAPED` appears unescaped, and a leading ``#`` or space and a trailing space are
    escaped. Used only to decide whether a key cryptography's PARSER refuses is still a plausible
    rendered name (see :func:`canonical_dn`).

    A single linear pass rather than one regex: the obvious regex nests quantifiers, which is a
    backtracking (ReDoS) shape on operator-supplied text."""
    pairs = _split_unescaped(text)
    return pairs is not None and all(_is_rendered_pair(pair) for pair in pairs)


def _split_unescaped(text: str) -> list[str] | None:
    """``text`` split at each unescaped ``,`` or ``+``, escapes kept, or ``None`` for a trailing
    lone backslash."""
    pairs: list[str] = []
    start = i = 0
    while i < len(text):
        ch = text[i]
        if ch == "\\":
            if i + 1 >= len(text):
                return None
            i += 2
            continue
        if ch in ",+":
            pairs.append(text[start:i])
            start = i + 1
        i += 1
    pairs.append(text[start:])
    return pairs


def _is_rendered_pair(pair: str) -> bool:
    name, eq, value = pair.partition("=")
    if not eq:
        return False
    parts = name.split(".")
    dotted = len(parts) > 1 and all(p.isascii() and p.isdigit() for p in parts)
    if name not in _RENDERED_TYPES and not dotted:
        return False
    i = 0
    last_escaped = False
    while i < len(value):
        ch = value[i]
        if ch == "\\":
            i += 2  # _split_unescaped already refused a trailing lone backslash
            last_escaped = True
            continue
        if ch in _ALWAYS_ESCAPED or (i == 0 and ch in "# "):
            return False
        last_escaped = False
        i += 1
    return not (value.endswith(" ") and not last_escaped)


def canonical_dn(text: str) -> str | None:
    """The form ``text`` should be written in, ``text`` itself when it already is, or ``None``.

    The ``[api].tls_client_cert_identities`` loader refuses an issuer key for which this does not
    return the key itself. A name ``cryptography`` parses but renders differently (a dotted OID for
    ``CN=``, a hex escape for a plain one) comes back re-rendered, so the loader can say what to write.

    A name ``cryptography``'s parser refuses is returned unchanged only when it still has the exact
    shape its renderer writes (:func:`_has_rendered_shape`), because that parser rejects some names the
    renderer prints for real certificates (a three-letter ``C=``, a ``CN`` over 64 characters).
    Anything else, such as a space after a comma, a long attribute name or a trailing separator, is
    ``None``. Whether a passed-through key names a loaded CA is checked at start instead, by
    :meth:`IssuerIndex.unmatched_keys`."""
    try:
        rendered = x509.Name.from_rfc4514_string(text).rfc4514_string()
    except ValueError:
        return text if _has_rendered_shape(text) else None
    return rendered or None


@dataclass(frozen=True)
class _Anchor:
    cert: x509.Certificate
    subject: str
    der: bytes
    #: Whether OpenSSL reads it as a CA. One it does not can sign nothing in a chain OpenSSL
    #: verifies, so it names only itself, as a pinned client certificate (BACKLOG #4948).
    ca: bool
    #: Its certificate block's number in the file, counted as the parse refusal counts it, so a
    #: warning can name it.
    position: int


#: How many leaves one :class:`IssuerIndex` remembers its answer for (BACKLOG #5628). The answer
#: is a pure function of the leaf and the index, which never changes once built, so a repeat
#: connection from the same client costs a dict read rather than a signature check on the event
#: loop. Bounded, least recently used out first, so a stream of distinct leaves cannot grow it.
ISSUER_CACHE_SIZE = 1024


class IssuerIndex:
    """Which loaded client CA directly issued a verified client certificate (BACKLOG #2237).

    Built ONCE, from the same ``cadata`` bytes the API context loads from ``[api].tls_client_ca_file``,
    so a per-connection lookup costs one dict read and a signature check or two, and it needs nothing
    from the TLS session. That matters: on a RESUMED session OpenSSL keeps the peer certificate but
    not the verified chain, so an issuer read from ``get_verified_chain()`` came back empty and a
    mapped service was denied on every connection after its first.

    The issuer is never read from the leaf's issuer field alone. The issuing CA writes that field, and
    OpenSSL matches it to a CA loosely (case and whitespace folded). A loaded CA counts as the issuer
    only when ``verify_directly_issued_by`` holds: its subject equals the leaf's issuer name exactly
    AND its key verifies the leaf's signature. A client-sent intermediate is never a loaded CA, so it
    never counts. A self-signed client certificate loaded as an anchor issued itself, so it names
    itself, whether or not it is marked as a CA.

    The index holds exactly the CA certificates OpenSSL loads from ``cadata``, and a count of others
    OpenSSL's count can match, or the build raises ``ValueError`` naming ``label`` (BACKLOG #4948).
    :func:`_pem_certificate_blocks` finds them, but it models OpenSSL's PEM reader and is not that reader, so the result is then checked against
    OpenSSL itself (:func:`_refuse_unless_openssl_loads`). A CA the index named but OpenSSL never
    loaded could be named for a leaf whose chain ran through a client-sent copy of it; a CA OpenSSL
    loaded but the index missed could hide a same-DN twin, so a leaf under one would be named
    although the two cannot be told apart. A certificate block ``cryptography`` cannot parse
    refuses too, as the index could not say whether OpenSSL holds it."""

    def __init__(self, cadata: str, *, label: str = "the client CA file") -> None:
        copies: Counter[bytes] = Counter()  # a certificate listed twice is one anchor
        self._by_subject_name: dict[x509.Name, list[_Anchor]] = {}
        # Distinct KEYS per rendered subject, of the certificates issuer_of can name. A re-issued CA
        # certificate with the same key, or a root beside its own cross-certificate, is one signer
        # and not ambiguous; two keys under one name are, because the map names only the name.
        self._subject_keys: dict[str, set[bytes]] = {}
        # Subjects whose keys include a self-signed certificate OpenSSL reads as no CA, so
        # unmatched_keys does not call it a CA.
        self._pinned_subjects: set[str] = set()
        # BACKLOG #5628: issuer_of's answers, keyed by the leaf and whether clientAuth was asked
        # for. lru_cache is bounded and safe to call from a worker thread as well as the loop.
        self._answers = functools.lru_cache(maxsize=ISSUER_CACHE_SIZE)(self._issuer_of)
        read: list[tuple[x509.Certificate, str, bytes, bytes, int]] = []
        blocks = _pem_certificate_blocks(cadata.encode("ascii", "replace"))
        for position, block in enumerate(blocks, start=1):
            try:
                cert = x509.load_pem_x509_certificate(block)
                subject = cert.subject.rfc4514_string()
                der = cert.public_bytes(serialization.Encoding.DER)
                key = cert.public_key().public_bytes(
                    serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
                )
            except (*_UNREADABLE_CA, UnsupportedAlgorithm) as exc:
                raise ValueError(
                    f"{label}: certificate block {position} in this file cannot be parsed for the "
                    "mTLS issuer map, though the TLS library may load it, so the map could not "
                    "hold what the handshake trusts. Remove or re-issue that certificate"
                ) from exc
            copies[der] += 1
            if copies[der] == 1:
                read.append((cert, subject, der, key, position))
        cas = _refuse_unless_openssl_loads(cadata, copies, label=label)
        for cert, subject, der, key, position in read:
            anchor = _Anchor(cert, subject, der, ca=der in cas, position=position)
            self._by_subject_name.setdefault(cert.subject, []).append(anchor)
            # One OpenSSL reads as no CA signs nothing it verifies, so issuer_of names it only as
            # itself, when it signs itself. One that does not is named for no leaf, and is no
            # same-DN twin (BACKLOG #4948).
            if anchor.ca or _directly_issued(cert, cert):
                self._subject_keys.setdefault(subject, set()).add(key)
                if not anchor.ca:
                    self._pinned_subjects.add(subject)

    def issuer_of(self, leaf_der: bytes, *, require_client_auth: bool = False) -> str:
        """The subject of the one loaded CA that directly issued ``leaf_der``, or ``""``.

        ``""`` when no loaded CA issued it, when it does not parse, or when another loaded CA, or a
        self-signed certificate pinned as itself, with a DIFFERENT key shares the issuing CA's
        subject: the map is keyed by name, so it could not tell the two apart. A loaded certificate
        OpenSSL reads as no CA names only a leaf that is that certificate. Never raises.

        With ``require_client_auth``, also ``""`` for a leaf whose extended key usage does not name
        ``clientAuth``, or that carries none (BACKLOG #5628). OpenSSL refuses a client certificate
        whose extended key usage leaves ``clientAuth`` out, but admits one with no such extension
        at all, so without this a certificate issued for any purpose would map to a principal.

        Each answer is remembered for :data:`ISSUER_CACHE_SIZE` leaves (BACKLOG #5628)."""
        answer: str = self._answers(leaf_der, require_client_auth)
        return answer

    def _issuer_of(self, leaf_der: bytes, require_client_auth: bool) -> str:
        try:
            leaf = x509.load_der_x509_certificate(leaf_der)
            if require_client_auth and not _names_client_auth(leaf):
                return ""
            issuers = [
                anchor
                for anchor in self._by_subject_name.get(leaf.issuer, [])
                if (anchor.ca or anchor.der == leaf_der) and _directly_issued(leaf, anchor.cert)
            ]
        except (*_UNREADABLE_CA, x509.DuplicateExtension):
            # DuplicateExtension: a leaf listing one extension twice, read by _names_client_auth.
            return ""
        subjects = {anchor.subject for anchor in issuers}
        if len(subjects) != 1:
            return ""
        (subject,) = subjects
        return subject if len(self._subject_keys.get(subject, ())) == 1 else ""

    def unmatched_keys(self, issuer_keys: Iterable[str]) -> dict[str, str]:
        """Each configured issuer key that can never match, with the reason (checked at start)."""
        problems: dict[str, str] = {}
        for key in issuer_keys:
            count = len(self._subject_keys.get(key, ()))
            if count == 0:
                problems[key] = "names no CA certificate loaded from [api].tls_client_ca_file"
            elif count > 1:
                signers = (
                    "certificates, CAs or self-signed certificates pinned as themselves,"
                    if key in self._pinned_subjects
                    else "CA certificates"
                )
                problems[key] = (
                    f"names {count} loaded {signers} with the same subject and different keys, "
                    "so they cannot be told apart and no certificate maps under it"
                )
        return problems

    def namesake_warnings(self) -> list[str]:
        """Warnings about each loaded certificate OpenSSL reads as no CA that has the subject of a
        loaded CA, naming the blocks, for the caller to log at start with the file it read: one per
        such certificate and CA, or one per CA, naming each such certificate, for a CA in which
        :func:`_strict_ca_faults` finds a reason strict verification refuses it. That finds at
        least some reasons, not every one, so a CA refused for another reason gets the first form
        (BACKLOG #4948). Never raises.

        OpenSSL finds a leaf's issuer among the loaded certificates by name. It may take the
        namesake, then refuse the chain because it is no CA. It can rule the namesake out in at
        least one way this reads: a key identifier on the namesake that differs from the CA's rules
        it out for a leaf whose authority key identifier names the CA's key. It does not rule it
        out for a leaf of that CA with no authority key identifier, and strict verification
        accepts such a leaf when it is version 1, which has no extensions: measured on OpenSSL
        3.5.7, a real listener refused one in at least one listing order. So a namesake with a
        differing key identifier still warns, naming those leaves.

        A CA that strict verification refuses as a CA is a different fault. At least the contexts
        the API and the HTTP and MLLP listeners build this index beside verify strictly
        (``harden_verify_flags``, a no-op only where the runtime lacks the flag), and strict
        verification refuses every client verified through such a CA whether or not a namesake is
        loaded. :func:`_strict_ca_faults` reads at least some of the reasons from the CA's own
        version and extensions, each measured on OpenSSL 3.5.7 for a version-3 client naming its
        key and for a version-1 client. When it finds any, the warning names the CA and those
        reasons as the cause, whatever key identifier the namesake has, once per CA, naming every
        namesake. A CA whose extensions ``cryptography`` cannot read may or may not be one strict
        verification refuses, or have a key identifier OpenSSL reads, so that case gets the warning
        that every client may be refused, says what it cannot tell, and says to check the CA too.
        For a CA whose issuer name ``cryptography`` cannot read, only the authority key identifier
        faults go unread; with no other fault found, its warning, in whichever wording the
        namesake's key identifier gives, says the issuer name cannot be read, that strict
        verification refuses every client through the CA if it is not self-signed, and to check
        the CA too (:data:`_UNREAD_TEXT`). Where an engine defect stops the names being compared,
        it says that instead. The index does not count a namesake toward the same-DN ambiguity
        unless it signs itself, so :meth:`unmatched_keys` may give no reason, and this is the only
        start signal. Names are grouped by :func:`_namesake_key`. A warning only:
        it changes no allow, deny or refusal."""
        by_name: dict[_NameKey, list[_Anchor]] = {}
        # In block order, so each group's lists and warnings are too, and the groups follow the
        # block each first appears in.
        for anchor in sorted(
            (anchor for anchors in self._by_subject_name.values() for anchor in anchors),
            key=lambda a: a.position,
        ):
            by_name.setdefault(_namesake_key(anchor.cert.subject), []).append(anchor)
        warnings: list[str] = []
        for anchors in by_name.values():
            others = [anchor for anchor in anchors if not anchor.ca]
            ca_anchors = [anchor for anchor in anchors if anchor.ca]
            if not others or not ca_anchors:
                continue  # no namesake here, so read no extension for nothing
            other_ids: list[tuple[_Anchor, bytes | None]] | None = None  # read only if needed
            for ca in ca_anchors:
                faults = _strict_ca_faults(ca)
                unread = faults if isinstance(faults, str) else None
                if faults and not isinstance(faults, str):
                    warnings.append(_ca_cause_warning(ca, others, faults))
                    continue
                # Extensions that did not read are not read again. Ones that did are cached, so
                # the CA's key identifier reads here.
                ca_key_id = None if unread == "extensions" else _key_identifier(ca)[0]
                if other_ids is None:
                    other_ids = [(other, _key_identifier(other)[0]) for other in others]
                for other, key_id in other_ids:
                    why = ""
                    if unread:
                        # Only unread extensions hide which clients rule the namesake out.
                        rules_out = (
                            ", or which client certificates of that CA carry an authority key "
                            f"identifier that rules block {other.position} out"
                            if key_id is not None
                            else ""  # only the extensions text has a place for it
                        )
                        why = " " + _UNREAD_TEXT[unread].format(n=ca.position, rules_out=rules_out)
                    if key_id is not None and ca_key_id is not None and key_id != ca_key_id:
                        effect = (
                            f"may take block {other.position}, whose key identifier differs from "
                            "the CA's, as the issuer of a client certificate that CA issued with no "
                            "authority key identifier, and then refuse that client certificate. "
                            "Strict verification accepts such a certificate when it is version 1, "
                            f"which has no extensions.{why} Remove block {other.position}, or "
                            "re-issue it under another subject"
                        )
                    else:
                        effect = (
                            f"may take block {other.position} as the issuer of a client "
                            "certificate that CA issued, and then refuse every client certificate "
                            f"of that CA.{why} Remove block {other.position}, or re-issue it under "
                            "another subject"
                        )
                    warnings.append(
                        f"certificate block {other.position} ({other.subject}) is not a CA but has "
                        f"the subject of the CA certificate in block {ca.position}. The TLS library "
                        f"{effect}"
                    )
        return warnings


#: What reading a certificate's extensions raises, at least, when ``cryptography`` cannot read
#: them. A ``UserWarning``, such as for a three-letter country in a directory name, is raised only
#: where warnings are errors.
_UNREAD_CA_EXTENSIONS = (x509.DuplicateExtension, ValueError, UserWarning, *_UNREAD_EXTENSIONS)

#: What :func:`_strict_ca_faults` could not read of a CA, and what the namesake warning adds for
#: it, given the CA's block number ``n``. A CA whose issuer name is not read has no authority key
#: identifier carrying a key identifier. What such a CA does to its clients was measured on
#: OpenSSL 3.5.7, and the cases measured are listed once, in the docstring of
#: ``test_what_a_ca_whose_issuer_cannot_be_read_does_to_its_clients_is_measured`` in
#: ``tests/test_inbound_http_intake_issuer.py`` (BACKLOG #4948).
_Unread = Literal["extensions", "issuer name", "name comparison"]
_NOT_SELF_SIGNED = (
    ", so this check cannot tell whether block {n} is self-signed. If it is not, strict "
    "verification refuses every client certificate whose chain runs through block {n}, with its "
    "issuer loaded or not: without it no chain is found, and with it block {n} needs an "
    "authority key identifier carrying a key identifier, which it lacks. Check block {n} too."
)
_UNREAD_TEXT: dict[_Unread, str] = {
    "extensions": "The extensions of block {n} cannot be read here, so this check cannot tell "
    "whether block {n} itself is the cause, as a CA strict verification refuses would be"
    "{rules_out}. Check block {n} too.",
    "issuer name": "The issuer name of block {n} cannot be read here" + _NOT_SELF_SIGNED,
    "name comparison": "The engine cannot compare the issuer name of block {n} with its subject"
    + _NOT_SELF_SIGNED,
}


def _strict_ca_faults(ca: _Anchor) -> list[str] | _Unread:
    """At least some of the reasons strict verification refuses ``ca`` as a CA, read from its own
    version and extensions. When it finds none and cannot read what it needs, it says what: a
    version-3 CA's ``"extensions"``, or, where an authority key identifier fault needs it, its
    ``"issuer name"``, or the ``"name comparison"`` an engine defect stops (:func:`_self_issued`).
    A version-1 CA whose extensions do not read still carries
    extensions, so it gets that fault. The reasons read are not complete: an empty list means
    none of these was found, not that strict verification accepts it.

    Each was measured on OpenSSL 3.5.7, alone in a CA, to refuse a version-3 and a version-1
    client (BACKLOG #4948); a CA that is not self-signed was measured beside its issuer, as
    strict verification checks its authority key identifier only once it has a chain past it.
    Whether it is self-signed is read by name, by :func:`_self_issued`, which models OpenSSL's
    comparison. Each way it models was measured against OpenSSL 3.5.7 for at least one pair of
    names, but it is a model and not OpenSSL's comparison, so it may still differ in ways not
    measured. OpenSSL refuses a CA with no basic constraints as an invalid CA before any other
    strict check, so then only that reason is named. OpenSSL reads a certificate with a key usage
    without ``keyCertSign`` as no CA, so that reason reaches here only where its read and this
    one differ."""
    if ca.cert.version == x509.Version.v1:
        try:
            bare = not len(ca.cert.extensions)
        except _UNREAD_CA_EXTENSIONS as exc:
            _log.debug(
                "certificate block %d: its extensions cannot be read (%s); a version-1 CA "
                "carrying them is refused either way",
                ca.position,
                type(exc).__name__,
            )
            bare = False  # an extension that does not read is still there
        return [
            "it is version 1, so it has no extensions: no basic constraints, key usage or subject "
            "key identifier"
            if bare
            # Measured on OpenSSL 3.5.7: strict verification refuses it with error 93.
            else "it is version 1 but carries extensions, which strict verification refuses in a "
            "certificate before version 3"
        ]
    try:
        extensions = ca.cert.extensions
    except _UNREAD_CA_EXTENSIONS as exc:
        _log.debug(
            "certificate block %d: its extensions cannot be read (%s); the namesake warning "
            "cannot tell whether strict verification refuses it as a CA",
            ca.position,
            type(exc).__name__,
        )
        return "extensions"
    try:
        constraints = extensions.get_extension_for_class(x509.BasicConstraints)
    except x509.ExtensionNotFound:
        return ["it has no basic constraints"]
    if not constraints.value.ca:  # OpenSSL reads it as no CA, so this is where the reads differ
        return []
    faults = [] if constraints.critical else ["its basic constraints are not critical"]
    try:
        usage = extensions.get_extension_for_class(x509.KeyUsage).value
    except x509.ExtensionNotFound:
        faults.append("it has no key usage")
    else:
        if not usage.key_cert_sign:
            faults.append("its key usage does not include keyCertSign")
    try:
        if extensions.get_extension_for_class(x509.SubjectKeyIdentifier).critical:
            faults.append("its subject key identifier is critical")
    except x509.ExtensionNotFound:
        faults.append("it has no subject key identifier")
    try:
        authority = extensions.get_extension_for_class(x509.AuthorityKeyIdentifier)
    except x509.ExtensionNotFound:
        lacks = "has no authority key identifier"
    else:
        if authority.critical:
            faults.append("its authority key identifier is critical")
        if authority.value.key_identifier is not None:
            return faults
        lacks = "its authority key identifier carries no key identifier"
    # A self-signed CA may omit its authority key identifier; one with an issuer may not. Only
    # this reads the issuer name, so one that does not read loses only this fault.
    # The subject was parsed when the index was built, and cryptography keeps it, so only the
    # issuer can fail here.
    try:
        issuer, subject = ca.cert.issuer, ca.cert.subject
    except (ValueError, UserWarning) as exc:
        _log.debug(
            "certificate block %d: its issuer name cannot be read (%s); the namesake warning "
            "cannot tell whether it may omit its authority key identifier",
            ca.position,
            type(exc).__name__,
        )
        return faults or "issuer name"
    try:
        issued = not _self_issued(issuer, subject)
    # _crl_attribute_key: an engine defect, not a fault in the file. The namesake warning, which
    # the caller logs with its file, says so. Only the type is logged, as the sibling handlers
    # do: this catches any ValueError, and another one's text could carry a certificate field.
    except ValueError as exc:
        _log.debug(
            "certificate block %d: the engine cannot compare its issuer name with its subject "
            "(%s); the namesake warning cannot tell whether it may omit its authority key "
            "identifier",
            ca.position,
            type(exc).__name__,
        )
        return faults or "name comparison"
    if issued:
        faults.append(
            f"it is not self-signed and {lacks}, which strict verification requires once its "
            "issuer is loaded"
        )
    return faults


#: ASCII white space other than the space, each to a space, as OpenSSL's ``ossl_isspace`` reads
#: white space in a name: ASCII only.
_ASCII_SPACE = str.maketrans("\t\n\v\f\r", "     ")


def _self_issued(issuer: x509.Name, subject: x509.Name) -> bool:
    """Whether ``issuer`` and ``subject`` are one name, modelling OpenSSL's comparison:
    :func:`_crl_issuer_key`'s form (ASCII case folded, a one-byte text type read as Latin-1, the
    string type dropped for text types and kept for any other), with ASCII white space dropped
    around each text value and each run of it inside read as one space. Raises ``ValueError``
    where :func:`_crl_issuer_key` does."""
    return _openssl_name_key(issuer) == _openssl_name_key(subject)


def _openssl_name_key(name: x509.Name) -> CrlIssuerKey:
    """``name`` as :func:`_self_issued` compares it: :func:`_crl_issuer_key`'s form with ASCII
    white space folded in each text value. Compare it only with another key from here."""
    return tuple(
        tuple(
            sorted(
                (oid, tag, " ".join(filter(None, value.translate(_ASCII_SPACE).split(" "))))
                if tag == 0 and isinstance(value, str)
                else (oid, tag, value)
                for oid, tag, value in rdn
            )
        )
        for rdn in _crl_issuer_key(name)
    )


def _ca_cause_warning(ca: _Anchor, others: list[_Anchor], faults: list[str]) -> str:
    """The one namesake warning for ``ca``, a CA :func:`_strict_ca_faults` found ``faults`` in,
    naming every certificate in ``others``, each one that is no CA with its subject.

    Two terms of the remedy were measured with ``openssl verify -x509_strict`` on OpenSSL 3.5.7.
    With a CRL check, a leaf whose CA signed the CRL under a key usage without ``cRLSign`` is
    refused (error 35), and without that check it is not. An intermediate whose authority key
    identifier carries a key identifier other than its issuer's finds no issuer (error 2)."""
    named = _listed(f"{other.position} ({other.subject})" for other in others)
    numbers = _listed(str(other.position) for other in others)
    blocks, is_, cas, has, it = (
        ("block", "is", "a CA", "has", "it")
        if len(others) == 1
        else ("blocks", "are", "CAs", "have", "them")
    )
    reasons = "this reason" if len(faults) == 1 else "these reasons"
    at = ca.position  # keeps each line of the message whole
    return (
        f"certificate {blocks} {named} {is_} not {cas} but {has} the subject of the CA certificate "
        f"in block {at}. Strict verification, as OpenSSL 3.5.7 was measured to apply it, refuses "
        f"every client certificate whose chain runs through block {at}, whether or not {blocks} "
        f"{numbers} {is_} loaded, because it refuses block {at} as a CA for at least {reasons}: "
        f"{'; '.join(faults)}. Re-issue block {at}, with the same subject and key, as a version-3 "
        "CA with at least critical basic constraints CA:TRUE, key usage keyCertSign, and cRLSign "
        f"too where the hop checks a CRL that block {at} signs, a subject key identifier equal to "
        "the key identifier its client certificates' authority key identifiers carry, and, unless "
        "it is self-signed, an authority key identifier carrying its issuer's subject key "
        "identifier, neither key identifier critical; a client certificate whose authority "
        f"key identifier names the issuer and serial number of block {at}, or another key "
        f"identifier, must then be re-issued too. Or remove block {at} if it is not needed. While "
        f"block {at} stays loaded, also remove {blocks} {numbers} or re-issue {it} under another "
        "subject"
    )


def _listed(items: Iterable[str]) -> str:
    """``items`` as an English list: ``a``, ``a and b``, ``a, b and c``."""
    *head, last = items
    return f"{', '.join(head)} and {last}" if head else last


def _namesake_key(name: x509.Name) -> _NameKey:
    """``name`` as :meth:`IssuerIndex.namesake_warnings` groups it: :func:`_issuer_name_key`'s
    form, with white space around a value dropped and each run of it inside read as one space, as
    OpenSSL reads it. Looser than OpenSSL here would cost only a warning. It still differs from
    OpenSSL in at least the ways :func:`_issuer_name_key` records for string types, and it reads a
    value in a one-byte text type as ``cryptography`` decodes it, where OpenSSL reads Latin-1
    (:func:`_crl_issuer_key`), so a namesake that differs from a CA only there is not warned
    about."""
    return tuple(tuple(sorted(map(_namesake_attribute, rdn))) for rdn in name.rdns)


def _namesake_attribute(
    attribute: x509.NameAttribute[str | bytes],
) -> tuple[str, bool, str | bytes]:
    oid, is_bytes, value = _attribute_key(attribute)
    return oid, is_bytes, " ".join(value.split()) if isinstance(value, str) else value


def _key_identifier(anchor: _Anchor) -> tuple[bytes | None, bool]:
    """``anchor``'s subject key identifier, or ``None`` when it has none or its extensions cannot
    be read, and whether they were read; no caller reads that flag now. An unreadable one on the
    namesake or the CA gives the wider warning, so it can only overstate it."""
    try:
        return anchor.cert.extensions.get_extension_for_class(
            x509.SubjectKeyIdentifier
        ).value.digest, True
    except x509.ExtensionNotFound:
        return None, True
    except _UNREAD_CA_EXTENSIONS as exc:
        _log.debug(
            "certificate block %d: its key identifier cannot be read (%s); the namesake warning "
            "assumes it may have none",
            anchor.position,
            type(exc).__name__,
        )
        return None, False


def _names_client_auth(leaf: x509.Certificate) -> bool:
    """Whether ``leaf``'s extended key usage names ``clientAuth`` (BACKLOG #5628). A leaf with no
    such extension names nothing, and ``anyExtendedKeyUsage`` does not stand in for it. An
    extension that does not parse raises, which :meth:`IssuerIndex.issuer_of` reads as no issuer."""
    try:
        usage = leaf.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
    except x509.ExtensionNotFound:
        return False
    return ExtendedKeyUsageOID.CLIENT_AUTH in usage


def _directly_issued(leaf: x509.Certificate, issuer: x509.Certificate) -> bool:
    try:
        leaf.verify_directly_issued_by(issuer)
    except (ValueError, TypeError, InvalidSignature, UnsupportedAlgorithm):
        return False
    return True


def _refuse_unless_openssl_loads(
    cadata: str, indexed: Mapping[bytes, int], *, label: str
) -> set[bytes]:
    """The CA certificates OpenSSL's ``load_verify_locations(cadata=)`` loads from ``cadata``, as
    DER, or ``ValueError`` unless ``indexed``, each certificate the index read with how many
    copies of it it read, holds exactly those, and a count of other certificates OpenSSL's count can
    match (BACKLOG #4948). This is the authority; the PEM scan only proposes.

    Asked of a scratch context, as ``config.tls_policy.crl_scratch_context`` asks one about a CRL
    file, so the live context is never written to. ``get_ca_certs`` lists every CA certificate the
    store holds, as DER, so the CA sets are compared directly, both ways, as sets: OpenSSL does not
    always drop a certificate it is given twice (measured on OpenSSL 3.5.7, a CA listed twice after
    another CA with its DN and a third between them), and a second copy signs nothing a first does
    not. A certificate the index holds that is not in that list must be one OpenSSL reads as no CA,
    asked of a context holding only those, or it would be a CA the index read and OpenSSL never
    loaded. OpenSSL lists no other certificate, so those are compared only by count, and as it may
    keep one listed twice once or twice, its count must lie between the distinct ones read and
    every copy read. A count that balances over two different such certificates is not caught
    here, so :meth:`IssuerIndex.issuer_of` lets one name only a leaf that is itself."""
    scratch = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)  # loads no roots
    try:
        scratch.load_verify_locations(cadata=cadata)
    except (ssl.SSLError, ValueError) as exc:
        # The live context loaded these bytes first, so it refused them too.
        raise ValueError(
            f"{label}: the TLS library refuses this file, so the mTLS issuer map could not hold "
            "what the handshake trusts"
        ) from exc
    listed = scratch.get_ca_certs(binary_form=True)
    cas = set(listed)
    others = indexed.keys() - cas
    other_copies = sum(indexed[der] for der in others)
    loaded_others = scratch.cert_store_stats()["x509"] - len(listed)
    if missed := len(cas - indexed.keys()):
        problem = (
            f"loads {missed} CA certificate(s) from this file that the mTLS issuer map did not "
            "read. Write each certificate as a plain PEM block"
        )
    elif not _all_load_as_no_ca(others):
        reads = [_openssl_reads_as_ca(der) for der in others]
        if extra := reads.count(True):
            problem = (
                f"does not load {extra} CA certificate(s) the mTLS issuer map read from this file. "
                "Remove any empty or non-certificate PEM block before them, which can stop the TLS "
                "library reading the file"
            )
        else:
            problem = (
                f"cannot load {len(reads) - reads.count(False)} certificate(s) the mTLS issuer map "
                "read from this file. Remove or re-issue them"
            )
    elif not len(others) <= loaded_others <= other_copies:
        remedy = (
            "Remove any empty or non-certificate PEM block, which can stop the TLS library "
            "reading the file"
            if loaded_others < len(others)
            else "Write each certificate as a plain PEM block"
        )
        problem = (
            f"loads {loaded_others} certificate(s) that are not CAs from this file, where the "
            f"mTLS issuer map read {len(others)} ({other_copies} with copies). {remedy}"
        )
    else:
        return cas
    raise ValueError(
        f"{label}: the TLS library {problem}. Until then the map could name a CA the handshake "
        "never trusts or miss one it does"
    )


def _all_load_as_no_ca(ders: Set[bytes]) -> bool:
    """Whether OpenSSL loads every distinct certificate in ``ders`` and reads none as a CA, in one
    context holding only them. Distinct certificates are never merged, so the count is exact."""
    if not ders:
        return True
    alone = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    try:
        alone.load_verify_locations(cadata=b"".join(ders))
    except ssl.SSLError:
        return False
    stats = alone.cert_store_stats()
    return stats["x509"] == len(ders) and stats["x509_ca"] == 0


def _openssl_reads_as_ca(der: bytes) -> bool | None:
    """Whether OpenSSL reads the certificate ``der`` as a CA, in a context holding it alone, or
    ``None`` when it cannot load it. Asked only to say which certificate a refusal is about."""
    alone = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    try:
        alone.load_verify_locations(cadata=der)
    except ssl.SSLError:
        return None
    return alone.cert_store_stats()["x509_ca"] == 1


#: PEM labels OpenSSL's ``load_verify_locations(cadata=)`` loads a certificate from and
#: ``cryptography`` parses, at least: ``CERTIFICATE`` and the legacy ``X509 CERTIFICATE``, measured
#: on OpenSSL 3.5.7 (BACKLOG #4948). Missing the legacy one left a CA the handshake trusts out of
#: the index, so every partner under it would have been refused, with a start warning naming the
#: wrong cause.
_PEM_CERTIFICATE_LABELS = frozenset({b"CERTIFICATE", b"X509 CERTIFICATE"})

#: OpenSSL reads a long line in pieces of this many bytes, and a marker opening a piece counts as
#: opening a line: on OpenSSL 3.5.7 a BEGIN after 254, 508, 762 or 1016 bytes of text loads, and one
#: after 253, 255, 300 or 509 does not (BACKLOG #4948). The same rule is applied to an END marker
#: by analogy; that end was not measured. :func:`_begins_line`, the CRL scan's rule, differs on
#: purpose: it refuses such a file instead.
_OPENSSL_LINE_PIECE = 254

#: The bytes OpenSSL's PEM reader strips from the end of each line it reads: every byte at or below
#: a space, the LF and CR included.
_OPENSSL_STRIPPED = bytes(range(0x21))


def _pem_reader_lines(pem: bytes) -> Iterator[bytes]:
    """Each line of ``pem`` as OpenSSL's PEM reader reads one: up to and including a LF, at most
    :data:`_OPENSSL_LINE_PIECE` bytes, with its trailing bytes at or below a space stripped.

    A piece that strips to nothing right after a full piece with no LF is not yielded: in a block's
    body OpenSSL reads it as the end of that long line, not as a blank line
    (``prev_partial_line_read``), so a base64 line wrapped at a piece boundary does not gain a blank
    line inside its block. OpenSSL starts each body afresh, so after an overlong BEGIN line that
    piece IS a blank line to it; dropping it there matters only to the silent-stop shapes
    :func:`_pem_certificate_blocks` names."""
    at, partial = 0, False
    while at < len(pem):
        stop = pem.find(b"\n", at, at + _OPENSSL_LINE_PIECE)
        stop = at + _OPENSSL_LINE_PIECE if stop < 0 else stop + 1
        line = pem[at:stop].rstrip(_OPENSSL_STRIPPED)
        if line or not partial:
            yield line
        partial = stop - at == _OPENSSL_LINE_PIECE and pem[stop - 1 : stop] != b"\n"
        at = stop


def _pem_certificate_blocks(pem: bytes) -> Iterator[bytes]:
    """Each ``CERTIFICATE`` or ``X509 CERTIFICATE`` PEM block in ``pem``, in order, as OpenSSL's
    reader would find it, at least on the shapes measured (BACKLOG #4948).

    Lines are read as :func:`_pem_reader_lines` reads them. A block of ANY label opens at a line that
    starts ``-----BEGIN `` and ends ``-----``, so a marker in a comment opens none. It ends at the
    next line starting ``-----END ``, whatever lies between: OpenSSL reads every line up to it as
    the body. The body of a block under another label is skipped whole, as OpenSSL skips it, so a
    certificate nested inside such a block is never read. An END line naming another label, or no
    END line at all, makes OpenSSL refuse the file, so the scan ends there; the check against
    OpenSSL then refuses it too.

    A certificate block is handed on rebuilt from the lines OpenSSL's reader splits it into, so
    ``cryptography`` never sees the trailing bytes OpenSSL stripped. A NUL with text after it
    stays in the line handed on: OpenSSL reads past such a NUL in at least its header check and its
    data-line length limit, and on some shapes stops loading the file there, so a line cut at the
    NUL would name a CA the context never loaded.

    This scan still differs from OpenSSL on shapes it can load, at least these. A CA whose base64
    line has a NUL with more text after it is loaded by OpenSSL, and this scan hands
    ``cryptography`` the whole line, which it refuses. OpenSSL silently stops loading the file at
    some blocks of any label, while this scan reads on: measured on OpenSSL 3.5.7, at least a block
    whose body decodes to no data (such as an empty block, or one whose only lines follow a
    ``Name: value`` header line with no blank line after it), a block whose body opens with a
    blank line, or with a header line and a blank line, and holds a data line over 64 characters,
    and a block with a ``:`` in its label or in a body line, which OpenSSL reads as a header line.
    :class:`IssuerIndex` refuses such a file at least where the scan reads a certificate OpenSSL
    did not, because it checks this scan's result against what OpenSSL loaded
    (:func:`_refuse_unless_openssl_loads`). To :class:`IssuerIndex` alone, a block of these
    shapes after the last certificate hides nothing, and the file builds. A configured trust anchor
    holding one is refused earlier, by ``messagefoundry.auth.trust_anchors.anchor_cadata``, at
    least where the TLS library stops loading at it (BACKLOG #5229)."""
    lines = _pem_reader_lines(pem)
    for line in lines:
        if not (line.startswith(b"-----BEGIN ") and line.endswith(b"-----")):
            continue
        # OpenSSL compares the label with strcmp, which stops at a NUL.
        label = line.removeprefix(b"-----BEGIN ").removesuffix(b"-----").partition(b"\0")[0]
        keep = label in _PEM_CERTIFICATE_LABELS
        body: list[bytes] = []
        for end in lines:
            if end.startswith(b"-----END "):
                break
            if keep:
                body.append(end)  # past any NUL: cutting at one named CAs OpenSSL never loaded
        else:
            end = b""  # no END line at all
        if end != b"-----END " + label + b"-----":
            return  # no END, or one of another label: OpenSSL refuses the file
        if keep:
            yield b"\n".join([b"-----BEGIN " + label + b"-----", *body, end, b""])
