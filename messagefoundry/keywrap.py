# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""Refuse a weak passphrase wrap on a private key BEFORE a loader decrypts it (BACKLOG #1352, #1171).

Decrypting a passphrase-protected key file derives a key from a password, so ASVS 11.4.4 applies
at every private-key loader (owner ruling R1 of 2026-09-24), and 11.4.1 applies to the hash that
derivation is built on. Neither ``cryptography`` nor ``ssl`` will say which derivation a file uses:
both decrypt whatever they are handed. So each loader hands the key bytes here first, and this
module reads the wrap and refuses it unless it is one ASVS 5.0 Appendix C approves at its required
parameters.

What is refused, by default and with no setting to turn it off:

* **Legacy OpenSSL PEM encryption** (a ``Proc-Type: 4,ENCRYPTED`` header). Its key comes from
  ``EVP_BytesToKey`` over MD5 at one iteration, whatever cipher ``DEK-Info`` names.
* **PKCS#8 PBES1** (MD5 or SHA-1 derivation) and the **PKCS#12 PBE** schemes (the SHA-1 PKCS#12
  derivation), when they appear as the wrap of a PKCS#8 key.
* **PBES2 with PBKDF2** unless its PRF is HMAC-SHA-256 or HMAC-SHA-512 at the iteration floor
  :data:`PBKDF2_MIN_ITERATIONS` holds for it. A PBKDF2 block with NO ``prf`` field means HMAC-SHA-1
  by RFC 8018's default, so it is refused like an explicit SHA-1 one.
* **PBES2 with scrypt** below Appendix C's floor: ``r >= 8``, and ``N`` at least 2^17, 2^16 or 2^15
  for ``p`` of 1, 2, or 3 and up. Those are the table's three rows, encoded as written.
* Any other derivation this module does not recognise, an encrypted key it decodes but cannot
  parse, and a key file it cannot read or that is too large to check. The DER reader also takes
  some BER: a long length of up to four bytes with leading zeros, and bytes after the key, which
  are judged on the wrap like DER. In an ``ENCRYPTED PRIVATE KEY`` block whose BEGIN is paired with
  its END, bytes it cannot walk, other BER or bytes cut short, are refused whatever the wrap. Under
  another label or as raw DER, where OpenSSL decrypts the same bytes, such a key that names a
  password-based scheme is judged on its wrap, and refused where its AlgorithmIdentifier is cut
  short or in a form the DER reader does not take, inside or out (BACKLOG #5543). So is an
  ``ENCRYPTED PRIVATE KEY`` block found only behind a stray BEGIN, as :func:`_key_block_problem`
  says.
* An encrypted key where the loader has NO passphrase to give, before any library can try it.

``cryptography``'s ``BestAvailableEncryption`` and the ``openssl`` CLI's own default both write
PBKDF2-HMAC-SHA-256 at 2048 iterations, far under the floor, so a key written either way is refused.

PKCS#12 bundles (``cert import``) get the same rules for their bags, plus a MAC rule: only a PBMAC1
MAC passes, and it must meet at least these terms: PBKDF2 at the floor, an HMAC over SHA-256 or
stronger, and a PBKDF2 keyLength of that HMAC's output size. A MAC that is not PBMAC1 is keyed by
the PKCS#12 KDF, which Appendix C does not list; a PBMAC1 MAC off those terms is refused too
(:func:`pkcs12_wrap_refusal`). The MAC rule holds whether or not the bags are
encrypted; only a bundle with clear bags and no MAC at all derives nothing from a password, and it
passes. A key bag inside a PKCS#12 part that is itself encrypted is checked by the same bag rules
in a SECOND step: the caller decrypts that part with the passphrase and hands it back
(:func:`pkcs12_encrypted_parts`, :func:`refuse_weak_pkcs12_contents`). ``pki.load_pkcs12`` runs
both steps; a loader that runs only the first does not cover the encrypted parts. A part this
module cannot hand over, such as one under scrypt or a cipher other than AES-CBC, is refused.
SSH keys cannot reach an approved derivation at all,
so the SFTP connector refuses an encrypted one outright (:func:`ssh_key_encrypted`). A database
driver's own client key is checked as a key file before the driver opens it, when ``odbc_params``
names it with ``sslkey`` and the driver reads that keyword. A key the driver finds by itself is not
checked, which on psqlODBC is every client key (BACKLOG #2423).

What this does NOT check, so a reader does not assume it: the content cipher inside PBES2 (that is a
cipher question, not a derivation one; the AES-CBC limit above is only what a PKCS#12 part must use
to be opened and checked), and any private-key loader this module is not called from. Nor a key
block under a label other than ``ENCRYPTED PRIVATE KEY`` whose body OpenSSL cleans before it
decodes: this module decodes the body as strict base64, so it skips one that does not decode and
reads another as a non-key, and OpenSSL may still decrypt either. That is at least a control or
high byte at a line end, and a short header line before a blank line. The inside of
a PKCS#12 part that is itself encrypted IS now checked, as above, wherever the caller runs the
second step (BACKLOG #1352). Read the list of callers as the coverage, and treat it as AT LEAST
that list.

**Keep this a leaf.** It imports the standard library only, so ``apiclient`` and every transport
can import it without crossing a package boundary. Its refusal text names the SETTING, never the key
bytes, the passphrase or the file path: a mis-set ``env()`` can put key material where a path
belongs.
"""

from __future__ import annotations

import base64
import binascii
import contextlib
import os
import ssl
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Final

__all__ = [
    "PBKDF2_MIN_ITERATIONS",
    "DerTlv",
    "KeyWrapRefused",
    "MalformedDer",
    "Pkcs12EncryptedPart",
    "der_children",
    "key_wrap_refusal",
    "load_checked_cert_chain",
    "load_connection_cert_chain",
    "pkcs12_encrypted_parts",
    "pkcs12_wrap_refusal",
    "read_der_tlv",
    "refuse_weak_cert_chain_key",
    "refuse_weak_key_file",
    "refuse_weak_key_wrap",
    "refuse_weak_pkcs12",
    "refuse_weak_pkcs12_contents",
    "ssh_key_encrypted",
]

_HMAC_SHA256: Final = "1.2.840.113549.2.9"

#: PBKDF2 PRFs this module accepts, by OID, with the iteration floor ASVS 5.0 Appendix C sets for
#: each. Only the two status-A rows of its password-based KDF table are here. PBKDF2-HMAC-SHA-1 is
#: status L there and a SHA-1-based KDF is D in its general KDF table, so it is refused outright.
PBKDF2_MIN_ITERATIONS: Final[Mapping[str, tuple[str, int]]] = {
    _HMAC_SHA256: ("HMAC-SHA-256", 600_000),
    "1.2.840.113549.2.11": ("HMAC-SHA-512", 210_000),
}

#: scrypt's floor from the same table: ``r`` of 8, and the smallest ``N`` for a given ``p``.
_SCRYPT_MIN_R: Final = 8


def _scrypt_min_n(p: int) -> int:
    if p <= 1:
        return 1 << 17
    if p == 2:
        return 1 << 16
    return 1 << 15


#: The iteration count both ``BestAvailableEncryption`` and the openssl CLI write by default.
_LIBRARY_DEFAULT_ITERATIONS: Final = 2048

#: How to re-wrap a refused key for a loader that takes a passphrase. The openssl CLI is named
#: because ``cryptography`` cannot write a PKCS#8 key with a chosen iteration count: its
#: ``encryption_builder`` serves only OpenSSH and PKCS#12. The same command reads a legacy
#: ``Proc-Type`` PEM as its input. The count is formatted in from the table so the two cannot drift.
_SHA256_FLOOR: Final = PBKDF2_MIN_ITERATIONS[_HMAC_SHA256][1]
_REWRAP: Final = (
    f"Re-wrap the key as PKCS#8 PBES2 with PBKDF2-HMAC-SHA-256 at {_SHA256_FLOOR} iterations or "
    "more, for example: openssl pkcs8 -topk8 -v2 aes-256-cbc -v2prf hmacWithSHA256 -iter "
    f"{_SHA256_FLOOR} -in <old key> -out <new key>"
)

#: The same advice for a loader that takes no passphrase, where a re-wrapped key would be refused
#: next for having no passphrase to open it.
_DECRYPT: Final = (
    "This setting takes no passphrase, so supply the key unencrypted and protect the file with its "
    "permissions, for example: openssl pkey -in <old key> -out <new key>"
)

#: Bytes checked before giving up. A PEM key, or a key with its certificate chain, is a few
#: kilobytes; anything past this is refused rather than half inspected.
_MAX_KEY_FILE_BYTES: Final = 1 << 20

#: The largest DER INTEGER, in bytes, this reader accepts. Real counts fit in four; eight leaves
#: room and keeps a crafted value from reaching ``int``-to-text conversion limits.
_MAX_INT_BYTES: Final = 8

_PBES2: Final = "1.2.840.113549.1.5.13"
_PBKDF2: Final = "1.2.840.113549.1.5.12"
_SCRYPT: Final = "1.3.6.1.4.1.11591.4.11"
_HMAC_SHA1: Final = "1.2.840.113549.2.7"
_PKCS5_ARC: Final = "1.2.840.113549.1.5."
_PKCS12_PBE_ARC: Final = "1.2.840.113549.1.12.1."
_PBES1: Final = frozenset(f"{_PKCS5_ARC}{n}" for n in (1, 3, 4, 6, 10, 11))
_PKCS12_PBE: Final = frozenset(f"{_PKCS12_PBE_ARC}{n}" for n in range(1, 7))

_ENCRYPTED_LABEL: Final = b"ENCRYPTED PRIVATE KEY"


class KeyWrapRefused(ValueError):
    """A private key's passphrase wrap is not one this engine will decrypt, or it has no passphrase.

    A ``ValueError``, because the key file is operator configuration. The message names the setting
    and the reason, and never carries key bytes, the passphrase or the file path."""


class _Malformed(Exception):
    """The DER did not parse. Carries no data from the input."""


@dataclass(frozen=True)
class _Tlv:
    tag: int
    start: int  # first byte of the value
    end: int  # one past the last byte of the value


def _read_tlv(buf: bytes, pos: int, limit: int) -> _Tlv:
    """One DER tag-length-value at ``pos``. Definite lengths only; a single-byte tag only."""
    if pos + 2 > limit:
        raise _Malformed
    tag = buf[pos]
    if tag & 0x1F == 0x1F:
        raise _Malformed
    first = buf[pos + 1]
    pos += 2
    if first < 0x80:
        length = first
    else:
        count = first & 0x7F
        if count == 0 or count > 4 or pos + count > limit:
            raise _Malformed  # 0x80 is BER's indefinite length, which DER forbids
        length = int.from_bytes(buf[pos : pos + count], "big")
        pos += count
    if pos + length > limit:
        raise _Malformed
    return _Tlv(tag, pos, pos + length)


def _children(buf: bytes, tlv: _Tlv) -> list[_Tlv]:
    """The TLVs inside a constructed value, which must fill it exactly."""
    out: list[_Tlv] = []
    pos = tlv.start
    while pos < tlv.end:
        child = _read_tlv(buf, pos, tlv.end)
        out.append(child)
        pos = child.end
    return out


#: The DER reader under public names, for :mod:`messagefoundry.pki`'s read of the serial
#: numbers in a CA and in a CRL's authority key identifier (vault BACKLOG #3506). One reader, so
#: the two modules cannot drift apart on what they accept. It reads definite lengths and
#: single-byte tags, and does not insist that a long-form length is minimal, so it accepts some
#: BER that is not DER.
MalformedDer = _Malformed
DerTlv = _Tlv
read_der_tlv = _read_tlv
der_children = _children


def _oid(buf: bytes, tlv: _Tlv) -> str:
    """Dotted text for an OBJECT IDENTIFIER. Bounded: an arc over nine bytes is refused."""
    if tlv.tag != 0x06 or tlv.end == tlv.start or tlv.end - tlv.start > 64:
        raise _Malformed
    body = buf[tlv.start : tlv.end]
    if body[-1] & 0x80:
        raise _Malformed
    first = body[0]
    top = min(first // 40, 2)
    arcs = [top, first - 40 * top]
    value = 0
    width = 0
    for byte in body[1:]:
        value = (value << 7) | (byte & 0x7F)
        width += 1
        if width > 9:
            raise _Malformed
        if not byte & 0x80:
            arcs.append(value)
            value = 0
            width = 0
    return ".".join(str(a) for a in arcs)


def _uint(buf: bytes, tlv: _Tlv) -> int:
    if tlv.tag != 0x02 or tlv.end == tlv.start or tlv.end - tlv.start > _MAX_INT_BYTES:
        raise _Malformed
    value = int.from_bytes(buf[tlv.start : tlv.end], "big", signed=True)
    if value < 0:
        raise _Malformed
    return value


def _algorithm(buf: bytes, tlv: _Tlv) -> tuple[str, _Tlv | None]:
    """An AlgorithmIdentifier: its OID and its parameters, if any."""
    if tlv.tag != 0x30:
        raise _Malformed
    parts = _children(buf, tlv)
    if not parts or len(parts) > 2:
        raise _Malformed
    return _oid(buf, parts[0]), (parts[1] if len(parts) == 2 else None)


def _encrypted_pkcs8_algorithm(der: bytes) -> _Tlv | None:
    """The AlgorithmIdentifier of an EncryptedPrivateKeyInfo, or ``None`` when ``der`` is not that
    shape. Only the SHAPE is read here; the algorithm itself is parsed by the caller, so a wrap
    whose shape says encrypted and whose algorithm does not parse is refused rather than passed.

    The shape is ``SEQUENCE { AlgorithmIdentifier, OCTET STRING }``. An unencrypted PKCS#8 or a
    traditional key opens with an INTEGER instead, so it returns ``None``. A constructed OCTET
    STRING is BER, which DER forbids, so it raises :class:`_Malformed` and is left to
    :func:`_ber_problem`, as other bytes the DER reader cannot walk are.
    Bytes after the outer SEQUENCE are ignored HERE, on purpose: a lenient loader may ignore them
    too, so a weak wrap with a byte appended must still be seen and refused."""
    outer = _read_tlv(der, 0, len(der))
    if outer.tag != 0x30:
        raise _Malformed
    parts = _children(der, outer)
    if len(parts) != 2 or parts[0].tag != 0x30:
        return None
    if parts[1].tag == 0x24:
        raise _Malformed  # BER: left to _ber_encrypted_pkcs8_algorithm
    return parts[0] if parts[1].tag == 0x04 else None


#: What :func:`_ber_header` gives for a tag number it cannot fold to one byte. No element of a key
#: uses one.
_HIGH_TAG: Final = -1


def _ber_header(buf: bytes, pos: int) -> tuple[int, int, int | None] | None:
    """``(tag, contents start, length)`` for the BER header at ``pos``, the length ``None`` when it
    is indefinite, or ``None`` when the bytes end before the header does. A long length is read
    whatever its width, leading zeros and all. A tag in the high-tag-number form is folded to its
    one-byte form, however many 0x80 bytes pad its number, as OpenSSL reads it; a number of 31 or
    more gives :data:`_HIGH_TAG`."""
    end = len(buf)
    if pos >= end:
        return None
    tag = buf[pos]
    pos += 1
    if tag & 0x1F == 0x1F:
        number = 0
        while True:
            if pos >= end:
                return None
            byte = buf[pos]
            pos += 1
            number = min((number << 7) | (byte & 0x7F), 1 << 32)  # bounded; only < 31 matters
            if not byte & 0x80:
                break
        tag = (tag & 0xE0) | number if number < 0x1F else _HIGH_TAG
    if pos >= end:
        return None
    first = buf[pos]
    pos += 1
    if first == 0x80:
        return tag, pos, None
    if not first & 0x80:
        return tag, pos, first
    count = first & 0x7F  # at most 127 bytes, so the int below stays small to build
    if pos + count > end:
        return None
    return tag, pos + count, int.from_bytes(buf[pos : pos + count], "big")


#: The OID arcs of the password-based schemes an EncryptedPrivateKeyInfo names: PKCS#5 (PBES1,
#: PBES2 and their kin) and the PKCS#12 PBE schemes. A certificate, a CSR, a public key and an
#: unencrypted key never open with an AlgorithmIdentifier under either.
_PBE_ARCS: Final = (_PKCS5_ARC, _PKCS12_PBE_ARC)


def _ber_encrypted_pkcs8_algorithm(der: bytes) -> _Tlv | None:
    """For bytes the DER reader could not walk: the AlgorithmIdentifier of an
    EncryptedPrivateKeyInfo in a BER form, or ``None`` when ``der`` is not that shape (BACKLOG
    #5543).

    OpenSSL's decoder takes BER, so it decrypts an EncryptedPrivateKeyInfo in forms DER forbids, at
    least: an indefinite length, a constructed OCTET STRING, a long length padded with leading
    zeros, and a tag in the high-tag-number form, padded or not. Under a plain ``PRIVATE KEY``
    label or as raw DER such a key would pass as unencrypted. So the shape is read leniently, as
    far as the scheme OID: a SEQUENCE whose first element is a SEQUENCE whose first element is an
    OID under :data:`_PBE_ARCS`. Anything else returns ``None`` and is left to the loader, as
    before this reader existed: a BER certificate, CSR or public key opens with another OID or with
    no OID at all there, and an unencrypted key opens with an INTEGER.

    In that shape, the AlgorithmIdentifier is returned to be judged on its wrap when its own header
    is one :func:`_read_tlv` can walk, whatever BER the bytes around it use. Otherwise this raises
    :class:`_Malformed`. :func:`_ber_problem` says what each outcome is refused or passed as.
    :func:`_read_tlv` and :func:`_children` stay DER readers, because :mod:`messagefoundry.pki`
    shares them."""
    outer = _ber_header(der, 0)
    if outer is None or outer[0] != 0x30:
        return None
    inner = _ber_header(der, outer[1])
    if inner is None or inner[0] != 0x30:
        return None
    named = _ber_header(der, inner[1])
    if named is None:
        return None
    tag, start, length = named
    if tag != 0x06 or length is None or start + length > len(der):
        return None
    try:
        scheme = _oid(der, _Tlv(0x06, start, start + length))
    except _Malformed:
        return None
    if not scheme.startswith(_PBE_ARCS):
        return None
    return _read_tlv(der, outer[1], len(der))  # raises where the DER reader cannot walk it


def _pbes2_problem(buf: bytes, params: _Tlv | None) -> str | None:
    """Why a PBES2 parameter block is refused, or ``None`` when its derivation is approved."""
    if params is None or params.tag != 0x30:
        raise _Malformed
    parts = _children(buf, params)
    if len(parts) != 2:
        raise _Malformed
    kdf, kdf_params = _algorithm(buf, parts[0])
    if kdf == _PBKDF2:
        return _pbkdf2_problem(buf, kdf_params)
    if kdf == _SCRYPT:
        return _scrypt_problem(buf, kdf_params)
    return "is wrapped with a key derivation this engine does not recognise"


@dataclass(frozen=True)
class _Pbkdf2:
    salt: _Tlv
    iterations: int
    key_length: int | None
    prf: str | None  # None when the field is absent, which RFC 8018 reads as HMAC-SHA-1


def _pbkdf2_fields(buf: bytes, params: _Tlv | None) -> _Pbkdf2:
    """The fields of a PBKDF2-params block. The one reader for both the floor check and the
    PKCS#12 part hand-over, so the two cannot disagree on what parses."""
    if params is None or params.tag != 0x30:
        raise _Malformed
    parts = _children(buf, params)
    if len(parts) < 2 or len(parts) > 4:
        raise _Malformed
    iterations = _uint(buf, parts[1])
    key_length: int | None = None
    prf: str | None = None
    # RFC 8018 order, each at most once: keyLength, then prf. A repeated or reordered field is
    # malformed rather than read by whichever copy comes last, since keyLength now decides the
    # PBMAC1 check (BACKLOG #5377) and a strict DER reader would not get past it.
    extras = parts[2:]
    if extras and extras[0].tag == 0x02:
        key_length = _uint(buf, extras[0])
        extras = extras[1:]
    if extras and extras[0].tag == 0x30:
        prf, _ = _algorithm(buf, extras[0])
        extras = extras[1:]
    if extras:
        raise _Malformed
    return _Pbkdf2(parts[0], iterations, key_length, prf)


def _pbkdf2_problem(buf: bytes, params: _Tlv | None) -> str | None:
    return _pbkdf2_fields_problem(_pbkdf2_fields(buf, params))


def _pbkdf2_fields_problem(fields: _Pbkdf2) -> str | None:
    """Why a parsed PBKDF2 block is refused, or ``None`` when it meets the floor."""
    iterations, prf = fields.iterations, fields.prf
    if prf is None or prf == _HMAC_SHA1:
        default = " (the default when the prf field is absent)" if prf is None else ""
        return (
            f"is wrapped with PBKDF2-HMAC-SHA-1{default}. SHA-1-based key derivation is not "
            "approved (ASVS 11.4.1, 11.4.4)"
        )
    approved = PBKDF2_MIN_ITERATIONS.get(prf)
    if approved is None:
        return (
            "is wrapped with PBKDF2 over a hash outside ASVS Appendix C's approved password-based "
            "KDF list (HMAC-SHA-256 or HMAC-SHA-512)"
        )
    name, floor = approved
    if iterations < floor:
        why = (
            f" {_LIBRARY_DEFAULT_ITERATIONS} is the default of both the cryptography library's "
            "BestAvailableEncryption and the openssl CLI, so a key written either way lands here"
            if iterations == _LIBRARY_DEFAULT_ITERATIONS
            else ""
        )
        return (
            f"is wrapped with PBKDF2-{name} at {iterations} iterations, under the {floor} floor "
            f"ASVS Appendix C sets for it (ASVS 11.4.4).{why}"
        )
    return None


def _scrypt_problem(buf: bytes, params: _Tlv | None) -> str | None:
    if params is None or params.tag != 0x30:
        raise _Malformed
    parts = _children(buf, params)
    if len(parts) < 4 or len(parts) > 5 or parts[0].tag != 0x04:
        raise _Malformed
    n, r, p = (_uint(buf, t) for t in parts[1:4])
    if r < _SCRYPT_MIN_R or p < 1 or n < _scrypt_min_n(p):
        return (
            f"is wrapped with scrypt at N={n}, r={r}, p={p}, under ASVS Appendix C's floor "
            f"(r of 8 and N of at least {_scrypt_min_n(max(p, 1))} for this p)"
        )
    return None


def _wrap_problem(der: bytes, algorithm: str, params: _Tlv | None) -> str | None:
    """Why the wrap ``algorithm`` is refused, or ``None`` for an approved one."""
    if algorithm == _PBES2:
        return _pbes2_problem(der, params)
    if algorithm in _PBES1:
        return (
            "is wrapped with PKCS#5 PBES1, whose key derivation is MD5 or SHA-1 based and not "
            "approved (ASVS 11.4.1, 11.4.4)"
        )
    if algorithm in _PKCS12_PBE:
        return (
            "is wrapped with a PKCS#12 PBE scheme, whose key derivation is SHA-1 based and not "
            "approved (ASVS 11.4.1, 11.4.4)"
        )
    return "is wrapped with an encryption scheme this engine does not recognise"


_UNREADABLE: Final = "is an encrypted private key this engine cannot read to check its wrap"

#: The refusal for an EncryptedPrivateKeyInfo the DER reader cannot walk, from
#: :func:`_ber_problem`. Its remedy is :data:`_REENCODE`, not a re-wrap: the wrap may be approved,
#: and only the encoding is not accepted.
_UNREADABLE_BER: Final = (
    "is an encrypted private key in an encoding this engine does not accept: BER that is not "
    "DER, or bytes cut short"
)
_REENCODE: Final = (
    "Supply the whole key DER-encoded, as the openssl CLI and the cryptography library write one"
)


def _der_problem(der: bytes, *, known_encrypted: bool) -> tuple[bool, str | None]:
    """``(encrypted, problem)`` for one DER key.

    ``known_encrypted`` is true for the body of an ``ENCRYPTED PRIVATE KEY`` PEM block, which must
    parse as an EncryptedPrivateKeyInfo. Bare DER need not: if its outer shape is not one, it is an
    unencrypted key or not a key at all, and the loader reports the second itself. Bytes the DER
    reader cannot walk go to :func:`_ber_problem`, among them bytes whose OCTET STRING is
    constructed, has a high tag or has a length of more than four bytes. A long length of up to
    four bytes with leading zeros is BER the DER reader takes, so such a key is judged here.
    Where the DER reader walks the outer SEQUENCE and both its parts' headers, but not the
    AlgorithmIdentifier's contents, BER parameters or a BER scheme OID among them, the key gets
    :data:`_UNREADABLE`, the text for any wrap that does not parse, and the remedy that text gets,
    not the BER text: a re-wrap writes DER, which also cures the encoding. So which text such a key
    gets depends on its OCTET STRING too."""
    try:
        found = _encrypted_pkcs8_algorithm(der)
    except _Malformed:
        return _ber_problem(der, known_encrypted=known_encrypted)
    return _judge(der, found, known_encrypted=known_encrypted, unparsed=_UNREADABLE)


def _judge(
    der: bytes, found: _Tlv | None, *, known_encrypted: bool, unparsed: str
) -> tuple[bool, str | None]:
    """``(encrypted, problem)`` once a reader has looked for the AlgorithmIdentifier: ``found`` is
    it, or ``None`` where ``der`` is not the EncryptedPrivateKeyInfo shape. The shape said
    encrypted, so an algorithm or parameters that do not parse are refused with ``unparsed``,
    failing closed."""
    if found is None:
        return (True, _UNREADABLE) if known_encrypted else (False, None)
    problem: str | None = unparsed
    with contextlib.suppress(_Malformed):
        problem = _wrap_problem(der, *_algorithm(der, found))
    return True, problem


def _ber_problem(der: bytes, *, known_encrypted: bool) -> tuple[bool, str | None]:
    """``(encrypted, problem)`` for bytes the DER reader cannot walk: BER it does not take, or bytes
    cut short (BACKLOG #5543).

    Under the ``ENCRYPTED PRIVATE KEY`` label they are refused whatever they hold, as they were
    before the BER reader existed: with the wrap's own text where
    :func:`_ber_encrypted_pkcs8_algorithm` finds a wrap that is not approved, with
    :data:`_UNREADABLE_BER` where it finds an approved one or cannot read the AlgorithmIdentifier,
    and with :data:`_UNREADABLE` where they name no password-based scheme. Under another label or as
    raw DER, where OpenSSL decrypts the same bytes, a password-based scheme is judged on its wrap:
    one not approved is refused, an approved one passes even when the bytes after its
    AlgorithmIdentifier are cut short (OpenSSL refuses those itself), and an AlgorithmIdentifier
    that is cut short or the DER reader cannot walk, inside or out, gets :data:`_UNREADABLE_BER`.
    Bytes that name no password-based scheme pass there, as the DER reader passes a non-key."""
    try:
        found = _ber_encrypted_pkcs8_algorithm(der)
    except _Malformed:
        return True, _UNREADABLE_BER
    encrypted, problem = _judge(
        der, found, known_encrypted=known_encrypted, unparsed=_UNREADABLE_BER
    )
    if problem is None and known_encrypted:
        problem = _UNREADABLE_BER
    return encrypted, problem


_BEGIN: Final = b"-----BEGIN "
_END: Final = b"-----END "
_DASHES: Final = b"-----"

#: The longest PEM label read. Real ones are under 30 bytes; a longer run is not a label.
_MAX_LABEL: Final = 64


def _pem_blocks(material: bytes) -> list[tuple[bytes, bytes]]:
    """``(label, body)`` for every BEGIN/END pair in ``material``, in one linear pass.

    Markers are found ANYWHERE, not only alone on a line: ``cryptography``'s PEM reader and
    OpenSSL both accept a key that is all on one line, or has base64 on the BEGIN or END line, so a
    checker stricter than the loaders would wave those through unchecked. Each BEGIN is paired with
    the next END, so a BEGIN between them is part of the body. This is the reading every check here
    keeps; :func:`_split_pem_blocks` adds a second one, so a key may be refused for what either
    shows and is never passed for what this one refuses (BACKLOG #5544). Every search starts where
    the last one stopped, so a garbled file costs one pass."""
    blocks: list[tuple[bytes, bytes]] = []
    pos = 0
    while True:
        begin = material.find(_BEGIN, pos)
        if begin < 0:
            return blocks
        label_start = begin + len(_BEGIN)
        label_end = material.find(_DASHES, label_start, label_start + _MAX_LABEL + 1)
        if label_end < 0:
            pos = label_start
            continue
        body_start = label_end + len(_DASHES)
        end = material.find(_END, body_start)
        if end < 0:
            return blocks
        blocks.append((material[label_start:label_end].strip(), material[body_start:end]))
        pos = end + len(_END)


def _split_pem_blocks(material: bytes) -> list[tuple[bytes, bytes]]:
    """``(label, body)`` for every PEM block in ``material`` when a BEGIN also ends the body before
    it, in one linear pass. A body runs from its BEGIN marker to the next END, or to the next BEGIN
    when one comes first (BACKLOG #5544).

    :func:`_pem_blocks` pairs a stray BEGIN with the key's END, so the key reads as a block with
    another label, or as one whose body is not base64, and a check on that reading alone skips it.
    OpenSSL skips a BEGIN that does not start a line, as ``messagefoundry.pki``'s ``_crl_blocks``
    records, so it skips a ``# -----BEGIN NOTE-----`` comment line, or a BEGIN line with no closing
    dashes, and loads the key after it: the scan restarts at the inner BEGIN. OpenSSL also loads a
    key from a proper BEGIN line with a stray BEGIN line between its base64 and its END: the outer
    block is kept too, its body cut at the inner BEGIN. OpenSSL's base64 reader stops at the first
    ``-``, so it decodes nothing past that point. An OpenSSH reader such as paramiko may decode past
    it, but the cipher name it reads is at the start of the body, which the cut keeps. The cut also
    holds each body to the stretch between two BEGINs, which keeps the pass linear. A label ends at
    its line, as OpenSSL reads it, so a label that runs across a line end is not one here.

    A block this reading finds may be one no loader opens, such as a stray BEGIN line inside a key
    whose own BEGIN line is proper, so a caller reads these blocks more leniently than the paired
    ones: see :func:`_inspect`.

    Every search starts where the last one stopped, and the END found is kept until the scan
    passes it, so a garbled file costs one pass."""
    blocks: list[tuple[bytes, bytes]] = []
    pos = 0
    end = -1
    while True:
        begin = material.find(_BEGIN, pos)
        if begin < 0:
            return blocks
        label_start = begin + len(_BEGIN)
        label_end = material.find(_DASHES, label_start, label_start + _MAX_LABEL + 1)
        label = material[label_start:label_end] if label_end >= 0 else b""
        if label_end < 0 or b"\n" in label or b"\r" in label:
            pos = label_start
            continue
        body_start = label_end + len(_DASHES)
        if end < body_start:
            end = material.find(_END, body_start)
            if end < 0:
                return blocks
        # Searched from the label, not the body: an inner BEGIN can start inside the dashes this
        # BEGIN's label was closed by, as in ``-----BEGIN X--------BEGIN ...``.
        inner = material.find(_BEGIN, label_start, end)
        if inner < 0:
            blocks.append((label.strip(), material[body_start:end]))
            pos = end + len(_END)
            continue
        if inner > body_start:  # else the inner BEGIN starts in this one's own closing dashes
            blocks.append((label.strip(), material[body_start:inner]))
        pos = inner


def _legacy_encrypted(material: bytes) -> bool:
    """True when ``material`` carries a legacy ``Proc-Type: ...ENCRYPTED`` or ``DEK-Info`` header.

    Searched in the whole text, not per block, and without reading line structure: OpenSSL honours
    the header after a blank line, with bare-CR line endings and in other shapes a line reader
    misses, and a false refusal here costs only a re-wrap."""
    lowered = material.lower()
    if b"dek-info:" in lowered:
        return True
    at = lowered.find(b"proc-type:")
    while at >= 0:
        # A bounded window, cut at the line end, so many headers cannot make this quadratic.
        header = lowered[at : at + 128].split(b"\n", 1)[0]
        if b"encrypted" in header:
            return True
        at = lowered.find(b"proc-type:", at + 1)
    return False


def _inspect(material: bytes) -> tuple[bool, str | None]:
    """``(encrypted, problem)`` over every private key in ``material``, PEM or DER.

    Refuses on the FIRST weak wrap. ``encrypted`` is true when any key in it is encrypted."""
    if _legacy_encrypted(material):
        return True, (
            "uses legacy OpenSSL PEM encryption (a Proc-Type: 4,ENCRYPTED header), whose key "
            "is derived with MD5 at one iteration (ASVS 11.4.1, 11.4.4)"
        )
    # The whole input is read as DER first, whatever PEM markers it holds: DER with a BEGIN and an
    # END marker in or after it is still DER to a loader that reads one object, and a lenient one
    # ignores bytes after the key. PEM text is not the EncryptedPrivateKeyInfo shape, so it passes.
    encrypted, problem = _der_problem(material, known_encrypted=False)
    blocks = _pem_blocks(material)
    if problem is not None or not blocks:
        return encrypted, problem
    # The split reading first, so a weak wrap a stray BEGIN hid is refused with its own text. The
    # paired reading follows, read as it was before the split one existed: what it refuses stays
    # refused, so the split reading can only add refusals.
    for split, readings in ((True, _split_pem_blocks(material)), (False, blocks)):
        for label, body in readings:
            block_encrypted, problem = _key_block_problem(label, body, split=split)
            encrypted = encrypted or block_encrypted
            if problem is not None:
                return True, problem
    return encrypted, None


def _key_block_problem(label: bytes, body: bytes, *, split: bool) -> tuple[bool, str | None]:
    """``(encrypted, problem)`` for one PEM block, from :func:`_split_pem_blocks` when ``split``
    is true and from :func:`_pem_blocks` when it is false."""
    known = label == _ENCRYPTED_LABEL
    if not known and not label.endswith(b"PRIVATE KEY"):
        return False, None  # a certificate or other non-key block
    if split:
        # Cut at the first "-", where OpenSSL's base64 reader stops, so text after the base64
        # does not hide the key from this check.
        body = body.split(b"-", 1)[0]
    try:
        der = base64.b64decode(b"".join(body.split()), validate=True)
    except (binascii.Error, ValueError):
        # Refused under the ENCRYPTED label in either reading. In the split one this block may be
        # a stray, but OpenSSL cleans some bodies before it decodes them, so a skip there would let
        # a stray BEGIN in front widen that gap from the plain labels to this one. Under another
        # label the block is skipped: OpenSSL may still load some such bodies, as it drops a
        # control or high byte at a line end, and a short header line, before it decodes.
        return (True, _UNREADABLE) if known else (False, None)
    if split and not der:
        return False, None  # no key bytes: a stray BEGIN line just before an END makes one
    # Every key block is read for the EncryptedPrivateKeyInfo shape, whatever its label: OpenSSL
    # decrypts that shape under a plain PRIVATE KEY label too. A split block is read as a plain
    # label is, whatever its label: it may be a stray no loader opens, such as an ENCRYPTED BEGIN
    # line inside an unencrypted key, which OpenSSL loads. The paired reading keeps the stricter
    # rule for the ENCRYPTED label.
    return _der_problem(der, known_encrypted=known and not split)


def _too_large(material: bytes) -> bool:
    return len(material) > _MAX_KEY_FILE_BYTES


# --- PKCS#12 ------------------------------------------------------------------------------------

_PKCS7_DATA: Final = "1.2.840.113549.1.7.1"
_PKCS7_ENCRYPTED_DATA: Final = "1.2.840.113549.1.7.6"
_SHROUDED_KEY_BAG: Final = "1.2.840.113549.1.12.10.1.2"
_SAFE_CONTENTS_BAG: Final = "1.2.840.113549.1.12.10.1.6"
_PBMAC1: Final = "1.2.840.113549.1.5.14"
_MD5: Final = "1.2.840.113549.2.5"
_SHA1: Final = "1.3.14.3.2.26"

#: HMAC schemes a PBMAC1 MAC may use, SHA-2 at 256 bits and up, each with its output length in
#: octets. The PBKDF2 keyLength that keys it must equal that length (BACKLOG #5377).
_PBMAC1_SCHEMES: Final[Mapping[str, int]] = {
    "1.2.840.113549.2.9": 32,  # HMAC-SHA-256
    "1.2.840.113549.2.10": 48,  # HMAC-SHA-384
    "1.2.840.113549.2.11": 64,  # HMAC-SHA-512
}

#: How deep a SafeContentsBag may nest. Real bundles do not nest at all.
_MAX_BAG_DEPTH: Final = 4

#: How to re-export a refused bundle. PBMAC1 needs OpenSSL 3.4 or later; the second route avoids
#: PKCS#12 altogether. The count is formatted in from the table so the two cannot drift.
_REEXPORT: Final = (
    "Re-export it with OpenSSL 3.4 or later: openssl pkcs12 -export -keypbe AES-256-CBC "
    f"-certpbe AES-256-CBC -iter {_SHA256_FLOOR} -pbmac1_pbkdf2 -pbmac1_pbkdf2_md sha256 "
    "-in <cert> -inkey <key> -out <new pfx>. Or skip PKCS#12: give the certificate and an "
    "unencrypted or approved-wrap PKCS#8 key as PEM files"
)

#: The remedy for a MAC refused over clear bags (BACKLOG #2456). Such a bundle has one more route,
#: no MAC at all, and the text says what that route gives up: a file with no MAC has no integrity
#: check, the same as a PEM key file.
_CLEAR_BAG_REMEDY: Final = (
    f"The MAC rule applies even though no bag is encrypted. {_REEXPORT}. Or drop the MAC: openssl "
    "pkcs12 -export -keypbe NONE -certpbe NONE -nomac -in <cert> -inkey <key> -out <new pfx>. "
    "A bundle with no MAC has no integrity "
    "check, so nothing detects a change to the file, as with a PEM key"
)


def _mac_problem(buf: bytes, mac_data: _Tlv) -> str | None:
    """Why a PKCS#12 MacData is refused, or ``None`` for an approved PBMAC1 one.

    Only PBMAC1 (RFC 9579) derives the MAC key with PBKDF2. Every other MacData keys the MAC with
    the PKCS#12 KDF, which ASVS Appendix C does not list, so a password guess can be tested against
    it cheaply whatever the bags use. That is refused over SHA-256 as well as over MD5 and SHA-1."""
    if mac_data.tag != 0x30:
        raise _Malformed
    parts = _children(buf, mac_data)
    if not parts or parts[0].tag != 0x30:
        raise _Malformed
    digest_info = _children(buf, parts[0])
    if len(digest_info) != 2:
        raise _Malformed
    algorithm, params = _algorithm(buf, digest_info[0])
    if algorithm in (_MD5, _SHA1):
        name = "MD5" if algorithm == _MD5 else "SHA-1"
        return (
            f"is integrity-protected by a MAC over {name}, keyed by the PKCS#12 KDF; neither is "
            "approved (ASVS 11.4.1, 11.4.4)"
        )
    if algorithm != _PBMAC1:
        return (
            "is integrity-protected by a MAC keyed by the PKCS#12 KDF rather than PBMAC1; that "
            "derivation is not in ASVS Appendix C, and it lets a password be guessed cheaply"
        )
    if params is None or params.tag != 0x30:
        raise _Malformed
    pbmac1 = _children(buf, params)
    if len(pbmac1) != 2:
        raise _Malformed
    kdf, kdf_params = _algorithm(buf, pbmac1[0])
    scheme, _ = _algorithm(buf, pbmac1[1])
    if kdf != _PBKDF2:
        return (
            "is integrity-protected by PBMAC1 over a key derivation this engine does not recognise"
        )
    fields = _pbkdf2_fields(buf, kdf_params)
    problem = _pbkdf2_fields_problem(fields)
    if problem is not None:
        return problem.replace("is wrapped with", "has a PBMAC1 MAC keyed by", 1)
    mac_length = _PBMAC1_SCHEMES.get(scheme)
    if mac_length is None:
        return "has a PBMAC1 MAC over a hash that is not approved (HMAC-SHA-256 or stronger)"
    # RFC 9579 section 5: PBKDF2-params under PBMAC1 MUST carry keyLength, an implementation MUST NOT
    # accept them without it, and the key SHOULD be the HMAC's output size. The length is otherwise
    # free, so a keyLength of 1 keys the MAC with one octet: anyone can find that key from the
    # file's own MAC in at most 256 tries, with no passphrase, and then forge a MAC over changed
    # content (BACKLOG #5377). Only the HMAC's output size passes: it is what the RFC asks for and
    # what `openssl pkcs12 -pbmac1_pbkdf2` writes, and it is stricter than section 9's recommended
    # 20-octet minimum. A longer key is refused too, as a shape nothing here writes.
    if fields.key_length is None:
        return (
            "has a PBMAC1 MAC whose PBKDF2 parameters omit keyLength, which RFC 9579 forbids an "
            "implementation to accept"
        )
    if fields.key_length != mac_length:
        return (
            f"has a PBMAC1 MAC keyed by a {fields.key_length}-octet PBKDF2 key; RFC 9579 asks for "
            f"the HMAC's output size, {mac_length} octets, and only that is accepted"
        )
    return None


def _content_info(buf: bytes, tlv: _Tlv) -> tuple[str, _Tlv]:
    """A ContentInfo's type and the single value inside its ``[0]`` EXPLICIT wrapper."""
    if tlv.tag != 0x30:
        raise _Malformed
    parts = _children(buf, tlv)
    if len(parts) != 2 or parts[1].tag != 0xA0:
        raise _Malformed
    inner = _children(buf, parts[1])
    if len(inner) != 1:
        raise _Malformed
    return _oid(buf, parts[0]), inner[0]


def _octet_body(buf: bytes, tlv: _Tlv) -> _Tlv:
    """The SEQUENCE a DER OCTET STRING holds, as a TLV over the same buffer."""
    if tlv.tag != 0x04:
        raise _Malformed
    inner = _read_tlv(buf, tlv.start, tlv.end)
    if inner.end != tlv.end:
        raise _Malformed
    return inner


def _bags_problem(buf: bytes, safe_contents: _Tlv, depth: int) -> tuple[bool, str | None]:
    """``(encrypted, problem)`` over the bags of one SafeContents."""
    if safe_contents.tag != 0x30 or depth > _MAX_BAG_DEPTH:
        raise _Malformed
    encrypted = False
    for bag in _children(buf, safe_contents):
        parts = _children(buf, bag)
        if len(parts) < 2 or parts[1].tag != 0xA0:
            raise _Malformed
        bag_id = _oid(buf, parts[0])
        value = _children(buf, parts[1])
        if len(value) != 1:
            raise _Malformed
        if bag_id == _SHROUDED_KEY_BAG:
            encrypted = True
            epki = _children(buf, value[0])
            if len(epki) != 2 or epki[1].tag != 0x04:
                raise _Malformed
            problem = _wrap_problem(buf, *_algorithm(buf, epki[0]))
            if problem is not None:
                return True, f"holds a private key that {problem}"
        elif bag_id == _SAFE_CONTENTS_BAG:
            inner_encrypted, problem = _bags_problem(buf, value[0], depth + 1)
            encrypted = encrypted or inner_encrypted
            if problem is not None:
                return True, problem
    return encrypted, None


def _pfx_layout(der: bytes) -> tuple[list[_Tlv], list[_Tlv] | None]:
    """``(the PFX's fields, the authSafe's ContentInfo parts)``. The parts are ``None`` when the
    authSafe is not plain Data, the only shape this reader walks."""
    outer = _read_tlv(der, 0, len(der))
    if outer.tag != 0x30:
        raise _Malformed
    parts = _children(der, outer)
    if len(parts) not in (2, 3) or parts[0].tag != 0x02:
        raise _Malformed
    content_type, content = _content_info(der, parts[1])
    if content_type != _PKCS7_DATA:
        return parts, None
    return parts, _children(der, _octet_body(der, content))


def _encrypted_content(buf: bytes, encrypted_data: _Tlv) -> tuple[_Tlv, _Tlv, _Tlv]:
    """``(contentType, contentEncryptionAlgorithm, encryptedContent)`` of one EncryptedData value.
    The one reader for both the outside check and the part hand-over, so the two agree on what
    parses. A constructed ``[0]`` is BER, which DER forbids, and absent content has nothing to
    check, so both are refused as unreadable."""
    fields = _children(buf, encrypted_data)
    if len(fields) != 2 or fields[0].tag != 0x02 or fields[1].tag != 0x30:
        raise _Malformed
    content_info = _children(buf, fields[1])
    if len(content_info) != 3 or content_info[2].tag != 0x80:
        raise _Malformed
    return content_info[0], content_info[1], content_info[2]


def _pfx_problem(der: bytes) -> tuple[bool, str | None, str]:
    """``(needs_passphrase, problem, remedy)`` for a PKCS#12 bundle: every bag and encrypted part,
    then its MAC. A bundle needs a passphrase when anything in it is encrypted or it carries a MAC.
    ``remedy`` is what the refusal tells the operator to do; it is kept apart from ``problem`` so
    the text says what is wrong before it says what to do (BACKLOG #2456).

    The bundle must be DER this reader can walk. ``cryptography`` falls back to BER, so a BER
    bundle loads there; here it is refused as unreadable rather than passed unchecked."""
    parts, infos = _pfx_layout(der)
    if infos is None:
        return (
            True,
            "is a PKCS#12 bundle protected in a way this engine does not recognise",
            _REEXPORT,
        )
    encrypted = False
    for info in infos:
        info_type, info_value = _content_info(der, info)
        if info_type == _PKCS7_DATA:
            bags_encrypted, problem = _bags_problem(der, _octet_body(der, info_value), 0)
            encrypted = encrypted or bags_encrypted
        elif info_type == _PKCS7_ENCRYPTED_DATA:
            encrypted = True
            _, algorithm, _ = _encrypted_content(der, info_value)
            problem = _wrap_problem(der, *_algorithm(der, algorithm))
            if problem is not None:
                problem = f"has an encrypted part that {problem}"
        else:
            return True, "holds a PKCS#12 part this engine does not recognise", _REEXPORT
        if problem is not None:
            return True, problem, _REEXPORT
    # A MAC is judged whether or not any bag is encrypted (BACKLOG #1352). To verify it, the loader
    # derives a key from the passphrase and runs the MAC's hash. A PKCS#12-KDF MAC therefore runs a
    # derivation Appendix C does not list, and an MD5 or SHA-1 one runs a disallowed hash. That is
    # true even when the passphrase is empty, so the rule does not ask what the passphrase is.
    # A clear bundle with NO MAC passes. Nothing in it derives a key from a password, just as with
    # an unencrypted PEM key. An encrypted bundle without a MAC is refused.
    if len(parts) == 3:
        try:
            problem = _mac_problem(der, parts[2])
        except _Malformed:
            # The bags read, so say it is the MAC this engine cannot read (BACKLOG #2456).
            problem = "carries a MAC this engine cannot read to check"
        # A MAC is keyed by the passphrase, so a bundle that carries one needs it, like an
        # encrypted one does.
        return True, problem, _REEXPORT if encrypted else _CLEAR_BAG_REMEDY
    if encrypted:
        return True, "carries no MAC; an encrypted bundle needs a PBMAC1 MAC", _REEXPORT
    return False, None, _REEXPORT


def pkcs12_wrap_refusal(
    pfx: bytes,
    *,
    setting: str,
    unlock_setting: str,
    passphrase_given: bool,
) -> str | None:
    """The refusal text for a PKCS#12 bundle, or ``None`` when it may be decrypted.

    Refused, at least: a MAC over MD5 or SHA-1, any MAC keyed by the PKCS#12 KDF rather than
    PBMAC1, a PBMAC1 MAC over a KDF other than PBKDF2 or an HMAC weaker than SHA-256, a PBMAC1 MAC
    whose PBKDF2 keyLength is absent or not its HMAC's output size, a PBMAC1
    or PBES2 derivation under the Appendix C floor, the SHA-1 PKCS#12 PBE and PBES1 bag schemes,
    anything this reader cannot walk, an encrypted bundle with no MAC, and an encrypted bundle with
    no passphrase. The MAC rules apply over clear bags too (BACKLOG #1352), and a bundle that
    carries a MAC needs a passphrase like an encrypted one. A clear bundle with no MAC passes with
    or without one. Same rules for the message as :func:`key_wrap_refusal`: the setting and the
    reason, never the bundle's bytes.

    This reads the OUTSIDE only. A key bag inside an encrypted part is not seen here, so ``None``
    is not enough to decrypt a key: a loader must also open each part and check it, with
    :func:`pkcs12_encrypted_parts` and :func:`refuse_weak_pkcs12_contents`, as
    ``pki.load_pkcs12`` does."""
    if _too_large(pfx):
        return (
            f"{setting}: the bundle is over {_MAX_KEY_FILE_BYTES} bytes, too large to check its "
            "wrap; a certificate bundle is a few kilobytes, so check the path"
        )
    problem: str | None = "is a PKCS#12 bundle this engine cannot read to check its wrap"
    needs_passphrase, remedy = True, _REEXPORT
    with contextlib.suppress(_Malformed):
        needs_passphrase, problem, remedy = _pfx_problem(pfx)
    if problem is not None:
        return f"{setting}: the bundle {problem}. It is refused. {remedy}"
    if needs_passphrase and not passphrase_given:
        # An empty passphrase is a passphrase: a caller that can tell it from an unset one passes
        # passphrase_given=True for it, and the bundle has already met every floor above.
        return (
            f"{setting}: the bundle is encrypted or carries a MAC, and no passphrase is configured "
            f"for it. It is refused before any library can try to open it. Set {unlock_setting}. "
            f"If the bundle's passphrase is empty, set {unlock_setting} to the empty string. "
            "PowerShell and cmd cannot set an empty variable, so from those, re-export the bundle "
            "with a passphrase"
        )
    return None


def refuse_weak_pkcs12(
    pfx: bytes,
    *,
    setting: str,
    unlock_setting: str,
    passphrase_given: bool,
) -> None:
    """Raise :class:`KeyWrapRefused` when :func:`pkcs12_wrap_refusal` refuses ``pfx``. The outside
    only: see that function for the second step a loader owes the encrypted parts."""
    reason = pkcs12_wrap_refusal(
        pfx, setting=setting, unlock_setting=unlock_setting, passphrase_given=passphrase_given
    )
    if reason is not None:
        raise KeyWrapRefused(reason)


# --- PKCS#12 parts that are themselves encrypted (BACKLOG #1352) --------------------------------
#
# A key bag inside an EncryptedData part cannot be read without the passphrase, so the outside
# check above never sees it. This module stays a stdlib leaf, so it does not decrypt: it hands each
# part's parameters to the caller (:func:`pkcs12_encrypted_parts`), which decrypts with the
# passphrase, then judges the decrypted bags (:func:`refuse_weak_pkcs12_contents`). ``pki`` is that
# caller. Opening the part rather than refusing it is design A, a Manager decision (M4,
# 2026-10-10), not an owner ruling: OpenSSL 3's default export writes such a part, and so does
# the :data:`_REEXPORT` command the refusals give.

#: The PBES2 content ciphers a caller is handed, by OID, with their key length in bytes. Only
#: AES-CBC: OpenSSL 3's export and ``cryptography`` write it, and a part under any other cipher is
#: refused rather than passed to a library unchecked.
_AES_CBC_KEY_BYTES: Final[Mapping[str, int]] = {
    "2.16.840.1.101.3.4.1.2": 16,
    "2.16.840.1.101.3.4.1.22": 24,
    "2.16.840.1.101.3.4.1.42": 32,
}

_AES_BLOCK: Final = 16


@dataclass(frozen=True)
class Pkcs12EncryptedPart:
    """One EncryptedData part of a PKCS#12 bundle, as PBES2 with PBKDF2 and AES-CBC.

    ``prf`` is the PBKDF2 PRF's OID, always a key of :data:`PBKDF2_MIN_ITERATIONS`, and the part's
    iterations already meet that row's floor. PBES2 inside PKCS#12 is keyed by the passphrase's
    own bytes, not the BMPString form the legacy PKCS#12 KDF uses."""

    salt: bytes
    iterations: int
    prf: str
    key_length: int
    iv: bytes
    ciphertext: bytes


class _CannotOpen(Exception):
    """An EncryptedData part this module will not hand over for decryption. Carries a reason
    phrase, never input bytes."""


class _WeakPart(Exception):
    """An EncryptedData part whose own derivation is under the floor. Carries the refusal phrase
    :func:`_pbkdf2_problem` gives, never input bytes."""


def _encrypted_part(buf: bytes, encrypted_data: _Tlv) -> Pkcs12EncryptedPart:
    """The parameters and ciphertext of one EncryptedData value."""
    content_type, algorithm, content = _encrypted_content(buf, encrypted_data)
    if _oid(buf, content_type) != _PKCS7_DATA:
        raise _CannotOpen("a content type other than Data")
    scheme, params = _algorithm(buf, algorithm)
    if scheme != _PBES2:
        raise _CannotOpen("an encryption scheme other than PBES2")
    if params is None or params.tag != 0x30:
        raise _Malformed
    pbes2 = _children(buf, params)
    if len(pbes2) != 2:
        raise _Malformed
    kdf, kdf_params = _algorithm(buf, pbes2[0])
    if kdf != _PBKDF2:
        raise _CannotOpen("a key derivation other than PBKDF2")
    cipher, iv = _algorithm(buf, pbes2[1])
    key_bytes = _AES_CBC_KEY_BYTES.get(cipher)
    if key_bytes is None:
        raise _CannotOpen("a content cipher other than AES-CBC")
    if iv is None or iv.tag != 0x04 or iv.end - iv.start != _AES_BLOCK:
        raise _Malformed
    fields = _pbkdf2_fields(buf, kdf_params)
    # The floor is judged here too, not left to an earlier call: whatever the caller did first,
    # nothing under the floor is handed over to be derived.
    problem = _pbkdf2_fields_problem(fields)
    if problem is not None:
        raise _WeakPart(problem)
    if fields.salt.tag != 0x04:
        raise _Malformed  # the salt is the "specified" OCTET STRING; otherSource is not used
    if fields.key_length is not None and fields.key_length != key_bytes:
        raise _CannotOpen("a PBKDF2 key length that does not match its cipher")
    if fields.prf is None:  # _pbkdf2_fields_problem refused this already; it narrows the type
        raise _Malformed
    return Pkcs12EncryptedPart(
        salt=buf[fields.salt.start : fields.salt.end],
        iterations=fields.iterations,
        prf=fields.prf,
        key_length=key_bytes,
        iv=buf[iv.start : iv.end],
        ciphertext=buf[content.start : content.end],
    )


def pkcs12_encrypted_parts(pfx: bytes, *, setting: str) -> list[Pkcs12EncryptedPart]:
    """Every EncryptedData part of ``pfx``, for the caller to decrypt and hand to
    :func:`refuse_weak_pkcs12_contents`. Call it after :func:`refuse_weak_pkcs12` passed: this
    reads only the encrypted parts, not the MAC or the clear bags.

    Raises :class:`KeyWrapRefused` for a part it will not hand over. That is at least: a PBKDF2
    derivation under the floor, a derivation other than PBKDF2 (scrypt among them), a cipher other
    than AES-CBC, a content type other than Data, a keyLength that disagrees with the cipher, and
    a part it cannot parse. Failing closed, because the keys inside such a part could not be
    checked."""
    # Each handler keeps only the refusal text, and the raise comes after the handlers end, so the
    # refusal has no chain (the shape BACKLOG #1796 asks for). That empties the chain, not the
    # traceback: this frame's ``pfx`` stays on the refusal's own traceback either way.
    refusal: str | None = None
    parts: list[Pkcs12EncryptedPart] = []
    try:
        _, infos = _pfx_layout(pfx)
        if infos is None:
            raise _Malformed
        for info in infos:
            info_type, info_value = _content_info(pfx, info)
            if info_type == _PKCS7_ENCRYPTED_DATA:
                parts.append(_encrypted_part(pfx, info_value))
    except _WeakPart as weak:
        refusal = f"has an encrypted part that {weak}. It is refused. {_REEXPORT}"
    except _CannotOpen as why:
        refusal = (
            f"has an encrypted part with {why}, so this engine does not open it to check the "
            f"keys inside it. It is refused. {_REEXPORT}"
        )
    except _Malformed:
        refusal = (
            "has an encrypted part this engine cannot read, so it cannot open it to check the "
            f"keys inside it. It is refused. {_REEXPORT}"
        )
    if refusal is not None:
        raise KeyWrapRefused(f"{setting}: the bundle {refusal}")
    return parts


def refuse_weak_pkcs12_contents(safe_contents: bytes, *, setting: str, unlock_setting: str) -> None:
    """Raise :class:`KeyWrapRefused` when a decrypted EncryptedData part holds a key bag whose wrap
    is refused, by the same rules as a bag in a clear part. Pure: it reads only ``safe_contents``.

    Contents that do not parse as one DER SafeContents are refused too. A wrong passphrase usually
    fails before this, at the padding, but now and then it leaves valid padding and lands here. So
    that text names ``unlock_setting`` first, and offers no re-export: the bundle may be fine."""
    # As in pkcs12_encrypted_parts: the handler keeps only the refusal text and the raise comes
    # after it, so the refusal has no chain (BACKLOG #1796). ``safe_contents`` stays on the
    # refusal's own traceback either way.
    refusal: str | None = None
    try:
        whole = _read_tlv(safe_contents, 0, len(safe_contents))
        if whole.end != len(safe_contents):
            raise _Malformed
        _, problem = _bags_problem(safe_contents, whole, 0)
        if problem is not None:
            refusal = f"the bundle has an encrypted part that {problem}. It is refused. {_REEXPORT}"
    except _Malformed:
        refusal = (
            "an encrypted part of the bundle did not decrypt to anything this engine can read, so "
            "the keys inside it cannot be checked. It is refused. The likely cause is a wrong "
            f"passphrase: check {unlock_setting}"
        )
    if refusal is not None:
        raise KeyWrapRefused(f"{setting}: {refusal}")


# --- SSH keys -----------------------------------------------------------------------------------

_OPENSSH_MAGIC: Final = b"openssh-key-v1\x00"


def ssh_key_encrypted(material: bytes) -> bool:
    """True when an SSH private key is passphrase-protected, legacy PEM or OpenSSH format.

    Neither format can reach an approved derivation: legacy PEM derives with MD5, and OpenSSH
    format with bcrypt_pbkdf, which ASVS Appendix C lists only for password storage. An OpenSSH
    key that cannot be read is treated as encrypted, so it is refused rather than passed: an
    OpenSSH block whose body is empty or not base64 among them, as :func:`_pem_blocks` pairs it.
    The blocks :func:`_split_pem_blocks` adds are read too, so a stray BEGIN line in front of an
    encrypted key does not hide it (BACKLOG #5544); one of those with no key bytes is skipped, since
    a stray BEGIN line just before a key's own makes such a block."""
    if _legacy_encrypted(material):
        return True
    # A paired block with no key bytes (None) reads as encrypted; a split one is skipped.
    return any(
        label == b"OPENSSH PRIVATE KEY" and _openssh_body_encrypted(body) is not False
        for label, body in _pem_blocks(material)
    ) or any(
        label == b"OPENSSH PRIVATE KEY" and _openssh_body_encrypted(body) is True
        for label, body in _split_pem_blocks(material)
    )


def _openssh_body_encrypted(body: bytes) -> bool | None:
    """Whether one OpenSSH block's body is encrypted, ``None`` when it decodes to no bytes. A body
    that is not strict base64, or not an ``openssh-key-v1`` key, reads as encrypted."""
    try:
        raw = base64.b64decode(b"".join(body.split()), validate=True)
    except (binascii.Error, ValueError):
        return True
    if not raw:
        return None
    if not raw.startswith(_OPENSSH_MAGIC):
        return True
    pos = len(_OPENSSH_MAGIC)
    length = int.from_bytes(raw[pos : pos + 4], "big")
    return raw[pos + 4 : pos + 4 + length] != b"none"


def key_wrap_refusal(
    material: bytes,
    *,
    setting: str,
    unlock_setting: str | None,
    passphrase_given: bool,
    empty_passphrase: bool = False,
) -> str | None:
    """The refusal text for ``material``, or ``None`` when every key in it may be loaded.

    ``setting`` names where the key came from, for the message. ``unlock_setting`` names what
    carries its passphrase, in the words an operator would use to set it, or is ``None`` for a
    loader that takes no passphrase at all. ``passphrase_given`` says whether the loader is about to
    pass one. ``empty_passphrase`` says the loader was given an empty one, which counts as none,
    so the advice names the empty setting rather than only telling the operator to set it
    (BACKLOG #6182). The text holds no key bytes, passphrase or path, so a caller may raise it as
    its own error type."""
    if _too_large(material):
        return (
            f"{setting}: the key file is over {_MAX_KEY_FILE_BYTES} bytes, too large to check its "
            "wrap; a private key and its chain are a few kilobytes, so check the path"
        )
    encrypted, problem = _inspect(material)
    if problem is not None:
        # _inspect hands _ber_problem's constant through unchanged, so this match holds; the BER
        # refusal tests pin it.
        if unlock_setting is None:
            fix = _DECRYPT
        elif problem == _UNREADABLE_BER:
            fix = _REENCODE
        else:
            fix = _REWRAP
            if empty_passphrase:
                fix = f"{fix}. {_empty_setting_note(unlock_setting)}"
        return f"{setting}: the private key {problem}. It is refused. {fix}"
    if encrypted and not passphrase_given:
        if unlock_setting is None:
            fix = _DECRYPT
        elif empty_passphrase:
            fix = _empty_setting_note(unlock_setting)
        else:
            fix = f"Set {unlock_setting}"
        return (
            f"{setting}: the private key is encrypted and no passphrase is configured for it. It "
            f"is refused before any library can try to open it. {fix}"
        )
    return None


def _empty_setting_note(unlock_setting: str) -> str:
    """The advice for a key whose passphrase setting is set to ``""``, which counts as none."""
    return (
        f"{unlock_setting} is set but empty, and an empty passphrase counts as none: set it to the "
        "key's passphrase, and wrap a key that has none, or one encrypted under an empty "
        "passphrase, under a non-empty one"
    )


def refuse_weak_key_wrap(
    material: bytes,
    *,
    setting: str,
    unlock_setting: str | None,
    passphrase_given: bool,
    empty_passphrase: bool = False,
) -> None:
    """Raise :class:`KeyWrapRefused` when :func:`key_wrap_refusal` refuses ``material``."""
    reason = key_wrap_refusal(
        material,
        setting=setting,
        unlock_setting=unlock_setting,
        passphrase_given=passphrase_given,
        empty_passphrase=empty_passphrase,
    )
    if reason is not None:
        raise KeyWrapRefused(reason)


def refuse_weak_key_file(
    path: str | os.PathLike[str],
    *,
    setting: str,
    unlock_setting: str | None,
    passphrase_given: bool,
    empty_passphrase: bool = False,
) -> None:
    """Read the key file at ``path`` and refuse it as :func:`refuse_weak_key_wrap` does.

    A path that does not exist is left to the loader, which fails on it with its own error, so a
    missing file reads exactly as it did before this check. Any other read failure is refused:
    a file this check cannot read, but a moment later the loader can, is the one thing it exists to
    stop."""
    material = b""
    reason = ""
    try:
        with open(path, "rb") as handle:
            material = handle.read(_MAX_KEY_FILE_BYTES + 1)
    except (FileNotFoundError, ValueError):
        return  # no such file, or a NUL in the path: the loader cannot open it either
    except OSError as exc:
        reason = exc.strerror or type(exc).__name__
    if reason:
        raise KeyWrapRefused(
            f"{setting}: the key file could not be read to check its wrap: {reason}"
        )
    refuse_weak_key_wrap(
        material,
        setting=setting,
        unlock_setting=unlock_setting,
        passphrase_given=passphrase_given,
        empty_passphrase=empty_passphrase,
    )


def refuse_weak_cert_chain_key(
    certfile: str | os.PathLike[str],
    keyfile: str | os.PathLike[str] | None,
    *,
    cert_setting: str,
    key_setting: str,
    unlock_setting: str | None,
    passphrase_given: bool,
    empty_passphrase: bool = False,
) -> None:
    """Check the key an ``ssl.SSLContext.load_cert_chain(certfile, keyfile, ...)`` call would load.

    With no ``keyfile`` OpenSSL reads the key out of ``certfile``, a combined PEM, so that is the
    file checked then."""
    refuse_weak_key_file(
        keyfile if keyfile else certfile,
        setting=key_setting if keyfile else cert_setting,
        unlock_setting=unlock_setting,
        passphrase_given=passphrase_given,
        empty_passphrase=empty_passphrase,
    )


def _no_passphrase() -> bytes:
    """The password callback for a key given no passphrase: an empty one, never a terminal prompt."""
    return b""


def load_checked_cert_chain(
    ctx: ssl.SSLContext,
    certfile: str | os.PathLike[str],
    keyfile: str | os.PathLike[str] | None,
    password: str | bytes | None,
    *,
    cert_setting: str,
    key_setting: str,
    unlock_setting: str | None,
) -> None:
    """Check the key's wrap, then ``ctx.load_cert_chain`` it. The one way a site loads a TLS key.

    The check and the load are one call, so a site cannot keep one and drop the other. OpenSSL
    reads the file a second time, and a file swapped between the two reads is not caught by the
    check; the empty-passphrase callback, passed when ``password`` is ``None`` or empty, is what
    keeps a swapped-in encrypted key off a terminal prompt then.

    An empty ``password`` counts as none given (BACKLOG #6182): a Kubernetes Secret or an env var
    set to ``""`` reads as "no passphrase". So an encrypted key with ``""`` gets the wrap check's
    no-passphrase refusal rather than a raw OpenSSL error on a wrong passphrase. A key wrapped
    under an empty passphrase, which OpenSSL would load with ``""``, is refused the same way: its
    wrap protects nothing. Either refusal names the empty setting."""
    refuse_weak_cert_chain_key(
        certfile,
        keyfile,
        cert_setting=cert_setting,
        key_setting=key_setting,
        unlock_setting=unlock_setting,
        passphrase_given=bool(password),
        empty_passphrase=password is not None and not password,
    )
    ctx.load_cert_chain(certfile, keyfile, password or _no_passphrase)


def load_connection_cert_chain(
    ctx: ssl.SSLContext,
    certfile: object,
    keyfile: object,
    password: object,
) -> None:
    """:func:`load_checked_cert_chain` for a connection's ``tls_cert_file`` / ``tls_key_file`` /
    ``tls_key_password`` settings, which MLLP, the HTTP listener, DICOM and FTPS share."""
    load_checked_cert_chain(
        ctx,
        str(certfile),
        str(keyfile) if keyfile else None,
        password if password is None or isinstance(password, (str, bytes)) else str(password),
        cert_setting="tls_cert_file",
        key_setting="tls_key_file",
        unlock_setting="tls_key_password (through env())",
    )
