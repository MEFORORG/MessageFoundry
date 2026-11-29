# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""PHI-at-rest encryption for the message store (STORE-1; WP-5 keyring + rotation; M9 crypto-agility).

The store persists raw HL7 message bodies and a few PHI-bearing text columns (`messages.error`,
`queue.last_error`, `message_events.detail`). This module is the cipher behind the store's
encode/decode seam: with a key configured it transparently AES-256-GCM-encrypts those values before
they hit disk and decrypts them on read; with **no** key it is the identity (backward-compatible
default).

Stored format — three **decode-capable** marker versions this cipher reads (M9 crypto-agility, ADR
0019; v4 from ADR 0196). ``mfenc:v3`` is the Transit cipher's and is not read here:

    mfenc:v1:<key_id>:<base64(nonce || ciphertext || tag)>                  # frozen, aad_bind=false
    mfenc:v2:<alg>:<key_id>:<base64(nonce || ciphertext || tag)>            # read only since ADR 0196
    mfenc:v4:<alg>:<key_id>:<salt_hex>:<base64(nonce || ciphertext || tag)> # the cell-bound writer

**Per-store data sub-key (ADR 0196, ASVS 11.3.4).** v1 and v2 values are sealed under the DEK itself.
A v4 value is sealed under ``HKDF-SHA256(DEK, info = "mefor/store-data-key/v1" || salt)``, where
``salt`` is a random 16 bytes the store mints when it is created and ``restore`` replaces. The AES-GCM
invocation count is kept per sub-key, so a fresh or restored store is a fresh key by construction and
its count starting at zero is true. v1 and v2 values still open under the raw DEK, so nothing written
before the change is stranded.

``key_id`` is a **fingerprint of the key** (first 16 hex of SHA-256(key)) — stable and
self-identifying, so the keyring needs no manual numbering and a stored value names the key that
wrote it. ``alg`` (v2 only) names the AEAD algorithm so the format is **crypto-agile**: the cipher
*dispatches* on the marker version + alg id, fails closed (``CipherError``) on an unknown version or
unknown alg, and never mis-decrypts or silently passes ciphertext through. AES-GCM is an AEAD cipher,
so a wrong key or tampered value fails the authentication tag.

**CRYPTO-1 frozen seam (ADR 0019).** The ``mfenc:v1`` writer is **literally unchanged** — existing v1
ciphertext and new v1 writes stay **byte-identical** (a frozen-fixture test pins this). M9 adds *agility
infrastructure only*: the cipher becomes version/alg-**dispatching** and v2-**capable**, but **writes v1
by default** — no at-rest format change ships. AES-256-GCM stays the **only** registered algorithm; v2
is wired + tested, not the default writer. (The marker has always carried ``v1``; before M9 it just was
not *dispatched on*.)

**Cell-bound AAD (ASVS 11.3.3, ADR 0019).** The ``v2`` writer additionally folds a canonical
:func:`cell_aad` (``(table, column, primary-key)``) into the AES-GCM Associated Data, so a ciphertext is
cryptographically bound to the cell it lives in — a blob cut-and-pasted into another row/column/table
fails the auth tag (``CipherError``) instead of decrypting. ``v1`` never carries AAD and stays frozen;
:meth:`~AesGcmCipher.decrypt` dispatches the AAD by marker version (v1→``None``, v2→caller-supplied), so
legacy v1 rows still read (dual-read). Bound writes are selected by ``[store].aad_bind`` (which sets
``write_v2``); **ON by default** since ADR 0148 GIVEN 1. That writer emitted ``mfenc:v2`` until ADR
0196 and emits ``mfenc:v4`` since, with the same AAD.
Setting the knob false selects the frozen v1 writer — byte-identical at rest (CRYPTO-1), and a declared
loosening.

**Key rotation (WP-5, ASVS 11.2.2).** The cipher is a **keyring**: it encrypts with the single
*active* key and decrypts with whichever configured key matches (active + any retired decrypt-only
keys), falling back to trying every key — which transparently covers legacy ``key_id='0'`` rows and
in-progress rotations. ``messagefoundry rotate-key`` re-encrypts every ciphered value under the active
key. Keys are 32-byte secrets supplied base64 via ``MEFOR_STORE_ENCRYPTION_KEY`` (active) and
``MEFOR_STORE_ENCRYPTION_KEYS_RETIRED`` (comma-separated, decrypt-only) — never the config file.

**In-use memory protection (ASVS 13.3.3 / 11.7.1 / 11.7.2).** The raw DEK and the transient plaintext
buffers this module owns are held in **mutable ``bytearray``s**, best-effort **memory-locked**
(``VirtualLock``/``mlock`` — kept resident so the key is not paged to swap) and **zeroized**
(``memset``) the instant the AEAD has copied the key/data into its own buffer. Both the lock and the
wipe are *best-effort*: they swallow every failure (no privilege, ``rlimit`` exhaustion, an exported
buffer) and never raise or log — they are hardening, not correctness.

This is an **honest, documented PARTIAL** close of 13.3.3, not a complete one. The unavoidable
**residual**: (1) CPython ``str`` is **immutable** with no wipe hook, so the caller's plaintext
``str`` and the base64 marker ``str`` we return linger in the interpreter's heap until GC/reuse;
(2) ``cryptography`` copies the key into an **internal OpenSSL** ``EVP`` buffer we cannot reach to
wipe.

**One clause of that residual USED TO NAME THE LIBRARY BOUNDARY, and it was wrong (BACKLOG #1174).**
It read that the ``bytes`` ``cryptography`` hands back from ``decrypt`` are immutable with no wipe
hook, which invited the reading that the wall is the library and nothing a caller writes could move
it. Measured against the PINNED ``cryptography`` (50.0.1, ``requirements.lock``; not the 49.0.0 a
stale interpreter may report): ``AESGCM.decrypt_into(nonce, ct, aad, buf)`` exists, writes the
plaintext straight into a caller-owned ``bytearray``, and still raises ``InvalidTag`` on a tampered
input. So the plaintext need never become immutable ``bytes`` at the boundary at all.

**The wall is one hop later, at** ``pt.decode("utf-8")``, where an immutable ``str`` is minted and
``hasattr(s, "__setitem__")`` is False. State it there, because the two are not the same limit and
only the second is binding.

**11.7.2 (encrypt-after-use) is a reasoned CANNOT-PASS, and it does not turn on either wall.** Three
grounds, each independently sufficient. First, the verb asks for ENCRYPTION after use, and every
mechanism available here is DESTRUCTION -- switching to ``decrypt_into`` plus ``memset`` would be a
strictly better wipe than this module has today and would still not be an encryption; counting one as
the other is the substitution this project's own review rules forbid. Second, the copy set is
unbounded and author-controlled: Routers and Handlers are code-first Python, so every split, slice,
regex group and f-string a Handler writes mints a fresh immutable object this module never sees, and
a control that cannot enumerate its own surface cannot claim to cover it. Third, "as soon as
feasible" modifies WHEN, not WHETHER, and the in-process body is never re-encrypted at all.

On a first deployment (CLAUDE.md section 0 -- there are none) the PERSISTED copy would be encrypted
correctly and the mutable buffers this module owns would be locked and zeroized; the clinical body in
the engine's address space would linger in plaintext until GC, alongside any Handler-derived copies.
Reaching that requires memory access to the engine process -- a core dump, a debugger attach,
unencrypted swap, or local administrator -- so it is defence in depth, not a reachable defect. Full **11.7.1** in-use memory
*encryption* is **host/hypervisor territory** (SGX/SEV/TDX, encrypted RAM) — out of this process's
reach; the deployment therefore carries it as a **stated environment requirement** (trusted host,
disabled/encrypted swap, restricted local admin) accepted via a signed risk acceptance, not something
this code can enforce. See the PR for the acceptance statement.
"""

from __future__ import annotations

import base64
import collections
import contextlib
import ctypes
import hashlib
import json
import logging
import os
import sys
import threading
import time
from collections.abc import Callable, Iterable, Iterator, Mapping, Sequence
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any, Protocol, Self, runtime_checkable

from messagefoundry.logging_guard import _last_resort
from messagefoundry.redaction import json_loads_or_refusal

#: An audit-chain MAC provider (ADR 0138 follow-up). Given the canonical row bytes it returns the row's
#: MAC as a string — used INSTEAD of the in-process ``hmac.new(key, …)`` when the crypto must run inside
#: an isolated module (Vault/OpenBao Transit's ``generate_hmac``). ``None`` from ``Cipher.audit_mac_fn``
#: keeps the in-process keyed/keyless path (byte-identical to pre-ADR-0138 for the default cipher).
AuditMacFn = Callable[[bytes], str]


@runtime_checkable
class AuditMacVerifier(Protocol):
    """An :data:`AuditMacFn` that also checks a STORED MAC itself (BACKLOG #2720).

    The audit walk asks :meth:`verify` whether a row's stored MAC is the MAC of the row's bytes,
    rather than computing a fresh MAC and comparing the two. Transit's ``verify`` call is one: it
    checks a MAC at the key version the MAC names, so a row made under an older version still
    verifies after the key rotates."""

    def __call__(self, data: bytes, /) -> str: ...

    def verify(self, data: bytes, stored: str, /) -> bool: ...


if TYPE_CHECKING:
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    from cryptography.hazmat.primitives.hmac import HMAC

    from messagefoundry.store.row_seal import TransitSealBackend

_log = logging.getLogger(__name__)

# Version-agnostic marker prefix. Every encrypted value — v1, v2 or v4 — starts with this; the store's
# find-all/migration LIKE patterns anchor on it (so a v2 row is recognised as already-encrypted), and
# `is_encrypted()` tests it. NEVER narrow a find-all scan to a version-specific prefix or it misses
# the other version's rows.
MARKER_PREFIX = "mfenc:"
PREFIX = "mfenc:v1:"  # the v1 writer marker — FROZEN (CRYPTO-1); v1 output stays byte-identical
# The DEFAULT writer from ADR 0148 GIVEN 1 until ADR 0196, which moved the cell-bound writer to v4
# (below); v2's `alg` segment carried over to v4 unchanged. (This comment previously said "not written by
# default", which the module docstring already contradicted 60 lines above — corrected 2026-08-11.
# It matters because the ASVS 11.2.2 agility seam rests on v2's self-describing `alg` segment being
# what the engine actually WRITES, not an opt-in path.)
_V2_PREFIX = "mfenc:v2:"  # decode-capable; the default writer until ADR 0196 moved it to v4
# Transit-wrapped marker (ADR 0138). The value after the prefix is Vault/OpenBao Transit's own
# `vault:v1:…` ciphertext — the plaintext DEK lives ONLY inside the isolated module, never in engine
# heap (ASVS 13.3.3). Written/decoded by `store/crypto_transit.py`'s TransitCipher, NEVER by
# AesGcmCipher: an in-process cipher cannot read a v3 value (it holds no key), so AesGcmCipher._parse
# fails closed on it — which is the correct refusal, not a bug.
_V3_PREFIX = "mfenc:v3:"
# Per-store sub-key marker (ADR 0196, BACKLOG #2070). The cell-bound writer's format since that ADR:
#
#     mfenc:v4:<alg>:<key_id>:<salt_hex>:<base64(nonce || ciphertext || tag)>
#
# `key_id` stays the ROOT DEK's fingerprint, so the keyring lookup, the rotation scans and the key-age
# clock all keep naming the DEK. `salt_hex` is the store salt the value's AES key was derived with
# (see `derive_store_data_key`). It is not secret, and carrying it in every value is what keeps an
# upload, a moved-aside store or a restored one readable with the DEK alone: no salt row can strand a
# value. Tampering with it derives a different key, so the tag fails. Lowercase hex rather than base64
# because SQLite's LIKE folds ASCII case, and the rotation scans anchor on this segment with LIKE.
_V4_PREFIX = "mfenc:v4:"

# The algorithm id carried in the v2 marker for AES-256-GCM. AES-256-GCM is the ONLY registered
# algorithm (owner decision, M9: agility infrastructure only — no second cipher). The registry exists
# so a future alg is an *additive* registration, never a v1/v2 seam change.
_ALG_AES_256_GCM = "a256gcm"

_NONCE_BYTES = 12  # 96-bit random nonce, the standard size for AES-GCM
_GCM_TAG_BYTES = 16  # the AES-GCM authentication tag every sealed value ends with
_KEY_ID_LEN = 16  # hex chars of the SHA-256 key fingerprint embedded as key_id
#: The most characters of one marker field an error message echoes (BACKLOG #5553). A version, an
#: algorithm id or a key id is cut from the stored text, so a damaged or planted value decides its
#: length, and the message reaches logs, refusals and HTTP answers. Every real one is far shorter.
_ECHO_LIMIT = 32


def _echo(field: str) -> str:
    """``repr`` of a marker field cut from a stored value, at most :data:`_ECHO_LIMIT` characters of
    it, with the full length named when it was cut (BACKLOG #5553)."""
    if len(field) <= _ECHO_LIMIT:
        return repr(field)
    return f"{field[:_ECHO_LIMIT]!r}... ({len(field)} characters)"


# HKDF info label for the audit-chain HMAC key (#190). Versioned so a future re-derivation is an
# additive label, never a silent change to an existing deployment's derived key.
_AUDIT_MAC_INFO = b"mefor/audit-chain/v1"
# Domain label for :func:`audit_key_id` -- the id a keyed range of the audit chain names its key by.
_AUDIT_KEY_ID_INFO = b"mefor/audit-key-id/v1\x00"
_AUDIT_MAC_LEN = 32  # bytes — HMAC-SHA256 key


@dataclass(frozen=True)
class AuditScheme:
    """How one keyed range of the audit chain is sealed (BACKLOG #3420): the row MAC algorithm, and
    how the range's key is obtained. A genesis or range record names it in ``mac`` and ``kdf``."""

    mac: str
    kdf: str


#: An in-heap range: HMAC-SHA256 under a key HKDF-SHA256 derives from a store DEK under
#: ``_AUDIT_MAC_INFO`` (:func:`_derive_audit_mac_key`).
AUDIT_SCHEME_IN_HEAP = AuditScheme(
    mac="hmac-sha256", kdf="hkdf-sha256:" + _AUDIT_MAC_INFO.decode("ascii")
)
#: The hash Vault/OpenBao Transit's ``generate_hmac`` is asked for (ADR 0138); it matches the SHA-256
#: the in-heap chain uses. ``crypto_transit`` reads it from here, so the algorithm a Transit record
#: names is the one this release computes. NEVER change it in place on a keyed-in-Transit store: verify
#: recomputes every row with it, so every row written before the change would break. A new hash is a
#: new scheme (BACKLOG #3420).
AUDIT_TRANSIT_HASH_ALGO = "sha2-256"
#: A Transit-keyed range: Transit's HMAC under its own named key, which never enters the engine.
AUDIT_SCHEME_TRANSIT = AuditScheme(
    mac="vault-transit:hmac-" + AUDIT_TRANSIT_HASH_ALGO, kdf="vault-transit"
)
#: What a genesis or range record that names no scheme was sealed under, by key kind: every such
#: record predates BACKLOG #3420. Written out, not derived from the two schemes above, so a later
#: release that changes those still reads these records as what they are.
AUDIT_SCHEME_UNNAMED_IN_HEAP = AuditScheme(
    mac="hmac-sha256", kdf="hkdf-sha256:mefor/audit-chain/v1"
)
AUDIT_SCHEME_UNNAMED_TRANSIT = AuditScheme(mac="vault-transit:hmac-sha2-256", kdf="vault-transit")
#: The hex width of an in-heap row MAC. The keyless store mode's plain SHA-256 has the same width.
AUDIT_MAC_HEX_LEN = 2 * hashlib.sha256().digest_size
#: The ``mac`` name of the keyless store mode's plain SHA-256. No genesis or range record may name it,
#: so no row can declare its chain keyless; whether a store runs keyless is its configuration.
AUDIT_KEYLESS_MAC = "sha256"

# HKDF info label for the audit body-digest key (vault BACKLOG #2615). An edit-resend's audit row holds
# a KEYED digest of the original and the edited body, so a site can show afterwards what was sent once
# retention has blanked both bodies. Keyed, never a plain hash: a short PHI body (one result value, one
# name) is guessable, and a plain digest kept forever in the audit log would let anyone holding the log
# test guesses offline. Its own label, so a digest can never pass for an audit-chain MAC or a
# rotation fingerprint, and the reverse.
_BODY_DIGEST_INFO = b"mefor/audit-body-digest/v1"
_BODY_DIGEST_LEN = 32  # bytes — HMAC-SHA256 key
#: The algorithm name an audit row records beside each body digest.
BODY_DIGEST_ALG = "hmac-sha256"
#: The two HKDF-SHA256 steps a body-digest key takes from the DEK, as the record names them (BACKLOG
#: #3420): the audit-chain label, then the body-digest label. A record without it is read as this.
BODY_DIGEST_KDF = AUDIT_SCHEME_IN_HEAP.kdf + ",hkdf-sha256:" + _BODY_DIGEST_INFO.decode("ascii")
#: What a body-digest record that names no ``alg`` or no ``kdf`` was taken under: every such record
#: predates BACKLOG #3420. Written out, not derived from the names above, so a later release that
#: changes those still reads these records as what they are.
BODY_DIGEST_UNNAMED_ALG = "hmac-sha256"
BODY_DIGEST_UNNAMED_KDF = "hkdf-sha256:mefor/audit-chain/v1,hkdf-sha256:mefor/audit-body-digest/v1"

# Row integrity seals (BACKLOG #2592). Two HKDF-SHA256 steps, each the shape of
# `_derive_audit_mac_key`. The AUTHORIZATION ROOT is derived from the DEK under its own purpose label,
# so it is a different key from the audit key and every data key, and a
# data-key roll never touches it. The ROW-SEAL KEY is derived from that root under a second label
# followed by the store id. Both labels are fixed-length, so `label || store_id` is unambiguous.
_AUTHZ_ROOT_INFO = b"mefor/root/authz/v1"
_ROW_SEAL_INFO = b"mefor/row-seal/v1"
# Domain label for :func:`row_seal_key_id`, the id a stored seal names its key by.
_ROW_SEAL_KEY_ID_INFO = b"mefor/row-seal-key-id/v1\x00"
_AUTHZ_KEY_LEN = 32  # bytes — HMAC-SHA256 key
#: The store id the row-seal key is derived with until a store id is minted (BACKLOG #2592). Empty,
#: so the derivation is well defined now and changes by construction once a real id is supplied.
NO_STORE_ID: bytes = b""
#: The length of a minted store id (vault BACKLOG #3411; the key-custody draft's rule 1 mints 16
#: random bytes). Nothing mints one yet.
STORE_ID_BYTES = 16

# Per-store data sub-key (ADR 0196, BACKLOG #2070). The cell-bound writer seals under
# HKDF-SHA256(DEK, salt=None, info=_STORE_DATA_KEY_INFO || store_salt), not under the DEK itself. Each
# store mints a random salt when it is created, so a fresh store is a fresh AES key by construction,
# and its invocation count starting at zero is that key's TRUE count rather than a reset. The label is
# fixed-length and the salt is exactly STORE_SALT_BYTES, so `label || salt` is unambiguous.
_STORE_DATA_KEY_INFO = b"mefor/store-data-key/v1"
STORE_SALT_BYTES = 16
_STORE_DATA_KEY_LEN = 32  # bytes — AES-256
# Decrypt derives a sub-key per (DEK, salt) pair it meets and keeps the AESGCM for reuse. A store holds
# one salt per creation or restore, so a real store needs a handful; the cap only stops a planted run
# of distinct salts from growing the cache without limit.
_SUBKEY_CACHE_MAX = 64

# AES-GCM single-key invocation safety (#190-F; ASVS 11.3.4). With a fresh 96-bit RANDOM nonce per
# encrypt, the birthday-bound nonce-collision risk stays negligible only while a single key encrypts
# well under 2**32 messages (NIST SP 800-38D). Nonce GENERATION was never the gap — the BOUND was: the
# counter used to be purely in-memory and reset on every restart, so across a deployment's lifetime the
# ceiling was unreachable and "rotate before 2**32" was unenforced. It is now backed by a PERSISTED
# per-key cumulative total in the store (see `store/gcm_bound.py` + the `cipher_meta` table), shared by
# every process on the one unified store — engine shards and `[cluster]` HA nodes alike — so the bound
# is a property of the KEY, not of a process. A soft WARNING (and an AlertSink `gcm_invocations` alert)
# near 2**31; fail-closed `CipherError` at 2**32.
#
# WHICH key (ADR 0196): the AES key new values are actually sealed under, named by
# `AesGcmCipher.invocation_key_id`. For the cell-bound writer that is the store's data sub-key, not the
# DEK. The persisted row lives in the store it protects, so a row keyed on the DEK read zero whenever a
# store was recreated under an unchanged key. A row keyed on the sub-key cannot, because a recreated
# store mints a new salt and so a new key, and `restore` re-salts the store it writes. What it still
# cannot see is a store copied or rolled back outside the engine: that copy carries its salt and its
# row, which ADR 0196 records as an accepted limit.
_GCM_SOFT_WARN_INVOCATIONS = 2**31
_GCM_MAX_INVOCATIONS = 2**32

# Reserve-then-spend block size for the persisted bound. A process RESERVES a block (one atomic add to
# the key's persisted total) BEFORE spending it, so an UNCLEAN exit can only ever OVER-count — never
# undercount, which is the only bias that keeps the ceiling honest. 2**16 is ~18 s of headroom at the
# product's own peak encrypt rate (~6 ciphered writes/message at ~600 ev/s), so the refill costs one DB
# round trip per ~65k encrypts instead of one per encrypt (the hot path is already a serial commit chain).
_GCM_RESERVE_BLOCK = 2**16
# Ask for a refill once the reserve falls to half a block. The request is DEMAND-driven, not poll-driven:
# crossing this watermark fires the refill hook immediately (see `set_refill_hook`), so the reserve does
# not silently fall behind a fixed poll interval once the encrypt rate exceeds block/interval.
_GCM_RESERVE_REFILL_AT = _GCM_RESERVE_BLOCK // 2

# --- cell-bound AAD (ASVS 11.3.3, ADR 0019) -----------------------------------------------------------
# The scheme tag prefixed into every cell_aad. Its own version so the AAD-construction scheme can evolve
# additively: a change to the bound value is meant to take a new tag (a future mfenc-aad/v2) and a
# migration, so it is deliberate. NOT related to the mfenc marker version. BACKLOG #5962 is the
# recorded exception: it changed at least v1's spelling of an integral float ("1000.0" became "1000")
# and of a mixin-Enum member ("E.A" became its value) under the same tag, with no migration. A cell
# sealed under the old spelling of an integral float, such as a connection_event reason written with
# now=1000.0, still opens on the AES-GCM cipher: see LegacySpelledAAD. One sealed under an Enum
# member's old spelling does not, since a read rebuilds the key from the column, which hands back
# the member's value.
_AAD_SCHEME = b"mfenc-aad/v1"


def cell_aad(table: str, column: str, *pk: object) -> bytes:
    """Build the AES-GCM Associated Data that binds a v2 ciphertext to its storage cell (ASVS 11.3.3).

    ``table``/``column`` name the cell; ``*pk`` are the row's primary-key component(s) — the row ``id``, a
    composite PK's parts, or a content-address hash — i.e. the *stable* identity that is byte-identical at
    every legitimate read of that value (see ADR 0019 for the per-cell key choice). The v2 writer folds
    this into the GCM tag, so a ciphertext moved to a different ``(table, column, pk)`` fails the tag.

    The byte form is (a) **unambiguous**: every field is length-prefixed (4-byte big-endian) so no two
    distinct field tuples collide (``("a","bc")`` != ``("ab","c")``); (b) **versioned**: the ``_AAD_SCHEME``
    tag leads; (c) **backend-agnostic**: each component is spelled as text, so the same logical cell
    yields identical AAD whether the PK is a SQLite ``INTEGER`` id or a Postgres/SQL Server ``BIGINT`` —
    the re-encrypt/rotation and cross-backend restore paths must reconstruct the same value. AAD length is
    irrelevant to GCM (it is hashed into the tag), so a verbose, collision-free form is free.

    :func:`_aad_component` says how each component is spelled. A ``None`` or ``bool`` component is
    refused where the AAD is bound, not here: the value returned is an :class:`UnboundAAD`, and a
    cipher that binds it into a seal or an open raises :class:`AADComponentError`, a
    :class:`CipherError` naming the table and column, so a read path contains it like any cell that
    does not open. A ``None`` or ``bool`` component never makes the build raise, because a store
    builds the AAD for a row's cells before it knows whether any is sealed: a NULL cell, a keyless
    store, or a v1 cell sealed with no AAD binds nothing, and reads as it did before BACKLOG #5962.

    When a bound key holds an integral float, which the code before BACKLOG #5962 spelled by
    ``str()`` (``1000.0``), the value returned is a :class:`LegacySpelledAAD` carrying that old
    spelling too."""
    components: list[bytes] = []
    refusal: str | None = None
    for p in pk:
        if refusal is None and (p is None or isinstance(p, bool)):
            refusal = f"{table}.{column}: cell_aad key component must not be {p!r}"
        components.append(_aad_component(p))
    head = (_AAD_SCHEME, table.encode("utf-8"), column.encode("utf-8"))
    aad = _frame((*head, *components))
    if refusal is not None:
        return UnboundAAD(aad, refusal)
    # Only an integral float's spelling changed for a key a read can rebuild.
    old = [
        float.__repr__(p).encode("ascii") if isinstance(p, float) and float.is_integer(p) else c
        for p, c in zip(pk, components, strict=True)
    ]
    return aad if old == components else LegacySpelledAAD(aad, _frame((*head, *old)))


def _frame(fields: Iterable[bytes]) -> bytes:
    # Each field length-prefixed, 4 bytes big-endian, so no two field tuples collide.
    return b"".join(len(f).to_bytes(4, "big") + f for f in fields)


class LegacySpelledAAD(bytes):
    """A :func:`cell_aad` whose key holds an integral float, which the code before BACKLOG #5962
    spelled ``1000.0`` and the current code spells ``1000``.

    Its bytes are the current spelling, which every seal binds. ``legacy`` is the same key with each
    integral float spelled the old way, under which :meth:`AesGcmCipher.decrypt` walks every
    configured key again, only when none opens the cell under the current spelling. A rotation to a new key re-seals such
    a cell under the current spelling; a store whose key never changes keeps it, and nothing counts
    the cells that open only this way. The fallback widens what such a cell accepts: a ciphertext
    sealed under the current spelling of a row whose key holds the string ``"1000.0"`` in that
    position also opens here. The Transit cipher does not read ``legacy``. Concatenating, slicing or
    copying one through ``bytes()`` gives a plain ``bytes`` that carries no ``legacy``."""

    legacy: bytes

    def __new__(cls, aad: bytes, legacy: bytes) -> Self:
        spelled = super().__new__(cls, aad)
        spelled.legacy = legacy
        return spelled

    def __reduce__(self) -> tuple[type[Self], tuple[bytes, bytes]]:
        # bytes' own reduce passes one argument, which __new__ refuses, so copy and pickle failed.
        return type(self), (bytes(self), self.legacy)


class UnboundAAD(bytes):
    """A :func:`cell_aad` whose key holds a ``None`` or ``bool`` component (BACKLOG #5962).

    Its ``None`` or ``bool`` component is spelled by ``str()``, so ``None`` and the string
    ``"None"`` give equal bytes. That is why no cipher may bind it: :func:`require_bound_aad` raises
    :class:`AADComponentError` with ``refusal`` as its message, and each cipher calls it before an
    AAD reaches AES-GCM or Transit. Concatenating or slicing one gives a plain ``bytes``; the two
    builders that append to a :func:`cell_aad` append to the keyless frame, which is never one."""

    refusal: str

    def __new__(cls, aad: bytes, refusal: str) -> Self:
        unbound = super().__new__(cls, aad)
        unbound.refusal = refusal
        return unbound


def require_bound_aad(aad: bytes | None) -> None:
    """Raise :class:`AADComponentError` when ``aad`` is an :class:`UnboundAAD`. A cipher calls it
    only where it binds ``aad``, so a value it seals or opens with no AAD is not refused."""
    if isinstance(aad, UnboundAAD):
        raise AADComponentError(aad.refusal)


def _aad_component(value: object) -> bytes:
    """One :func:`cell_aad` key component as bytes, spelled the same at seal time and at every read.

    A writer binds what it has in hand, and a reader binds what the column hands back, so a number
    is spelled by its value, not its Python type: a timestamp column (SQLite ``REAL``, Postgres
    ``DOUBLE PRECISION``, SQL Server ``FLOAT``) returns ``1000.0`` for an ``int`` 1000 written into
    it, and both must bind ``1000``. An integral float is therefore spelled as its integer, and any
    other float by ``float.__repr__``, which round-trips exactly. The base types' own methods are
    called, so a subclass (an ``int``-valued Enum member, say) is spelled as the value a driver binds,
    never by its own ``__str__``. ``None`` and ``bool`` keep their ``str()`` spelling here, and
    :func:`cell_aad` returns an :class:`UnboundAAD` for them: ``str()`` gives them the same bytes as
    the strings ``"None"`` and ``"True"``, and the int spelling would give ``True`` the bytes of
    ``1``. A nullable key column can hand back ``None``, for example a SQLite ``TEXT`` key that a
    damaged or planted row leaves NULL. A string is UTF-8 with ``surrogatepass``, so a lone surrogate
    binds bytes no valid string produces instead of raising here; the backend's own write still
    refuses one. Any other type, such as a BLOB a damaged SQLite row hands back, keeps its ``str()``
    spelling. None of these cases raises, so a keyless open or a read whose cell is NULL does not
    fail on such a key; an int too long for ``int.__repr__`` or an object whose ``__str__`` raises
    still does.

    Not covered, at least: a float bound into a TEXT-affinity key column comes back as the text
    ``"1000.0"``; an int past 2**53 written to a float column comes back rounded; and a ``Decimal``
    a NUMERIC or DECIMAL column hands back keeps its ``str()`` spelling, so ``Decimal("1000.0")``
    binds ``1000.0``, not the ``1000`` an int or integral float binds. No key column today takes
    any of the three; no store schema has a NUMERIC or DECIMAL column."""
    if value is None or isinstance(value, bool):
        return str(value).encode("ascii")
    if isinstance(value, str):
        return str.encode(value, "utf-8", "surrogatepass")
    if isinstance(value, int):
        return int.__repr__(value).encode("ascii")
    if isinstance(value, float):
        if float.is_integer(value):
            return int.__repr__(int(value)).encode("ascii")
        return float.__repr__(value).encode("ascii")
    return str(value).encode("utf-8", "surrogatepass")


def aad_cell_name(aad: bytes | None) -> tuple[str, str]:
    """The ``(table, column)`` a :func:`cell_aad` names, for an operator-facing message or alert.

    Reads only the first three length-prefixed fields — the scheme tag, the table and the column — and
    never the row key after them, so nothing it returns identifies a row. Table and column are code
    constants, not data, so the pair carries no PHI. An absent or foreign AAD yields ``("?", "?")``
    rather than raising: this names a refusal, it must never be the thing that fails."""
    fields: list[bytes] = []
    pos = 0
    while aad is not None and len(fields) < 3 and pos + 4 <= len(aad):
        size = int.from_bytes(aad[pos : pos + 4], "big")
        fields.append(aad[pos + 4 : pos + 4 + size])
        pos += 4 + size
    if len(fields) < 3 or fields[0] != _AAD_SCHEME:
        return "?", "?"
    return fields[1].decode("utf-8", "replace"), fields[2].decode("utf-8", "replace")


#: The cell-AAD table name the uploaded-file store (``uploads.py``) seals under, for the refusal that
#: special-cases it. ``uploads.py`` keeps the literal in its ``cell_aad`` calls, because the cipher
#: registry test enumerates literal cells, and ``pipeline/alerts.py`` keeps its own copy.
#: ``tests/test_uploads_strict_ciphertext.py`` pins all three spellings together.
UPLOADED_FILE_AAD_TABLE = "uploaded_file"

#: Called when a keyed cipher REFUSES an unmarked value, with the ``(table, column)`` from the cell
#: AAD. Never the row key and never the value, so an implementation may forward it to an alert.
UnmarkedRefusalHook = Callable[[str, str], None]

#: Called when a store cell fails the tag its own row builds (BACKLOG #2593), with the table and a
#: PHI-free reason. The store cannot reach the AlertSink; the engine arms this to forward it.
TagFailureHook = Callable[[str, str], None]


class _UnmarkedPolicy:
    """What a KEYED cipher does with a stored value that carries no ``mfenc:`` marker (BACKLOG #1169,
    ASVS 11.3.3).

    **It refuses, by default.** A keyed store writes only marked ciphertext into a cipher-covered
    column, and the at-open sweep seals legacy plaintext only on a surface that is still unsealed:
    not yet recorded in the store's ``keyed_surface`` table and holding no ciphertext (BACKLOG
    #3383). So once a key is configured, a non-blank unmarked value in a covered column is a stripped
    marker or a planted row. Returning it as plaintext -- what this seam did before -- is exactly where
    the AEAD tag's protection against modification was lost: substitution has a tag to fail, and a
    downgrade to plaintext has none, so only a refusal can stop it.

    **Blank is not refused.** Every purge path writes a literal ``''``, and the sweep seals one only
    in the one case ``MessageStore._encrypt_existing_rows`` names (BACKLOG #3495), so ``''`` is the
    one unmarked value a keyed store legitimately holds. ``open_queue_cell`` refuses a blank queue
    cell on its own terms. NULL never reaches here.

    ``allow_unmarked`` is the audited opt-out, ``[store].allow_unmarked_ciphertext``. The per-call
    ``allow_unmarked=True`` belongs to the uploaded-file store (``uploads.py``). Its reseal pass, run
    by ``rotate-key``, passes it to seal a plaintext upload, and its reads pass it under a cipher that
    pass cannot reseal. Under an AES-GCM cipher no other upload path passes it, so a keyed store
    refuses a plaintext upload until ``rotate-key`` seals it (owner ruling 2026-09-23)."""

    _allow_unmarked: bool
    _refusal_hook: UnmarkedRefusalHook | None
    # A class default, so a subclass that never calls _init_unmarked_policy still reports nowhere.
    _tag_failure_hook: TagFailureHook | None = None

    def set_tag_failure_hook(self, hook: TagFailureHook | None) -> None:
        """Register the callback fired when a cell fails its row tag (``None`` clears it). The same
        thread-safety rule as :meth:`set_refusal_hook` applies (BACKLOG #2593)."""
        self._tag_failure_hook = hook

    def report_tag_failure(self, table: str, reason: str) -> None:
        """Fire the tag-failure hook. Anything it raises is swallowed, so an alert never changes
        what the caller already did with the row (BACKLOG #2593)."""
        hook = self._tag_failure_hook
        if hook is None:
            return
        try:
            hook(table, reason)
        except Exception:  # noqa: BLE001 — an alert failure must never change the caller's outcome
            _log.debug("cipher tag-failure hook raised; the dead-letter itself still stands")

    def _init_unmarked_policy(self, allow_unmarked: bool) -> None:
        self._allow_unmarked = allow_unmarked
        self._refusal_hook = None

    @property
    def allow_unmarked(self) -> bool:
        """True when ``[store].allow_unmarked_ciphertext`` restored the old passthrough."""
        return self._allow_unmarked

    def set_refusal_hook(self, hook: UnmarkedRefusalHook | None) -> None:
        """Register the callback fired on every refusal (``None`` clears it). Modelled on the refill
        hook: it may run on whichever thread decrypted, so it MUST be thread-safe, and anything it raises
        is swallowed -- an alert must never change what the read does."""
        self._refusal_hook = hook

    def report_unmarked(self, table: str, column: str) -> None:
        """Fire the refusal hook for an unmarked value in ``table.column`` without reading it.

        The read seam calls this on every refusal. The at-open sweep calls it too when it finds a
        planted row it leaves in place, so a row nobody reads still reaches an alert. Anything the
        hook raises is swallowed: an alert must never change what the caller does."""
        hook = self._refusal_hook
        if hook is None:
            return
        try:
            hook(table, column)
        except Exception:  # noqa: BLE001 — an alert failure must never change the read's outcome
            _log.debug("cipher refusal hook raised; the refusal itself still stands")

    def _pass_unmarked(self, stored: str, aad: bytes | None, allow_unmarked: bool) -> str:
        """Return an unmarked ``stored`` when policy permits it, else raise
        :class:`UnmarkedCipherError`."""
        if not stored or allow_unmarked or self._allow_unmarked:
            return stored
        table, column = aad_cell_name(aad)
        if table == UPLOADED_FILE_AAD_TABLE:
            # An uploaded file (BACKLOG #1169, owner ruling 2026-09-23). Usually one stored before
            # the key was enabled. The remedy offered is rotate-key, never the loosening, and it is
            # offered rather than promised: rotate-key does not seal every one (BACKLOG #2322, #3183).
            cause = "a plaintext upload stored before the key was enabled, or a planted one"
            fix = (
                "an operator may seal it by running 'messagefoundry rotate-key' with the engine "
                "stopped; if rotate-key leaves it unsealed for good, an operator may delete it, or "
                "the retention prune may remove it once it expires, where either can; docs/PHI.md "
                "section 3 names at least some kinds neither can remove"
            )
        else:
            cause = "a stripped marker or a planted row"
            fix = "set [store].allow_unmarked_ciphertext to accept unmarked values"
        if (table, column) not in _ROW_TAGGED_CELLS or _first_unmarked_in_interval(table, column):
            # A tagged message or preset cell logs once per column per interval: a list over a
            # keyless run's rows meets one in every row, this names no row, and the cell-tag
            # layer audits each row and logs once per column per interval (BACKLOG #5650). Every
            # other column, an upload among them, logs on every refusal.
            _log.warning(
                "refused an unmarked value in cipher column %s.%s: %s; %s",
                table,
                column,
                cause,
                fix,
            )
        self.report_unmarked(table, column)
        raise UnmarkedCipherError(
            f"refused an unmarked value in cipher column {table}.{column} ({cause}); {fix}"
        )


#: The cells :mod:`messagefoundry.store.cell_tag` binds to a row tag, whose unmarked-value WARNING
#: is throttled per column. Named here because cell_tag imports this module;
#: ``tests/test_cell_tag.py`` asserts the two lists agree.
_ROW_TAGGED_CELLS: frozenset[tuple[str, str]] = frozenset(
    {("messages", c) for c in ("raw", "error", "summary", "metadata")}
    | {("search_presets", "criteria")}
)
#: How long the unmarked-value WARNING for one tagged cell column is logged once per process.
_UNMARKED_LOG_INTERVAL_S = 3600.0
_unmarked_logged: dict[tuple[str, str], float] = {}
_unmarked_lock = threading.Lock()


def _first_unmarked_in_interval(table: str, column: str) -> bool:
    """Whether the unmarked-value WARNING for ``table.column`` has not been logged within the
    interval; records it. The refusal itself, and its hook, are never throttled here."""
    key, now = (table, column), time.monotonic()
    with _unmarked_lock:
        last = _unmarked_logged.get(key)
        if last is not None and now - last < _UNMARKED_LOG_INTERVAL_S:
            return False
        _unmarked_logged[key] = now
    return True


def allows_unmarked(cipher: Cipher) -> bool:
    """True when ``cipher`` passes unmarked values through -- the opt-out, or a cipher with no policy.

    The at-open sweep reads this to decide whether a surface that already holds ciphertext may still
    have its unmarked values sealed (only under the opt-out). Duck-typed so a test double or embedder
    cipher without the policy keeps the old seal-everything sweep."""
    return bool(getattr(cipher, "allow_unmarked", True))


def report_unmarked(cipher: Cipher, table: str, column: str) -> None:
    """Report an unmarked value the at-open sweep found and left in place (BACKLOG #1169).

    Duck-typed like :func:`allows_unmarked`: a cipher without the policy has no hook to fire."""
    report = getattr(cipher, "report_unmarked", None)
    if callable(report):
        report(table, column)


def report_sealed_surface(
    logger: logging.Logger, cipher: Cipher, table: str, column: str, pending: int
) -> None:
    """Log and alert that the at-open sweep left ``pending`` unmarked values on a SEALED surface.

    One text for all three backends' sweeps, logged under the calling backend's ``logger``. The
    alert names the cell only, never a row or a value (BACKLOG #1169). It fires now, not only on a
    read, so a planted row nobody reads still reaches an alert."""
    logger.warning(
        "cipher column %s.%s is sealed and holds %d unmarked value(s); they were NOT sealed and "
        "every read of them is refused (a stripped marker or a planted row). Set "
        "[store].allow_unmarked_ciphertext only if they are known to be legitimate",
        table,
        column,
        pending,
    )
    report_unmarked(cipher, table, column)


# --- in-use memory hygiene (ASVS 13.3.3 / 11.7.2) — all best-effort, see the module docstring -------
#
# These operate on the *mutable* bytearrays this module owns (the raw DEK, transient plaintext) so the
# secret does not linger after the AEAD has copied it. Every ctypes call is wrapped and swallows its
# failure (returns False / no-op, never raises, never logs a PHI-adjacent value) — hardening, not a
# correctness requirement. All ctypes access is confined to these three functions so the rest of the
# module (and the Linux mypy leg) stays free of platform-specific typing.


def _secure_zero(buf: bytearray) -> None:
    """Best-effort in-place wipe of a mutable secret buffer. WHY ``ctypes.memset`` over a Python loop:
    a pure-Python overwrite can be optimised away or touch a copy; ``memset`` on the buffer's real
    address is the closest CPython offers to a guaranteed scrub. Never raises — an unwritable/exported
    buffer just leaves the bytes (a best-effort hygiene wipe, not a hard guarantee)."""
    n = len(buf)
    if n == 0:
        return
    try:
        ctypes.memset((ctypes.c_char * n).from_buffer(buf), 0, n)
    except (ValueError, TypeError):
        # from_buffer refuses a read-only / already-exported buffer; fall back to an in-place overwrite
        # when the object supports item assignment, else give up (best-effort).
        try:
            for i in range(n):
                buf[i] = 0
        except (TypeError, ValueError):
            return


def _lock_memory(buf: bytearray) -> bool:
    """Best-effort pin of a secret buffer into RAM so the OS will not page it to swap/disk
    (``VirtualLock`` on Windows, ``mlock`` on POSIX). Returns whether the lock was taken; **swallows
    every failure** (returns False, never raises, never logs) — locking commonly fails without
    privilege or against the per-process locked-memory rlimit. Pair each True with a later
    :func:`_unlock_memory`."""
    n = len(buf)
    if n == 0:
        return False
    try:
        addr = ctypes.addressof((ctypes.c_char * n).from_buffer(buf))
        if sys.platform == "win32":
            kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
            return bool(kernel32.VirtualLock(ctypes.c_void_p(addr), ctypes.c_size_t(n)))
        else:
            libc = ctypes.CDLL(None, use_errno=True)
            return bool(libc.mlock(ctypes.c_void_p(addr), ctypes.c_size_t(n)) == 0)
    except (OSError, ValueError, TypeError, AttributeError):
        return False


def _unlock_memory(buf: bytearray) -> None:
    """Best-effort release of a :func:`_lock_memory` pin (``VirtualUnlock`` / ``munlock``). Swallows
    every failure — never raises, never logs. Call only when the matching lock returned True."""
    n = len(buf)
    if n == 0:
        return
    try:
        addr = ctypes.addressof((ctypes.c_char * n).from_buffer(buf))
        if sys.platform == "win32":
            kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
            kernel32.VirtualUnlock(ctypes.c_void_p(addr), ctypes.c_size_t(n))
        else:
            libc = ctypes.CDLL(None, use_errno=True)
            libc.munlock(ctypes.c_void_p(addr), ctypes.c_size_t(n))
    except (OSError, ValueError, TypeError, AttributeError):
        return


def memory_locking_available(probe_bytes: int = 32) -> bool:
    """One-shot probe: can this process pin a *secret-sized* buffer into RAM right now?

    WHY a probe exists at all: :func:`_lock_memory` is best-effort and **swallows its failures by
    design** (see its docstring) — which is correct for the hot path, and is also exactly how a
    silently-degraded deployment stays invisible. A residency guarantee nobody can observe is a
    residency guarantee nobody can trust, so ``serve`` probes it once at startup and says so if it is
    not holding (ADR 0152 Phase 0). This is memory *hygiene* — it does not bear on ASVS 11.7.1.

    **CALL ONLY BEFORE ANY SECRET IS RESIDENT — this helper is not safe at an arbitrary point.**
    :func:`_lock_memory` / :func:`_unlock_memory` are PAGE-granular and are reference-counted on no
    platform: Windows ``VirtualUnlock`` unlocks the page regardless of how many ``VirtualLock`` calls
    preceded it, and POSIX ``munlock`` unlocks the whole page. The unlock this probe performs on its
    own scratch buffer therefore releases that entire page — and if a live DEK happened to share it,
    the DEK would be silently unpinned, which is the exact failure this probe exists to detect. Today
    the sole caller is ``serve``'s startup path, which runs long before the store cipher installs a
    key. A later caller (a diagnostics route, a health check, a periodic re-probe) would NOT be safe
    and must not be added.

    ``probe_bytes`` defaults to a DEK-sized buffer because that is the only lock whose failure is
    unconditional. The plaintext lock in :meth:`AesGcmCipher.encrypt` is sized by the *message*, and
    on Windows ``VirtualLock`` is bounded by the process minimum working-set quota (a few hundred KB
    by default, shared across every concurrent lock), so a large body or enough concurrency will fail
    to lock regardless of what this returns. Probing the DEK case answers "is locking available at
    all", not "will every lock succeed".

    Never raises: allocates its own scratch buffer, locks, unlocks, and reports."""
    scratch = bytearray(probe_bytes)
    locked = _lock_memory(scratch)
    if locked:
        _unlock_memory(scratch)
    return locked


class CipherError(Exception):
    """A stored ciphertext could not be decrypted by **any** configured key — an unknown ``key_id``
    with no matching key, a failed AEAD tag (corrupt blob, or a key/old key that wasn't supplied), a
    malformed value, **or an unknown marker version / algorithm id** (M9 — fail-closed, never a silent
    pass-through). Call sites **contain** this (dead-letter the row) rather than letting a raw
    ``cryptography`` exception escape into a worker.

    It also covers a **corrupt row** that no key fixes (BACKLOG #2308): a value whose tag verified
    but whose plaintext is not UTF-8, or, at an eager read seam (:func:`decrypt_json_cell`), is not
    JSON. The message says which, so an operator is not sent looking for a missing key."""


class AADComponentError(CipherError, TypeError):
    """A cipher was asked to bind an :class:`UnboundAAD`, a :func:`cell_aad` whose key holds a
    ``None`` or a ``bool`` component (BACKLOG #5962). Raised at the seal or the open, never when
    the AAD is built.

    A :class:`CipherError`, so a read or rotation path that contains an unopenable cell contains a
    sealed cell whose key column holds a NULL the same way. Also a ``TypeError``, because on a write
    path it is a caller passing the wrong type. The message names the table, the column and the
    refused value, never the row's key."""


class TransitSealRefused(Exception):
    """Transit answered a row seal ``verify`` with HTTP 400 or 403 (ADR 0217). ``status`` is that
    code and nothing else; the row sealer classifies it with its probe. Raised by the backend
    (``crypto_transit``), read by the sealer (``row_seal``). Not a :class:`CipherError`."""

    def __init__(self, status: int) -> None:
        super().__init__(status)
        self.status = status


class UnauthenticatedCipherError(CipherError):
    """No configured key's AEAD tag verified the value (BACKLOG #2593).

    The name ends in ``CipherError`` on purpose: ``safe_exc`` renders the type name into stored
    reasons, and this is the error a plain decrypt miss raises, which read ``CipherError: ...``
    before it existed (``tests/test_restore_verify.py`` matches that token). Not every subclass
    keeps the token: :class:`~messagefoundry.store.cell_tag.CellTagError` does not.

    :class:`AesGcmCipher` raises it, and only it can mean the cell was sealed for another place:
    wrong associated data, or a key that is not supplied. Bad base64 and a verified plaintext that is
    not UTF-8 stay plain :class:`CipherError`, since they are a corrupt row, so
    :func:`~messagefoundry.store.cell_tag.open_tagged_cell` never reads them as tag drift.

    The Vault Transit cipher gives it where Vault's reason for refusing a value is wholly the AEAD's
    own authentication failure (BACKLOG #5650): ``decrypt`` raises it for an HTTP 400 that says so,
    and ``decrypt_many`` returns it for a batch result whose per-value ``error`` says so, read only
    from a 2xx batch reply: a batch Vault refuses is asked for value by value through ``decrypt``,
    and its body is never read. Only the single ``decrypt`` reaches
    :func:`~messagefoundry.store.cell_tag.open_tagged_cell`; for the batch, read only by the
    cipher-cell walk, the per-value text changes only the error's class, and so the class name a
    reason line renders, never containment, audit or alert. Its other failures include at least an outage
    (:class:`CipherUnavailableError`), a refused unmarked value (:class:`UnmarkedCipherError`), and
    a key-version refusal, a 403 and a 404, which are plain :class:`CipherError`."""


class CipherUnavailableError(CipherError):
    """The service that holds the key gave no verdict on the value, so a later try may succeed
    (BACKLOG #3734).

    :class:`~messagefoundry.store.crypto_transit.TransitCipher` raises it from ``encrypt`` and
    ``decrypt`` when Transit could not be reached or answered that it could not serve the request,
    which :func:`~messagefoundry.store.keyprovider_vault.is_vault_unavailable` decides. Its batch
    paths also give it where no value was judged (BACKLOG #6706): for each value of a batch whose
    reply does not match the request (returned by ``decrypt_many``, raised by ``encrypt_many``),
    and, in ``decrypt_many``, for each value it never asked for once one value gave no verdict
    (:func:`gave_no_verdict`). That covers a refusal such as a 403 too: the value asked for keeps
    its own plain :class:`CipherError`, and the values after it, never asked for, get this class.
    Every other Transit failure stays a :class:`CipherError` of another class: at least a refused
    AEAD tag as :class:`UnauthenticatedCipherError` (BACKLOG #5650), a refused unmarked value as
    :class:`UnmarkedCipherError`, and plain :class:`CipherError` for others. A
    reader that tells an outage from a value's failure by :func:`gave_no_verdict` still reads some
    of those as an outage: one whose cause is an ``OSError`` or an ``hvac`` error other than a 400
    (a 403, say). A refused tag, Vault's 400, is read as the value's.

    It lives here rather than beside the Transit cipher so that ``uploads.py``, a leaf that imports
    only this module, can tell it apart: the upload routes answer it 503 with ``Retry-After``, where
    a refused value answers 423. Still a :class:`CipherError`, so every other caller handles it as
    it did before."""


class UnmarkedCipherError(CipherError):
    """A keyed cipher refused a non-blank unmarked value in a covered column: a stripped marker or
    a planted row (BACKLOG #1169). Raised by the unmarked-value seam, which has already fired the
    refusal hook, so a reader that contains it raises no second alert (BACKLOG #5650). The seam
    logs a WARNING for every refusal, except in a tagged message or preset cell, where it logs once
    per column per interval, and the cell-tag layer audits each row and logs once per column per
    interval. Its own class, so
    :func:`~messagefoundry.store.cell_tag.open_tagged_cell` can tell it from a key or format
    problem without reading its text. The name keeps the ``CipherError`` token, as
    :class:`UnauthenticatedCipherError`'s does."""


class AuditVerifyTimedOutError(CipherError):
    """A Transit check of one stored audit MAC failed with HTTP 408 or 504 on both asks, while a
    verify over fixed input succeeded before and after (BACKLOG #8222).

    The chain walk lets it end the walk, so the walk could not run. Every other caller of
    ``_audit_row_mac`` (``store.py``), the store open among them, reads it as the MAC not verifying,
    as before BACKLOG #8222."""


class AuditMacMalformedError(CipherError):
    """A MAC provider answered an audit MAC request with a non-empty string that is not a
    well-formed MAC, such as a Transit reply naming no key version (BACKLOG #8222).

    Its caller decides what that means. Appending a row refuses it, so no malformed MAC is written.
    The chain walk's check of a range row's handover tag reads it as a tag that does not match, a
    break at that row, as it read such a reply before engine PR 2903. The store open does not catch
    it, so the open refuses, as on engine PR 2903; that path is unruled and on the owner's queue."""


class AuditKeyVersionRefusedError(CipherError):
    """A Transit check of a stored audit MAC, made at the key version that MAC names, got HTTP 400
    read as a refusal of that version, while a probe under the latest version answers a
    well-formed MAC naming another version (vault BACKLOG #6707 item 73). Transit's own refusal is
    one cause; the subclass :class:`AuditKeyVersionUnverifiedError` covers a 400 whose reply does
    not read as one, and a 400 whose probe answers no well-formed MAC, so a handler of this class
    cannot take a caught instance as proof that the probe answered one.

    The version comes from a stored audit hash, which a DML writer can plant (BACKLOG #2337).
    So the refusal is evidence about that ROW, and the chain walk reports a break there. It is never
    a walk that could not run. Transit also refuses a version its policy retires, so the break says
    both."""

    def __init__(self, version: int) -> None:
        # The version alone in ``args``, so a copy or pickle rebuilds the same exception.
        super().__init__(version)
        self.version = version

    def __str__(self) -> str:
        return (
            f"Transit refused audit key version {self.version}: the key does not hold it, or its "
            "policy retires it"
        )


class AuditKeyVersionUnverifiedError(AuditKeyVersionRefusedError):
    """A Transit check of a stored audit MAC at one key version got HTTP 400 that
    :func:`~messagefoundry.store.crypto_transit._names_no_version_reason` does not read as a version
    refusal, or whose reading raises one of
    :data:`~messagefoundry.store.crypto_transit._READ_FAULTS`, while a probe under the latest
    version answers a well-formed MAC naming another version (vault BACKLOG #6707). It also covers
    a 400 hvac raises as ``InvalidRequest`` whose probe answers no well-formed MAC, whatever the
    reply's wording (vault BACKLOG #6707 item 73): no evidence of a refused version, but a break
    at the row with its alert. Its text does not name that cause; the cipher's warning does.

    The 400 may still be a refusal of the version: a proxy can replace Vault's reply with its own
    page, and that cannot be told apart from a tamper behind it. So this is a subclass: a handler
    of its parent that does not catch it apart handles it as a refused version, and the chain
    walk, for one, reports a break at that row and goes on. At least
    ``store.settle_transit_bound_attestation`` catches it apart and reports the MAC as not checked
    (vault BACKLOG #6707 item 24). The error's text differs from the parent's. It names the version only,
    never the key or the reply, because the walk puts it in the tamper alert."""

    def __str__(self) -> str:
        # "Not read as" holds also for a body too long to read and a read that faulted. It names
        # at least the causes the reply leaves open, a refusal for another reason among them, so
        # the alert reads as an unknown cause rather than an outage (vault BACKLOG #6707 items 11
        # and 25).
        return (
            f"the Transit audit MAC check at key version {self.version} got HTTP 400 that was not "
            "read as a version refusal, so its cause is unknown: the key may not hold that "
            "version, its policy may retire it, or the check was refused for another reason"
        )


class StoreKeylessError(RuntimeError):
    """A store eager-read seam met an **encrypted** value (an ``mfenc:`` marker) but **no store key is
    configured** — a keyless (mis)configured open of a store that carries key-encrypted rows at rest.

    Without a key the :class:`IdentityCipher` returns the ciphertext unchanged, so a downstream
    ``json.loads`` chokes on it with a bare ``JSONDecodeError`` that names neither the table nor the
    fix (and one backend previously *silently skipped* such rows — worse). This is the operator-facing
    replacement: it names the offending table and the remedy. **Fail-closed** (a PHI hard rule): the
    store must refuse to open rather than degrade to serving partial PHI or dropping encrypted rows.
    Distinct from :class:`CipherError`, which is a *keyed* store that cannot decrypt a specific row."""


def decrypt_json_cell(cipher: Cipher, stored: str, *, aad: bytes | None, table: str) -> Any:
    """Decrypt a stored JSON value at an eager read seam (the ``state`` / ``reference`` open-time cache
    warm-ups) and ``json.loads`` it — failing **closed** on a keyless open of an encrypted store.

    The keyless-open trap (#241 F2): with no key configured the identity cipher returns an ``mfenc:``
    value unchanged, so ``json.loads`` raises a raw, un-actionable ``JSONDecodeError``. This detects
    that case (``is_encrypted`` is True and the cipher does not encrypt) and raises
    :class:`StoreKeylessError` naming ``table`` + the remedy instead. A **keyed** cipher that cannot
    decrypt a row already raises the operator-facing :class:`CipherError` from :meth:`Cipher.decrypt`
    below — that propagates unchanged (still fail-closed); callers **must not** swallow it into a
    silent skip.

    Two more refusals, and neither carries the cell (BACKLOG #2308). A **keyed** cipher that decrypts
    an ``mfenc:`` row which then is not JSON raises :class:`CipherError` saying the row is corrupt,
    never that no key is configured. A malformed *legacy plaintext* value (not encrypted) raises
    ``json.JSONDecodeError``, a real data problem rather than a keyless open, so it is never
    mis-reported as a missing key. That error is a body-free copy: an empty ``doc``, a message naming
    the table and the position, and no chain. json's own error keeps the whole cell on ``.doc``."""
    plaintext = cipher.decrypt(stored, aad=aad)  # keyed: raises CipherError on an undecryptable row
    # json_loads_or_refusal returns rather than raises, so each refusal below is raised outside any
    # handler and nothing rides __cause__ or __context__ (BACKLOG #2308).
    value, refusal = json_loads_or_refusal(plaintext)
    if refusal is None:
        return value
    if not cipher.is_encrypted(stored):
        reason = f"store table {table!r} holds a value that is not JSON ({refusal})"
        legacy = json.JSONDecodeError(reason, "", 0)
        legacy.args = (reason,)  # json appends "line 1 column 1 (char 0)", which would mislead
        raise legacy
    if cipher.encrypts:
        raise CipherError(
            f"store table {table!r} holds an encrypted value that decrypted under the configured "
            f"key but is not JSON ({refusal}); the row is corrupt"
        )
    raise StoreKeylessError(
        f"store table {table!r} carries encrypted rows (mfenc: markers) but no store "
        "encryption key is configured; set MEFOR_STORE_ENCRYPTION_KEY to the key that wrote "
        "them — the store cannot decrypt PHI at rest without it (fail-closed)"
    )


@runtime_checkable
class Cipher(Protocol):
    """Encode/decode seam for at-rest values. ``encrypts`` is False for the identity cipher."""

    encrypts: bool

    def encrypt(self, plaintext: str, *, aad: bytes | None = None) -> str: ...

    def decrypt(
        self, stored: str, *, aad: bytes | None = None, allow_unmarked: bool = False
    ) -> str: ...

    def is_encrypted(self, stored: str) -> bool: ...

    def audit_mac_key(self) -> bytes | None: ...

    def audit_mac_keyring(self) -> Mapping[str, bytes]: ...

    def audit_mac_fn(self) -> AuditMacFn | None: ...

    def authz_root(self) -> bytes | None: ...

    def retired_authz_roots(self) -> Sequence[bytes]: ...

    def row_seal_backend(self) -> TransitSealBackend | None:
        """The Transit backend this cipher's store seals authority rows through, or ``None`` when
        its seals, if any, are keyed in-process from :meth:`authz_root` (ADR 0217, item 3.7)."""
        ...


#: One value, and the AAD its cell binds, for a :class:`BatchCipher`.
CipherItem = tuple[str, bytes | None]

#: The most values one batch carries (BACKLOG #6706): one Transit ``batch_input`` request, or one
#: batch a cipher-cell walk opens.
BATCH_MAX_ITEMS = 128
#: The most base64 characters, values and associated data together (:func:`batch_chars`), that
#: a batch of more than one value carries (BACKLOG #6706). Kept under a common proxy body bound
#: (nginx's 1 MiB default) and far under Vault's own 32 MiB, with room for the JSON around it. A
#: value larger than this is a batch of its own, which Transit sends as a single request, as before.
BATCH_MAX_CHARS = 512 * 1024


def b64_chars(n: int) -> int:
    """The length of the base64 text of ``n`` bytes."""
    return 4 * ((n + 2) // 3)


def batch_chars(stored: str, aad: bytes | None) -> int:
    """What a sealed value counts against :data:`BATCH_MAX_CHARS`: itself and its AAD as base64."""
    return len(stored) + (b64_chars(len(aad)) if aad is not None else 0)


@runtime_checkable
class BatchCipher(Protocol):
    """A cipher that opens and seals several values per call to its key service (BACKLOG #6706).
    Only :class:`~messagefoundry.store.crypto_transit.TransitCipher` is one. :func:`encrypt_many`
    and the cipher-cell walk (``store/cipher_cells.py``) use the single-value methods of every
    other cipher."""

    def decrypt_many(self, items: Sequence[CipherItem]) -> list[str | CipherError]: ...

    def encrypt_many(self, items: Sequence[CipherItem]) -> list[str]: ...


def cipher_blocks_on_io(cipher: object) -> bool:
    """Whether ``cipher``'s calls wait on a network round trip (BACKLOG #3929).

    A cipher says so with a ``blocks_on_io`` attribute, which :class:`TransitCipher` sets True. A
    cipher without the attribute is read as False, so its calls stay on the caller's thread."""
    return getattr(cipher, "blocks_on_io", False) is True


def gave_no_verdict(error: CipherError) -> bool:
    """Whether a failed decrypt was the key service failing rather than the value (BACKLOG #6706).

    A :class:`CipherUnavailableError` is one whatever its cause. Otherwise the cause decides: the
    Transit cipher raises :class:`CipherError` from the client's own error, an ``OSError`` for an
    unreachable Vault (a ``requests`` connection error or timeout is one) and an ``hvac`` error for
    a reply. Vault answers a value it cannot authenticate with HTTP 400, which ``hvac`` raises as
    ``InvalidRequest``; any other ``hvac`` error (a token refused, a 5xx) is the service. At least
    those shapes; a cause of any other kind counts as the value's. The cipher-cell walk and the
    Transit batch path read it alike."""
    if isinstance(error, CipherUnavailableError):
        return True
    cause = error.__cause__
    if isinstance(cause, OSError):
        return True
    return (
        cause is not None
        and type(cause).__module__.split(".")[0] == "hvac"
        and type(cause).__name__ != "InvalidRequest"
    )


#: The most exceptions :func:`detached` clears in one error's graph. Far past any real chain;
#: reaching it is logged at WARNING, and a failure to log is reported on stderr where it can be.
_DETACH_LIMIT = 10_000


def detached(error: CipherError) -> CipherError:
    """``error``, with the traceback cleared on every exception reachable from it through
    ``__cause__``, ``__context__`` and an exception group's ``exceptions``, each visited once,
    nearest first, for an error that is returned rather than raised (BACKLOG #6706). A
    traceback's frames, through ``f_back``, reach the batch path's locals, which hold the other
    values' plaintext; the errors' types, texts and links are kept. Cleared in place, so a caller
    that keeps ``error`` itself keeps the cleared error.

    Past :data:`_DETACH_LIMIT` exceptions it stops, cuts the graph there and then logs a
    WARNING (vault BACKLOG #6706 item 1). A failure to log that raises an ``Exception`` is
    reported on stderr, by its class where that can be read, and is not raised; nothing is
    reported where the process has no writable stderr, and any other ``BaseException`` from the
    log step is raised.
    The cut: a visited error's link to an unvisited one is set to ``None``,
    and an unvisited member of a visited group, which its group's tuple keeps, has its traceback
    and its own links cleared, down through any group nested in it. The nearest links are visited
    first, so ``error``'s own cause, which :func:`gave_no_verdict` reads, is kept. The cut is made
    on the exceptions themselves, so another error sharing one of them sees it cut too."""
    seen: set[int] = set()
    visited: list[BaseException] = []
    pending: collections.deque[BaseException] = collections.deque([error])
    over_limit = False
    while pending:
        link = pending.popleft()
        if id(link) in seen:
            continue
        if len(seen) >= _DETACH_LIMIT:
            over_limit = True
            break
        seen.add(id(link))
        visited.append(link)
        link.__traceback__ = None
        pending.extend(e for e in (link.__cause__, link.__context__) if e is not None)
        if isinstance(link, BaseExceptionGroup):
            pending.extend(link.exceptions)
    if over_limit:
        # Drop this frame's hold on the unvisited exceptions, cut, and only then log: a failure
        # to log cannot skip the cut, and this frame, which an error raised by the cut or the log
        # step carries, holds none of the exceptions the cut unlinked. That error's traceback
        # still carries its callers' frames. A cut that raises still logs the WARNING.
        pending.clear()
        del link
        try:
            _cut_unvisited(visited, seen)
        finally:
            _warn_detach_limit()
    return error


def _warn_detach_limit() -> None:
    """:func:`detached`'s WARNING. A failure to log that raises an ``Exception`` is reported on
    stderr, by its class (``ascii``-escaped) where that can be read, and not raised; any other
    ``BaseException`` is raised, and nothing is reported where there is no writable stderr."""
    try:
        _log.warning(
            "an error's exception graph has more than %d links; the rest are cut off it, unless "
            "the cut raises an error, which then propagates",
            _DETACH_LIMIT,
        )
    except Exception as fault:  # noqa: BLE001 -- an Exception is reported below, not raised
        text = "a detached-error WARNING could not be logged"
        with contextlib.suppress(Exception):
            text = f"{text} ({ascii(type(fault).__name__)})"
        _last_resort(text)


def _cut_unvisited(visited: list[BaseException], seen: set[int]) -> None:
    """For :func:`detached` past its limit: unlink every exception not in ``seen`` from the
    ``visited`` ones. A group's members cannot be unlinked, so an unvisited member is cleared
    instead and its own links cut, and a member that is a group has its members cleared alike.
    Each member is cleared once, by id, so a member shared by several groups is descended into
    once and a visited one is left as the first pass left it. Cutting a cause keeps the link's
    ``__suppress_context__``, which setting ``__cause__`` also sets, so a kept context still
    renders as it did. ``seen`` is extended with each cleared member."""
    members: list[BaseException] = []
    for link in visited:
        if link.__cause__ is not None and id(link.__cause__) not in seen:
            suppress = link.__suppress_context__
            link.__cause__ = None
            link.__suppress_context__ = suppress
        if link.__context__ is not None and id(link.__context__) not in seen:
            link.__context__ = None
        if isinstance(link, BaseExceptionGroup):
            members.extend(m for m in link.exceptions if id(m) not in seen)
    while members:
        member = members.pop()
        if id(member) in seen:
            continue
        seen.add(id(member))
        member.__traceback__ = None
        member.__cause__ = None
        member.__context__ = None
        if isinstance(member, BaseExceptionGroup):
            members.extend(member.exceptions)


def decrypt_or_error(cipher: Cipher, stored: str, aad: bytes | None) -> str | CipherError:
    """``cipher.decrypt(stored, aad=aad)``, with its :class:`CipherError` returned, not raised,
    and :func:`detached`."""
    try:
        return cipher.decrypt(stored, aad=aad)
    except CipherError as exc:
        return detached(exc)


def encrypt_many(cipher: Cipher, items: Sequence[CipherItem]) -> list[str]:
    """Each plaintext of ``items`` sealed under its own AAD, in order. Any failure raises, as
    :meth:`Cipher.encrypt` does, so no value is returned for a batch that did not all seal."""
    if isinstance(cipher, BatchCipher):
        sealed = cipher.encrypt_many(items)
        if len(sealed) != len(items):
            raise CipherError(f"{type(cipher).__name__} sealed {len(sealed)} of {len(items)}")
        return sealed
    return [cipher.encrypt(plaintext, aad=aad) for plaintext, aad in items]


def _fingerprint(key: bytes | bytearray) -> str:
    """A stable, self-identifying ``key_id``: first ``_KEY_ID_LEN`` hex of SHA-256(key). One-way
    (preimage-resistant), so embedding it in the stored prefix reveals nothing about the key. Accepts a
    ``bytearray`` so it can fingerprint an owned DEK buffer *before* it is zeroized, without forcing an
    immutable copy.

    Its output is persisted in at least the ``mfenc:`` marker of every sealed value, the DR archive
    key check, a ``cipher_meta`` row and the DEK row of ``secret_rotation_meta``. The last two carry
    :data:`KEY_ID_SCHEME` (BACKLOG #3421), so a change here needs a new scheme tag read beside this
    one, or their counts and age clocks would restart at zero, as well as a new marker version."""
    return hashlib.sha256(key).hexdigest()[:_KEY_ID_LEN]


#: The scheme tag a STORED :func:`_fingerprint` output carries (BACKLOG #3421): SHA-256, the first 16
#: hex. It names the function, not the key, so a release that changes the function can tell a value
#: the old one wrote. The ``mfenc:`` markers and DR archives do not carry it: their format version
#: can name a new function.
KEY_ID_SCHEME = "sha256-16"


class UnknownSchemeError(ValueError):
    """A stored value names a scheme this release does not compile in (BACKLOG #3421). A stored tag
    may only choose among the release's own schemes, so it is refused, never resolved at run time."""


def scheme_tagged(scheme: str, value: str) -> str:
    """``value`` as it is stored, prefixed ``<scheme>:`` (BACKLOG #3421)."""
    return f"{scheme}:{value}"


def read_scheme_tag(stored: str, scheme: str) -> str:
    """The value ``stored`` holds under ``scheme``, the one scheme its caller compiles in.

    A tag is the text before the first ``:`` when it is not lowercase hex. Every value written
    before tags existed starts with a hex key id or MAC, so an untagged value reads as written under
    ``scheme`` and is returned as it is. That holds while ``scheme`` is the one each value was
    written under before tags; a release that adds a scheme must map an untagged value to the old
    one, not the new. A tag other than ``scheme`` raises
    :class:`UnknownSchemeError`. Every tag therefore holds a character that is not lowercase hex."""
    head, sep, rest = stored.partition(":")
    if not sep or (head and not head.strip("0123456789abcdef")):
        return stored
    if head != scheme:
        raise UnknownSchemeError(f"stored value names an unknown scheme {head[:32]!r}")
    return rest


def cipher_meta_key(key_id: str) -> str:
    """The ``cipher_meta`` row id for the key whose :func:`_fingerprint` is ``key_id``: the id
    tagged :data:`KEY_ID_SCHEME` (BACKLOG #3421). A row written before tags existed is keyed on the
    bare id; each backend reads it as this row and folds it in on its next add."""
    return scheme_tagged(KEY_ID_SCHEME, key_id)


def _derive_audit_mac_key(dek: bytes | bytearray) -> bytes:
    """Derive the audit-chain HMAC key from the store DEK via HKDF-SHA256 (#190-B).

    The audit hash-chain becomes an HMAC keyed on THIS derived key (not the raw DEK — domain separation
    via the ``mefor/audit-chain/v1`` info label), so an attacker who can write ``audit_log`` rows but
    does not hold the DEK cannot forge a self-consistent chain. Called on the LIVE active-DEK bytes at
    cipher construction, *before* ``_install_key`` zeroizes them; the returned key is the only artifact
    retained. ``bytes(dek)`` is a transient immutable copy HKDF consumes — the documented residual (see
    the module docstring), same shape as ``_install_key``'s ``bytes(key_ba)``."""
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.kdf.hkdf import HKDF

    hkdf = HKDF(algorithm=hashes.SHA256(), length=_AUDIT_MAC_LEN, salt=None, info=_AUDIT_MAC_INFO)
    return hkdf.derive(bytes(dek))


def audit_key_id(mac_key: bytes) -> str:
    """The stable, non-secret id of one audit-chain HMAC key (BACKLOG #1904, ADR 0193).

    A keyed range of the audit chain names the key its rows were MAC'd under by this id, so a verify
    after a rotation can pick each row's key instead of trying the active one on every row. It is a
    one-way digest of the DERIVED audit key under its own label, never of the DEK, so it is distinct
    from the at-rest ``key_id`` in ``mfenc:`` markers and reveals nothing either key could be
    recovered from."""
    return hashlib.sha256(_AUDIT_KEY_ID_INFO + mac_key).hexdigest()[:_KEY_ID_LEN]


def _derive_authz_root(dek: bytes | bytearray) -> bytes:
    """The authorization root: HKDF-SHA256 over the store DEK under ``mefor/root/authz/v1``
    (BACKLOG #2592).

    Called on the live DEK at cipher construction, before :func:`_install_key` wipes it, exactly as
    :func:`_derive_audit_mac_key` is. Only the derived root is kept. Row seals are keyed from it by
    :func:`derive_row_seal_key`, never from the DEK or the audit key."""
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.kdf.hkdf import HKDF

    hkdf = HKDF(algorithm=hashes.SHA256(), length=_AUTHZ_KEY_LEN, salt=None, info=_AUTHZ_ROOT_INFO)
    return hkdf.derive(bytes(dek))


def derive_row_seal_key(authz_root: bytes, store_id: bytes) -> bytes:
    """The row-seal key: HKDF-SHA256 over the authorization root, HKDF salt ``None``, ``info`` the
    label ``mefor/row-seal/v1`` followed by ``store_id`` (BACKLOG #2592).

    A different store id gives an independent key, so a seal made for one store does not verify
    for another. Until a store id is minted the caller passes :data:`NO_STORE_ID`."""
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.kdf.hkdf import HKDF

    hkdf = HKDF(
        algorithm=hashes.SHA256(),
        length=_AUTHZ_KEY_LEN,
        salt=None,
        info=_ROW_SEAL_INFO + bytes(store_id),
    )
    return hkdf.derive(authz_root)


def row_seal_key_id(seal_key: bytes) -> str:
    """The stable, non-secret id a stored seal names its key by (BACKLOG #2592).

    A one-way digest of the DERIVED seal key under its own label, the way :func:`audit_key_id` names
    an audit key. So it changes whenever the root or the store id changes, and reveals nothing either
    key could be recovered from."""
    return hashlib.sha256(_ROW_SEAL_KEY_ID_INFO + seal_key).hexdigest()[:_KEY_ID_LEN]


#: The scheme tag of a stored non-DEK secret-rotation fingerprint (BACKLOG #3472, ADR 0213): a
#: store-cipher cell sealing a per-row random HMAC-SHA256 key, the value's MAC under it cut to 32
#: hex, and the row's ``secret_key``. The plaintext layout belongs to
#: :mod:`messagefoundry.pipeline.secret_rotation`. Changing it, or this sealing, means a new tag.
ROTATION_FP_SEALED_SCHEME = "sealed-hmac-sha256-32"


def rotation_fingerprint_cipher(cipher: Cipher) -> AesGcmCipher | None:
    """``cipher`` when a store under it fingerprints its secrets, else ``None`` (BACKLOG #3472, ADR
    0213).

    Only the in-process AES-GCM cipher does, the ``key_provider = vault`` one included. The identity
    (keyless) cipher has no key to seal under. ``vault_transit`` could seal without a key in heap;
    whether it should is a separate decision nobody has taken (vault BACKLOG #3473), so it stays off,
    as it was while the fingerprint key was derived from an in-heap audit key."""
    return cipher if isinstance(cipher, AesGcmCipher) else None


def _rotation_fp_aad(secret_key: str) -> bytes:
    """The cell AAD a sealed fingerprint is bound under: its own row, keyed by ``secret_key``."""
    return cell_aad("secret_rotation_meta", "fingerprint", secret_key)


def seal_rotation_fingerprint(cipher: AesGcmCipher, secret_key: str, cell: str) -> str:
    """``cell`` sealed as row ``secret_key``'s stored fingerprint, behind
    :data:`ROTATION_FP_SEALED_SCHEME` (BACKLOG #3472)."""
    return scheme_tagged(
        ROTATION_FP_SEALED_SCHEME, cipher.encrypt(cell, aad=_rotation_fp_aad(secret_key))
    )


def open_rotation_fingerprint(cipher: AesGcmCipher, secret_key: str, stored: str) -> str | None:
    """The plaintext of row ``secret_key``'s sealed fingerprint ``stored``, or ``None``.

    ``None`` when ``stored`` is not a sealed fingerprint (a DEK key id, a pre-#3472 keyed MAC, an
    unknown tag, a blank), when no configured key opens it under this row's AAD (a key not
    supplied, a cell moved from another row, a corrupt value), and when the plaintext's third
    ``:``-field is not exactly ``secret_key``. The first two fields are hex, so only the class id
    may hold a ``:``. That last check is what refuses a moved cell that the frozen v1 writer sealed
    with no AAD, so the rotation pass never re-seals one as this row's. The caller keeps that row's
    dates, so a cell it cannot read never resets a clock."""
    head, sep, inner = stored.partition(":")
    if not sep or head != ROTATION_FP_SEALED_SCHEME or not cipher.is_encrypted(inner):
        return None
    try:
        cell = cipher.decrypt(inner, aad=_rotation_fp_aad(secret_key))
    except CipherError:
        return None
    parts = cell.split(":", 2)
    return cell if len(parts) == 3 and parts[2] == secret_key else None


def reseal_rotation_fingerprint(cipher: AesGcmCipher, secret_key: str, stored: str) -> str | None:
    """``stored`` re-sealed under the active key, for ``reencrypt_to_active`` (BACKLOG #3472).

    ``None`` when it cannot be opened, as :func:`open_rotation_fingerprint` says. The rotation then
    leaves the cell as it is: a fingerprint is not PHI, and a cell no key opens must not stop a key
    rotation. The next engine start keeps that row's dates and seals a fresh cell."""
    cell = open_rotation_fingerprint(cipher, secret_key, stored)
    return None if cell is None else seal_rotation_fingerprint(cipher, secret_key, cell)


def rotation_fingerprint_reseal_likes(active_like: str) -> tuple[str, str]:
    """The two ``LIKE`` patterns each backend's rotation pass selects sealed fingerprints by: sealed,
    and not already under the active key (``active_like`` is the cipher's active-format prefix and
    ``%``). Built once, so the three backends select the same rows."""
    tag = f"{ROTATION_FP_SEALED_SCHEME}:"
    return f"{tag}%", f"{tag}{active_like}"


def reseal_rotation_fingerprints(
    cipher: AesGcmCipher, rows: Sequence[tuple[str, str]]
) -> list[tuple[str, str]]:
    """``(new stored value, secret_key)`` for each ``(secret_key, stored)`` row that re-seals under
    the active key, for the rotation pass of every backend (BACKLOG #3472). A row no configured key
    opens is left out and counted in one WARNING, by count only: its ``secret_key`` may be an
    operator-chosen ``env()`` name, never logged here."""
    updates: list[tuple[str, str]] = []
    for secret_key, stored in rows:
        resealed = reseal_rotation_fingerprint(cipher, secret_key, stored)
        if resealed is not None:
            updates.append((resealed, secret_key))
    if len(updates) < len(rows):
        _log.warning(
            "key rotation: %d secret-rotation fingerprint(s) could not be read: no configured key "
            "opens it, or it belongs to another row. They were left as they are. The next engine "
            "start keeps those secrets' rotation dates and seals a new fingerprint for each.",
            len(rows) - len(updates),
        )
    return updates


def _derive_from_audit_key(audit_key: bytes, info: bytes) -> bytes:
    """A 32-byte key HKDF-SHA256 derives from one audit-chain key under the label ``info``. Callers
    go through a named wrapper, so no call site can pick up another digest's label by omission."""
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.kdf.hkdf import HKDF

    hkdf = HKDF(algorithm=hashes.SHA256(), length=_BODY_DIGEST_LEN, salt=None, info=info)
    return hkdf.derive(audit_key)


def _derive_body_digest_key(audit_key: bytes) -> bytes:
    """The body-digest key derived from one audit-chain key, under its own label."""
    return _derive_from_audit_key(audit_key, _BODY_DIGEST_INFO)


def _mac_matches(mac: HMAC, digest: str) -> bool | None:
    """Whether ``mac`` matches the hex ``digest``, compared in constant time; ``None`` when
    ``digest`` is not the hex of one HMAC-SHA256 output, so a corrupt or cut record reads as
    "could not check", never as a mismatch."""
    try:
        expected = bytes.fromhex(digest)
    except ValueError:
        return None
    if len(expected) != hashlib.sha256().digest_size:
        return None
    from cryptography.exceptions import InvalidSignature

    try:
        mac.verify(expected)
    except InvalidSignature:
        return False
    return True


def _bytes_mac(key: bytes, data: bytes) -> HMAC:
    """An HMAC-SHA256 context over ``data``, ready to finalize or verify. The ``cryptography`` HMAC
    this module already uses for HKDF, so its ``verify`` gives the constant-time compare."""
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives import hmac as crypto_hmac

    mac = crypto_hmac.HMAC(key, hashes.SHA256())
    mac.update(data)
    return mac


def _body_mac(key: bytes, body: str) -> HMAC:
    """:func:`_bytes_mac` over ``body``'s UTF-8."""
    # surrogatepass: a body decoded with surrogateescape still digests, rather than raising here.
    return _bytes_mac(key, body.encode("utf-8", "surrogatepass"))


def audit_body_digests(cipher: Cipher, /, **bodies: str) -> dict[str, str | None] | None:
    """Keyed digests of message bodies for an audit row (vault BACKLOG #2615).

    Returns ``{"alg", "kdf", "key_id", <name>: <hex or None>, ...}``, one entry per keyword. An empty
    body, such as one retention has already blanked, digests to ``None`` rather than to the digest of
    nothing. ``key_id`` is :func:`audit_key_id` of the audit key the digest key was derived from, so
    :func:`verify_audit_body_digest` can still find that key after a rotation. ``alg`` and ``kdf``
    name the MAC and the two HKDF labels the key came through (BACKLOG #3420), so a later release
    that changes either can still tell which scheme a stored digest was taken under.

    The key is HKDF-SHA256 over the in-heap audit-chain key under ``mefor/audit-body-digest/v1``. So
    a reader of the audit log who lacks the store key cannot recover or test a body from its digest,
    and anyone who holds a candidate body and the key can confirm it. The digest is deterministic
    under one key, so such a reader can still see that two digests match. Returns ``None`` when there is no
    in-heap key: a keyless store, or a Vault Transit cipher whose audit key never enters the engine.
    The caller records that as no digest, never as a plain hash.

    The digest outlives a key rotation only while the retired key stays configured: the audit chain's
    keyed ranges have the same dependency, so keep a retired key for as long as its rows must
    verify."""
    reserved = {"alg", "kdf", "key_id"} & bodies.keys()
    if reserved:
        raise ValueError(f"body names {sorted(reserved)} collide with the digest's own fields")
    audit_key = cipher.audit_mac_key()
    if audit_key is None:
        return None
    key = _derive_body_digest_key(audit_key)
    out: dict[str, str | None] = {
        "alg": BODY_DIGEST_ALG,
        "kdf": BODY_DIGEST_KDF,
        "key_id": audit_key_id(audit_key),
    }
    for name, body in bodies.items():
        out[name] = _body_mac(key, body).finalize().hex() if body else None
    return out


def verify_audit_body_digest(
    cipher: Cipher,
    body: str,
    *,
    key_id: str,
    digest: str | None,
    alg: object,
    kdf: object,
) -> bool:
    """Whether ``body`` is the body an audit row's ``digest`` was taken of (vault BACKLOG #2615).

    Looks the audit key up by ``key_id`` in the cipher's keyring, so a digest taken before a key
    rotation still verifies while the retired key is configured. ``False`` for an unknown key id, a
    keyless cipher, a ``None`` digest (a body retention had already blanked), or a mismatch. The
    comparison is constant-time.

    ``alg`` and ``kdf`` are what the record names (BACKLOG #3420), and are required so no caller
    skips the check: pass ``record.get("alg")`` and ``record.get("kdf")``. ``None`` is a field the
    record does not carry, or carries as JSON ``null``, read as
    :data:`BODY_DIGEST_UNNAMED_ALG` or :data:`BODY_DIGEST_UNNAMED_KDF`, what every such record was
    taken under. The pair must then be the one this release digests with, or the answer is
    ``False``, a plain hash included: a stored name only chooses among the schemes this release
    compiles, and today that is one."""
    named = (
        BODY_DIGEST_UNNAMED_ALG if alg is None else alg,
        BODY_DIGEST_UNNAMED_KDF if kdf is None else kdf,
    )
    if named != (BODY_DIGEST_ALG, BODY_DIGEST_KDF):
        return False
    audit_key = cipher.audit_mac_keyring().get(key_id)
    if audit_key is None or not body or not isinstance(digest, str):
        return False
    return _mac_matches(_body_mac(_derive_body_digest_key(audit_key), body), digest) is True


# HKDF info label for the refused-body digest key (vault BACKLOG #2608). Its own label, not the
# edit-resend one: each digest is checked against a different candidate for a different record (a
# refused body against a copy of it, an edit-resend audit row against the body it sent), so a match
# across the two would claim an equality of bodies neither check made. The label keeps the keys
# apart whatever bytes each covers: a listener's refusal is digested as received, a loopback
# re-ingress refusal as docs/CONFIGURATION.md states (vault BACKLOG #4796).
_REFUSED_BODY_DIGEST_INFO = b"mefor/refused-body-digest/v1"
#: The two HKDF-SHA256 steps a refused-body digest key takes from the DEK, as its record names them.
REFUSED_BODY_DIGEST_KDF = (
    AUDIT_SCHEME_IN_HEAP.kdf + ",hkdf-sha256:" + _REFUSED_BODY_DIGEST_INFO.decode("ascii")
)


def _derive_refused_body_digest_key(audit_key: bytes) -> bytes:
    """The refused-body digest key derived from one audit-chain key, under its own label."""
    return _derive_from_audit_key(audit_key, _REFUSED_BODY_DIGEST_INFO)


def refused_body_digest(cipher: Cipher, wire: bytes) -> dict[str, str] | None:
    """A keyed digest of a refused body: one the listener refused before ingress, exactly as
    received (vault BACKLOG #2608), or a captured reply a loopback re-ingress refused (vault
    BACKLOG #4796). When the engine records it, and why it is keyed, is stated once in
    docs/CONFIGURATION.md under ``[inbound].refused_body_allowance_bytes``.

    Returns ``{"alg", "kdf", "key_id", "digest"}``: HMAC-SHA256 under a key HKDF-SHA256 derives from
    the in-heap audit-chain key under ``mefor/refused-body-digest/v1``, and :func:`audit_key_id` of
    that audit key, so :func:`verify_refused_body_digest` still finds it after a rotation while the
    retired key stays configured. Returns ``None`` when there is no in-heap key: a keyless store, or
    a Vault Transit cipher whose audit key never enters the engine. An empty body digests like any
    other, since it is what came in."""
    audit_key = cipher.audit_mac_key()
    if audit_key is None:
        return None
    return {
        "alg": BODY_DIGEST_ALG,
        "kdf": REFUSED_BODY_DIGEST_KDF,
        "key_id": audit_key_id(audit_key),
        "digest": _bytes_mac(_derive_refused_body_digest_key(audit_key), wire).finalize().hex(),
    }


def verify_refused_body_digest(cipher: Cipher, wire: bytes, record: object) -> bool | None:
    """Whether ``wire`` is the body a :func:`refused_body_digest` ``record`` was taken of (vault
    BACKLOG #2608), compared in constant time.

    ``record`` may be the ``body_hmac`` dict or the whole refused-body record that holds it.
    ``True`` for a match and ``False`` for a mismatch. ``None`` when it cannot be checked, so a
    caller never reads "unknown" as "not this body": ``record`` is not such a dict (a ``null``
    ``body_hmac`` included), it names another scheme, its digest is not one HMAC-SHA256 output in
    hex, or its audit key is not in the cipher's keyring, as after the retired key is dropped from
    configuration, and always on a keyless cipher."""
    if isinstance(record, dict) and "body_hmac" in record:
        record = record["body_hmac"]
    if not isinstance(record, dict):
        return None
    if (record.get("alg"), record.get("kdf")) != (BODY_DIGEST_ALG, REFUSED_BODY_DIGEST_KDF):
        return None
    key_id, digest = record.get("key_id"), record.get("digest")
    if not isinstance(key_id, str) or not isinstance(digest, str):
        return None
    audit_key = cipher.audit_mac_keyring().get(key_id)
    if audit_key is None:
        return None
    return _mac_matches(_bytes_mac(_derive_refused_body_digest_key(audit_key), wire), digest)


# HKDF info label for the key a dual-control reload hold binds the environment value file under
# (vault BACKLOG #2596). Its own label, so this MAC never verifies as a body digest.
_CONFIG_VALUE_FILE_INFO = b"mefor/config-value-file/v1"
#: The two HKDF-SHA256 steps the value-file binding key takes from the DEK, as its record names them.
CONFIG_VALUE_FILE_KDF = (
    AUDIT_SCHEME_IN_HEAP.kdf + ",hkdf-sha256:" + _CONFIG_VALUE_FILE_INFO.decode("ascii")
)


def _derive_config_value_file_key(audit_key: bytes) -> bytes:
    """The value-file binding key derived from one audit-chain key, under its own label."""
    return _derive_from_audit_key(audit_key, _CONFIG_VALUE_FILE_INFO)


def config_value_file_mac(cipher: Cipher, material: bytes) -> dict[str, str] | None:
    """A keyed digest of the environment value file a held reload binds (vault BACKLOG #2596).

    ``material`` is :func:`~messagefoundry.config.fingerprint.value_file_material`. The value file
    can hold credentials, and the hold's params are shown to every approver and stored in plain
    JSON, so a plain hash would let a reader test a guess of a low-entropy value offline. This is
    HMAC-SHA256 under a key HKDF-SHA256 derives from the in-heap audit-chain key under
    ``mefor/config-value-file/v1``, so only a holder of the store key can test one. Every engine
    shard and cluster node opens the one store with the same key, so each computes the same
    record. Returns ``{"alg", "kdf", "key_id", "digest"}``, or ``None`` when there is no in-heap
    key: a keyless store, or a Vault Transit cipher whose audit key never enters the engine. The
    caller then binds nothing, never a plain hash."""
    audit_key = cipher.audit_mac_key()
    if audit_key is None:
        return None
    return {
        "alg": BODY_DIGEST_ALG,
        "kdf": CONFIG_VALUE_FILE_KDF,
        "key_id": audit_key_id(audit_key),
        "digest": _bytes_mac(_derive_config_value_file_key(audit_key), material).finalize().hex(),
    }


def verify_config_value_file_mac(cipher: Cipher, material: bytes, record: object) -> bool | None:
    """Whether ``material`` is what a :func:`config_value_file_mac` ``record`` was taken of,
    compared in constant time (vault BACKLOG #2596). ``None`` when it cannot be checked: ``record``
    is not such a dict, names another scheme, holds no HMAC-SHA256 output in hex, or names an audit
    key not in the cipher's keyring, as after a rotation drops the retired key, and always on a
    cipher with no in-heap key. A caller refuses on anything but ``True``."""
    if not isinstance(record, dict):
        return None
    if (record.get("alg"), record.get("kdf")) != (BODY_DIGEST_ALG, CONFIG_VALUE_FILE_KDF):
        return None
    key_id, digest = record.get("key_id"), record.get("digest")
    if not isinstance(key_id, str) or not isinstance(digest, str):
        return None
    audit_key = cipher.audit_mac_keyring().get(key_id)
    if audit_key is None:
        return None
    return _mac_matches(_bytes_mac(_derive_config_value_file_key(audit_key), material), digest)


def new_store_salt() -> bytes:
    """Mint a random store salt (ADR 0196). A store calls this once, when it is created or restored."""
    return os.urandom(STORE_SALT_BYTES)


def parse_store_salt(text: str) -> bytes:
    """Decode a store salt from its lowercase-hex form, as a marker or a salt row carries it.

    Fails closed (``CipherError``) on anything but exactly :data:`STORE_SALT_BYTES` of lowercase hex:
    ``bytes.fromhex`` alone would accept upper case and whitespace, and a second spelling of one salt
    would give the rotation scans' ``LIKE`` prefix a value it does not match."""
    if len(text) != 2 * STORE_SALT_BYTES or text.strip("0123456789abcdef"):
        raise CipherError("malformed store salt (expected 32 lowercase hex characters)")
    return bytes.fromhex(text)


def _require_store_salt(salt: bytes) -> None:
    """Fail closed on a store salt of the wrong length (the byte-form twin of :func:`parse_store_salt`)."""
    if len(salt) != STORE_SALT_BYTES:
        raise CipherError(f"a store salt must be {STORE_SALT_BYTES} bytes (got {len(salt)})")


def derive_store_data_key(dek: bytes | bytearray, salt: bytes) -> bytearray:
    """The per-store data sub-key: HKDF-SHA256 over ``dek``, HKDF salt ``None``, ``info`` the label
    ``mefor/store-data-key/v1`` followed by the 16-byte store ``salt`` (ADR 0196).

    The same shape :func:`_derive_audit_mac_key` uses on the DEK. The store salt sits in ``info``, which
    HKDF-Expand feeds to a PRF (RFC 5869), so each salt gives an independent AES-256 key. Returned as a
    mutable ``bytearray`` so the caller can wipe it once ``AESGCM`` has copied it.

    This is the REFERENCE form, used where the raw DEK is in hand (the DR archive codec). The cipher
    derives the same key through :class:`_SubkeyDeriver`, which never keeps the DEK; a test pins the two
    to the same output."""
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.kdf.hkdf import HKDF

    _require_store_salt(salt)
    hkdf = HKDF(
        algorithm=hashes.SHA256(),
        length=_STORE_DATA_KEY_LEN,
        salt=None,
        info=_STORE_DATA_KEY_INFO + salt,
    )
    return bytearray(hkdf.derive(bytes(dek)))


def store_data_key_id(dek: bytes | bytearray, salt: bytes) -> str:
    """The ``cipher_meta`` key id of the sub-key ``(dek, salt)`` derives: its one-way fingerprint.

    What the persisted invocation bound is charged against for everything sealed under that sub-key,
    DR archive frames included (ADR 0196 AC-6). Distinct from the DEK's own ``key_id``, because the
    sub-key is a different key."""
    sub = derive_store_data_key(dek, salt)
    try:
        return _fingerprint(sub)
    finally:
        _secure_zero(sub)


class _SubkeyDeriver:
    """Derives store data sub-keys for ONE DEK without keeping the DEK in the Python heap.

    RFC 5869 in two halves. HKDF-Extract with ``salt=None`` is ``PRK = HMAC-SHA256(zeros, DEK)``; it runs
    once, here, on the live DEK before :func:`_install_key` wipes it. HKDF-Expand for a 32-byte output
    is one block, ``T(1) = HMAC-SHA256(PRK, info || 0x01)``. The PRK is loaded into an ``HMAC`` context,
    and each derivation copies that context. So what persists is an OpenSSL-owned keyed context, the
    same residual as the ``AESGCM`` object that already holds the DEK. A raw DEK ``bytearray`` kept on
    the cipher would have broken this module's standing rule that it keeps none.

    What the context can do is derive every sub-key of this DEK, which is the DEK's power over data.
    It is hygiene, not a narrower capability."""

    _EXPAND_BLOCK = (
        b"\x01"  # HKDF-Expand's first (and, for 32 bytes of SHA-256, only) block counter
    )

    def __init__(self, dek: bytearray) -> None:
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives import hmac as crypto_hmac

        extract = crypto_hmac.HMAC(b"\x00" * hashes.SHA256.digest_size, hashes.SHA256())
        extract.update(bytes(dek))
        # `prk` is a transient immutable copy, the documented residual (as `bytes(key_ba)` below).
        prk = extract.finalize()
        self._expand = crypto_hmac.HMAC(prk, hashes.SHA256())

    def derive(self, salt: bytes) -> bytearray:
        """The sub-key for ``salt``, equal to ``derive_store_data_key(dek, salt)``."""
        _require_store_salt(salt)
        mac = self._expand.copy()
        mac.update(_STORE_DATA_KEY_INFO + salt + self._EXPAND_BLOCK)
        return bytearray(mac.finalize())


def _install_key(key_ba: bytearray) -> tuple[str, AESGCM]:
    """Fingerprint a raw DEK and build its :class:`AESGCM`, then best-effort **lock + wipe** the
    plaintext key ``bytearray`` the caller owns. Returns ``(key_id, aesgcm)`` for keyring insertion.

    The fingerprint is taken on the live bytes *before* the wipe (it is one-way, safe to keep). Once
    ``AESGCM`` has copied the key into its own (internal, immutable, OpenSSL-owned — the documented
    residual) buffer, the mutable ``key_ba`` no longer needs to hold the secret, so it is zeroized in a
    ``finally`` even if the constructor raised."""
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    key_id = _fingerprint(key_ba)  # one-way; taken on the live bytes before the wipe
    locked = _lock_memory(key_ba)
    try:
        # bytes(key_ba) is the transient immutable copy AESGCM consumes; it (and AESGCM's internal
        # OpenSSL key copy) are unreachable to wipe — the documented residual (see module docstring).
        aes = AESGCM(bytes(key_ba))
    finally:
        _secure_zero(key_ba)
        if locked:
            _unlock_memory(key_ba)
    return key_id, aes


@dataclass(frozen=True)
class _WriteKey:
    """Everything one encrypt needs about the key it seals under, published as ONE object.

    ``encrypt`` reads it once, under the same lock that counts the invocation, and ``bind_store_salt``
    replaces it under that lock. So a value can never be sealed under one sub-key and labelled with
    another's salt, which would leave it undecryptable."""

    salt: bytes | None
    aes: AESGCM
    key_id: str  # the cipher_meta id of the key new values are sealed under
    prefix: str  # the marker through the salt (v4) or the DEK fingerprint (v1)


class IdentityCipher:
    """No-op cipher: values are stored as-is (the default when no key is configured)."""

    encrypts = False
    blocks_on_io = False

    def encrypt(self, plaintext: str, *, aad: bytes | None = None) -> str:
        return plaintext  # identity: no encryption, so nothing to bind (aad ignored)

    def decrypt(
        self, stored: str, *, aad: bytes | None = None, allow_unmarked: bool = False
    ) -> str:
        return stored  # keyless: every value is stored as-is, so there is no marker to require

    def is_encrypted(self, stored: str) -> bool:
        return stored.startswith(MARKER_PREFIX)

    def audit_mac_key(self) -> None:
        """No DEK → no derived key → the audit chain stays the keyless SHA-256 chain (byte-identical to
        the pre-#190 default). ``None`` is the signal to keep ``audit_row_hash`` unkeyed."""
        return None

    def audit_mac_keyring(self) -> Mapping[str, bytes]:
        """No DEK, so no audit keys, active or retired."""
        return {}

    def audit_mac_fn(self) -> None:
        """No isolated-module MAC — the identity cipher's chain is in-process keyless SHA-256."""
        return None

    def authz_root(self) -> None:
        """No DEK, so no authorization root: a keyless store writes and checks no row seals."""
        return None

    def row_seal_backend(self) -> None:
        """No Transit backend: a keyless store writes and checks no row seals (ADR 0217)."""
        return None

    def retired_authz_roots(self) -> Sequence[bytes]:
        """No DEK, so no retired roots either."""
        return ()


class AesGcmCipher(_UnmarkedPolicy):
    """AES-256-GCM **keyring** cipher with M9 crypto-agility. Encrypts with the active key; decrypts
    with whichever configured key matches the embedded ``key_id`` (and falls back to trying every key,
    which covers legacy ``key_id='0'`` rows and in-progress rotations). Construct via :func:`make_cipher`.

    **Version dispatch (M9).** :meth:`decrypt` is decode-capable of three marker versions —
    ``mfenc:v1:<key_id>:<b64>``, ``mfenc:v2:<alg>:<key_id>:<b64>`` and
    ``mfenc:v4:<alg>:<key_id>:<salt_hex>:<b64>`` — and **fails closed** (``CipherError``) on an unknown
    version or an unknown/unsupported ``alg``. :meth:`encrypt` writes **v1 byte-identically** when
    constructed with ``write_v2=False`` (CRYPTO-1 frozen seam). ``write_v2=True`` selects the cell-bound
    writer, which ``open_store`` builds by default (``[store].aad_bind``). The parameter keeps its name
    from when that writer emitted v2; since ADR 0196 it emits v4, sealed under the store data sub-key."""

    encrypts = True
    #: In-process AES-GCM: no network call, so ``row_seal.cipher_call`` runs it inline (BACKLOG #3929).
    blocks_on_io = False

    def __init__(
        self,
        active_key: bytearray,
        retired_keys: Sequence[bytearray] = (),
        *,
        write_v2: bool = False,
        allow_unmarked: bool = False,
    ) -> None:
        # Keys arrive as mutable bytearrays this cipher owns: _install_key fingerprints + builds each
        # AESGCM, then locks + zeroizes the plaintext key buffer (best-effort). The raw key bytearray is
        # NOT retained as an attribute — only the fingerprint (one-way) and the AESGCM (holding OpenSSL's
        # internal, unreachable copy) survive.
        self._write_v2 = write_v2
        self._init_unmarked_policy(allow_unmarked)
        # Derive the audit-chain HMAC key from the LIVE active DEK before _install_key zeroizes it (#190).
        # Only the derived key is retained; the raw DEK is never held as an attribute.
        self._audit_mac_key = _derive_audit_mac_key(active_key)
        # BACKLOG #2592: the authorization root, from the same live active DEK at the same point. Only
        # the ACTIVE key's root: a session seal verifies under the newest root generation alone.
        self._authz_root = _derive_authz_root(active_key)
        # The retired keys' roots, derived at the same point (BACKLOG #2592). A session seal never
        # verifies under one; it only lets a session sealed before a key change be recognised as
        # such. Every other sealed record, a user's among them, does verify under one while that key
        # stays configured, until rotate-key re-seals it (RowSealer.verify_held, BACKLOG #3510).
        self._retired_authz_roots = tuple(_derive_authz_root(key) for key in retired_keys)
        # BACKLOG #1904: one audit key per keyring entry, RETIRED keys included, derived the same way and
        # at the same point (before _install_key zeroizes the DEK). A chain keyed under a key that has
        # since been rotated to retired must still verify; deriving from the active key alone made the
        # documented rotation read as tampering from row 1.
        self._audit_mac_keys: dict[str, bytes] = {
            audit_key_id(self._audit_mac_key): self._audit_mac_key
        }
        for key in retired_keys:
            derived = _derive_audit_mac_key(key)
            self._audit_mac_keys.setdefault(audit_key_id(derived), derived)
        # GCM invocation accounting (#190-F / ASVS 11.3.4). `_invocations` counts THIS process's encrypts
        # (it is also the whole bound when no store backs the counter — CLI/offline ciphers). When a store
        # enables the persisted bound, `_bound_total` is the fleet-wide RESERVED cumulative total for this
        # key_id and `_reserve_remaining` is what is left of this process's reserved block; the enforced
        # figure is then `_bound_total - _reserve_remaining` (see :meth:`cumulative_invocations`).
        self._invocations = 0
        self._warned_gcm_soft = False
        self._bound_enabled = False
        # True once a grant has carried the key's persisted total in (BACKLOG #5608). Until then an
        # enabled bound knows only this process's spend, so `_count_invocation` refuses to encrypt.
        self._bound_hydrated = False
        self._bound_total = 0
        self._reserve_remaining = 0
        # The counter is mutated from MORE THAN the event-loop thread: the ADR 0134 uploaded-logs store
        # shares this very instance and does its crypto in a worker thread (`asyncio.to_thread`), so a
        # bare `-= 1` could lose an update against a concurrent store write — an under-count, the one
        # direction the bound may never drift in. A plain lock is ~50 ns against an encrypt measured in
        # microseconds, so it costs nothing measurable on the hot path.
        self._count_lock = threading.Lock()
        # Demand-driven refill signalling: fired ONCE per watermark crossing (reset when a grant lands)
        # so the store tops the reserve up when it is actually low, not merely when a poll comes round.
        self._refill_signalled = False
        self._refill_hook: Callable[[], None] | None = None
        # ADR 0196: one sub-key deriver per keyring DEK, each built on the LIVE bytes just before
        # _install_key zeroizes them, and filed under the key_id _install_key returns.
        active_deriver = _SubkeyDeriver(active_key)
        self._active_id, active_aes = _install_key(active_key)
        # Insertion order = active first, then retired — the order decrypt() tries keys in, and the exact
        # keyring order the pre-existing tests pin. (Dicts preserve insertion order.)
        self._keyring: dict[str, AESGCM] = {self._active_id: active_aes}
        self._derivers: dict[str, _SubkeyDeriver] = {self._active_id: active_deriver}
        for key in retired_keys:
            deriver = _SubkeyDeriver(key)
            key_id, aes = _install_key(key)
            self._keyring.setdefault(key_id, aes)
            self._derivers.setdefault(key_id, deriver)
        # (dek key_id, salt) -> (AESGCM over the sub-key, the sub-key's own fingerprint).
        self._subkeys: dict[tuple[str, bytes], tuple[AESGCM, str]] = {}
        self._subkey_lock = threading.Lock()
        # The WRITE key. The cell-bound writer seals under a store sub-key; until a store binds its
        # persisted salt (bind_store_salt, at open), a random one stands in. So a cipher no store ever
        # binds -- a store-less embedding, a test -- still writes under a key nothing else has used, and
        # its process-local count is that key's true count. The frozen v1 writer has no salt field and
        # stays on the raw DEK (ADR 0196, "What it must also change").
        # The raw-DEK key goes in first even for the cell-bound writer: _subkey reads _write, so it
        # must exist before the stand-in salt's key is derived through it.
        self._write = _WriteKey(None, active_aes, self._active_id, f"{PREFIX}{self._active_id}:")
        if write_v2:
            self._write = self._salted_write_key(new_store_salt())

    @property
    def active_key_id(self) -> str:
        """The fingerprint of the active ROOT DEK (rotation re-encrypts to this key).

        Always the DEK, never a derived sub-key: the key-age clock, the posture view and the DR
        archive's key match all name the DEK by it (ADR 0196 AC-7). The key whose AES-GCM use is
        counted is :attr:`invocation_key_id`."""
        return self._active_id

    @property
    def invocation_key_id(self) -> str:
        """The ``cipher_meta`` key id new encrypts are charged to: the fingerprint of the AES key they
        are sealed under (ADR 0196).

        The store data sub-key for the cell-bound writer, so a store's count is its own key's count.
        The DEK's own fingerprint for the frozen v1 writer, which has no salt and seals under the DEK."""
        return self._write.key_id

    @property
    def store_salt(self) -> bytes | None:
        """The store salt new values are sealed under, or ``None`` for the v1 writer (raw DEK)."""
        return self._write.salt

    def bind_store_salt(self, salt: bytes) -> None:
        """Seal new values under the sub-key for the store's persisted ``salt`` (ADR 0196).

        Called by a store at open, before anything on it encrypts and before the invocation bound is
        enabled -- the same post-open hand-over :meth:`enable_invocation_bound` uses, because the cipher
        is built before the store it serves has been read. Decrypt needs no binding: every v4 value
        names its own salt. A no-op for the v1 writer, which has no salt.

        Refuses to move a cipher that has already encrypted, or already reserved a persisted block,
        onto a different salt. Its counts belong to the old sub-key, and carrying them to the new one
        would charge the wrong row. Rebinding the salt it already has is a no-op."""
        salt = bytes(salt)
        _require_store_salt(salt)
        if not self._write_v2 or salt == self._write.salt:
            return
        write = self._salted_write_key(salt)  # derived outside the count lock; it may be slow
        # The check and the swap under ONE hold of the lock encrypt counts under, so no encrypt can
        # slip between them: it either counted first (and this refuses) or it sees the new key.
        with self._count_lock:
            if self._invocations > 0 or self._bound_enabled:
                raise RuntimeError(
                    "this cipher has already encrypted under another store salt; build a new "
                    "cipher for the second store rather than rebinding this one"
                )
            self._write = write

    def _salted_write_key(self, salt: bytes) -> _WriteKey:
        aes, sub_id = self._subkey(self._active_id, salt)
        prefix = f"{_V4_PREFIX}{_ALG_AES_256_GCM}:{self._active_id}:{salt.hex()}:"
        return _WriteKey(salt, aes, sub_id, prefix)

    def _subkey(self, key_id: str, salt: bytes) -> tuple[AESGCM, str]:
        """The ``AESGCM`` over DEK ``key_id``'s sub-key for ``salt``, and that sub-key's fingerprint.

        Cached per pair. The sub-key bytes live only in a local ``bytearray`` that
        :func:`_install_key` wipes once ``AESGCM`` has copied them, as it does for the DEK.

        The store's own write key answers first, and a cached pair answers without the lock. Most
        reads name the store's current salt, so they never touch the cache, and an eviction run by
        many other salts cannot make the live key re-derive on every read."""
        write = self._write  # one attribute read; bind_store_salt swaps the whole object
        if key_id == self._active_id and salt == write.salt:
            return write.aes, write.key_id
        hit = self._subkeys.get((key_id, salt))
        if hit is not None:
            return hit
        with self._subkey_lock:
            hit = self._subkeys.get((key_id, salt))
            if hit is not None:
                return hit
            sub_id, aes = _install_key(self._derivers[key_id].derive(salt))
            entry = (aes, sub_id)
            if len(self._subkeys) >= _SUBKEY_CACHE_MAX:
                # Dicts keep insertion order, so this drops the oldest. The write key is held apart
                # in _write, so evicting its entry costs one re-derivation, never a lost key.
                self._subkeys.pop(next(iter(self._subkeys)))
            self._subkeys[(key_id, salt)] = entry
            return entry

    @property
    def active_marker_prefix(self) -> str:
        """The marker prefix THROUGH the active key's fingerprint (and, for v4, the store salt) of
        values this cipher writes — the seam the stores' rotation scans anchor on (a value already
        under this prefix is under the active key in the active format, so rotation skips it). v1:
        ``mfenc:v1:<key_id>:``; v4: ``mfenc:v4:<alg>:<key_id>:<salt_hex>:``. Generalising the rotation
        ``active_like`` off this property (instead of a baked-in ``mfenc:v1:<key_id>:``) is what makes a
        v4-active rotation terminate and find v4 rows (M9). The trailing ``:`` keeps a fingerprint
        prefix-collision (one fp a prefix of another) from matching the wrong key's rows.

        Including the salt means ``rotate-key`` also re-seals a value left under an OLDER salt of the
        active DEK, such as one carried in by a restore, onto the store's current sub-key."""
        return self._write.prefix

    def is_encrypted(self, stored: str) -> bool:
        return stored.startswith(MARKER_PREFIX)

    def holds_key_for(self, stored: str) -> bool:
        """Whether this keyring holds the key the marker of ``stored`` names (BACKLOG #2593).

        Lets a caller tell a cell whose AEAD tag fails under a key it holds (the cell does not
        belong where it is) from one sealed under a key that is not configured. False for an
        unmarked or malformed value. Reads only the marker, never the ciphertext."""
        return self.named_key_id(stored) in self._keyring

    def named_key_id(self, stored: str) -> str | None:
        """The key id the marker of ``stored`` names, or ``None`` when it is unmarked, malformed, or
        names anything but an id of the shape this cipher writes (BACKLOG #3737). A marker's id is
        cut from the stored text, so this passes only the shape of a whole key id. A planted value
        of that shape does pass, and may name no real key. Reads only the marker, never the
        ciphertext."""
        if not stored.startswith(MARKER_PREFIX):
            return None
        try:
            key_id, _salt, _blob = self._parse(stored)
        except CipherError:
            return None
        return (
            key_id if len(key_id) == _KEY_ID_LEN and not key_id.strip("0123456789abcdef") else None
        )

    def audit_mac_key(self) -> bytes:
        """The HKDF-derived HMAC key for the tamper-evident audit chain (#190-B). Keys the
        ``audit_row_hash`` chain so it cannot be forged without the DEK. Non-secret to *hold* here (it
        never leaves the process); never logged."""
        return self._audit_mac_key

    def audit_mac_keyring(self) -> Mapping[str, bytes]:
        """Every audit key this cipher can verify with, by :func:`audit_key_id` -- the active key's and
        each retired key's (BACKLOG #1904). New rows are MAC'd only under the key of the chain's current
        range; the retired entries exist so older ranges still verify during a rotation window."""
        return dict(self._audit_mac_keys)

    def audit_mac_fn(self) -> None:
        """The in-process cipher keys the chain with :meth:`audit_mac_key` (in-heap HMAC), not an
        isolated-module MAC — so no ``audit_mac_fn`` provider. Keeping this ``None`` leaves the default
        ``aesgcm`` audit chain BYTE-IDENTICAL to pre-ADR-0138."""
        return None

    def authz_root(self) -> bytes:
        """The authorization root derived from the ACTIVE DEK (BACKLOG #2592). Row seals are keyed
        from it (:func:`derive_row_seal_key`). Held in-process like the audit key; never logged."""
        return self._authz_root

    def row_seal_backend(self) -> None:
        """No Transit backend: this cipher's row seals are keyed from :meth:`authz_root`."""
        return None

    def retired_authz_roots(self) -> Sequence[bytes]:
        """The authorization roots of the retired keys (BACKLOG #2592). A session seal is never
        verified under one. Every other sealed record, a user's among them, is, while the key stays
        configured, so it keeps resolving until ``rotate-key`` re-seals it (BACKLOG #3510)."""
        return self._retired_authz_roots

    # --- persisted per-key invocation bound (ASVS 11.3.4) --------------------

    def enable_invocation_bound(self) -> None:
        """Switch this cipher from process-local counting to the PERSISTED per-key_id bound.

        Called by a store that can durably account for this key (``store/gcm_bound.py``). Idempotent.
        The cipher never writes to the DB itself: ``encrypt`` is synchronous and runs inside the store's
        write lock, so a DB round trip from there would either deadlock the store or block the event
        loop. The store reserves blocks asynchronously and hands them over via
        :meth:`grant_invocations`; the cipher only ever does arithmetic.

        Anything already encrypted before the bound was enabled (a CLI that encrypted before its store
        finished opening) is carried across as an OVERSPENT reserve, so the first reservation covers it
        and none of it is lost."""
        with self._count_lock:
            if self._bound_enabled:
                return
            self._bound_enabled = True
            self._reserve_remaining = -self._invocations

    @property
    def invocation_bound_enabled(self) -> bool:
        return self._bound_enabled

    @property
    def invocation_bound_hydrated(self) -> bool:
        """Whether a grant has handed this cipher the key's persisted total (BACKLOG #5608).

        An enabled bound that is not hydrated has never read the key's lifetime count, so the
        ceiling cannot be enforced against it and :meth:`encrypt` refuses until a store's
        checkpoint hydrates it. A cipher no store bounds is never refused for this."""
        return self._bound_hydrated

    def set_refill_hook(self, hook: Callable[[], None] | None) -> None:
        """Register the callback fired when the reserve crosses the refill watermark (``None`` clears it).

        The refill is DEMAND-driven for a reason: with a fixed poll alone, the "the reserve always leads
        actual spend" guarantee silently degrades above ``block / interval`` encrypts per second — past
        that rate the reserve goes persistently negative between passes and an unclean exit under-counts.
        The hook lets a spender say "I am running low" the moment it is, so the poll is only a floor.

        The hook is called from whichever thread performed the encrypt (the store's writes are on the
        event loop; the ADR 0134 uploaded-logs store encrypts in a worker thread), so an implementation
        MUST be thread-safe — ``loop.call_soon_threadsafe(event.set)`` is the shape the engine runner
        uses. It is invoked at most once per crossing and never inside the counter lock. If the reserve is
        already low when the hook is registered, it fires immediately rather than waiting for the next
        encrypt."""
        with self._count_lock:
            self._refill_hook = hook
            pending = self._bound_enabled and self._reserve_remaining <= _GCM_RESERVE_REFILL_AT
        if hook is not None and pending:
            self._signal_refill()

    def _signal_refill(self) -> None:
        """Fire the refill hook, swallowing anything it raises — advisory accounting must never break an
        encrypt (the in-process ceiling still applies, and the periodic poll is the backstop)."""
        hook = self._refill_hook
        if hook is None:
            return
        try:
            hook()
        except Exception:  # noqa: BLE001 — a failing hook must never fail the encrypt
            _log.debug("AES-GCM invocation refill hook raised; the periodic checkpoint still runs")

    def cumulative_invocations(self) -> int:
        """The invocation figure the 2**31 / 2**32 thresholds are enforced against.

        Unbounded (no store): this process's own count — the pre-existing behaviour, unchanged.

        Bounded: ``reserved_total - our_unspent_reserve``. Every reservation is a durable atomic add on
        the ONE unified store, so ``reserved_total`` already folds in every other process's reservations
        (engine shards, `[cluster]` HA nodes, an offline ``rotate-key``). Subtracting only OUR unspent
        remainder biases the figure HIGH — a sibling's unspent reserve is charged as if consumed — which
        is the deliberate direction: the bound may fire early, never late. When the reserve is overspent
        (a starved refill) ``_reserve_remaining`` is negative and the overspend is added in, so counting
        never stalls at the reservation."""
        with self._count_lock:
            return self._cumulative_locked()

    def _cumulative_locked(self) -> int:
        """:meth:`cumulative_invocations` with the counter lock already held (it is not reentrant)."""
        if not self._bound_enabled:
            return self._invocations
        return self._bound_total - self._reserve_remaining

    def invocation_reserve_shortfall(self, ahead: int = 0) -> int:
        """How many invocations the store should reserve NOW (0 = the reserve is healthy).

        Rounded UP to whole ``_GCM_RESERVE_BLOCK`` blocks, so the persisted total always runs AHEAD of
        what has actually been spent — the unclean-exit-can-only-over-count guarantee. Returns 0 while
        more than half a block is left, so the refill costs one DB write per ~2**15 encrypts, not one per
        encrypt.

        ``ahead`` is a burst the caller is ABOUT to spend without a chance to refill part-way: the
        at-open seal of one surface runs in a single transaction, so a mid-burst reservation would
        commit it half-sealed (BACKLOG #1169). The reserve is sized so it still holds more than half a
        block after the whole burst, which keeps the reservation ahead of every encrypt in it."""
        with self._count_lock:
            if not self._bound_enabled:
                return 0
            left_after = self._reserve_remaining - max(ahead, 0)
            if left_after > _GCM_RESERVE_REFILL_AT:
                return 0
            need = _GCM_RESERVE_BLOCK - left_after
            return ((need + _GCM_RESERVE_BLOCK - 1) // _GCM_RESERVE_BLOCK) * _GCM_RESERVE_BLOCK

    def invocation_settlement(self) -> int:
        """The EXACT correction that makes the key's persisted total equal what this process actually
        spent: positive = overspend still to charge, negative = unspent reserve to refund, 0 = square.

        Used at store close (and at the end of a long offline burst) so a burst that outran its refills —
        ``rotate-key`` re-encrypting a whole store in one offline process is the extreme case — is charged
        exactly rather than lost, AND so a short-lived process that reserved a whole block to encrypt a
        handful of values does not burn 2**16 of the key's budget on paper. Forfeiting the block was the
        original behaviour and it does not survive arithmetic: ~65k opens would exhaust a key with no
        cryptographic cause, and a crash-looping service under NSSM auto-restart (~8.6k opens/day at a
        10 s restart) reaches the fail-closed 2**32 in about a week.

        The conservative bias is preserved where it is actually needed — an UNCLEAN exit, which never
        reaches a settlement and therefore still forfeits its whole reserved block. A clean settlement is
        durable and is followed by no further encrypts on this store handle (``close()`` settles before
        tearing the connection down), so writing the exact figure cannot under-count."""
        with self._count_lock:
            return -self._reserve_remaining

    def forfeit_invocation_reserve(self) -> None:
        """Drop any unspent reserve, keeping an overspend (BACKLOG #5608).

        A store open calls this through its strict first pass: a reserve still held was charged to
        the row another store handle read, so counting it against this store's row would subtract
        invocations that row never saw. Dropping it can only raise the figure; the strict pass also
        floors its grant at the figure from before (``gcm_bound._add_then_grant``), so reading a row
        that other handle never charged cannot lower it either."""
        with self._count_lock:
            self._reserve_remaining = min(self._reserve_remaining, 0)

    def grant_invocations(self, count: int, cumulative_total: int) -> None:
        """Hand the cipher a reserved block: ``count`` invocations, with ``cumulative_total`` being the
        key's persisted total AFTER the atomic add that reserved them. A NEGATIVE ``count`` is a
        settlement refund of an unspent reserve (see :meth:`invocation_settlement`)."""
        with self._count_lock:
            self._bound_hydrated = True
            self._reserve_remaining += count
            # A refund LOWERS the key's persisted total, so the authoritative post-add figure replaces
            # ours; a reservation can only raise it, and `max` there guards a stale/racy read.
            self._bound_total = (
                cumulative_total if count < 0 else max(self._bound_total, cumulative_total)
            )
            if self._reserve_remaining > _GCM_RESERVE_REFILL_AT:
                self._refill_signalled = False  # armed again for the next crossing

    def _count_invocation(self) -> _WriteKey:
        """Advance the GCM invocation counter and enforce the single-key safety bound (#190-F / ASVS
        11.3.4): soft-WARN once near 2**31, then fail closed (``CipherError``) at 2**32 so a key can never
        silently cross the AES-GCM birthday bound. Never logs a PHI value.

        The ceiling is enforced against :meth:`cumulative_invocations`, which under the persisted bound is
        the KEY's lifetime figure, not this process's. That is the control the requirement asks for, and
        it is deliberately a hard stop: no write path catches ``CipherError``, so crossing 2**32 halts
        ingest. The 2**31 soft warn — surfaced as a routable ``gcm_invocations`` alert by
        :class:`~messagefoundry.pipeline.gcm_invocations.GcmInvocationRunner`, not just a log line —
        leaves HALF the birthday budget to rotate in.

        The arithmetic runs under :attr:`_count_lock` (this instance is shared with the off-loop
        uploaded-logs store); the refill hook, the WARNING and the raise all happen OUTSIDE it, so a slow
        hook or log handler never serializes concurrent encrypts."""
        with self._count_lock:
            if self._bound_enabled and not self._bound_hydrated:
                # BACKLOG #5608: the bound is on but has never read the key's persisted total, so a
                # key already at the ceiling would pass. Nothing is counted, since nothing is sealed.
                raise CipherError(
                    "the AES-GCM invocation bound has not read this data key's persisted total yet "
                    f"(store key {self._active_id!r}); nothing is encrypted under it until a store "
                    "checkpoint reads it"
                )
            self._invocations += 1
            write = self._write  # read under the lock bind_store_salt swaps it under
            want_refill = False
            if self._bound_enabled:
                self._reserve_remaining -= 1
                if self._reserve_remaining <= _GCM_RESERVE_REFILL_AT and not self._refill_signalled:
                    self._refill_signalled = True
                    want_refill = True
            total = self._cumulative_locked()
            warn = not self._warned_gcm_soft and total >= _GCM_SOFT_WARN_INVOCATIONS
            if warn:
                self._warned_gcm_soft = True
            scope = "cumulative for this key" if self._bound_enabled else "this process"
        if want_refill:
            # Demand-driven: ask for the next block the moment the reserve crosses the watermark, rather
            # than waiting out a fixed poll (which is what let a high encrypt rate outrun the reserve).
            self._signal_refill()
        # ADR 0196: the counted key is the one values are sealed under (`invocation_key_id`), which
        # for the cell-bound writer is this store's data sub-key rather than the DEK. Both are named,
        # so an operator can match the alert to the DEK they would rotate.
        if total >= _GCM_MAX_INVOCATIONS:
            raise CipherError(
                "AES-GCM invocation ceiling reached for this store's data key "
                f"(>= 2**32 encrypts {scope}, key_id={write.key_id!r}, store key "
                f"{self._active_id!r}); rotate the store encryption key (`messagefoundry "
                "rotate-key`) and restart before encrypting further"
            )
        if warn:
            _log.warning(
                "AES-GCM data key %r (store key %r) has encrypted >= 2**31 values (%s); plan a key "
                "rotation before the 2**32 fail-closed ceiling",
                write.key_id,
                self._active_id,
                scope,
            )
        return write

    def encrypt(self, plaintext: str, *, aad: bytes | None = None) -> str:
        # Cell-bound AAD (ASVS 11.3.3) is bound ONLY on the cell-bound (v4) writer. The v1 writer is FROZEN (CRYPTO-1):
        # it always encrypts with None AAD so its output stays byte-identical even if a caller passes
        # `aad`. So `aad` takes effect iff write_v2 is set (the [store].aad_bind knob).
        gcm_aad = aad if self._write_v2 else None
        require_bound_aad(gcm_aad)  # before the invocation is charged, so nothing is sealed
        write = self._count_invocation()  # fail-closed before 2**32 (#190-F); no-op cost otherwise
        nonce = os.urandom(_NONCE_BYTES)
        # Own the encoded plaintext in a mutable buffer so it can be wiped once the AEAD has consumed it.
        # RESIDUAL (documented): the source `plaintext` str and the returned marker str are immutable —
        # CPython gives no hook to wipe a str — and `bytes(pt)` is a transient immutable copy AESGCM
        # requires; the returned marker carries only base64 CIPHERTEXT, so it holds no plaintext PHI.
        pt = bytearray(plaintext.encode("utf-8"))
        locked = _lock_memory(pt)
        try:
            ct = write.aes.encrypt(nonce, bytes(pt), gcm_aad)
        finally:
            _secure_zero(pt)
            if locked:
                _unlock_memory(pt)
        blob = base64.b64encode(nonce + ct).decode("ascii")
        if self._write_v2:
            # v4 (ADR 0196): the cell-bound writer, sealed under the store data sub-key and naming its
            # salt, so the value opens with the DEK alone. v2 is decode-only from here on.
            return f"{write.prefix}{blob}"
        # v1 writer — FROZEN, byte-identical with the pre-M9 output (CRYPTO-1).
        return f"{PREFIX}{self._active_id}:{blob}"

    def _alg_checked(self, alg: str, version: str) -> None:
        if alg != _ALG_AES_256_GCM:
            raise CipherError(
                f"unknown/unsupported at-rest cipher algorithm {_echo(alg)} in mfenc:{version} marker; "
                "this build registers only AES-256-GCM"
            )

    def _parse(self, stored: str) -> tuple[str, bytes | None, str]:
        """Dispatch on the marker version to ``(key_id, salt, base64_blob)``, where ``salt`` is the v4
        store salt and ``None`` for a value sealed under the raw DEK (v1, v2). Fails closed
        (``CipherError``) on an unknown version, an unknown/unsupported ``alg``, or a malformed v4 salt.
        ``base64`` and the hex ``key_id``/salt contain no ``:``, so each segment splits unambiguously
        on ``:``."""
        if stored.startswith(PREFIX):
            # v1: "<key_id>:<base64>".
            key_id, _, blob = stored[len(PREFIX) :].partition(":")
            return key_id, None, blob
        if stored.startswith(_V2_PREFIX):
            # v2: "<alg>:<key_id>:<base64>". Written before ADR 0196; still read, never written.
            alg, _, rest = stored[len(_V2_PREFIX) :].partition(":")
            self._alg_checked(alg, "v2")
            key_id, _, blob = rest.partition(":")
            return key_id, None, blob
        if stored.startswith(_V4_PREFIX):
            # v4: "<alg>:<key_id>:<salt_hex>:<base64>".
            alg, _, rest = stored[len(_V4_PREFIX) :].partition(":")
            self._alg_checked(alg, "v4")
            key_id, _, rest = rest.partition(":")
            salt_hex, _, blob = rest.partition(":")
            return key_id, parse_store_salt(salt_hex), blob
        # A "mfenc:" value with a version this build does not dispatch (e.g. mfenc:v3, which only the
        # Transit cipher reads) must NOT be passed through as plaintext or mis-decrypted — fail closed.
        version = stored[len(MARKER_PREFIX) :].partition(":")[0]
        raise CipherError(
            f"unknown at-rest marker version {_echo(version)}; this build decodes mfenc:v1, mfenc:v2 and "
            "mfenc:v4 only"
        )

    def _candidates(self, key_id: str, salt: bytes | None) -> Iterator[AESGCM]:
        """The keys to try on one value: the named DEK first, then every other one in keyring order.

        :meth:`decrypt` relies on this order: its fast path is index 0 when the name is in the
        keyring (BACKLOG #1167). Change the order and that fast path must change with it.

        For a v4 value each is that DEK's sub-key for the value's salt, derived only when reached, so
        the common case (the named key opens it) derives at most one."""
        ordered = [key_id] if key_id in self._keyring else []
        ordered += [kid for kid in self._keyring if kid != key_id]
        for kid in ordered:
            yield self._keyring[kid] if salt is None else self._subkey(kid, salt)[0]

    def _open_under(
        self, key_id: str, salt: bytes | None, nonce: bytes, ct: bytes, aad: bytes | None
    ) -> bytes | None:
        """The plaintext the first configured key verifies under ``aad``, or ``None``. The walk
        :meth:`decrypt` describes: it stops early only when the marker's named key opens it."""
        from cryptography.exceptions import InvalidTag

        named = key_id in self._keyring
        decrypted: bytes | None = None
        for index, aes in enumerate(self._candidates(key_id, salt)):
            try:
                opened = aes.decrypt(nonce, ct, aad)
            except InvalidTag:
                continue
            if decrypted is None:
                decrypted = opened  # the first key that verified wins, as before
            if named and index == 0:
                break  # the fast path: the marker named this key in plaintext
        return decrypted

    def decrypt(
        self, stored: str, *, aad: bytes | None = None, allow_unmarked: bool = False
    ) -> str:

        if not stored.startswith(MARKER_PREFIX):
            # A purged '' passes; any other unmarked value is refused unless policy allows it
            # (BACKLOG #1169, ASVS 11.3.3) -- see _UnmarkedPolicy for why.
            return self._pass_unmarked(stored, aad, allow_unmarked)
        # AAD dispatch (ASVS 11.3.3): a v1 marker was written with None AAD (frozen, legacy) so it MUST
        # decrypt with None — dual-read keeps every pre-aad_bind row readable regardless of the caller's
        # `aad`. A v2 marker was written with the cell's AAD, so it decrypts with the caller-supplied
        # `aad`; a v2 blob cut-and-pasted into another cell (a different `aad`) fails the tag below →
        # CipherError (fail-closed, never a silent mis-decrypt). v4 is the cell-bound writer too.
        gcm_aad = aad if stored.startswith((_V2_PREFIX, _V4_PREFIX)) else None
        require_bound_aad(gcm_aad)
        key_id, salt, blob = self._parse(stored)
        try:
            raw = base64.b64decode(blob)
        except (ValueError, base64.binascii.Error) as exc:  # type: ignore[attr-defined]
            raise CipherError(f"malformed ciphertext (bad base64, key_id={_echo(key_id)})") from exc
        if len(raw) < _NONCE_BYTES + _GCM_TAG_BYTES:
            # Too short to hold a nonce and a tag. AESGCM.decrypt would raise a bare ValueError for a
            # short nonce, which no caller contains as a CipherError (BACKLOG #2593).
            raise CipherError(f"malformed ciphertext (too short, key_id={_echo(key_id)})")
        nonce, ct = raw[:_NONCE_BYTES], raw[_NONCE_BYTES:]
        # Try the named key first (the fast path for current-format rows), then every other key — this
        # transparently decrypts legacy key_id='0' rows and rows written under a retired key mid-rotation.
        #
        # BACKLOG #1167 (ASVS 11.2.4). MANAGER DECISION 2026-10-10, taken under the owner's standing
        # driver rule and NOT an owner ruling; the owner may still overrule it. This comment used to
        # reserve the read-cost trade below to the owner by name; the owner answered that question
        # with the driver rule, and the Manager decided it.
        #
        # The fast path keeps its early exit. It tries first the key the marker's PLAINTEXT `key_id`
        # names, and stops if that key opens the row. Its timing shows only whether the named key
        # opened it. `_candidates` yields the named key first; this loop relies on that order.
        #
        # The FALLBACK has no early exit. It runs when the marker names no configured key (a legacy
        # key_id='0' row, a key not in the keyring) or when the named key fails. It used to stop at
        # the first key that verified, so its timing told which configured key sealed the row, and no
        # header field says that. Now it tries EVERY remaining key, keeps the first plaintext that
        # verified, and decides only after the loop. The decrypted value and the CipherError texts
        # are unchanged. One thing does change: an error other than InvalidTag from a later key, which
        # the old loop never reached, now surfaces.
        #
        # THE COST, ON FALLBACK ROWS ONLY: one tag check per keyring key on every read. For a v4 row
        # it is also one sub-key derivation per keyring key, and each takes a slot in the bounded
        # sub-key cache, so fallback reads across many salts evict sooner. A row whose named key opens
        # it pays nothing extra. A cell whose AAD is a LegacySpelledAAD and that fails under the
        # current spelling pays the whole walk twice, once per spelling (BACKLOG #5962), and the time
        # a cell takes to open shows whether it opened only under the old spelling. The earlier
        # reasons for leaving the short-circuit (the input comes from the store, not a request; the per-key cost is a constant-time GMAC check) still
        # describe the impact. They never answered the absolute verb, and the decision above does.
        #
        # NOT a licence to reuse any of this reasoning for the recovery-code walk: #1167 names that as
        # the one move that would NOT be an honest pass.
        decrypted = self._open_under(key_id, salt, nonce, ct, gcm_aad)
        if decrypted is None and isinstance(gcm_aad, LegacySpelledAAD):
            # A cell sealed before BACKLOG #5962: every configured key again, under the old spelling.
            decrypted = self._open_under(key_id, salt, nonce, ct, gcm_aad.legacy)
        if decrypted is not None:
            # Copy the plaintext into an owned, lockable buffer so its mutable lifetime is bounded and it
            # is wiped after decoding. RESIDUAL (documented): `cryptography.decrypt` returns an IMMUTABLE
            # `bytes` we cannot scrub, and the returned `str` is immutable too — both linger until GC.
            pt = bytearray(decrypted)
            locked = _lock_memory(pt)
            try:
                # A UnicodeDecodeError's .object is the decrypted plaintext, so it is suppressed and
                # the refusal raised after the block, chaining nothing (BACKLOG #2308, the Transit
                # twin's shape). The tag verified, so the row is corrupt, whatever other keys said.
                with contextlib.suppress(UnicodeDecodeError):
                    return pt.decode("utf-8")
            finally:
                _secure_zero(pt)
                if locked:
                    _unlock_memory(pt)
            raise CipherError(
                f"decrypted value is not valid UTF-8 (key_id={_echo(key_id)}); the row is corrupt"
            )
        raise UnauthenticatedCipherError(
            f"no configured key decrypts this value (key_id={_echo(key_id)}); if rotating, supply the "
            "prior key via MEFOR_STORE_ENCRYPTION_KEYS_RETIRED"
        )


def _decode_key(key_b64: str, name: str) -> bytearray:
    # Return a MUTABLE bytearray (not immutable bytes) so the cipher that receives it can lock + zeroize
    # the raw key material after AESGCM has copied it in (ASVS 13.3.3). base64.b64decode returns bytes;
    # bytearray(...) makes the single owned, wipeable copy the DEK travels in.
    # Raised outside the handler, with no chain: for a key with a character that is not ASCII the
    # error's context is a UnicodeEncodeError, which names that character and holds the whole key
    # (BACKLOG #3471).
    decoded: bytes | None = None
    with contextlib.suppress(ValueError):  # binascii.Error is a ValueError
        decoded = base64.b64decode(key_b64, validate=True)
    if decoded is None:
        raise ValueError(f"{name} must be valid base64")
    if len(decoded) != 32:
        raise ValueError(
            f"{name} must decode to 32 bytes (got {len(decoded)}); generate one with `messagefoundry gen-key`"
        )
    return bytearray(decoded)


#: Why a keyring with retired keys and no active key is refused (BACKLOG #5310, #5308), under
#: ``[store].cipher_provider = "aesgcm"``. The text reads only which settings are set, never a key.
#: :func:`make_cipher` raises it, and so do the store's key seam and start gate (through
#: ``store.base.retired_without_active_refusal``); every one counts an entry as a key when it is not
#: blank once stripped, as ``keyprovider._split_retired`` reads the setting, and an active key of
#: blanks only as no active key.
RETIRED_WITHOUT_ACTIVE = (
    "MEFOR_STORE_ENCRYPTION_KEYS_RETIRED is set but no active store key resolved "
    "(MEFOR_STORE_ENCRYPTION_KEY, [store].encryption_key_file or the [store].key_provider). "
    "That is a rotation missing its new key, so it is refused rather than run keyless: a keyless "
    "store would write new rows unencrypted. Set the active key; a store meant to run keyless "
    "lists no retired keys. A key of blanks only counts as no key: if MEFOR_STORE_ENCRYPTION_KEY "
    "is blanks, unset that variable."
)

#: The same refusal under ``[store].cipher_provider = "vault_transit"`` (BACKLOG #5310, #5308).
#: Transit encrypts the store's rows there whatever the local keys are, so the text does not claim
#: the store would write rows unencrypted; what reads the local keys there is the DR backup and
#: restore. Kept short, because what renders it under Transit, at least the DR backup, the CLI
#: ``backup`` and DR activation's seed verify, renders it through ``safe_exc``, which cuts a long
#: text, and the cause and remedy must survive the cut.
RETIRED_WITHOUT_ACTIVE_TRANSIT = (
    "Retired store keys are set with no active local key (blanks count as none). Under "
    "vault_transit DR backup and restore read local keys, so they refuse. Set the key, or list no "
    "retired keys."
)


def make_cipher(
    key_b64: str | None,
    retired_b64: Sequence[str] = (),
    *,
    write_v2: bool = False,
    allow_unmarked: bool = False,
) -> Cipher:
    """Build the store cipher. ``key_b64`` is the active key (base64 32-byte); ``retired_b64`` are
    decrypt-only keys to keep available during a rotation window. No active key and no retired key
    gives the identity cipher (the keyless store). No active key WITH a retired key raises
    ``ValueError`` (:data:`RETIRED_WITHOUT_ACTIVE`, BACKLOG #5310): that is a rotation missing its
    new key, and the identity cipher would write new rows unencrypted. An active key of blanks only
    counts as no active key there; with no retired key it is refused as a key that does not decode,
    as before. A retired entry of blanks only is no key when there is no active key, and is refused
    as a key that does not decode beside one. ``write_v2`` selects the cell-bound writer,
    ``mfenc:v4`` under the store data sub-key since ADR 0196; ``open_store`` passes
    ``[store].aad_bind``, which defaults ON. Off here, the frozen v1 writer (CRYPTO-1: v1
    byte-identical). ``allow_unmarked`` is ``[store].allow_unmarked_ciphertext``: off, a keyed cipher
    refuses a non-blank unmarked value."""
    if not key_b64 or not key_b64.strip():
        if any(k.strip() for k in retired_b64):
            raise ValueError(RETIRED_WITHOUT_ACTIVE)
        if not key_b64:
            return IdentityCipher()
    # Every key decoded is wiped on every exit (BACKLOG #5310): on a failure, before the cipher
    # took them; on success, after the cipher wiped each as it installed it, so the second wipe
    # finds zeros. The cipher keeps no reference to a buffer.
    keys: list[bytearray] = []
    try:
        # Named by role, not by one variable: the active key may come from
        # MEFOR_STORE_ENCRYPTION_KEY, a DPAPI key file or another provider, and an error naming only
        # the variable sends an operator to a source that is not set (vault BACKLOG #3054, item 8).
        keys.append(
            _decode_key(
                key_b64,
                "the active store key (MEFOR_STORE_ENCRYPTION_KEY, [store].encryption_key_file or "
                "the [store].key_provider)",
            )
        )
        # Every non-empty entry is decoded, so one of blanks only is refused as a bad key, as before.
        for k in retired_b64:
            if k:
                keys.append(_decode_key(k, "MEFOR_STORE_ENCRYPTION_KEYS_RETIRED"))
        return AesGcmCipher(keys[0], keys[1:], write_v2=write_v2, allow_unmarked=allow_unmarked)
    finally:
        for buf in keys:
            _secure_zero(buf)


def generate_key() -> str:
    """Mint a fresh base64-encoded 32-byte key for ``MEFOR_STORE_ENCRYPTION_KEY``."""
    return base64.b64encode(os.urandom(32)).decode("ascii")


@dataclass(frozen=True)
class CipherInfo:
    """A **non-secret** posture view of the store's at-rest cipher, for the M5 ``GET /security/posture``
    route. Carries only whether encryption is on and, when on, the active key's **fingerprint**
    (``active_key_id`` — the first 16 hex of SHA-256(key), one-way/preimage-resistant), **never** any key
    bytes. ``active_key_id`` is ``None`` for the identity cipher (no key)."""

    encrypts: bool
    active_key_id: str | None
    # The Transit data-key NAME on a `vault_transit` store, else None (BACKLOG #2337). A name, not key
    # material: the start gate and the posture compare it with the recorded attestation.
    transit_key_name: str | None = None


def cipher_info(cipher: Cipher) -> CipherInfo:
    """The non-secret :class:`CipherInfo` for a live store cipher — the public accessor the API uses so
    it never has to reach a store's private ``_cipher`` directly. Exposes only the on/off bit and the
    key **fingerprint** (``active_key_id``), so no key material can leak through it."""
    # active_key_id is a property only on the real keyring cipher (AesGcmCipher); the identity cipher has
    # no key, so report None. getattr keeps this duck-typed against the Cipher protocol.
    active_key_id = getattr(cipher, "active_key_id", None) if cipher.encrypts else None
    return CipherInfo(
        encrypts=cipher.encrypts,
        active_key_id=active_key_id,
        transit_key_name=getattr(cipher, "transit_key_name", None),
    )
