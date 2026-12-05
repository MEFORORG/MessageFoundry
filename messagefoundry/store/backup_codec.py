# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""The ``.mfbak`` chunked AES-256-GCM archive codec (ADR 0049, #60 — DR backup at rest).

The DR backup writes the consistent SQLite snapshot + the loaded config bundle as a single tar
container, then **streams** that tar through this codec to an AES-256-GCM-encrypted ``.mfbak`` file —
encrypted at rest because the config bundle can carry secrets and the snapshot carries PHI bodies.

**Why a NEW codec (not ``store/crypto.py``).** The store cipher (``AesGcmCipher`` / ``make_cipher``) is
a *per-value string* cipher — ``encrypt(plaintext: str) -> str`` over one in-memory buffer behind the
``mfenc:`` marker. It cannot stream a multi-GB archive (it would base64-expand the whole file in RAM).
So ``.mfbak`` uses a **chunked AES-256-GCM streaming framing** — a magic + version header, then
fixed-size chunks each sealed with ``cryptography``'s ``AESGCM``. Since ADR 0196 (format version 2) the
key is the live store's data sub-key, derived from the resolved store DEK and the store salt the header
records; a version-1 archive was sealed under the DEK itself and still reads. Only the **key source**
is reused (the ADR 0019 KeyProvider / ``resolve_active_key`` DEK, fingerprinted by ``active_key_id``,
and the sub-key derivation in ``store/crypto.py``); the cipher *mechanism* is net-new. Because this
module imports ``cryptography`` / ``hashlib``, it is registered in
``scripts/security/crypto_inventory_check.py`` INVENTORY (ASVS 11.1.3).

**Format (version 2; version 1 is the same without the header's ``salt``).** A little-endian stream::

    magic    = b"MFBAK\x00"                      # 6 bytes — identifies a .mfbak archive
    version  = 1 byte                             # FORMAT_VERSION (a future bump + ADR 0048's reader agree)
    hdrlen   = uint32                             # length of the JSON header that follows
    header   = JSON bytes                         # PHI-free: {format_version, alg, key_id, chunk_size,
                                                  #            salt (v2)}
    then, repeated until the plaintext is exhausted, one frame per chunk:
        nonce      = 12 bytes                     # per-chunk random 96-bit nonce
        ctlen      = uint32                       # length of (ciphertext ‖ GCM tag)
        ciphertext = AESGCM.encrypt(nonce, chunk, aad)   # ‖ 16-byte tag appended by AESGCM

The per-chunk **AAD binds**: ``header_sha256 ‖ frame_counter(uint64) ‖ final_flag(uint8)``, where
the header digest is over the canonical header bytes the writer emits. The reader refuses a header
not in that exact form, so a header changed in any byte is refused or fails closed. A reordered,
dropped or truncated chunk changes the AAD and **fails the GCM tag** (fail-closed), and a chunk
appended after the final frame is refused as trailing bytes. ``final_flag = 1`` on the last frame and the
decoder requires it, so a truncation that drops the tail frame is detected as a missing terminator, not
silently accepted. The frame counter is **monotonic from 0**, re-derived on decode, so a frame replayed
out of order authenticates against the wrong counter and fails the tag.

**The AAD binds a frame to its position and to the header bytes, not to one archive.** The header
carries no per-archive value, so archives whose headers are byte-identical share every frame's AAD.
At least these share a header: archives of one format version, DEK, store salt and chunk size. The
backup runner writes one format version and the default chunk size, so that is every archive this
build writes for one store under one DEK and store salt. An unsalted header (version 1, or version 2
with ``salt`` null) names no salt, so unsalted archives of one version, DEK and chunk size share it
across stores too. A frame from
one such archive authenticates at its own index in another, a final frame included, which ends the
stream there. So a splice of two of them can mix their plaintexts, cut one short or extend it, and
it still decrypts without error: the truncation and append guarantees above hold within one archive
only. A frame placed at another index still fails its tag.

**Every attacker-declared length is bounded BEFORE the read it drives.** ``hdrlen`` and each frame's
``ctlen`` are uint32 fields in a plaintext, as-yet-unauthenticated prefix, so a reader that hands them
straight to ``read()`` allocates whatever an attacker put there — before key matching, and before any
GCM tag has authenticated anything at all. :data:`MAX_HEADER_BYTES` bounds the first;
:data:`MAX_CHUNK_SIZE` bounds the declared ``chunk_size``, which is in turn what makes the per-frame
bound in :func:`decrypt_stream` a real limit instead of a self-referential one. The cumulative
plaintext ceiling belongs to the caller (``decrypt_stream(..., max_plaintext_bytes=...)``), because the
budget it expresses lives a layer up in ``pipeline/`` and ``store/`` may not import that.

The codec is **synchronous + streaming** (file-in → file-out, ``chunk_size`` at a time): the
:class:`~messagefoundry.pipeline.dr_backup.BackupRunner` runs it in a worker thread
(``asyncio.to_thread``), never on the event loop and never loading the whole store into one buffer.
"""

from __future__ import annotations

import hashlib
import json
import os
import struct
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, BinaryIO

from messagefoundry.credential import constant_time_equal
from messagefoundry.redaction import json_loads_or_refusal
from messagefoundry.store.crypto import (
    _GCM_MAX_INVOCATIONS,
    STORE_SALT_BYTES,
    CipherError,
    _secure_zero,
    derive_store_data_key,
    parse_store_salt,
)

if TYPE_CHECKING:
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

# Magic + version: identify a .mfbak archive and let a future format change be additive (ADR 0048's
# reader and a future writer agree on FORMAT_VERSION).
MAGIC = b"MFBAK\x00"
#: The version this build WRITES. Version 2 (ADR 0196) adds the header ``salt``: the frames are sealed
#: under the store's data sub-key rather than the DEK, so they draw on the same per-store invocation
#: count as the store's own values. Version 1 archives, sealed under the DEK, still read.
FORMAT_VERSION = 2
#: Every version this build reads.
READABLE_VERSIONS = frozenset({1, 2})
#: The only registered AEAD for the archive (mirrors store/crypto.py's single-algorithm posture).
ALG_AES_256_GCM = "a256gcm"

_NONCE_BYTES = 12  # 96-bit random nonce, the standard size for AES-GCM
_TAG_BYTES = 16  # AES-GCM authentication tag (appended to the ciphertext by AESGCM)
#: Default plaintext chunk size (1 MiB). Fixed per-archive (recorded in the header); a large-but-bounded
#: chunk keeps the per-frame overhead (nonce + tag + length) negligible while bounding peak memory.
DEFAULT_CHUNK_SIZE = 1024 * 1024

#: Hard ceiling on the attacker-declared ``hdrlen`` that precedes the JSON header. That length is the
#: FIRST attacker-controlled allocation any reader of a ``.mfbak`` makes -- it is consumed before the
#: key_id is known, so before key matching and before any frame's GCM tag authenticates anything. The
#: writer's widest header, salted per ADR 0196, is well under 160 bytes (pinned by
#: ``test_writer_header_stays_far_under_the_cap``), so 4096 leaves room for a future additive field
#: while keeping that allocation small.
MAX_HEADER_BYTES = 4096
#: Hard ceiling on the attacker-declared ``chunk_size`` in the header.
#:
#: **This is not a read site.** It is the ceiling that makes the per-frame bound in
#: :func:`decrypt_stream` mean anything. A frame check written as ``ctlen <= header.chunk_size +
#: _TAG_BYTES`` is defeated outright by declaring ``chunk_size = 0xFFFFFFFF``, because the header is
#: plaintext and is not authenticated until the FIRST FRAME's tag is checked -- which happens only
#: after that frame has already been read into memory. Bounding ``chunk_size`` at parse time is what
#: converts the frame bound from self-referential into a real limit.
#:
#: The writer only ever emits :data:`DEFAULT_CHUNK_SIZE` (1 MiB) and there is no operator knob, so
#: 64 MiB sits far above anything this build produces.
MAX_CHUNK_SIZE = 64 * 1024 * 1024

_U32 = struct.Struct("<I")
_U64 = struct.Struct("<Q")
_DEK_BYTES = 32  # AES-256 key length


class BackupCodecError(Exception):
    """The ``.mfbak`` archive could not be processed: a bad magic/version/header, a malformed frame, or
    — the security-relevant case — a **failed AEAD tag** (corrupt/tampered/truncated archive, or the
    wrong key). Fail-closed: call sites surface this as a ``FAIL`` restore-verify result + a
    ``backup_failed`` alert, never a silent pass-through (mirrors ``store/crypto.py``'s ``CipherError``).
    A frame from an archive that shares the header, placed at its own index, raises nothing; see
    the module docstring."""


class BackupKeyMismatch(BackupCodecError):
    """The resolved store key does not match the key the archive was sealed under — detected **before**
    any decryption attempt by comparing the manifest/header ``key_id`` fingerprint to the resolved key's
    ``active_key_id`` (incl. retired keys). A clean, early ``KEY_MISMATCH`` result (ADR 0049 AC-5), not
    an opaque AEAD-tag failure. The DR site simply does not hold the matching DEK (env/external provider
    required — DPAPI is machine-bound; see the #61 cold-seed key contract)."""


def key_fingerprint(key: bytes) -> str:
    """The one-way ``key_id`` fingerprint for a 32-byte DEK — first 16 hex of SHA-256(key), IDENTICAL to
    ``store/crypto.py``'s ``_fingerprint`` so the archive's ``key_id`` matches the store cipher's
    ``active_key_id`` (a backup is provably sealed under the same key the store uses). One-way, so
    embedding it in the header/manifest reveals nothing about the key."""
    return hashlib.sha256(key).hexdigest()[:16]


@dataclass(frozen=True)
class ArchiveHeader:
    """The PHI-free, plaintext header at the front of a ``.mfbak`` archive. :func:`read_header`
    refuses any spelling but the canonical form (:meth:`to_json_bytes`), and the frames' AAD hashes
    the header bytes as read. Carries only
    enough to identify the archive + drive decryption; the rich manifest (row counts, fingerprints, …)
    lives INSIDE the encrypted tar. ``key_id`` is a one-way fingerprint — **never** key bytes."""

    format_version: int
    alg: str
    key_id: str
    chunk_size: int
    #: Version 2 only (ADR 0196): the store salt whose data sub-key sealed the frames (lowercase hex
    #: in the JSON);
    #: ``None`` when they are sealed under the DEK itself. Not secret, and AAD-bound with the rest of
    #: the header, so a swapped salt fails the first frame's tag. ``key_id`` still names the DEK.
    salt: bytes | None = None

    def to_json_bytes(self) -> bytes:
        # sort_keys so the header bytes (and thus the AAD digest) are deterministic for a given header.
        # A version-1 header has no `salt` key at all, so an archive written before ADR 0196
        # re-serialises to the exact bytes its frames were bound to.
        fields: dict[str, object] = {
            "format_version": self.format_version,
            "alg": self.alg,
            "key_id": self.key_id,
            "chunk_size": self.chunk_size,
        }
        if self.format_version >= 2:
            fields["salt"] = self.salt.hex() if self.salt is not None else None
        return json.dumps(fields, sort_keys=True, separators=(",", ":")).encode("utf-8")

    def frame_key(self, key: bytes) -> bytes | bytearray:
        """The AES key this archive's frames are sealed under, given its DEK ``key``: the store data
        sub-key for the header's salt, or ``key`` itself when there is none."""
        return key if self.salt is None else derive_store_data_key(key, self.salt)


def _validate_key(key: bytes) -> None:
    if len(key) != _DEK_BYTES:
        raise BackupCodecError(
            f"the store DEK must be {_DEK_BYTES} bytes for AES-256-GCM (got {len(key)})"
        )


def _aad(header_digest: bytes, frame_index: int, *, final: bool) -> bytes:
    """The per-frame AAD: ``header_sha256 ‖ frame_index(uint64) ‖ final_flag(uint8)``. Binds the header
    bytes (a changed header is refused before decrypt or fails the tag; see :func:`decrypt_stream`),
    the frame order (so a reorder/drop fails), and the terminator (so a tail-truncation fails as a
    missing final frame). It holds no per-archive value; see the module docstring."""
    return header_digest + _U64.pack(frame_index) + (b"\x01" if final else b"\x00")


def encrypt_stream(
    src: BinaryIO,
    dst: BinaryIO,
    key: bytes,
    *,
    chunk_size: int | None = None,
    on_frames: Callable[[int], None] | None = None,
    salt: bytes | None = None,
    max_invocations: int | None = None,
) -> str:
    """Encrypt the byte stream ``src`` into the ``.mfbak`` stream ``dst`` under ``key`` (the resolved
    32-byte store DEK), returning the key's ``key_id`` fingerprint (recorded in the manifest by the
    caller). Streaming: a bounded number of chunk-sized buffers is held at a time, and never the
    whole archive. They include at least the one-ahead read below, the frame being sealed, its
    ciphertext, and a transient copy while a short-reading or buffer-reusing source is read. That
    list is read from this code; the peak is not measured here.
    Synchronous; the BackupRunner calls it off the event loop (``asyncio.to_thread``).

    ``on_frames`` receives the number of AES-GCM invocations this run performed — one per frame, each
    drawing its own 96-bit nonce under the SAME key the store cipher seals with (the store's data
    sub-key, or the DEK when ``salt`` is None). These MUST be charged to that key's persisted invocation
    bound (ASVS 11.3.4): the codec builds its own ``AESGCM`` from the key bytes and never touches ``AesGcmCipher``, so counting only the store cipher would under-count the key's
    birthday budget by every backup run — a bound that is provably wrong in the low direction. The
    caller does the aggregate add after the run (this function is synchronous and holds no store).

    ``salt`` (ADR 0196) is the live store's salt. With it, the frames are sealed under that store's
    data sub-key and the header records the salt, so the DR site derives the same key from the DEK
    alone; the caller charges ``on_frames`` to that SUB-key's row. Without it (a store on the frozen v1
    writer, which has no salt) the frames are sealed under the DEK. Either way the returned ``key_id``
    is the DEK's, which the DR site's key match compares.

    ``max_invocations`` bounds the AES-GCM invocations this run may perform under that key: the
    caller passes :func:`remaining_invocations` for the key's persisted total. The run is refused
    with :class:`BackupCodecError` BEFORE the invocation that would exceed it, so a partial archive
    is left in ``dst`` for the caller to discard, and the invocations already performed are still
    reported to ``on_frames``. A caller that knows the source's size refuses first with
    :func:`check_frames_within`, so nothing is sealed. With ``None`` the bound is the single-key
    ceiling itself, which no one run can spend past either. The bound is a reading of the total,
    not a reservation; see :func:`remaining_invocations`."""

    _validate_key(key)
    if salt is not None and len(salt) != STORE_SALT_BYTES:
        raise BackupCodecError(f"a store salt must be {STORE_SALT_BYTES} bytes (got {len(salt)})")
    # `is None`, not truthiness: 0 must reach the guard below rather than silently become 1 MiB.
    size = DEFAULT_CHUNK_SIZE if chunk_size is None else chunk_size
    # A bool is an int to Python but never a chunk size, so True does not pass as 1.
    if not isinstance(size, int) or isinstance(size, bool):
        raise BackupCodecError(f"chunk_size must be an int (got {type(size).__name__})")
    # The upper half is not defensive, it is a closure check: read_header refuses a chunk_size over
    # MAX_CHUNK_SIZE, so a writer allowed to exceed it would produce an archive THIS BUILD'S OWN
    # READER rejects -- an unreadable backup discovered at restore time, which is the worst moment.
    if not 0 < size <= MAX_CHUNK_SIZE:
        raise BackupCodecError(f"chunk_size must be in 1..{MAX_CHUNK_SIZE} bytes (got {size})")
    limit = invocation_limit(max_invocations)
    kid = key_fingerprint(key)
    header = ArchiveHeader(
        format_version=FORMAT_VERSION,
        alg=ALG_AES_256_GCM,
        key_id=kid,
        chunk_size=size,
        salt=salt,
    )
    header_bytes = header.to_json_bytes()
    header_digest = hashlib.sha256(header_bytes).digest()

    dst.write(MAGIC)
    dst.write(bytes([FORMAT_VERSION]))
    dst.write(_U32.pack(len(header_bytes)))
    dst.write(header_bytes)

    aes = _frame_aes(header, key)
    # Read one chunk AHEAD so we know which frame is the LAST one (its AAD carries final=1). An empty
    # source still emits exactly one final empty frame, so the terminator is always present + checked.
    frame_index = 0
    # Counted separately from frame_index and incremented only AFTER a successful aes.encrypt, so the
    # figure is the invocations actually performed rather than the frames intended.
    performed = 0
    current, eof = read_up_to(src, size, "source chunk")
    try:
        while True:
            # Once read_up_to has seen the end of stream, the source is not read past it again.
            nxt: bytes | bytearray = b""
            if not eof:
                nxt, eof = read_up_to(src, size, "source chunk")
            final = not nxt  # this is the last frame iff there is no more plaintext after it
            if performed >= limit:
                raise _over_limit(limit)
            nonce = os.urandom(_NONCE_BYTES)
            ct = aes.encrypt(nonce, current, _aad(header_digest, frame_index, final=final))
            performed += 1
            dst.write(nonce)
            dst.write(_U32.pack(len(ct)))
            dst.write(ct)
            # Not kept alive across the next read, which would hold one more buffer than needed.
            del ct
            if final:
                break
            current = nxt
            frame_index += 1
    finally:
        # In a `finally`, because a run that dies part-way (a full disk, a broken destination) has still
        # SPENT every invocation it already made. Reporting only on success would charge zero for them
        # and leave the key's persisted bound trailing what the DEK actually encrypted — the same
        # under-count, in the same direction, that counting the store cipher alone would produce.
        if on_frames is not None and performed:
            on_frames(performed)
    return kid


def _max_key_invocations() -> int:
    """The most invocations one key may ever perform. The store cipher refuses the invocation that
    would bring its key's total to ``_GCM_MAX_INVOCATIONS``, so the last one it allows is one
    below it, and the codec holds its frames to the same figure."""
    return _GCM_MAX_INVOCATIONS - 1


def remaining_invocations(spent: int) -> int:
    """What a key whose persisted total is ``spent`` has left under the single-key ceiling; zero or
    less when it has none. The caller adds to ``spent`` whatever it has sealed and not yet charged.
    It is a reading, not a reservation: nothing stops another sealer on the same key spending the
    same remainder before this one does."""
    return _max_key_invocations() - spent


def frames_for(plaintext_bytes: int, chunk_size: int = DEFAULT_CHUNK_SIZE) -> int:
    """How many frames, so AES-GCM invocations, :func:`encrypt_stream` seals for a source of
    ``plaintext_bytes``: one per started chunk, and one empty final frame for an empty source."""
    return max(1, -(-plaintext_bytes // chunk_size))


def check_frames_within(frames: int, max_invocations: int | None) -> None:
    """Refuse, before anything is sealed, a run that needs ``frames`` invocations where
    :func:`invocation_limit` allows fewer."""
    limit = invocation_limit(max_invocations)
    if frames > limit:
        raise _over_limit(limit)


def invocation_limit(max_invocations: int | None) -> int:
    """The most invocations one :func:`encrypt_stream` run may perform: ``max_invocations`` held
    to the single-key ceiling (see :func:`remaining_invocations`), which is also the bound when it
    is ``None``."""
    if max_invocations is None:
        return _max_key_invocations()
    if not isinstance(max_invocations, int) or isinstance(max_invocations, bool):
        raise BackupCodecError(
            f"max_invocations must be an int (got {type(max_invocations).__name__})"
        )
    if max_invocations < 1:
        raise BackupCodecError(
            "this key has no AES-GCM invocations left under its single-key bound; rotate the "
            "store key, then back up again"
        )
    return min(max_invocations, _max_key_invocations())


def _over_limit(limit: int) -> BackupCodecError:
    return BackupCodecError(
        f"the archive needs more than the {limit} AES-GCM invocations left under this key's "
        "single-key bound; rotate the store key, then back up again"
    )


def _frame_aes(header: ArchiveHeader, key: bytes) -> AESGCM:
    """The ``AESGCM`` for this archive's frames. A derived sub-key is wiped once ``AESGCM`` has copied
    it, the hygiene ``store/crypto.py`` gives every key it owns (ASVS 13.3.3). The DEK itself is the
    caller's ``bytes`` and is not ours to wipe."""
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    frame_key = header.frame_key(key)
    try:
        return AESGCM(bytes(frame_key))
    finally:
        if isinstance(frame_key, bytearray):
            _secure_zero(frame_key)


def _header_salt(obj: dict[str, object], version: int) -> bytes | None:
    """The header's ``salt``: absent in version 1, present (a salt or ``null``) in version 2.

    Validated here, before any frame is read, so a malformed salt is a header refusal rather than a
    tag failure that reads as the wrong key."""
    if version < 2:
        if "salt" in obj:
            raise ValueError("a version-1 header carries no salt")
        return None
    raw = obj["salt"]
    if raw is None:
        return None
    if not isinstance(raw, str):
        raise TypeError("salt must be a string or null")
    try:
        return parse_store_salt(raw)
    except CipherError as exc:
        raise ValueError(str(exc)) from exc


def _header_int(obj: dict[str, object], name: str) -> int:
    """The header's integer field ``name``, taken as written.

    ``int()`` would accept ``1024.0``, ``"1024"`` or ``true`` and turn each into a number the
    writer never wrote. :func:`read_header` also refuses any header that is not in the writer's
    exact form; this check makes a wrong type its own refusal before that."""
    value = obj[name]
    if not isinstance(value, int) or isinstance(value, bool):
        raise TypeError(f"{name} must be an integer")
    return value


def check_read(chunk: object, n: int, what: str) -> bytes:
    """What one ``read(n)`` of the ``what`` returned, refused where it breaks the stream contract
    the codec relies on, and returned as ``bytes`` otherwise. Takes the read's result rather than
    the source, so an exception the source's own ``read`` raises is never taken for a refusal.

    ``None`` is a non-blocking source with no data ready: refused rather than read as EOF, which on
    the write side would seal a silently truncated backup as a complete one. More than ``n`` bytes
    would let a frame outgrow the ``chunk_size`` its header declares, and so would let the writer
    produce an archive its own reader rejects. A ``memoryview`` or ``bytearray`` is copied to
    ``bytes``, because the source may reuse its buffer for the next read while this chunk is still
    held for the one-ahead read; anything else that is not ``bytes`` is refused."""
    if chunk is None:
        raise BackupCodecError(
            f"the source stream had no data ready reading the {what} (non-blocking source)"
        )
    if isinstance(chunk, (memoryview, bytearray)):
        chunk = bytes(chunk)
    elif not isinstance(chunk, bytes):
        raise BackupCodecError(
            f"the source stream returned {type(chunk).__name__}, not bytes, reading the {what}"
        )
    if len(chunk) > n:
        raise BackupCodecError(
            f"the source stream returned {len(chunk)} bytes for a {n}-byte read of the {what}"
        )
    return chunk


def _read_once(src: BinaryIO, n: int, what: str) -> bytes:
    """One ``src.read(n)``, held to :func:`check_read`."""
    return check_read(src.read(n), n, what)


def read_up_to(src: BinaryIO, n: int, what: str) -> tuple[bytes | bytearray, bool]:
    """Read ``n`` bytes, or fewer only at end of stream, and say whether the end was seen. Each
    read is held to :func:`check_read`.

    One ``read(n)`` may legally return fewer bytes without being at EOF (a raw pipe or socket), so
    this keeps reading until ``n`` bytes or an empty read. Each request asks for no more than what is
    still missing, so a bound checked before the call bounds every read it makes. A buffered file
    returns all ``n`` at once, so the common case is one read and no copy; a short-reading source
    fills one ``bytearray`` rather than a list of fragments, and that buffer is returned uncopied.

    The flag is True only once an empty read has been seen, so a caller decides end of stream from
    the reads themselves rather than from the length of what came back."""
    first = _read_once(src, n, what)
    if len(first) == n:
        return first, False
    if not first:
        return first, True
    buf = bytearray(first)
    while len(buf) < n:
        chunk = _read_once(src, n - len(buf), what)
        if not chunk:
            return buf, True
        buf += chunk
    return buf, False


def _read_exact(src: BinaryIO, n: int, what: str) -> bytes | bytearray:
    """Read exactly ``n`` bytes or raise. Only a true end of stream short of ``n`` is a truncated or
    corrupt archive."""
    data, _ = read_up_to(src, n, what)
    if len(data) != n:
        raise BackupCodecError(f"truncated .mfbak archive (short read on {what})")
    return data


def read_header(src: BinaryIO) -> ArchiveHeader:
    """Parse + validate the magic/version/header at the front of ``src``, returning the
    :class:`ArchiveHeader`. Does NOT decrypt — used by the key-fingerprint precheck (AC-5) to read the
    ``key_id`` before attempting any decryption."""
    return _read_header(src)[0]


def _read_header(src: BinaryIO) -> tuple[ArchiveHeader, bytes]:
    """:func:`read_header`, also returning the header bytes as read, which the frames' AAD hashes."""
    magic = _read_exact(src, len(MAGIC), "magic")
    if magic != MAGIC:
        raise BackupCodecError("not a .mfbak archive (bad magic)")
    version = _read_exact(src, 1, "version")[0]
    if version not in READABLE_VERSIONS:
        # A future mfbak v2 must not be mis-read as v1 — fail closed (mirrors store/crypto's version
        # dispatch). ADR 0048's cold-seed reader checks this to refuse an archive it can't interpret.
        raise BackupCodecError(
            f"unsupported .mfbak format version {version}; this build reads versions "
            f"{sorted(READABLE_VERSIONS)}"
        )
    (hdrlen,) = _U32.unpack(_read_exact(src, _U32.size, "header length"))
    # BEFORE the read, not inside _read_exact: that helper also serves the 6-byte magic and the
    # 12-byte nonce, whose lengths are ours and fixed. Only the call sites fed an ATTACKER-DECLARED
    # uint32 need a bound, and the bound each one needs is different.
    if hdrlen > MAX_HEADER_BYTES:
        raise BackupCodecError(
            f"malformed .mfbak header (declared length {hdrlen} exceeds the {MAX_HEADER_BYTES}-byte "
            "maximum)"
        )
    header_bytes = bytes(_read_exact(src, hdrlen, "header"))
    # No chain (BACKLOG #2085), and bytes that are not UTF-8, or JSON nested past the decoder, are the
    # same refusal: neither is a JSONDecodeError, so both used to escape this arm.
    obj, refused = json_loads_or_refusal(header_bytes)
    if refused is not None:
        raise BackupCodecError("malformed .mfbak header (bad JSON)")
    if not isinstance(obj, dict):
        raise BackupCodecError("malformed .mfbak header (not an object)")
    try:
        header = ArchiveHeader(
            format_version=_header_int(obj, "format_version"),
            alg=str(obj["alg"]),
            key_id=str(obj["key_id"]),
            chunk_size=_header_int(obj, "chunk_size"),
            salt=_header_salt(obj, version),
        )
    except (KeyError, TypeError, ValueError) as exc:
        raise BackupCodecError("malformed .mfbak header (missing/invalid field)") from exc
    if header.format_version != version:
        # The frames' AAD hashes the JSON copy as read, and the version byte is not in it; a
        # disagreement is a tampered prefix.
        raise BackupCodecError(
            f"malformed .mfbak header (format_version {header.format_version} != version byte "
            f"{version})"
        )
    if header.alg != ALG_AES_256_GCM:
        raise BackupCodecError(
            f"unsupported .mfbak archive algorithm {header.alg!r}; this build supports AES-256-GCM only"
        )
    # See MAX_CHUNK_SIZE: this bound is what stops a declared 4 GiB chunk_size from licensing a 4 GiB
    # frame read further down, while the header carrying it is still unauthenticated.
    if not 0 < header.chunk_size <= MAX_CHUNK_SIZE:
        raise BackupCodecError(
            f"malformed .mfbak header (chunk_size must be in 1..{MAX_CHUNK_SIZE} bytes, got "
            f"{header.chunk_size})"
        )
    # The writer emits exactly header.to_json_bytes(); any other spelling of the same fields is
    # refused here, so a re-spelled header is a header refusal rather than a tag failure, and a
    # caller of read_header alone (the key precheck) sees only the writer's own form.
    if header_bytes != header.to_json_bytes():
        raise BackupCodecError("malformed .mfbak header (not in the form this format writes)")
    return header, header_bytes


def archive_key_id(path: str | Path) -> str:
    """Read just the ``.mfbak`` header from ``path`` and return its ``key_id`` fingerprint — for the
    pre-decryption key-availability check (ADR 0049 AC-5: compare to the resolved key BEFORE decrypting,
    so a missing/wrong key is a clean ``KEY_MISMATCH``, not an opaque AEAD-tag failure)."""
    with open(path, "rb") as fh:
        return read_header(fh).key_id


def _open_frame(
    aes: AESGCM, nonce: bytes | bytearray, ct: bytes | bytearray, aad: bytes
) -> bytes | None:
    """One frame's plaintext, or ``None`` when its GCM tag does not authenticate under ``aad``."""
    from cryptography.exceptions import InvalidTag

    try:
        return aes.decrypt(nonce, ct, aad)
    except InvalidTag:
        return None


def _frame_refusal(
    aes: AESGCM,
    nonce: bytes | bytearray,
    ct: bytes | bytearray,
    header_digest: bytes,
    frame_index: int,
    read_as_final: bool,
) -> str:
    """Why frame ``frame_index`` failed its tag when read with ``final=read_as_final``. On this
    failure path alone the other flag is tried, so the refusal can say what an operator needs: a
    frame that authenticates as non-final where the stream ends is a truncated archive, and a final
    frame with bytes after it has trailing bytes. Anything else is corrupt, tampered, or under the
    wrong key."""
    other = _aad(header_digest, frame_index, final=not read_as_final)
    if _open_frame(aes, nonce, ct, other) is not None:
        if read_as_final:
            return "truncated .mfbak archive (no final frame)"
        return "trailing bytes after the final .mfbak frame (tampered archive)"
    return (
        f"authentication failed on frame {frame_index} (corrupt/tampered/truncated archive, "
        "or the wrong key)"
    )


def decrypt_stream(
    src: BinaryIO, dst: BinaryIO, key: bytes, *, max_plaintext_bytes: int | None = None
) -> ArchiveHeader:
    """Decrypt the ``.mfbak`` stream ``src`` into the plaintext (tar) stream ``dst`` under ``key``,
    returning the parsed header. Re-derives the monotonic frame counter and requires the AAD-bound
    ``final`` terminator, so a reordered/dropped/truncated chunk **fails the GCM tag**
    (``BackupCodecError``), and bytes after the final frame are refused. A frame from another
    archive that shares the header, placed at its own index, is not refused; see the module
    docstring. A changed header is refused or fails closed, at least: by
    :func:`read_header` before any decrypt when it is re-spelled, its ``alg`` is not AES-256-GCM,
    its ``format_version`` differs from the version byte, or its ``chunk_size`` is out of range;
    as a key mismatch when its ``key_id`` changed; by the frame-length bound when a lowered
    ``chunk_size`` is below a real frame; and at the tag, which covers the header bytes as read.
    A non-final frame that authenticates but does not hold exactly ``chunk_size`` bytes is refused,
    an empty one included, so the number of frames read is bounded by the plaintext they carry.
    Each frame's plaintext is written to ``dst`` once that frame authenticates, before the next
    frame's length and ciphertext are read, so a refusal can leave earlier frames' plaintext in
    ``dst``: discard ``dst`` on any error.

    Raises :class:`BackupKeyMismatch` when the header ``key_id`` does not match ``key`` — checked first,
    so a wrong key is a clean early error, not an opaque tag failure.

    ``max_plaintext_bytes`` caps the CUMULATIVE plaintext written to ``dst`` (``None`` = uncapped). It is
    a **caller-supplied parameter and not a constant of this module**, deliberately: the ceiling a
    restore wants is the restore's own extract budget, which lives one layer up in ``pipeline/``, and
    ``store/`` may not import ``pipeline/`` — the dependency direction is one-way. Reaching upward for
    that constant would invert it; re-declaring the same number down here would fork it. The bound is
    checked BEFORE each write, so an over-cap archive never lands a byte past the ceiling."""
    _validate_key(key)
    header, header_bytes = _read_header(src)
    expected_kid = key_fingerprint(key)
    # Constant-time (ASVS 11.2.4, BACKLOG #1167). `expected_kid` is a one-way fingerprint of the key
    # and is public (the header carries it, and the refusal below prints it), so this hides no
    # secret. It keeps a short-circuit `!=` off a key-derived value, which is what 11.2.4 asks.
    if not constant_time_equal(header.key_id, expected_kid):
        raise BackupKeyMismatch(
            f"the resolved store key (key_id={expected_kid}) does not match the archive's key "
            f"(key_id={header.key_id}); the DR site must hold the same DEK to restore (ADR 0049)"
        )
    # The bytes as read, so the binding does not rest on the canonical-form check alone.
    header_digest = hashlib.sha256(header_bytes).digest()
    aes = _frame_aes(header, key)
    # AESGCM appends EXACTLY _TAG_BYTES to a chunk of at most chunk_size, so this bound is exact and
    # holds no slack. The min() is redundant WHILE read_header caps chunk_size, and it is kept anyway:
    # it makes this read's bound provable from the line itself rather than from a check twenty lines
    # away, so the frame read stays bounded even if that check is ever loosened or moved.
    max_ctlen = min(header.chunk_size, MAX_CHUNK_SIZE) + _TAG_BYTES
    frame_index = 0
    written = 0
    # The byte read past each frame to see whether the stream ends there, which is the first byte
    # of the next frame's nonce when it does not.
    ahead: bytes | bytearray = b""
    while True:
        nonce = ahead + _read_exact(src, _NONCE_BYTES - len(ahead), "frame nonce")
        (ctlen,) = _U32.unpack(_read_exact(src, _U32.size, "frame length"))
        # Both halves BEFORE the read: a declared length is rejected rather than allocated, and this
        # is still pre-authentication -- ct has no tag checked against it until aes.decrypt below.
        if not _TAG_BYTES <= ctlen <= max_ctlen:
            raise BackupCodecError(
                f"malformed .mfbak frame (declared ciphertext length {ctlen} outside "
                f"{_TAG_BYTES}..{max_ctlen} for a {header.chunk_size}-byte chunk)"
            )
        ct = _read_exact(src, ctlen, "frame ciphertext")
        # A frame is read as the final one when the stream ends right after it, and as a non-final
        # one otherwise, so an authentic frame takes ONE decrypt, under the AAD its position names
        # (ASVS 11.2.4, BACKLOG #1167). The number of decrypts on success is then the number of
        # frames, which the file's length already shows. Within one archive, a cut after a
        # non-final frame reads that frame as final, and bytes appended after the final frame read
        # it as non-final, so each fails the tag here.
        ahead, _ = read_up_to(src, 1, "frame boundary")
        this_final = not ahead
        plaintext = _open_frame(aes, nonce, ct, _aad(header_digest, frame_index, final=this_final))
        if plaintext is None:
            raise BackupCodecError(
                _frame_refusal(aes, nonce, ct, header_digest, frame_index, this_final)
            )
        # The writer fills every frame but the last to chunk_size, so a shorter non-final frame is
        # not its output. An empty one would also add a frame that never advances the plaintext
        # ceiling below, so a key holder could append them without end.
        if not this_final and len(plaintext) != header.chunk_size:
            raise BackupCodecError(
                f"malformed .mfbak frame {frame_index} (a non-final frame holds {len(plaintext)} "
                f"bytes, not the {header.chunk_size}-byte chunk size every frame but the last holds)"
            )
        if max_plaintext_bytes is not None and written + len(plaintext) > max_plaintext_bytes:
            raise BackupCodecError(
                f"the .mfbak archive decrypts to more than the caller's {max_plaintext_bytes}-byte "
                f"plaintext ceiling (stopped at frame {frame_index})"
            )
        dst.write(plaintext)
        written += len(plaintext)
        # Not kept alive across the next frame's read.
        del ct, plaintext
        if this_final:
            # The stream ended right after this frame, so nothing trails the terminator.
            break
        frame_index += 1
    return header
