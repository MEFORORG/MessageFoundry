# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""Integrity seals for the store's authority rows (BACKLOG #2592).

A **seal** is an HMAC-SHA256 over a typed encoding of one row, stored in the row as::

    mfseal:v1:<key id>:<hex mac>

Under a ``vault_transit`` store the seal is instead Transit's own HMAC, under the audit key, of
a SHA-256 digest of that encoding, stored as ``mfseal:v1:<key id>:vault:v<N>:<base64>`` with a key id
derived from the key's mount and name (:class:`TransitRowSealer`, ADR 0217); no seal key enters the
heap.

It is a MAC, not a ciphertext. An ``mfenc:`` value is a sealed CELL (encrypted); an ``mfseal:`` value
is a sealed ROW (authenticated). The row stays readable plaintext; the seal makes a change to it that
was not made through the store's own write helper detectable by any process that holds the key.

**Except a rollback** (BACKLOG #3510). A seal covers one record and nothing outside it counts the
record's versions, so an earlier copy that the helper sealed, put back whole with its seal (and, for
a user, its role rows), verifies. That restores whatever the copy held: a removed role, an old
password, a cleared lockout. The seal proves a record was written by the helper, not that it is the
latest one.

**Whose key.** The seal key is derived from the store key's authorization root and the store id
(:func:`~messagefoundry.store.crypto.derive_row_seal_key`). The key id in a stored seal is a one-way
digest of that derived key, so it changes when either input changes. A process with no in-process
root has no :class:`RowSealer`. A keyless store then writes and checks no seals; a
``vault_transit`` store seals through Transit instead, with :class:`TransitRowSealer` (ADR 0217).

**One encoder.** :func:`seal_bytes` writes a scheme tag, the row's kind, and then each field as its
name, a one-byte type and its value, every part length-prefixed. So ``None``, the empty string and the
text ``"None"`` encode differently, and a seal of one kind never verifies as another. Floats are
encoded with :meth:`float.hex`, which is exact, so a value that round-trips through a ``REAL`` /
``DOUBLE PRECISION`` / ``FLOAT`` column seals identically on every backend. ``-0.0`` encodes as
``0.0`` does, for every caller of the encoder, because a SQLite ``REAL`` column reads ``-0.0`` back
as ``0.0``; that one change to v1 predates any deployment. :meth:`RowSealer.seal` and
:meth:`TransitRowSealer.seal_async` raise :class:`NonFiniteSealValueError` when a field is a float
that is not finite. :func:`seal_bytes` itself encodes one without refusing it, so a check over a
row someone set to such a value fails rather than raises. Other callers of :func:`seal_bytes`, at
least the store's ``passkey_digest``, encode one without refusing it too (BACKLOG #6717).
"""

from __future__ import annotations

import asyncio
import base64
import binascii
import contextvars
import functools
import hashlib
import hmac
import logging
import math
import threading
import time
from collections.abc import AsyncIterator, Callable, Hashable, Iterable, Mapping, Sequence
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from types import MappingProxyType
from typing import Any, Final, Protocol

from messagefoundry.controlchars import scrub_control_chars
from messagefoundry.store.crypto import (
    _KEY_ID_LEN,
    BATCH_MAX_CHARS,
    BATCH_MAX_ITEMS,
    NO_STORE_ID,
    BatchCipher,
    Cipher,
    CipherError,
    CipherUnavailableError,
    b64_chars,
    batch_chars,
    cell_aad,
    cipher_blocks_on_io,
    derive_row_seal_key,
    encrypt_many,
    row_seal_key_id,
)
from messagefoundry.store.crypto import (
    TransitSealRefused as TransitSealRefused,
)
from messagefoundry.store.keyprovider_vault import is_vault_timeout_reply
from messagefoundry.subject_checksum import shorten_with_checksum

log = logging.getLogger(__name__)

#: The marker every stored seal starts with. Versioned, so a later format is an added version and
#: never a silent change to what an existing seal means. The module docstring, *One encoder*, names
#: the one change to v1 that predates any deployment.
SEAL_PREFIX: Final = "mfseal:v1:"

#: The kind a session row is sealed under. Each sealed table has its own kind.
SESSION_KIND: Final = "session"

#: The kind a user's authorization record is sealed under: the ``users`` row, the account's
#: ``user_roles`` rows and a digest of its passkeys, under one seal.
USER_KIND: Final = "user"

#: The kind a ``roles`` row is sealed under: one seal per role definition, over the whole row.
ROLE_KIND: Final = "role"

#: The kind a directory map is sealed under: one seal per map, over its sorted pairs, stored in
#: ``authority_set_seal``. The map's name is inside the sealed bytes, so one map's seal never
#: verifies for another.
ADSET_KIND: Final = "adset"

#: The kind a ``pending_approvals`` row is sealed under: one seal per dual-control request, over
#: the whole row, so its captured params and its requester id are bound to the request.
APPROVAL_KIND: Final = "approval"

#: The kind a rejected request's tombstone seal is computed under (BACKLOG #3638): the seal a
#: Reject writes on a ``pending_approvals`` row that failed its own seal. A kind of its own, so a
#: tombstone never verifies as an approval seal and never vouches for the row's other columns.
APPROVAL_TOMBSTONE_KIND: Final = "approval_tombstone"

#: The label a passkey digest is computed under. Not a seal kind: the digest is a plain SHA-256 that
#: the user seal covers, so it needs no key of its own.
PASSKEYS_LABEL: Final = "passkeys"

# Leads every encoding, so a seal can never be mistaken for a MAC over some other construction.
_SCHEME: Final = b"mfseal/v1"

# One type byte per encodable value type.
_TYPE_NONE: Final = b"N"
_TYPE_BOOL: Final = b"T"
_TYPE_INT: Final = b"I"
_TYPE_FLOAT: Final = b"F"
_TYPE_STR: Final = b"S"
_TYPE_BYTES: Final = b"B"

_MAC_HEX_LEN: Final = 64  # HMAC-SHA256, hex


class NonFiniteSealValueError(ValueError):
    """Raised for a float that is a NaN or an infinity in a sealed field (BACKLOG #6717): when a
    seal is made over one, and by a keyless SQLite store, which makes no seal, when one of its
    checked writes brings in a new one (``_refuse_new_non_finite`` in ``store.py``; at least the
    revoke statements that set ``revoked_at`` and the approval tombstone's ``decided_at`` are not
    checked).

    SQLite stores a NaN as ``NULL``: a ``NOT NULL`` column refuses the write, and a nullable one
    reads back ``None``. On a keyed store the seal would then fail the next read as if the row had
    been changed; on a keyless store the value would change silently. An infinity round-trips, but
    no sealed field means anything by one, so it is refused with the NaN.
    Its own type, so a caller can tell it from the ``ValueError`` a malformed field pair raises
    when it is unpacked. It is raised before any field is encoded, so a row that also holds a value
    the encoder cannot read raises this, whatever the field order."""


class RowSealError(Exception):
    """Raised at least when a store write helper read a row whose seal does not verify, and
    refused the write.

    The helper never re-seals such a row, because the next honest write would otherwise turn a
    change made outside the helper into a sealed row. ``args`` are exactly ``(kind, subject)``
    (ADR 0217 (c) step 1, #4739 item 12): ``subject`` is the bounded, readable reference a caller
    builds for the row, such as a stored id or a 12-hex prefix, never a key or a whole token hash,
    so ``repr()``, copy and pickle carry nothing more. Empty where the raising site has no subject to give."""

    def __init__(self, kind: str, subject: str = "") -> None:
        super().__init__(kind, subject)
        self.kind = kind
        self.subject = subject

    def __str__(self) -> str:
        return f"a stored {self.kind} row failed its integrity check and was refused"


class RevokedRowSealError(RowSealError):
    """A session revoke committed, and the row it ended then did not parse when read back
    (BACKLOG #5505). The revoke is not rolled back for it: the row is ended either way, and only
    the read-back is refused. ``args`` are as for :class:`RowSealError`."""

    def __str__(self) -> str:
        return f"a stored {self.kind} row failed its integrity check after it was revoked"


class RowSealUnverifiableError(Exception):
    """A store write helper read a row whose seal Vault transit would not check, and refused the
    write (ADR 0217 (c) step 1).

    A SIBLING of :class:`RowSealError`, never a subclass, so no ``except RowSealError`` runs its
    forged-row fallback (a raw delete, a count) on a row that may be sound and only unverifiable.
    The type is the cause. ``args`` are exactly ``(kind, subject)``, as for :class:`RowSealError`.
    ``stored_version`` and ``probe_version`` are the Transit verdict's two integers, triage detail
    for the audit row (ADR 0217 (a)), kept outside ``args``; 0 where no Transit verdict gave them."""

    def __init__(
        self, kind: str, subject: str = "", *, stored_version: int = 0, probe_version: int = 0
    ) -> None:
        super().__init__(kind, subject)
        self.kind = kind
        self.subject = subject
        self.stored_version = stored_version
        self.probe_version = probe_version

    def __str__(self) -> str:
        return (
            f"the {self.kind} row's integrity seal cannot be verified by Vault transit; the write"
            " was refused"
        )


class RowSealKeyRetiredError(Exception):
    """A store write helper read a SESSION whose seal is genuine but was made under a retired key,
    and did not write over it (owner ruling 2026-11-07 on ADR 0217). Not an integrity failure: the
    session was minted before the key changed. The ruled handling is a quiet end at the callers
    (owner confirmation 2026-11-07), built in slice 1b-iv: every backend's session writer raises
    this type (``session_writer_seal_check`` in ``store.py``), a revoke's kept-session re-stamp
    ends the session with the rest, and ``AuthService``'s stamp and rotation legs end it with
    ``key_changed=True``.

    A sibling of :class:`RowSealError` and :class:`RowSealUnverifiableError`, never a subclass, so
    no Forged fallback runs on it and a catch site that does not name it lets it propagate rather
    than write. ``args`` are exactly ``(kind, subject)``."""

    def __init__(self, kind: str, subject: str = "") -> None:
        super().__init__(kind, subject)
        self.kind = kind
        self.subject = subject

    def __str__(self) -> str:
        return f"the {self.kind} row was sealed under a retired key; the write was not made"


#: How often one failing row is reported again while it keeps being presented, in seconds.
SEAL_FAILURE_REPORT_INTERVAL_SECONDS: Final = 300.0
#: How many failing rows a :class:`SealFailureThrottle` remembers; the oldest is forgotten first.
SEAL_FAILURE_TRACK_MAX: Final = 1024


class SealFailureThrottle:
    """Decides when a row that failed its seal is reported again (BACKLOG #2592): at most once per
    ``interval`` seconds per key, remembering at most ``track_max`` keys, the oldest reported
    forgotten first. The defaults are :data:`SEAL_FAILURE_REPORT_INTERVAL_SECONDS` and
    :data:`SEAL_FAILURE_TRACK_MAX`, and ``clock`` is ``time.monotonic``. One per reporter: the auth
    service and the approval gate each hold one, so both follow one policy. The layered search's
    refusal log holds one with its own interval and bound (BACKLOG #5523 item 27)."""

    __slots__ = ("_clock", "_interval", "_last", "_track_max")

    def __init__(
        self,
        *,
        interval: float = SEAL_FAILURE_REPORT_INTERVAL_SECONDS,
        track_max: int = SEAL_FAILURE_TRACK_MAX,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        # `not >=` refuses a NaN interval too, which would make every call due.
        if not interval >= 0 or track_max < 1:
            raise ValueError("a report throttle needs an interval of 0 or more and track_max >= 1")
        self._interval = interval
        self._track_max = track_max
        self._clock = clock
        self._last: dict[Hashable, float] = {}

    def due(self, key: Hashable) -> bool:
        """Whether ``key`` should be reported now; if so, records that it was."""
        now = self._clock()
        last = self._last.get(key)
        if last is not None and now - last < self._interval:
            return False
        self._last.pop(key, None)
        if len(self._last) >= self._track_max:
            self._last.pop(next(iter(self._last)))
        self._last[key] = now
        return True


def _part(value: bytes) -> bytes:
    return len(value).to_bytes(4, "big") + value


def _encode_value(value: object) -> tuple[bytes, bytes]:
    # bool before int: bool is an int subclass, and True must not encode as the integer 1.
    if value is None:
        return _TYPE_NONE, b""
    if isinstance(value, bool):
        return _TYPE_BOOL, b"1" if value else b"0"
    if isinstance(value, int):
        return _TYPE_INT, str(value).encode("ascii")
    if isinstance(value, float):
        # The module docstring, *One encoder*, says why -0.0 takes 0.0's encoding.
        return _TYPE_FLOAT, (0.0 if value == 0.0 else value).hex().encode("ascii")
    if isinstance(value, str):
        # surrogatepass, so a value a driver decoded with surrogateescape still encodes.
        return _TYPE_STR, value.encode("utf-8", "surrogatepass")
    if isinstance(value, bytes | bytearray):
        return _TYPE_BYTES, bytes(value)
    raise TypeError(f"a row seal cannot encode a value of type {type(value).__name__}")


def seal_bytes(kind: str, fields: Iterable[tuple[str, object]]) -> bytes:
    """The canonical bytes a seal is computed over: the scheme tag, ``kind``, then each
    ``(name, value)`` in the order given. The caller supplies a fixed order (a dataclass's field
    order), so two processes encoding one row agree."""
    return _seal_bytes(kind, fields, finite=False)


def _seal_bytes(kind: str, fields: Iterable[tuple[str, object]], *, finite: bool) -> bytes:
    # ``finite`` is set only where a seal is made (the module docstring says why). The fields are
    # read whole first, so the refusal precedes any encoder error, as NonFiniteSealValueError says.
    if finite:
        fields = tuple(fields)
        if any(isinstance(v, float) and not math.isfinite(v) for _, v in fields):
            raise NonFiniteSealValueError("a row seal refuses a float that is not finite")
    out = [_part(_SCHEME), _part(kind.encode("utf-8"))]
    for name, value in fields:
        type_byte, encoded = _encode_value(value)
        out.append(_part(name.encode("utf-8")) + type_byte + _part(encoded))
    return b"".join(out)


class RowSealer:
    """Seals and checks rows under one derived row-seal key. Construct with :meth:`for_cipher`."""

    __slots__ = ("_key", "_retired", "key_id")

    def __init__(self, key: bytes, *, retired_keys: Iterable[bytes] = ()) -> None:
        self._key = bytes(key)
        #: The non-secret id every seal this sealer writes names.
        self.key_id: str = row_seal_key_id(self._key)
        # The seal keys the retired store keys derive, by id. A session is never accepted under one;
        # they tell a session a retired key genuinely sealed from one nobody sealed. A user record
        # is, through verify_held, until rotate-key re-seals it under the active key.
        self._retired: dict[str, bytes] = {
            row_seal_key_id(k): bytes(k) for k in retired_keys if bytes(k) != self._key
        }

    @classmethod
    def for_cipher(cls, cipher: Cipher, *, store_id: bytes = NO_STORE_ID) -> RowSealer | None:
        """The LOCAL sealer for ``cipher``'s authorization root and ``store_id``, or ``None`` when
        the cipher holds no in-process root. A store builds its sealer with
        :func:`row_sealer_for_cipher`, which also covers a Transit cipher."""
        root = cipher.authz_root()
        if root is None:
            return None
        retired = [derive_row_seal_key(r, store_id) for r in cipher.retired_authz_roots()]
        return cls(derive_row_seal_key(root, store_id), retired_keys=retired)

    def sealed_by_retired_key(
        self, kind: str, fields: Iterable[tuple[str, object]], stored: str | None
    ) -> bool:
        """Whether ``stored`` is a valid seal over ``fields`` under a RETIRED key's seal key: a row
        sealed before the store key changed. Such a row is still not accepted; this only lets the
        caller end it quietly rather than report it as an integrity failure."""
        parsed = self._parse(stored)
        key = None if parsed is None else self._retired.get(parsed[0])
        return (
            parsed is not None and key is not None and self._matches(key, kind, fields, parsed[1])
        )

    @staticmethod
    def _parse(stored: object) -> tuple[str, str] | None:
        """``(key id, mac)`` from a stored seal, or ``None`` when it is missing or malformed. A
        value that is not text is malformed: a SQLite column can hand back a number or a blob, and
        that must fail the check, not raise (BACKLOG #6718)."""
        if not isinstance(stored, str) or not stored.startswith(SEAL_PREFIX):
            return None
        key_id, sep, mac = stored[len(SEAL_PREFIX) :].partition(":")
        if not sep or len(mac) != _MAC_HEX_LEN:
            return None
        return key_id, mac

    @staticmethod
    def _matches(key: bytes, kind: str, fields: Iterable[tuple[str, object]], mac: str) -> bool:
        expected = hmac.new(key, seal_bytes(kind, fields), hashlib.sha256).hexdigest()
        # As bytes: compare_digest refuses a str holding non-ASCII, which a stored value may.
        return hmac.compare_digest(mac.encode("utf-8", "surrogatepass"), expected.encode("ascii"))

    def seal(self, kind: str, fields: Iterable[tuple[str, object]]) -> str:
        """The stored seal for a row of ``kind`` holding ``fields``.

        Raises at least what the encoder raises, and :class:`NonFiniteSealValueError` when a float
        is a NaN or an infinity."""
        mac = hmac.new(
            self._key, _seal_bytes(kind, fields, finite=True), hashlib.sha256
        ).hexdigest()
        return f"{SEAL_PREFIX}{self.key_id}:{mac}"

    def verify(self, kind: str, fields: Iterable[tuple[str, object]], stored: str | None) -> bool:
        """Whether ``stored`` is this sealer's seal over ``fields``. A missing, empty or malformed
        seal fails, and so does one that names another key. The MAC compare is constant-time."""
        parsed = self._parse(stored)
        return (
            parsed is not None
            and parsed[0] == self.key_id
            and self._matches(self._key, kind, fields, parsed[1])
        )

    def verify_held(
        self, kind: str, fields: Iterable[tuple[str, object]], stored: str | None
    ) -> bool:
        """Whether ``stored`` is a seal over ``fields`` under the key it names, when that key is the
        active one or a retired one this process holds.

        For the records that outlive a key change: a user, which ``rotate-key`` re-seals under the
        active key and which must keep resolving until it has. A session's READ check never uses
        this; its seal verifies under the active key alone (:meth:`verify`). The write path's
        :func:`require_seal_for_write` does, for both, and tells a retired-key session apart."""
        parsed = self._parse(stored)
        if parsed is None:
            return False
        key = self._key if parsed[0] == self.key_id else self._retired.get(parsed[0])
        return key is not None and self._matches(key, kind, fields, parsed[1])

    def is_active(self, stored: str | None) -> bool:
        """Whether ``stored`` names the active key. Says nothing about whether it verifies."""
        parsed = self._parse(stored)
        return parsed is not None and parsed[0] == self.key_id

    def names_unheld_key(self, stored: object) -> bool:
        """Whether ``stored`` is a well-formed seal naming a key that is neither the active key nor
        a retired key this sealer holds (vault BACKLOG #5635). Says nothing about whether it
        verifies, since no key here could check it.

        ``rotate-key`` asks this of each row its re-seal passes left as they were: such a row may
        be genuine and sealed under a retired key the run was not given, so the run stops short
        until a run that holds that key re-seals it. A row whose seal names a key this sealer
        holds, or that is malformed, answers ``False``; :class:`ResealOutcome` says what such a
        row may be. A key id that is not one
        :func:`row_seal_key_id` could return is malformed."""
        parsed = self._parse(stored)
        if parsed is None or parsed[0] == self.key_id or parsed[0] in self._retired:
            return False
        # Only an id a key could have: row_seal_key_id's lower-case hex digest prefix. Any other
        # text no writer made, so it is a malformed seal and must not hold a rotation open.
        key_id = parsed[0]
        return len(key_id) == _KEY_ID_LEN and all(c in "0123456789abcdef" for c in key_id)

    # The awaited forms (ADR 0217 slice 1, the async seal seam), so one call site can serve this
    # sealer and :class:`TransitRowSealer`. No I/O: each answers in the calling coroutine.

    async def seal_async(self, kind: str, fields: Iterable[tuple[str, object]]) -> str:
        """:meth:`seal`, awaitable."""
        return self.seal(kind, fields)

    async def verify_async(
        self,
        kind: str,
        fields: Iterable[tuple[str, object]],
        stored: str | None,
        *,
        fresh: bool = False,
    ) -> bool:
        """:meth:`verify`, awaitable. ``fresh`` is accepted so one call site serves both sealers;
        this sealer keeps no cache, so every answer is already fresh."""
        return self.verify(kind, fields, stored)

    async def verify_held_async(
        self,
        kind: str,
        fields: Iterable[tuple[str, object]],
        stored: str | None,
        *,
        fresh: bool = False,
    ) -> bool:
        """:meth:`verify_held`, awaitable. ``fresh`` is accepted so one call site serves both sealers;
        this sealer keeps no cache, so every answer is already fresh."""
        return self.verify_held(kind, fields, stored)

    async def sealed_by_retired_key_async(
        self, kind: str, fields: Iterable[tuple[str, object]], stored: str | None
    ) -> bool:
        """:meth:`sealed_by_retired_key`, awaitable."""
        return self.sealed_by_retired_key(kind, fields, stored)


# --- The Transit row sealer (ADR 0217, "The four answers, defined once") ---------------------------
#
# Every backend builds it for a vault_transit cipher through row_sealer_for_cipher (ADR 0217 slice
# 1b-iii), so a vault_transit store seals and checks its authority rows through Transit, and the
# engine probes it at start.


class TransitSealUnavailableError(Exception):
    """A Transit call for a row seal did not complete, or did not answer as Transit answers: the
    **Outage** answer. Not an integrity failure: the row may be sound. It refuses the request or
    rolls the write back, ends nothing, and records no seal failure, with at least two exceptions
    the owner ruled on 2026-11-08 (ADR 0217, *Build rulings, 2026-11-08*). At a session rotation it
    ends the session ("Revoke both"). In the session loader's retired-key lookup it ends the
    session and records a seal failure ("Revoke, then report").

    Deliberately neither a :class:`~messagefoundry.store.crypto.CipherError` nor a
    :class:`RowSealError` (ADR 0217 (c) step 2), so no ``except CipherError`` and no forged-row
    fallback catches it. Raised outside any handler, so it chains nothing, and its text is fixed:
    never row data, a token hash or Vault's text. Its ``args`` are empty, so copy and pickle
    rebuild it.

    :attr:`unreachable` is True when the failed call met a connection error, a timeout, or a
    gateway or server timeout reply (HTTP 408 or 504): the backend's error chains an ``OSError``,
    as the Transit client's connection errors and timeouts are, or an error
    :func:`~messagefoundry.store.keyprovider_vault.is_vault_timeout_reply` reads as one of those
    replies. A caller that would make another Transit call only to record the refusal reads it to
    skip that call rather than wait out the same timeout again (vault BACKLOG #8202)."""

    #: Whether the call met a connection error, a timeout, or a gateway or server timeout reply
    #: (HTTP 408 or 504); set per instance by the sealer, False by default, so an instance built
    #: anywhere else claims nothing.
    unreachable: bool = False

    def __str__(self) -> str:
        return "a row seal could not be made or checked through Vault transit"


def _vault_gave_no_reply(error: BaseException) -> bool:
    """Whether ``error``'s cause chain holds a connection error, a timeout, or a gateway or server
    timeout reply (HTTP 408 or 504): an ``OSError`` (``requests``' connection errors and timeouts
    are ``OSError``), or an error
    :func:`~messagefoundry.store.keyprovider_vault.is_vault_timeout_reply` reads as one of those
    replies (a gateway in front of a hung Vault answers so). Not one Vault answered with any other
    failure. Walks ``__cause__`` then ``__context__``, each link once."""
    seen: set[int] = set()
    link: BaseException | None = error
    while link is not None and id(link) not in seen:
        if isinstance(link, OSError) or is_vault_timeout_reply(link):
            return True
        seen.add(id(link))
        link = link.__cause__ if link.__cause__ is not None else link.__context__
    return False


class TransitSealUnverifiableError(Exception):
    """A well-formed row seal that Transit refused to check while its active key still answers:
    the **Unverifiable** answer. A planted version, a node that lags a rotation and a retired
    version all give this reply, and it cannot tell them apart, so it denies like a forged seal.

    Neither a :class:`~messagefoundry.store.crypto.CipherError` nor a :class:`RowSealError`.
    ``args`` are exactly ``(kind, stored_version, probe_version)``: the row kind and two integers
    of at most ten digits parsed from Transit-shaped strings, triage detail that no decision reads
    (ADR 0217 (a)). Raised outside any handler; its text is fixed."""

    def __init__(self, kind: str, stored_version: int, probe_version: int) -> None:
        super().__init__(kind, stored_version, probe_version)
        self.kind = kind
        self.stored_version = stored_version
        self.probe_version = probe_version

    def __str__(self) -> str:
        return f"the {self.kind} row's integrity seal cannot be verified by Vault transit"


class TransitSealBackend(Protocol):
    """The three Transit calls the sealer makes. Each blocks; the sealer runs it in a worker thread
    so a seal or a check never blocks the event loop (CLAUDE.md section 6). Each returns Transit's
    raw value, and the sealer checks its shape.
    :class:`~messagefoundry.store.crypto_transit.TransitCipher` is the implementation."""

    @property
    def seal_key_name(self) -> str:
        """The active Transit key seals are made under. A name, never key material."""
        ...

    @property
    def seal_mount(self) -> str:
        """The Transit mount the key lives on."""
        ...

    def seal_hmac(self, digest: bytes) -> object:
        """Transit's ``hmac`` of ``digest`` under the active key's latest version. The three
        calls raise :class:`~messagefoundry.store.crypto.CipherError` for a Vault failure, and
        :class:`~messagefoundry.store.crypto.TransitSealRefused` for an HTTP 400 or 403. On this
        call and the probe the sealer reads either as an Outage; on ``verify`` a refusal is
        classified (*The four answers*). Any other exception is a defect."""
        ...

    def verify_seal_hmac(self, key_name: str, digest: bytes, mac: str) -> object:
        """Transit's ``verify`` of ``mac`` over ``digest`` under ``key_name`` at the version ``mac``
        names, its raw ``valid``. Raises :class:`~messagefoundry.store.crypto.TransitSealRefused`
        for an HTTP 400 or 403."""
        ...

    def seal_probe(self) -> object:
        """Transit's ``hmac`` over a fixed input under the active key's latest version."""
        ...


#: Leads every Transit seal input's SHA-256 preimage, so a seal input is never the digest of
#: another row-seal encoding that lacks it. It does NOT keep a row seal apart from another MAC
#: under the same Transit key: Transit receives only the 32-byte digest, never this label, so that
#: separation holds only while no other caller asks Transit to MAC a bare 32-byte value under the
#: audit key. A caller that does, over a value someone else chooses, can mint row seals; this
#: module does not check that none does. The start probe here is one such caller, over a fixed
#: digest nobody chooses (``_START_PROBE_DIGEST``), so its MAC is no row's seal.
_TRANSIT_SEAL_LABEL: Final = b"mefor/row-seal/transit/v1"
#: The digest length a well-formed Transit seal's MAC decodes to: SHA-256's.
_TRANSIT_DIGEST_LEN: Final = 32
_TRANSIT_MAC_PREFIX: Final = "vault:v"
_TRANSIT_VERSION_MAX_DIGITS: Final = 10
#: How long one Holds, Forged or Unverifiable answer is reused, in seconds. Within every
#: ``session_idle_timeout_minutes`` setting, which counts whole minutes.
TRANSIT_SEAL_CACHE_TTL_SECONDS: Final = 60.0
#: How many answers the cache holds; the oldest is dropped first.
TRANSIT_SEAL_CACHE_MAX: Final = 4096
# Cached answers. An Outage is never cached.
_HOLDS: Final = "holds"
_FORGED: Final = "forged"
_UNVERIFIABLE: Final = "unverifiable"


#: The most Transit calls in flight at once on this pool, process-wide. They run on this pool, not
#: asyncio's default executor, so a slow Vault cannot fill the default executor with seal checks.
#: The row sealer's own calls use it, through ``_in_transit_pool``, and so do the store cipher
#: calls routed through :func:`cipher_call` under a cipher that blocks on I/O (BACKLOG #3929): a
#: seal check can queue behind single cell encrypts and decrypts. A bulk walk, one call that
#: makes many round trips, goes to the bulk pool instead (:func:`cipher_bulk_call`), so it never
#: holds a thread of this one. A store path that hands a Transit call to ``asyncio.to_thread``
#: itself still uses the default executor. The
#: queue past the bound has no deadline, so a check waits for a free thread for as long as the
#: calls ahead of it take, each bounded by the Vault client's own timeout; a thread whose caller
#: was cancelled finishes its call, and interpreter exit waits for it.
TRANSIT_SEAL_WORKERS: Final = 8
#: The prefix every seal pool thread's name starts with.
TRANSIT_SEAL_THREAD_PREFIX: Final = "mefor-transit-seal"
#: The bulk pool's size when ``[store].transit_bulk_workers`` is not set (BACKLOG #3929). A
#: judgement, not a measurement: small, so concurrent bulk walks cannot hold many Vault round trips
#: at once, and more than one, so one long walk does not queue every other.
TRANSIT_BULK_WORKERS_DEFAULT: Final = 2
#: The largest bulk pool size the setting accepts.
TRANSIT_BULK_WORKERS_MAX: Final = 64
#: The prefix every bulk pool thread's name starts with.
TRANSIT_BULK_THREAD_PREFIX: Final = "mefor-transit-bulk"


class _LazyPool:
    """A thread pool built on first use, so a process that never calls Transit builds none, and
    detached by :func:`shutdown_transit_pools`, after which the next use builds a new one."""

    def __init__(self, size: int, prefix: str) -> None:
        self.size = size
        self._prefix = prefix
        self._lock = threading.Lock()
        self._pool: ThreadPoolExecutor | None = None
        self._built_size = 0

    def get(self) -> ThreadPoolExecutor:
        with self._lock:
            if self._pool is None:
                self._pool = ThreadPoolExecutor(
                    max_workers=self.size, thread_name_prefix=self._prefix
                )
                self._built_size = self.size
            return self._pool

    def resize(self, size: int) -> int | None:
        """Set the size of the next pool built; the size of the one already built, if any."""
        with self._lock:
            self.size = size
            return None if self._pool is None else self._built_size

    def detach(self) -> ThreadPoolExecutor | None:
        with self._lock:
            pool, self._pool = self._pool, None
            return pool


_SEAL_POOL: Final = _LazyPool(TRANSIT_SEAL_WORKERS, TRANSIT_SEAL_THREAD_PREFIX)
_BULK_POOL: Final = _LazyPool(TRANSIT_BULK_WORKERS_DEFAULT, TRANSIT_BULK_THREAD_PREFIX)


def _transit_pool() -> ThreadPoolExecutor:
    return _SEAL_POOL.get()


def _transit_bulk_pool() -> ThreadPoolExecutor:
    return _BULK_POOL.get()


def checked_transit_bulk_workers(value: object) -> int:
    """``value`` as a bulk pool size, or :class:`ValueError` when it is not an int from 1 to
    :data:`TRANSIT_BULK_WORKERS_MAX`. A bool is refused, though Python counts it as an int. The
    settings load refuses the same values first; this holds for a caller that skips it."""
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"the Transit bulk pool size must be an int, not {type(value).__name__}")
    if not 1 <= value <= TRANSIT_BULK_WORKERS_MAX:
        raise ValueError(f"the Transit bulk pool size must be from 1 to {TRANSIT_BULK_WORKERS_MAX}")
    return value


def configure_transit_bulk_workers(value: object) -> None:
    """Size the bulk pool (``[store].transit_bulk_workers``), refusing what
    :func:`checked_transit_bulk_workers` refuses. The pool is process-wide: one already built
    keeps its size until :func:`shutdown_transit_pools`, the next one built takes this one, and a
    WARNING says so when the two differ."""
    checked = checked_transit_bulk_workers(value)
    built = _BULK_POOL.resize(checked)
    if built is not None and built != checked:
        log.warning(
            "the Transit bulk pool already runs %d threads; transit_bulk_workers = %d takes effect "
            "when the pools are next built, after the last engine in this process stops",
            built,
            checked,
        )


class _Join:
    """One pool's join, run in a daemon thread of its own, never in asyncio's default executor,
    which slow Transit calls made through :func:`asyncio.to_thread` may fill. ``ended`` is set
    once the join returns or raises; ``joined`` says whether it returned."""

    def __init__(self, pool: ThreadPoolExecutor) -> None:
        self.ended = asyncio.Event()
        self.joined = False
        self._pool = pool
        self._loop = asyncio.get_running_loop()
        threading.Thread(target=self._run, name="mefor-transit-pool-join", daemon=True).start()

    def _run(self) -> None:
        loop, ended = self._loop, self.ended
        try:
            self._pool.shutdown(wait=True)
            self.joined = True
        except Exception:  # noqa: BLE001 - logged, and read as not drained; told in the finally
            log.exception("a Transit pool's threads could not be joined")
        finally:
            try:
                loop.call_soon_threadsafe(ended.set)
            except RuntimeError as exc:  # the loop closed first, so nobody waits for this any more
                log.info("a Transit pool ended after its event loop closed: %s", exc)


async def shutdown_transit_pools(timeout: float | None = None) -> bool:
    """Shut down the seal pool and the bulk pool; each is built again on its next use. Returns
    whether every call they held finished within ``timeout`` seconds (None waits for them all).

    Neither pool takes a new call once detached here. A call queued and not yet started is
    cancelled, so it never runs after its store closed, and its caller gets
    :class:`asyncio.CancelledError`. A call already running finishes: a bulk call can make many
    round trips, each bounded only by the Vault client's own timeout, so the wait for them is
    bounded here, never the calls. One still running past ``timeout`` keeps its thread, and
    interpreter exit waits for it. The wait runs in a thread of its own per pool, so the event
    loop keeps serving. A call handed to a pool while the detach runs can be refused, which reads
    as an outage (:class:`~messagefoundry.store.crypto.CipherUnavailableError`); a later one gets a
    new pool. A process with more than one user of the pools releases them through
    :class:`TransitPoolLease` instead, so the last user's release is the one that shuts them."""
    return await _drain_pools(_detach_pools(), timeout)


def _detach_pools() -> list[ThreadPoolExecutor]:
    """Detach both pools and stop each taking calls, its queued ones cancelled; the next use of
    either builds a new one."""
    pools = [pool for pool in (_SEAL_POOL.detach(), _BULK_POOL.detach()) if pool is not None]
    for pool in pools:
        pool.shutdown(wait=False, cancel_futures=True)
    return pools


async def _drain_pools(pools: list[ThreadPoolExecutor], timeout: float | None) -> bool:
    """Whether the calls still running on ``pools``, already detached, end within ``timeout``. A
    ``timeout`` of 0 or less waits for nothing, and is False where there were pools; so is a join
    that raised, since it never confirmed the threads ended."""
    if not pools:
        return True
    if timeout is not None and timeout <= 0:
        return False
    # Drained at once, so the wait is for the slower pool, not for the sum of both.
    joins = [_Join(pool) for pool in pools]
    try:
        async with asyncio.timeout(timeout):
            for join in joins:
                await join.ended.wait()
    except TimeoutError:
        return False
    return all(join.joined for join in joins)


_leases_lock: Final = threading.Lock()
_leases = 0


class TransitPoolLease:
    """One user's hold on the process-wide Transit pools, such as an engine and its store
    (BACKLOG #3929). The pools are shut down only when the last lease is released, so one user's
    stop never detaches pools another user's calls still run on."""

    def __init__(self) -> None:
        global _leases
        with _leases_lock:
            _leases += 1
        self._held = True

    async def release(self, timeout: float | None = None) -> bool:
        """Release this lease, once; later calls do nothing. Where it was the last, shut the
        pools down as :func:`shutdown_transit_pools` does and return what it returns; else True,
        since nothing was waited for."""
        global _leases
        with _leases_lock:
            if not self._held:
                return True
            self._held = False
            _leases -= 1
            # Detached under the lock, so a lease taken after this decision gets new pools and
            # never a pool this release is shutting down.
            pools = _detach_pools() if _leases == 0 else []
        return await _drain_pools(pools, timeout)


async def _in_pool[**P, T](
    pool: Callable[[], ThreadPoolExecutor],
    call: Callable[P, T],
    /,
    *args: P.args,
    **kwargs: P.kwargs,
) -> T:
    """``call(*args, **kwargs)`` on ``pool()``, in a copy of the caller's context as
    :func:`asyncio.to_thread` runs it."""
    context = contextvars.copy_context()
    loop = asyncio.get_running_loop()
    bound = functools.partial(context.run, call, *args, **kwargs)
    refused = False
    try:
        future = loop.run_in_executor(pool(), bound)
    except (
        RuntimeError
    ):  # the pool refused it (shut down), or queued it but could not start a thread
        refused = True
    if refused:
        # A CipherError, so the sealer reads it as an Outage, and its CipherUnavailableError
        # subclass, so a store's cell open reads it as no verdict on the value (BACKLOG #3929). Only
        # the hand-off is caught: a RuntimeError raised BY the call is a defect and propagates as
        # itself. Where the pool queued the call before failing to start a thread, it may still run
        # later, unawaited.
        raise CipherUnavailableError("the Transit call pool could not take the call")
    return await future


async def _in_transit_pool[**P, T](call: Callable[P, T], /, *args: P.args, **kwargs: P.kwargs) -> T:
    """``call(*args, **kwargs)`` on the row-seal Transit pool (:func:`_in_pool`)."""
    return await _in_pool(_transit_pool, call, *args, **kwargs)


async def _in_transit_bulk_pool[**P, T](
    call: Callable[P, T], /, *args: P.args, **kwargs: P.kwargs
) -> T:
    """``call(*args, **kwargs)`` on the Transit bulk pool (:func:`_in_pool`)."""
    return await _in_pool(_transit_bulk_pool, call, *args, **kwargs)


async def cipher_call[**P, T](
    cipher: object, call: Callable[P, T], /, *args: P.args, **kwargs: P.kwargs
) -> T:
    """``call(*args, **kwargs)``, on the Transit pool when ``cipher`` blocks on I/O, else inline.

    The stores route many of their cell cipher calls and audit MAC calls through this (BACKLOG
    #3929), though not all: some still run on the loop or through :func:`asyncio.to_thread`. Under
    the ``vault_transit`` cipher each call is an HTTP round trip, which held the event loop. Under
    an in-process cipher the call runs here, on the loop, with no thread hop and no suspension.

    A call that makes many round trips goes through :func:`cipher_bulk_call` instead, so it does
    not hold a thread the row seal checks need."""
    if cipher_blocks_on_io(cipher):
        return await _in_transit_pool(call, *args, **kwargs)
    return call(*args, **kwargs)


async def cipher_bulk_call[**P, T](
    cipher: object, call: Callable[P, T], /, *args: P.args, **kwargs: P.kwargs
) -> T:
    """:func:`cipher_call` for a bulk walk: on the Transit BULK pool when ``cipher`` blocks on I/O,
    else inline, as :func:`cipher_call` runs it.

    A bulk walk is one call that makes many Transit round trips: at least an audit chain walk, a
    reference cache decode, SQL Server's state cache load and an at-open seal batch (BACKLOG
    #3929, vault BACKLOG #8331 item 2). On the seal pool each held one of
    :data:`TRANSIT_SEAL_WORKERS` threads for all its round trips, so row seal checks on the auth
    path queued behind them. The bulk pool is separate and bounded (``[store].transit_bulk_workers``,
    :data:`TRANSIT_BULK_WORKERS_DEFAULT` unset): a bulk walk past that bound queues behind other
    bulk walks, with no deadline, and never takes a seal pool thread."""
    if cipher_blocks_on_io(cipher):
        return await _in_transit_bulk_pool(call, *args, **kwargs)
    return call(*args, **kwargs)


def _batch_cost(plaintext: str, aad: bytes | None) -> int:
    """What ``TransitCipher.encrypt_many`` counts a value as against :data:`BATCH_MAX_CHARS`."""
    return b64_chars(len(plaintext.encode("utf-8"))) + batch_chars("", aad)


async def seal_chunks(
    cipher: Cipher,
    table: str,
    column: str,
    rows: Sequence[Any],
    *,
    aad_cols: tuple[str, ...],
    aad_of: Callable[[Any], bytes] | None = None,
    local_whole_page: bool,
) -> AsyncIterator[tuple[Sequence[Any], list[str]]]:
    """Yield ``(chunk, sealed)``: each chunk of ``rows`` with every row's ``v`` encrypted under its
    cell AAD, in row order. "Seal" here is the at-rest cell encryption (``mfenc:``), not this
    module's row seal. The three stores' at-open ``_seal_surface`` share it (BACKLOG #6706). Each
    writes a chunk's rows before the next chunk is encrypted.

    The AAD is ``aad_of(row)`` when given (the queue payload's routing tag, BACKLOG #2593), else
    :func:`cell_aad` over ``aad_cols``. The cut is chosen per chunk, from one read of the cipher:

    - A :class:`BatchCipher` whose ``batches_now`` is True (False when it has none) is cut at
      :data:`BATCH_MAX_ITEMS` values and :data:`BATCH_MAX_CHARS` of base64, the cost
      ``TransitCipher.encrypt_many`` cuts its requests by, so a chunk Transit accepts as a batch
      is one request. A value over the character bound is a chunk of its own. A chunk Transit
      refuses (at least an HTTP 400, a 413, or a reply without its ``reference`` echo) is sent
      value by value inside the one call, up to one request per value more, while the seal's
      transaction waits. A cancelled seal can then leave up to :data:`BATCH_MAX_ITEMS` values
      running on in the Transit bulk pool.
      A cipher that stops batching between the cut and the call can still send that chunk's
      values alone inside the one call.
    - An in-process cipher, such as AES-GCM, keeps the store's shape from before batching: with
      ``local_whole_page`` (SQLite) the whole page is one chunk, else one value per chunk.
    - Any other cipher, a Transit cipher sending values alone included, gets one value per chunk,
      so each call is followed by its write.

    Only the first case is sized here. The cipher itself may still measure a value:
    ``TransitCipher.encrypt_many`` sizes every value, alone or not.

    Each chunk is one :func:`cipher_bulk_call` of :func:`encrypt_many`, and a failure raises, as that
    does."""
    items = [
        (
            r["v"],
            aad_of(r) if aad_of is not None else cell_aad(table, column, *(r[c] for c in aad_cols)),
        )
        for r in rows
    ]
    start = 0
    while start < len(items):
        # Read once per chunk; a cipher that does not say it batches is not cut as a batch.
        batching = isinstance(cipher, BatchCipher) and getattr(cipher, "batches_now", False) is True
        if batching:
            end, size = start + 1, _batch_cost(*items[start])
            while end < len(items) and end - start < BATCH_MAX_ITEMS:
                cost = _batch_cost(*items[end])
                if size + cost > BATCH_MAX_CHARS:
                    break
                size += cost
                end += 1
        elif local_whole_page and not cipher_blocks_on_io(cipher):
            end = len(items)
        else:
            end = start + 1
        if start:
            await asyncio.sleep(0)  # an in-process cipher runs inline; let the loop serve between
        yield (
            rows[start:end],
            await cipher_bulk_call(cipher, encrypt_many, cipher, items[start:end]),
        )
        start = end


#: The start check's fixed 32-byte input: a digest of its own label, so it is no row's seal input
#: (a row's digest is over a length-prefixed label, store id and encoding).
_START_PROBE_DIGEST: Final = hashlib.sha256(b"mefor/row-seal/transit/start-probe/v1").digest()


def transit_seal_key_id(mount: str, key_name: str) -> str:
    """The key id a Transit seal names: :func:`row_seal_key_id` of the SHA-256 of the mount and the
    key's NAME, each length-prefixed (ADR 0217, *The key id, and a retired key*). Neither is
    secret, so the id reveals nothing; it is fixed-width hex, so it holds no ``:``."""
    named = hashlib.sha256(_part(mount.encode("utf-8")) + _part(key_name.encode("utf-8")))
    return row_seal_key_id(named.digest())


def transit_mac_version(mac: str) -> int | None:
    """The key version a well-formed Transit MAC string names, or ``None`` when it is not one.

    Well-formed is ``vault:v<N>:`` with ``N`` of 1 to 10 ASCII digits and no leading zero, then
    base64 that decodes strictly (``validate=True``) to exactly the SHA-256 digest length (ADR
    0217, *The strict parse*) and re-encodes to the same text, so one seal has one stored form
    (``validate=True`` alone accepts non-zero pad bits). Parsed by hand; anything else is Forged
    with no Transit call, so no malformed body reaches Transit to draw a 400."""
    if not mac.isascii() or not mac.startswith(_TRANSIT_MAC_PREFIX):
        return None
    version, sep, body = mac[len(_TRANSIT_MAC_PREFIX) :].partition(":")
    if not sep or not version or len(version) > _TRANSIT_VERSION_MAX_DIGITS:
        return None
    if not all("0" <= c <= "9" for c in version) or version.startswith("0"):
        return None
    try:
        digest = base64.b64decode(body, validate=True)
    except binascii.Error:
        return None
    if len(digest) != _TRANSIT_DIGEST_LEN:
        return None
    # Canonical only: ``validate=True`` still accepts non-zero pad bits, so several strings would
    # name one MAC. Re-encoding and comparing leaves one stored form per seal.
    if base64.b64encode(digest).decode("ascii") != body:
        return None
    return int(version)


class TransitRowSealer:
    """Seals and checks rows with Transit's own HMAC under the audit key, so no seal key enters the
    heap (ADR 0217).

    **Stored form.** ``mfseal:v1:<key id>:vault:v<N>:<base64>``, ``<key id>`` from
    :func:`transit_seal_key_id`. **Input.** Transit receives the 32-byte SHA-256 of the label, the
    store id and :func:`seal_bytes`, each length-prefixed, never the row: every call is one size,
    and no token hash or row value reaches Transit or its error text.

    **The four answers** of a check: *Holds* (``True``); *Forged* (``False``: Transit's
    ``valid: false``, a seal that fails :func:`transit_mac_version`, or one naming a key id this
    sealer does not hold, with no Transit call for either of the last two); *Unverifiable*
    (:class:`TransitSealUnverifiableError`: an HTTP 400 while the active key's fixed-input probe
    answers with a well-formed MAC, whatever version it names; or a 400 or 403 on a seal naming a
    retired key while that probe works); *Outage* (:class:`TransitSealUnavailableError`: every
    other Vault failure, which the backend raises as :class:`~messagefoundry.store.crypto.CipherError`,
    including a 403 on the active key and a probe that fails or answers malformed). Any other
    exception is a defect, not an Outage, and propagates as itself.

    **Threads.** Every Transit call runs on a pool of :data:`TRANSIT_SEAL_WORKERS` threads of its
    own, never on the event loop and never on asyncio's default executor.

    **Retired keys.** ``retired_key_names`` are the store's earlier Transit audit keys. A seal under
    one is checked under that key: :meth:`verify_held_async` accepts it, as ``verify_held`` does;
    :meth:`verify_async`, the session READ check, never does. :meth:`sealed_by_retired_key_async`
    names such a session, and :func:`require_seal_for_write` raises
    :class:`RowSealKeyRetiredError` for one on the write path.

    **The caches.** A Holds, Forged or Unverifiable answer is reused for
    :data:`TRANSIT_SEAL_CACHE_TTL_SECONDS`, keyed by a digest of the seal input's SHA-256, the key
    id and the stored Transit string, never by a row id. Both are emptied whenever a probe (a
    refused check's, or :meth:`probe_async`) names a different latest version than the last one
    did, and a check that began before that keeps its answer for its own caller only. An Outage is
    never cached."""

    __slots__ = (
        "_backend",
        "_cache",
        "_clock",
        "_generation",
        "_keys",
        "_prefix",
        "_probed_version",
        "_throttle",
        "key_id",
    )

    def __init__(
        self,
        backend: TransitSealBackend,
        *,
        retired_key_names: Iterable[str] = (),  # names, never a bare str
        store_id: bytes = NO_STORE_ID,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        if isinstance(retired_key_names, str):
            raise TypeError("retired_key_names is a collection of key names, not one name")
        retired = list(retired_key_names)
        if not all(isinstance(name, str) and name for name in retired):
            raise ValueError("every retired Transit key name must be a non-empty string")
        self._backend = backend
        mount = backend.seal_mount
        #: The non-secret id every seal this sealer writes names.
        self.key_id: str = transit_seal_key_id(mount, backend.seal_key_name)
        # key id -> (key name, whether it is a retired key).
        self._keys: dict[str, tuple[str, bool]] = {
            transit_seal_key_id(mount, name): (name, True)
            for name in retired
            if name != backend.seal_key_name
        }
        self._keys[self.key_id] = (backend.seal_key_name, False)
        self._prefix = _part(_TRANSIT_SEAL_LABEL) + _part(bytes(store_id))
        self._cache: dict[bytes, tuple[float, str, int, int]] = {}
        self._generation = 0
        self._probed_version = 0
        self._clock = clock
        self._throttle = SealFailureThrottle()

    def _digest(self, kind: str, fields: Iterable[tuple[str, object]], *, finite: bool) -> bytes:
        encoded = _seal_bytes(kind, fields, finite=finite)
        return hashlib.sha256(self._prefix + _part(encoded)).digest()

    def _outage(self, exc: CipherError) -> TransitSealUnavailableError:
        # ERROR line, throttled per cause so a second cause inside the window is still logged. A
        # CipherError's text is this package's own fixed wording, never Vault's.
        cause = str(exc)
        if self._throttle.due(f"outage:{cause}"):
            log.error(
                "a row seal could not be made or checked through Vault transit (%s): an outage,"
                " not a seal failure",
                cause,
            )
        outage = TransitSealUnavailableError()
        outage.unreachable = _vault_gave_no_reply(exc)
        return outage

    @staticmethod
    def _parse(stored: object) -> tuple[str, str, int] | None:
        """``(key id, Transit string, version)`` from a well-formed stored seal, or ``None``. A
        value that is not text is malformed, as :meth:`RowSealer._parse` reads it (BACKLOG #6718)."""
        if not isinstance(stored, str) or not stored.startswith(SEAL_PREFIX):
            return None
        key_id, sep, mac = stored[len(SEAL_PREFIX) :].partition(":")
        version = transit_mac_version(mac) if sep else None
        if version is None:
            return None
        return key_id, mac, version

    def is_active(self, stored: str | None) -> bool:
        """Whether ``stored`` is well-formed and names the active key. Says nothing about whether
        it verifies."""
        parsed = self._parse(stored)
        return parsed is not None and parsed[0] == self.key_id

    async def seal_async(self, kind: str, fields: Iterable[tuple[str, object]]) -> str:
        """The stored seal for a row of ``kind`` holding ``fields``: one Transit ``hmac`` call.
        Raises :class:`NonFiniteSealValueError`, before any call, as :meth:`RowSealer.seal` does."""
        digest = self._digest(kind, fields, finite=True)
        failure: CipherError | None = None
        mac: object = None
        try:
            mac = await _in_transit_pool(self._backend.seal_hmac, digest)
        except CipherError as exc:  # the backend's form of every Vault failure: an Outage
            failure = exc
        except TransitSealRefused as refused:  # a refused hmac is a Vault failure too
            failure = CipherError(f"Transit refused a seal hmac (HTTP {refused.status})")
        if failure is not None or not isinstance(mac, str) or transit_mac_version(mac) is None:
            raise self._outage(
                failure or CipherError("Transit returned a MAC of an unexpected shape")
            )
        return f"{SEAL_PREFIX}{self.key_id}:{mac}"

    async def verify_async(
        self,
        kind: str,
        fields: Iterable[tuple[str, object]],
        stored: str | None,
        *,
        fresh: bool = False,
    ) -> bool:
        """The session READ check: whether ``stored`` holds under the ACTIVE key. A seal under a
        retired key is ``False`` with no Transit call (:meth:`sealed_by_retired_key_async` tells it
        apart).
        ``fresh`` skips the cache read, for a check that must ask Transit now; its answer is still
        cached."""
        return await self._check(kind, fields, stored, accept_retired=False, fresh=fresh)

    async def verify_held_async(
        self,
        kind: str,
        fields: Iterable[tuple[str, object]],
        stored: str | None,
        *,
        fresh: bool = False,
    ) -> bool:
        """The record check: whether ``stored`` holds under the active key or a listed retired one."""
        return await self._check(kind, fields, stored, accept_retired=True, fresh=fresh)

    async def sealed_by_retired_key_async(
        self, kind: str, fields: Iterable[tuple[str, object]], stored: str | None
    ) -> bool:
        """Whether ``stored`` holds under a RETIRED key: a session the READ path ends quietly rather
        than reports. ``False`` for a seal under the active key or no held key. Unlike the local
        form it can raise :class:`TransitSealUnverifiableError` or
        :class:`TransitSealUnavailableError`, as any Transit check can."""
        parsed = self._parse(stored)
        if parsed is None or parsed[0] == self.key_id or parsed[0] not in self._keys:
            return False
        return await self._check(kind, fields, stored, accept_retired=True, fresh=False)

    async def _check(
        self,
        kind: str,
        fields: Iterable[tuple[str, object]],
        stored: str | None,
        *,
        accept_retired: bool,
        fresh: bool,
    ) -> bool:
        parsed = self._parse(stored)
        if parsed is None:
            return False
        key_id, mac, stored_version = parsed
        held = self._keys.get(key_id)
        if held is None:
            return False
        key_name, retired = held
        if retired and not accept_retired:
            return False
        digest = self._digest(kind, fields, finite=False)
        entry = hashlib.sha256(
            _part(digest) + _part(key_id.encode("ascii")) + _part(mac.encode("ascii"))
        ).digest()
        cached = None if fresh else self._cache.get(entry)
        if cached is not None:
            expires, answer, cached_stored, cached_probe = cached
            if self._clock() < expires:
                if answer == _UNVERIFIABLE:
                    raise TransitSealUnverifiableError(kind, cached_stored, cached_probe)
                return answer == _HOLDS
            del self._cache[entry]
        generation = self._generation
        refused_status: int | None = None
        failure: CipherError | None = None
        valid: object = None
        try:
            valid = await _in_transit_pool(self._backend.verify_seal_hmac, key_name, digest, mac)
        except TransitSealRefused as refused:
            refused_status = refused.status
        except CipherError as exc:  # the backend's form of every other Vault failure: an Outage
            failure = exc
        if refused_status is not None:
            if refused_status != 400 and not (refused_status == 403 and retired):
                raise self._outage(
                    CipherError(f"Transit refused a seal check (HTTP {refused_status})")
                )
            probe_version = await self._probe(after_refusal=True)
            if self._generation == generation:
                # Not stored when anything, its own probe included, emptied the cache meanwhile.
                self._remember(entry, _UNVERIFIABLE, stored_version, probe_version)
            raise TransitSealUnverifiableError(kind, stored_version, probe_version)
        if failure is not None:
            raise self._outage(failure)
        if not isinstance(valid, bool):
            raise self._outage(
                CipherError("Transit returned a verify reply of an unexpected shape")
            )
        if self._generation == generation:
            # A check that began before the cache was emptied keeps its answer for its own caller.
            self._remember(entry, _HOLDS if valid else _FORGED, 0, 0)
        return valid

    async def probe_async(self) -> int:
        """The start check (owner ruling 2026-11-07): the active key's fixed-input probe, then an
        ``hmac`` and a ``verify`` over :data:`_START_PROBE_DIGEST`, which prove the token can reach
        Transit and holds both grants under the audit key. Returns the version the probe names;
        raises :class:`TransitSealUnavailableError` when any call fails, is refused (a token
        without ``transit/verify`` draws a 403), or the round trip does not hold. Empties the
        caches when the version moved, as any probe does."""
        version = await self._probe(after_refusal=False)
        failure: CipherError | None = None
        valid: object = None
        try:
            mac = await _in_transit_pool(self._backend.seal_hmac, _START_PROBE_DIGEST)
            if not isinstance(mac, str) or transit_mac_version(mac) is None:
                failure = CipherError("Transit returned a start-probe MAC of an unexpected shape")
            else:
                valid = await _in_transit_pool(
                    self._backend.verify_seal_hmac,
                    self._backend.seal_key_name,
                    _START_PROBE_DIGEST,
                    mac,
                )
        except CipherError as exc:
            failure = exc
        except TransitSealRefused as refused:
            failure = CipherError(f"Transit refused the start probe (HTTP {refused.status})")
        if failure is None and valid is not True:
            failure = CipherError("Transit did not verify the start probe's own MAC")
        if failure is not None:
            raise self._outage(failure)
        return version

    async def _probe(self, *, after_refusal: bool) -> int:
        """The latest version the active key's fixed-input probe names, emptying both caches when
        it moved. Raises
        :class:`TransitSealUnavailableError` when the probe fails or answers in an unexpected
        shape: then a refusal is an Outage, never Unverifiable."""
        failure: CipherError | None = None
        answered: object = None
        try:
            answered = await _in_transit_pool(self._backend.seal_probe)
        except CipherError as exc:  # a probe that fails makes the refusal an Outage
            failure = exc
        except TransitSealRefused as refused:  # a refused hmac is a Vault failure too
            failure = CipherError(f"Transit refused a seal hmac (HTTP {refused.status})")
        version = transit_mac_version(answered) if isinstance(answered, str) else None
        if failure is not None or version is None:
            failure = failure or CipherError("Transit's key probe returned an unexpected shape")
            if after_refusal and self._throttle.due(f"probe:{failure}"):
                # Says what the ERROR line cannot: a refused check was not called Unverifiable.
                log.warning(
                    "the Vault transit key probe failed (%s), so a refused row seal check counts"
                    " as an outage",
                    failure,
                )
            raise self._outage(failure)
        if version != self._probed_version:
            self._probed_version = version
            self._cache.clear()
            self._generation += 1
        return version

    def _remember(self, entry: bytes, answer: str, stored_version: int, probe_version: int) -> None:
        self._cache.pop(entry, None)
        if len(self._cache) >= TRANSIT_SEAL_CACHE_MAX:
            self._cache.pop(next(iter(self._cache)))
        expires = self._clock() + TRANSIT_SEAL_CACHE_TTL_SECONDS
        self._cache[entry] = (expires, answer, stored_version, probe_version)


#: Either sealer: one call site awaits the same four methods on both.
AnyRowSealer = RowSealer | TransitRowSealer


@dataclass(frozen=True, slots=True)
class ResealOutcome:
    """What ``rotate-key``'s re-seal passes left under a key other than the active one (vault
    BACKLOG #5635): the side result a store's ``reencrypt_to_active`` records and its
    ``reseal_outcome`` returns, so the command can tell a finished rotation from one that left a
    row sealed under a key it was not given.

    ``unheld`` counts the user, role, open approval and directory-map seals that name a key the run
    did not hold, which may be a retired key it was not given: dropping that key would strand
    them, so the store pass aborts. ``unheld_tables`` and ``unheld_key_ids`` say where they are and
    which seal key ids they name, both non-secret, so an operator can find them. ``refused`` counts
    the rest it left: a seal that names a key the run holds other than the active one, or is
    malformed. The read-back does not verify them, so ``refused`` holds at least a seal that fails
    under a key the run holds, which no key re-seals, and a sound seal a writer running alongside
    made under a retired key the run holds after its pass (vault BACKLOG #5635 items 14 and
    15). Those the passes refused never hold a rotation open: failing on a seal no key re-seals
    would fail every later run too. ``appeared`` counts, at a read after the re-seal passes, the
    ``refused`` ones beyond what the passes themselves refused, pass by pass, plus any ``unheld``
    one: such a seal may be sound and still under a prior key, so the command stops before its
    audit roll (vault BACKLOG #5635). It is no check
    that nothing else wrote to the store: it covers these four seal tables only, never a message
    cell or an uploaded file, it compares counts rather than rows, and it misses at least a write
    made after its last read and the cases ``classify_unrotated`` names."""

    unheld: int = 0
    refused: int = 0
    appeared: int = 0
    unheld_tables: tuple[str, ...] = ()
    unheld_key_ids: tuple[str, ...] = ()


#: The re-seal pass whose refusals each table of the read-back is held to: the role pass also
#: re-seals both directory maps.
_RESEAL_PASS_OF: Final[Mapping[str, str]] = MappingProxyType(
    {
        "users": "users",
        "roles": "roles",
        "authority_set_seal": "roles",
        "pending_approvals": "pending_approvals",
    }
)


def reseal_pass_refusals(
    *, users: tuple[int, int], roles: tuple[int, int], approvals: tuple[int, int]
) -> Mapping[str, int]:
    """What each re-seal pass refused, from its ``(re-sealed, refused)``, for
    :func:`classify_unrotated` (vault BACKLOG #5635)."""
    return MappingProxyType(
        {"users": users[1], "roles": roles[1], "pending_approvals": approvals[1]}
    )


def classify_unrotated(
    sealer: AnyRowSealer | None,
    seals: Iterable[tuple[str, object]],
    *,
    pass_refused: Mapping[str, int] | None = None,
) -> ResealOutcome:
    """The :class:`ResealOutcome` for ``seals``, each ``(table, stored seal)`` a re-seal pass's
    table held after it ran. A blank seal or one under the active key is not counted. Under a
    Transit sealer, or no sealer, nothing is: ``rotate-key`` refuses vault_transit before it opens
    the store.

    ``pass_refused`` is :func:`reseal_pass_refusals`. Given it, every ``unheld`` seal, and the
    refused seals of a pass's tables beyond that pass's own count, are counted ``appeared``. A
    pass checks every non-active seal it selects, re-seals each that holds and counts each that
    fails. The count can miss a write: at
    least a refused row that is then removed or repaired, and one a pass refused that the read
    does not select, such as a closed request or a user seal under the active key, cancel one
    out each."""
    if not isinstance(sealer, RowSealer):
        return ResealOutcome()
    unheld = refused = 0
    per_pass: dict[str, int] = {}
    tables: set[str] = set()
    key_ids: set[str] = set()
    for table, stored in seals:
        if not stored or sealer.is_active(stored if isinstance(stored, str) else None):
            continue
        if sealer.names_unheld_key(stored):
            unheld += 1
            tables.add(table)
            key_ids.add(str(stored)[len(SEAL_PREFIX) :].partition(":")[0])
        else:
            refused += 1
            group = _RESEAL_PASS_OF[table]
            per_pass[group] = per_pass.get(group, 0) + 1
    appeared = (
        unheld + sum(max(0, n - pass_refused[group]) for group, n in per_pass.items())
        if pass_refused is not None
        else 0
    )
    return ResealOutcome(
        unheld=unheld,
        refused=refused,
        appeared=appeared,
        unheld_tables=tuple(sorted(tables)),
        unheld_key_ids=tuple(sorted(key_ids)),
    )


async def require_seal_for_write(
    sealer: AnyRowSealer | None,
    kind: str,
    fields: Iterable[tuple[str, object]],
    stored: str | None,
    *,
    subject: str,
) -> None:
    """Refuse a write over a stored row whose seal does not hold (ADR 0217 (c) step 1, with the
    owner ruling of 2026-11-07 on a retired-key session).

    Raises :class:`RowSealError` for a Forged row and its sibling :class:`RowSealUnverifiableError`
    for an Unverifiable one, each with ``args`` exactly ``(kind, subject)``; the caller builds
    ``subject``, a bounded readable reference, never a whole token hash. An Outage is never either:
    :class:`TransitSealUnavailableError` propagates as itself. Every row is checked under the
    active key or a listed retired one, in one check. A record that holds under a retired key is
    accepted; a SESSION that does raises :class:`RowSealKeyRetiredError`, its own type, so the
    caller can tell it from a Forged one; it costs no further Transit call. No
    sealer means a store that seals nothing, so nothing is refused. The subject is not checked
    here; a whole token hash in it would reach ``args``."""
    if sealer is None:
        return
    fields = list(fields)
    if kind != SESSION_KIND:
        # A record holding a value the encoder cannot read fails its seal, as main's record checks
        # say. Only the encoding is inside this try, so a TypeError from a defect anywhere in the
        # check below propagates as itself. A session's encoding error propagates, as on main,
        # unless its stored seal is malformed (not text included), which fails before encoding.
        unreadable = False
        try:
            seal_bytes(kind, fields)
        except TypeError:
            unreadable = True
        if unreadable:
            raise RowSealError(kind, subject)
    verdict: TransitSealUnverifiableError | None = None
    holds = False
    try:
        holds = await sealer.verify_held_async(kind, fields, stored)
    except TransitSealUnverifiableError as exc:
        verdict = exc
    # Raised outside the handler, so neither chains the Transit verdict.
    if verdict is not None:
        raise RowSealUnverifiableError(
            kind,
            subject,
            stored_version=verdict.stored_version,
            probe_version=verdict.probe_version,
        )
    if not holds:
        raise RowSealError(kind, subject)
    if kind == SESSION_KIND and not sealer.is_active(stored):
        # Holds, but under a retired key: a session is never accepted under one.
        raise RowSealKeyRetiredError(kind, subject)


class RowSealStartRefused(RuntimeError):
    """The engine refused to start because its Transit row sealer's start probe failed (owner
    ruling 2026-11-07 on ADR 0217). Its text is fixed and names no row, token or Vault reply."""

    def __str__(self) -> str:
        return (
            "the Vault transit row sealer failed its start probe (hmac and verify under the audit"
            " key), so the engine refuses to start"
        )


def row_sealer_for_cipher(cipher: Cipher, *, store_id: bytes = NO_STORE_ID) -> AnyRowSealer | None:
    """The sealer a store holds for ``cipher``, on every backend: a :class:`TransitRowSealer` over
    the cipher's :meth:`~messagefoundry.store.crypto.Cipher.row_seal_backend` when it names one, as
    a ``vault_transit`` cipher does (ADR 0217 slice 1b-iii, item 3.7), else
    :meth:`RowSealer.for_cipher`'s local sealer, or ``None`` on a keyless store.

    The Transit sealer is given no retired Transit key names: the ``retired_transit_audit_keys``
    setting ADR 0217 names is not built, so a seal under an earlier audit key reads as Forged. Its
    start probe is :func:`probe_row_sealer_at_start`."""
    backend = cipher.row_seal_backend()
    if backend is not None:
        return TransitRowSealer(backend, store_id=store_id)
    return RowSealer.for_cipher(cipher, store_id=store_id)


async def probe_row_sealer_at_start(sealer: AnyRowSealer | None) -> None:
    """Run a :class:`TransitRowSealer`'s start probe (:meth:`TransitRowSealer.probe_async`) and
    refuse startup, failing closed, when it fails: a token that cannot ``hmac`` and ``verify``
    under the audit key would otherwise start and refuse every authority row at its first request.
    No-op for the local sealer and a keyless store. Raises :class:`RowSealStartRefused`, chained to
    the Outage, after one ERROR line."""
    if not isinstance(sealer, TransitRowSealer):
        return
    try:
        version = await sealer.probe_async()
    except TransitSealUnavailableError as exc:
        log.error(
            "startup refused: the Vault transit row sealer failed its start probe (%s); check that"
            " the token holds transit/hmac and transit/verify on the audit key and that Vault is"
            " reachable",
            exc,
        )
        raise RowSealStartRefused() from exc
    log.info("the Vault transit row sealer passed its start probe (key version %d)", version)


#: The page an Outage on an authority row raises (ADR 0217, *The four answers*).
TRANSIT_OUTAGE_SUBJECT: Final = "authority-seal-transit"
#: The page a Forged authority row raises: ``AUTHORITY_SEAL_SUBJECT`` in ``pipeline/alerts.py``,
#: which the store may not import, so a test pins the two equal (ADR 0217, *The four answers*).
AUTHORITY_SEAL_FAILED_SUBJECT: Final = "authority-seal"
#: The prefix of an Unverifiable row's capped subject (ADR 0217, *The four answers*).
UNVERIFIABLE_SUBJECT_PREFIX: Final = "authority-seal-transit-unverifiable"
#: Distinct Unverifiable subjects one store pages under their own name per window, then the shared
#: ``<prefix>:*``: ``MAX_SUBJECT_ALERTS`` in ``pipeline/security_signals.py``, pinned equal by a test.
UNVERIFIABLE_SUBJECT_CAP: Final = 5
#: The readable part of a subject's ref, as a session's 12-character ref (*A ref is for reading*).
_SUBJECT_REF_LEN: Final = 12

#: A store's seal page: called with an ``integrity_drift`` subject and a reason naming no token or
#: Vault reply. The reason may name a row by its ref (:func:`seal_row_ref`), which for a row other
#: than a session is its stored id, scrubbed and bounded, so a short id appears whole.
SealPageHook = Callable[[str, str], None]


def seal_row_digest(kind: str, ident: str) -> str:
    """The SHA-256, in hex, of ``kind`` and the WHOLE stored id, as stored (ADR 0217, *A ref is for
    reading*): two rows whose ids differ only by case are two keys, so a planted ``U-1`` beside a
    genuine ``u-1`` on a case-sensitive collation pages apart. A throttle and the cap key on it;
    only its first 16 characters ever reach a subject, and it is never logged. The id is encoded
    with ``surrogatepass``, as :func:`seal_bytes` encodes a driver-decoded value, so a lone surrogate
    a driver let through keys a row rather than raising out of a page that must not raise; every
    well-formed id encodes to the same bytes as strict UTF-8."""
    stored = ident.encode("utf-8", "surrogatepass")
    return hashlib.sha256(_part(kind.encode()) + _part(stored)).hexdigest()


#: The longest readable ref a non-session row's stored id becomes in a subject or reason, after
#: control characters are escaped (ADR 0217, *A ref is for reading*).
_ROW_REF_MAX: Final = 64


def seal_row_ref(kind: str, ident: str) -> str:
    """A row's readable ref, the one form every subject, reason and session audit field uses (ADR
    0217, *A ref is for reading*): a session's is its token hash's first 12 characters; any other
    row's is its stored id, which a database writer chooses, with control characters and lone
    surrogates escaped (:func:`~messagefoundry.controlchars.scrub_control_chars`) and bounded with
    :func:`~messagefoundry.subject_checksum.shorten_with_checksum`. Never case-folded."""
    if kind == SESSION_KIND:
        return scrub_control_chars(ident[:_SUBJECT_REF_LEN])
    return shorten_with_checksum(scrub_control_chars(ident), _ROW_REF_MAX)


def unverifiable_subject(kind: str, ident: str) -> str:
    """``<prefix>:<kind>:<readable ref>:<digest suffix>`` for an Unverifiable row (ADR 0217, *A ref
    is for reading*): the ref is :func:`seal_row_ref`, the suffix the first 16 hex characters of
    :func:`seal_row_digest`, so a planted row copying a genuine ref pages apart."""
    ref = seal_row_ref(kind, ident)
    return f"{UNVERIFIABLE_SUBJECT_PREFIX}:{kind}:{ref}:{seal_row_digest(kind, ident)[:16]}"


class SealPager:
    """One store's seal page (decision d20261109T200352805-599b24 on ADR 0217, item 5), replacing
    the process-global page: each store holds one, so two engines or two lifespans in one process
    page through their own sinks.

    :meth:`arm` registers a hook and returns its own disarm, which removes only that registration,
    so one lifespan's teardown, or an engine's stop, never silences a page another armed. The newest
    live registration takes each page. No page method raises: a page that fails must not change
    what a revoke does. An Unverifiable row's subject is capped (:meth:`unverifiable`)."""

    __slots__ = ("_hooks", "_named")

    def __init__(self) -> None:
        self._hooks: list[tuple[object, SealPageHook]] = []
        self._named: dict[str, float] = {}

    def arm(self, hook: SealPageHook) -> Callable[[], None]:
        """Register ``hook``; the returned callable removes this registration only."""
        token = object()
        self._hooks.append((token, hook))

        def disarm() -> None:
            self._hooks[:] = [entry for entry in self._hooks if entry[0] is not token]

        return disarm

    @property
    def armed(self) -> bool:
        """Whether a hook is registered, so a page reaches a sink."""
        return bool(self._hooks)

    def page(self, subject: str, reason: str) -> bool:
        """Page ``subject`` with ``reason`` through the newest hook. Returns whether a hook took
        it; never raises."""
        if not self._hooks:
            return False
        hook = self._hooks[-1][1]
        try:
            hook(subject, reason)
        except Exception:  # noqa: BLE001 -- an alert failure must never break a revoke
            log.warning("the %s page could not be delivered", subject.split(":", 1)[0])
            return False
        return True

    def outage(self, reason: str) -> None:
        """Page the shared ``authority-seal-transit`` subject."""
        self.page(TRANSIT_OUTAGE_SUBJECT, reason)

    def forged(self, reason: str) -> None:
        """Page a Forged row under ``AUTHORITY_SEAL_SUBJECT``, as ``main`` pages one."""
        self.page(AUTHORITY_SEAL_FAILED_SUBJECT, reason)

    def unverifiable(self, kind: str, ident: str, reason: str) -> None:
        """Page an Unverifiable row under its own subject while fewer than
        :data:`UNVERIFIABLE_SUBJECT_CAP` distinct rows have this window
        (:data:`SEAL_FAILURE_REPORT_INTERVAL_SECONDS`), else under the shared ``<prefix>:*``. A
        slot is spent only on a page a hook took, keyed by the whole digest. A named page the hook
        refused (a sink that cannot encode the subject, say) falls back to the shared subject, so
        a planted row cannot suppress its own page."""
        if not self._hooks:
            return
        now = time.monotonic()
        cutoff = now - SEAL_FAILURE_REPORT_INTERVAL_SECONDS
        for key, at in list(self._named.items()):
            if at <= cutoff:
                del self._named[key]
        key = seal_row_digest(kind, ident)
        named = key in self._named or len(self._named) < UNVERIFIABLE_SUBJECT_CAP
        if named and self.page(unverifiable_subject(kind, ident), reason):
            self._named[key] = now
            return
        self.page(f"{UNVERIFIABLE_SUBJECT_PREFIX}:*", reason)


def transit_seal_refusals() -> tuple[type[Exception], ...]:
    """What a revoke's kept-session re-stamp reads as declined (decisions
    d20261109T165402853-83b348 and d20261109T165406730-2505f2 on ADR 0217): Unverifiable on the
    write path (``RowSealUnverifiableError``) and on a read (``TransitSealUnverifiableError``), and
    the Outage (``TransitSealUnavailableError``). Every distinct class is named, so none rides on a
    parent. :func:`revoke_seal_refusals` adds Forged, so the two cannot drift apart."""
    return (
        RowSealUnverifiableError,
        TransitSealUnverifiableError,
        TransitSealUnavailableError,
    )


def revoke_seal_refusals() -> tuple[type[Exception], ...]:
    """What a revoke's account-epoch raise takes as a refusal and goes ahead without: Forged
    (``RowSealError``) and every :func:`transit_seal_refusals` type."""
    return (RowSealError, *transit_seal_refusals())
