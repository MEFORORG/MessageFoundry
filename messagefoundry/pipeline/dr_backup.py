# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""Turnkey DR backup and restore: scheduled + on-demand config + SQLite-store backup, the
``restore-verify`` primitive, and the ``restore`` that puts an archive back (ADR 0049, #60).

:func:`run_restore` is the read half: it decrypts a ``.mfbak`` once, verifies the extracted
``store.db``, and places those exact bytes at a destination it refuses to overwrite (with an optional
config-bundle restore). ADR 0048's cold-seed activation is its consumer.

:class:`BackupRunner` is a sibling of the :class:`~messagefoundry.pipeline.retention.RetentionRunner`:
a **leader-gated, daily-clock** background singleton that, on its schedule (and on demand via the
``messagefoundry backup`` CLI), takes a **consistent SQLite snapshot** (read-only against the live
store — it never claims/mutates/resets/completes a staged-queue row), bundles a copy of the loaded
config dir, encrypts the whole thing to a single ``.mfbak`` AES-256-GCM archive **keyed by the existing
store DEK** (ADR 0019 KeyProvider), writes it to a configured **local/UNC** destination (no cloud
target), runs a **lightweight restore-verify** (open + ``integrity_check`` + row-count), **publishes
the canonical archive name by atomic rename** once every configured check has passed, applies keep-N
retention, and records **one PHI-free ``dr_backup`` audit row** per run. On failure it raises
``AlertSink.backup_failed`` and records a ``dr_backup`` ERROR row, leaving any prior good archive intact.

**Boundary (BACKLOG #52).** The store snapshot applies only to ``[store].backend = "sqlite"`` (the box
with no DBA). On postgres/sqlserver, ``store.snapshot_to`` raises :class:`DbaDelegatedError`; the runner
then backs up the **config bundle only** (or skips per ``[backup].config_only_on_server_db``).

**Invariants honored.** The snapshot is point-in-time + non-mutating (reliability + count-and-log
invariants intact); the archive is encrypted at rest (the config bundle can carry secrets, the snapshot
carries PHI); the destination is local/UNC (no new egress); the audit row + logs carry
counts/sizes/paths/fingerprints only — **never a message body or key bytes**.

Engine-side and dependency-light (stdlib + the store/crypto/alert seams), so it never pulls the API or
console into the engine. All blocking work (snapshot, tar, AEAD over a large file, disk I/O) runs OFF
the event loop via :func:`asyncio.to_thread`.
"""

from __future__ import annotations

import asyncio
import concurrent.futures
import contextlib
import contextvars
import ctypes
import errno
import functools
import hmac
import io
import json
import logging
import ntpath
import os
import re
import shutil
import sqlite3
import stat
import sys
import tarfile
import tempfile
import threading
import time
from collections.abc import Callable, Iterator, Mapping
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any, BinaryIO, Literal, NamedTuple, Protocol, cast

from messagefoundry import file_lock
from messagefoundry.config import atomic_edit
from messagefoundry.config.settings import BackupSettings, StoreBackend, StoreSettings
from messagefoundry.config.tls_policy import HopPosture
from messagefoundry.controlchars import scrub_log_argument
from messagefoundry.last_resort import run_guarded
from messagefoundry.path_reach import is_absent
from messagefoundry.pipeline.alerts import AlertSink, LoggingAlertSink, utc_or_unknown
from messagefoundry.pipeline.cluster import ClusterCoordinator, NullCoordinator
from messagefoundry.redaction import json_loads_or_refusal, safe_exc, safe_text, shown_class_name
from messagefoundry.restore_notice import RESTORE_NOTICE_POINTER, RESTORE_ROLLBACK_NOTICE
from messagefoundry.store import Store
from messagefoundry.store.backup_codec import (
    FORMAT_VERSION,
    BackupCodecError,
    BackupKeyMismatch,
    archive_key_id,
    check_frames_within,
    check_read,
    decrypt_stream,
    encrypt_stream,
    frames_for,
    invocation_limit,
    key_fingerprint,
    read_header,
    read_up_to,
    remaining_invocations,
)
from messagefoundry.store.base import (
    DbaDelegatedError,
    StoreCipherConfigError,
    build_store_cipher,
    resolve_active_key,
    resolve_decrypt_keys,
)
from messagefoundry.store.cipher_cells import (
    CipherWalkInterrupted,
    connect_readonly,
    keyed_store_mismatch,
    read_cipher_cells,
    store_tables,
    with_first_failure,
)
from messagefoundry.store.crypto import (
    StoreKeylessError,
    _decode_key,
    gave_no_verdict,
    store_data_key_id,
)
from messagefoundry.store.gcm_bound import bounded_cipher
from messagefoundry.store.schema_verify import SchemaMismatchError, is_schema_step_error
from messagefoundry.terminal_text import escape_for_terminal
from messagefoundry.transports.file import (
    _FILE_SUPPORTS_REPARSE_POINTS,
    _FLAG_BACKUP_SEMANTICS,
    _FLAG_OPEN_REPARSE_POINT,
    _NAME_SURROGATE,
    _SHARE_ALL,
    _WIN_PATH_NOT_FOUND,
    _WIN_UNSUPPORTED,
    _attribute_tag,
    _fd_for,
    _file_id,
    _FinalPathUnread,
    _handle_final_path,
    _open_confined,
    _os_handle,
    _Replaced,
    _RootUnheld,
    _Unconfined,
    _win_create,
    _win_hold_dirs,
    _win_lstat,
    _win_open_file,
    _win_release,
    _win_volume_flags,
)

__all__ = [
    "BackupRunner",
    "BackupResult",
    "RestoreResult",
    "VerifyResult",
    "BackupError",
    "RestoreCleanupError",
    "RESTORE_NEEDS_A_DESTINATION",
    "run_restore",
    "run_restore_verify",
    "join_before_checks",
]

log = logging.getLogger(__name__)

#: Archive members inside the encrypted tar.
_STORE_MEMBER = "store.db"
_CONFIG_PREFIX = "config/"
_MANIFEST_MEMBER = "manifest.json"

#: Suffixes that hold an archive OUT of the keep-N candidate set (BACKLOG #1587).
#:
#: **The canonical name means this archive passed every check this instance was configured to run.**
#: So the bytes go to ``<canonical>.part`` and the canonical name is published by an atomic rename
#: afterwards: with ``verify_after_backup`` on, once the restore-verify passes; with it off,
#: write-completion is the bar and the rename follows the completed, fsynced write. An archive that
#: fails its verify is kept for diagnosis under ``<canonical>.failed``.
#:
#: Neither suffixed name can match :meth:`BackupRunner._prune_keep_n`'s pattern, which ends in the
#: archive extension — which is exactly why an archive that never earns the canonical name can never
#: spend a retention slot.
#:
#: **Both suffixes name a PHI-bearing file that NOTHING in the engine expires**, and that is the
#: price of the line above: a file keep-N cannot see is a file keep-N cannot prune. A ``.failed``
#: archive is left deliberately, for diagnosis. A ``.part`` is left by any abort between the write
#: and the rename — a dropped UNC share, a cancelled verify when the engine stops mid-backup, a
#: rename that fails — and on a box that restarts during its backup window those accumulate, one
#: full-size archive per incident. Clearing both is the operator's, and ``docs/PHI.md`` lists them
#: among the tiers with no retention rather than implying keep-N covers them.
#:
#: This is still strictly better than what it replaced: before BACKLOG #1587 those same aborts left
#: a TRUNCATED file wearing the canonical name, which keep-N then counted as a good backup.
#: The two archive extensions this runner writes: encrypted under the store DEK, or plaintext on
#: a box that set the audited ``[backup].allow_unencrypted`` escape. Named together because keep-N
#: retention has to span BOTH -- see :meth:`BackupRunner._prune_keep_n` (BACKLOG #1724).
#:
#: Orthogonal to the staging suffixes below: those come AFTER the extension, so a `.part` or
#: `.failed` file matches neither pattern. Widening to two extensions does not reopen #1587.
_ENCRYPTED_EXT = ".mfbak"
_PLAINTEXT_EXT = ".mfbak.plain"
_ARCHIVE_EXTS = (_ENCRYPTED_EXT, _PLAINTEXT_EXT)

_STAGING_SUFFIX = ".part"
_FAILED_SUFFIX = ".failed"

#: ASVS 5.2.3 restore-extract bound: refuse to stream a single tar member larger than this out of an
#: archive during restore-verify (defends the temp-dir extract against a forged archive that declares — or
#: streams — an absurd member size). Generous enough for a real single-box SQLite store snapshot; the
#: :func:`_extract_member` ``max_member_bytes`` parameter overrides it (tests pass a small cap).
_MAX_RESTORE_MEMBER_BYTES = 16 * 1024 * 1024 * 1024  # 16 GiB

#: The same ASVS 5.2.3 bound as :data:`_MAX_RESTORE_MEMBER_BYTES`, at the stage that consumes the temp
#: dir FIRST. Passed to ``decrypt_stream(..., max_plaintext_bytes=...)``; the codec takes it as a
#: parameter rather than declaring it, because the budget is the restore's and ``store/`` may not import
#: ``pipeline/`` (see ``store/backup_codec.py``'s module docstring).
#:
#: **POST-AUTHENTICATION on the ENCRYPTED path, and it must not be described as anything else.** Every
#: byte counted there has already passed its AES-GCM frame tag. The pre-authentication bounds are
#: ``MAX_HEADER_BYTES``, the declared ``chunk_size`` against ``MAX_CHUNK_SIZE``, and the per-frame
#: ``ctlen`` — all in the codec, all checked before the read they drive. That limb is a RESOURCE bound
#: against an archive sealed under a key the site legitimately holds: an oversized one, or one a
#: key-holder crafted. It defends nothing against an unauthenticated attacker, who cannot get a frame
#: past its tag to be counted at all.
#:
#: **The plaintext limb is the opposite and is the one that carries weight.** A no-key box restoring a
#: ``.mfbak.plain`` has no tag to fail on, so nothing authenticates the archive before it is staged and
#: this count is the ONLY thing standing between a forged file and the destination volume. Both limbs
#: of :func:`_restore_blocking` enforce it; the plaintext one did not, which is what made the sentence
#: below about "the first write" false where it mattered most.
#:
#: **Why the per-member cap does not already cover this.** :func:`_extract_member` bounds ``store.db``
#: so a lying header or stream cannot exhaust the extract temp dir — but it runs on ``archive.tar``,
#: which the decrypt has already written to that same temp dir in full. So the member cap is reached
#: only after the disk it protects is spent. This moves the bound to the first write — on the restore
#: path, both limbs of it, and on the verify path, whose plaintext limb copies through
#: :func:`_copy_capped` under this same cap (BACKLOG #6687).
#:
#: **Why twice the member cap, and why a multiple rather than a literal.** A conforming archive is one
#: ``store.db`` — admitted up to :data:`_MAX_RESTORE_MEMBER_BYTES`, above which the verify FAILs at the
#: member cap anyway — plus the config bundle, the manifest and tar framing. So the cumulative ceiling
#: cannot sit AT the member cap without refusing a store snapshot that is itself legal, and NOTHING
#: bounds the config bundle at the point this ceiling has to hold, so there is no exact second term to
#: add. Rather than fork a second number, the remainder gets the ceiling the store gets: one whole
#: extra maximal snapshot of headroom, which no real config dir (a few Python modules, a TOML, some
#: codesets) approaches. Written as a multiple so it TRACKS the member cap: a literal would silently
#: begin false-refusing legal archives the day that cap was raised.
#:
#: **:data:`_MAX_CONFIG_BYTES` is NOT that second term, and must not be read as one.** It is a
#: restore-EXTRACT bound: its only read is in :func:`_extract_config_members`, which runs solely when
#: ``--config-to`` was given and solely AFTER the decrypt this ceiling exists to bound. The build side
#: (:func:`_add_config_dir`) tars the config dir with no cap at all, and the verify path never extracts
#: config. So a `.mfbak` can legally carry a config bundle larger than ``_MAX_CONFIG_BYTES``; that is
#: caught on the way back out, not on the way in. Deriving this ceiling as ``member + config`` would
#: therefore bound the decrypt by a number the archive was never built against.
#:
#: A file-size cap (``max_plaintext_bytes = archive.stat().st_size``) looks like the exact bound and is
#: not one — it can never fire. Each frame carries 12 nonce + 4 length + 16 tag bytes around at most
#: ``chunk_size`` of plaintext, so a ``.mfbak`` is strictly LARGER than what it decrypts to. The format
#: cannot amplify, which is also why this is not a decompression-bomb defence.
_MAX_RESTORE_PLAINTEXT_BYTES = 2 * _MAX_RESTORE_MEMBER_BYTES

#: ASVS 5.2.3 manifest-read bound (BACKLOG #1570): refuse to read a ``manifest.json`` member larger
#: than this out of an archive. The store member is STREAMED to disk under its own cap; the manifest
#: is the one member parsed into memory (``json.loads`` holds the decoded object on top of the raw
#: bytes), so an unbounded read here is the only place a forged archive could balloon the verifying
#: process's memory. 1 MiB is many times the usual manifest this writer produces — a fixed field
#: set plus one row count per table in the snapshot's own schema (BACKLOG #1722; every table, not a
#: hand-picked sample — see :func:`_count_tables`). It is not a bound on what the writer can
#: produce: ``config_unreadable_files`` holds one relative path per file or folder the config
#: digest left out, uncapped (vault BACKLOG #3765). A list long enough to pass this cap writes an
#: archive this read refuses, so a verify reports FAIL and a restore refuses it.
#: ``config_skipped_files`` is capped at :data:`_MAX_SKIPPED_RECORDED` for that reason (vault
#: BACKLOG #5233).
_MAX_MANIFEST_BYTES = 1024 * 1024  # 1 MiB


#: The subject a ``cleanup`` alert carries (BACKLOG #1174, PR 1771 defect 5). A good run whose
#: staging could not be cleared is not a failed backup, so it must not share the failed-backup
#: subject: the notifier keys its realert throttle and the durable alert instance on type plus
#: subject, so a cleanup alert under ``dr_backup`` would silence a real failure for the cooldown,
#: or be silenced by one.
CLEANUP_ALERT_SUBJECT = "dr_backup:staging"


class BackupError(RuntimeError):
    """A backup run failed at a named phase (``snapshot``/``encrypt``/``write``/``verify``/
    ``destination``/``space``). The same alert also carries kind ``cleanup``, under
    :data:`CLEANUP_ALERT_SUBJECT`, for a good run whose staging could not be cleared (see
    :attr:`BackupResult.staging_leftover`). Carries the ``kind`` so the caller can pass it to ``AlertSink.backup_failed`` and
    record it in the ``dr_backup`` ERROR audit row — the message is the ``safe_exc``-scrubbed cause
    (PHI-free).

    ``staging_leftover`` is the PHI-free sentence naming a staging directory the failed run could
    not clear, when there is one. It leads the message, ahead of ``message``, so an alert's cut
    reaches it first; the ``dr_backup`` ERROR audit row records it whole in a field of its own and
    ``message`` alone as its ``error``, so the 200-character cut there keeps the archive's ``.part``
    name and the cause too (vault BACKLOG #5887, added step 1)."""

    def __init__(self, kind: str, message: str, *, staging_leftover: str | None = None) -> None:
        super().__init__(_lead(staging_leftover, message))
        self.kind = kind
        self.staging_leftover = staging_leftover
        #: The failure without the leftover: the text the audit row's ``error`` field is cut from.
        self.cause = message


def _with_leftover(exc: BackupError, leftover: str, lead: str) -> BackupError:
    """``exc`` again under its own kind, with ``lead`` before its cause and ``leftover`` leading any
    leftover it already carried."""
    return BackupError(
        exc.kind, f"{lead}{exc.cause}", staging_leftover=_lead(leftover, exc.staging_leftover)
    )


#: The attribute :func:`_note_leftover` lists its notes under, so :func:`_notes_leftover` reads
#: those and not a note another module or a library added to the same error.
_LEFTOVER_NOTES = "_mefor_staging_leftovers"


def _note_leftover(exc: BaseException, leftover: str) -> None:
    """Add the staging leftover sentence ``leftover`` to ``exc`` as a note, and record it as one."""
    exc.add_note(leftover)
    noted: list[str] = [*getattr(exc, _LEFTOVER_NOTES, ()), leftover]
    with contextlib.suppress(AttributeError, TypeError):  # an error that takes no attribute
        setattr(exc, _LEFTOVER_NOTES, noted)


def _notes_leftover(exc: BaseException) -> str | None:
    """The staging leftovers :func:`_note_leftover` added to ``exc``, in order, or ``None``."""
    leftover: str | None = None
    for note in reversed(getattr(exc, _LEFTOVER_NOTES, None) or []):
        leftover = _lead(str(note), leftover)
    return leftover


def _lead[R: (str, str | None)](first: str | None, rest: R) -> R | str:
    """``first`` ahead of ``rest``, joined by :func:`join_before_checks`; whichever is set when
    the other is ``None``."""
    if first is None:
        return rest
    return first if rest is None else join_before_checks(first, "; ", rest)


@dataclass(frozen=True)
class VerifyResult:
    """The outcome of a restore-verify pass (lightweight or full). ``status`` is ``PASS`` / ``FAIL`` /
    ``KEY_MISMATCH``. PHI-free — counts + a reason only."""

    status: str
    integrity_ok: bool = False
    row_counts: dict[str, int] = field(default_factory=dict)
    manifest_counts: dict[str, int] = field(default_factory=dict)
    reason: str | None = None
    #: How many cipher-covered cells the FULL verify decrypted AND authenticated in the snapshot as
    #: the archive holds it, before its open. A count, never a plaintext. ``0`` on a lightweight
    #: verify (it does not run the pass) and on an unencrypted store (there is nothing sealed to
    #: open) — so it distinguishes "read the PHI" from "opened the file", which is the whole
    #: difference a full verify is meant to prove. A cell only the walk after the open reads, one a
    #: migration makes readable, is authenticated toward the verdict but not counted here
    #: (:func:`_full_open_check`).
    decrypted_cells: int = 0
    #: The sentence naming a verify staging directory its teardown could not clear, which also
    #: ends ``reason``; ``None`` when it was cleared (vault BACKLOG #5887).
    staging_leftover: str | None = None

    @property
    def ok(self) -> bool:
        return self.status == "PASS"


@dataclass(frozen=True)
class BackupResult:
    """What one backup run produced — returned for the CLI summary + the audit row + tests. PHI-free:
    paths, sizes, counts, and one-way fingerprints only (never a body or key bytes)."""

    archive_path: str
    archive_bytes: int
    snapshot_sha256: str
    config_only: bool
    snapshot_method: str
    key_id: str | None
    config_fingerprint: str | None
    row_counts: dict[str, int]
    verify: VerifyResult | None
    pruned: int
    encrypted: bool
    #: Set when the build's staging directory could not be shown free of plaintext after the archive
    #: was written (BACKLOG #1174): a PHI-free sentence naming it. The archive is good and published;
    #: the run alerts ``backup_failed`` with kind ``cleanup`` and records this in its audit row, and the
    #: next backup's sweep retries the directory.
    staging_leftover: str | None = None
    #: Whether the archive carries a config file under ``config/``, the dir this pass read, and,
    #: when it could not be read, the fault's class name (vault BACKLOG #3094), or
    #: :data:`CONFIG_WALK_ADDED_NOTHING` when the walk added no regular file (vault BACKLOG #5220).
    #: A full run with ``config_bundled`` false still succeeds: the store snapshot is worth keeping.
    config_bundled: bool = False
    config_dir: str | None = None
    config_bundle_error: str | None = None
    #: What ``config_fingerprint`` left out as unreadable (vault BACKLOG #3765): it covers the rest.
    #: :meth:`BackupRunner._inspect_config` says what reaches it on a bundled pass.
    config_unreadable_files: tuple[str, ...] = ()
    #: What the archive walk passed over (vault BACKLOG #5233), at most
    #: :data:`_MAX_SKIPPED_RECORDED` of them, and how many there were in all. What they mean for
    #: the archive is in the ``include_config`` row of ``docs/CONFIGURATION.md``.
    config_skipped_files: tuple[str, ...] = ()
    config_skipped_count: int = 0


#: The ``config_bundle_error`` a pass records when its config walk added no regular file, as for an
#: empty dir or one holding only links (vault BACKLOG #5220). Every other value there is an exception
#: class name, so this one is spelled so it cannot be read as one.
CONFIG_WALK_ADDED_NOTHING = "no-regular-file"

#: How many of the paths the archive walk passed over a pass records by name, and how many bytes
#: of the manifest's JSON they may take (vault BACKLOG #5233); the record also carries the total.
#: A config dir can hold any number of links, such as a linked package tree, and a list long
#: enough to pass :data:`_MAX_MANIFEST_BYTES` would make the whole archive, store snapshot
#: included, one that verify and restore refuse.
_MAX_SKIPPED_RECORDED = 1000
_MAX_SKIPPED_BYTES = 256 * 1024


def _capped_skips(skipped: tuple[str, ...]) -> tuple[str, ...]:
    """The leading ``skipped`` paths that fit both caps above, each measured as the manifest
    encodes it (``json.dumps`` escapes every non-ASCII character to six bytes)."""
    size = 0
    for i, rel in enumerate(skipped[:_MAX_SKIPPED_RECORDED]):
        size += len(json.dumps(rel)) + 2  # the separator ", "
        if size > _MAX_SKIPPED_BYTES:
            return skipped[:i]
    return skipped[:_MAX_SKIPPED_RECORDED]


@dataclass(frozen=True)
class _ConfigBundle:
    """What one pass found at its config dir; see :meth:`BackupRunner._inspect_config`."""

    path: Path | None
    bundled: bool
    fingerprint: str | None
    error: str | None
    #: The files and folders ``fingerprint`` left out, so a reader does not take it for the digest
    #: of the whole bundle (vault BACKLOG #3765).
    left_out: tuple[str, ...] = ()
    #: What the archive walk passed over, the first :data:`_MAX_SKIPPED_RECORDED` of them, and how
    #: many in all; set by :meth:`after_walk` (vault BACKLOG #5233).
    skipped: tuple[str, ...] = ()
    skipped_count: int = 0

    def after_walk(self, added: int, skipped: tuple[str, ...]) -> _ConfigBundle:
        """This bundle as the record states it once the walk has run, with what the walk passed
        over: a bundled pass whose walk added no regular file carries no config, so it is recorded
        as not bundled, with :data:`CONFIG_WALK_ADDED_NOTHING` as its error (vault BACKLOG
        #5220)."""
        walked = replace(self, skipped=_capped_skips(skipped), skipped_count=len(skipped))
        if self.bundled and added == 0:
            return replace(walked, bundled=False, error=CONFIG_WALK_ADDED_NOTHING)
        return walked

    def manifest_fields(self) -> dict[str, object]:
        """The fields the manifest and the ``dr_backup`` audit row both carry: a directory path, a
        digest, an exception class name, and relative paths from the operator's config dir. No
        message content, but a path carries whatever name the operator gave the file."""
        return {
            "config_fingerprint": self.fingerprint,
            "config_bundled": self.bundled,
            # Named on a fault too, so the record says which directory failed.
            "config_dir": str(self.path) if self.path is not None else None,
            "config_bundle_error": self.error,
            "config_unreadable_files": list(self.left_out),
            "config_skipped_files": list(self.skipped),
            "config_skipped_count": self.skipped_count,
        }


@dataclass(frozen=True)
class RestoreResult:
    """What one ``messagefoundry restore`` produced — the CLI summary + tests. PHI-free: paths, sizes,
    counts, and one-way fingerprints only (never a body or key bytes)."""

    archive_path: str
    #: ``None`` when only a CONFIG-ONLY archive's config bundle was restored (vault BACKLOG #5233);
    #: ``store_bytes`` is then 0 and ``row_counts`` empty.
    store_path: str | None
    store_bytes: int
    row_counts: dict[str, int]
    encrypted: bool
    key_id: str | None
    config_dir: str | None
    config_files: int
    #: BACKLOG #2614: the SHA-256 of the archive bytes this restore read, the archive's own
    #: ``created_utc`` as epoch seconds, and the newest audit row it held; each time ``None`` when
    #: the archive did not say. The restore writes them into the store's restore marker.
    archive_sha256: str
    archive_created_at: float | None = None
    last_audit_at: float | None = None
    #: How many unrevoked sessions the restore ended in the store it placed, expired ones never
    #: purged included (BACKLOG #2614, #5095).
    sessions_revoked: int = 0


class RestoreCleanupError(BackupError):
    """Kind ``cleanup``: the restore completed and is in place, and only its staging teardown
    failed (BACKLOG #5097). ``result`` is the whole restore's own :class:`RestoreResult`, so the
    caller can still report what was restored, the audit time, the session count and the re-apply
    notice, rather than reading the refusal as a failed restore."""

    def __init__(self, message: str, *, result: RestoreResult) -> None:
        super().__init__("cleanup", message)
        self.result = result


class _HashingReader:
    """A read-only view of ``raw`` that hashes every bytes-like read it hands out (BACKLOG #2614);
    a read that is not bytes-like passes through unhashed (see :meth:`read`). The restore reads the
    archive through it, so the hash it records is of the bytes it decrypted, not of a second read
    that a replaced file could answer differently."""

    def __init__(self, raw: io.BufferedReader) -> None:
        import hashlib

        self._raw = raw
        self.digest = hashlib.sha256()

    def read(self, size: int = -1) -> bytes | None:
        data = self._raw.read(size)
        # A read that is not bytes-like (None from a non-blocking source with nothing ready, or a
        # str) passes through unhashed. On the keyed branch the codec's own refusal then names it,
        # rather than a TypeError from the digest escaping the BackupCodecError arm. The no-key
        # restore copy reads this class through `_read_chunks`, and the pass-through is what lets
        # `_CheckedReader` refuse such a read there rather than the digest (BACKLOG #6687).
        if isinstance(data, (bytes, bytearray, memoryview)):
            self.digest.update(data)
        return data


class _ChunkSource(Protocol):
    """What :func:`_read_chunks` reads from: a binary ``read(n)`` that may answer ``None``."""

    def read(self, size: int, /) -> bytes | None: ...


#: The read size of :func:`_read_chunks` and of the placement copy in :func:`_place_restored_store`.
_COPY_CHUNK_BYTES = 1024 * 1024


def _read_chunks(src: _ChunkSource, what: str) -> Iterator[bytes]:
    """Yield ``src``'s bytes, one ``read`` of up to :data:`_COPY_CHUNK_BYTES` at a time, until an
    empty read, which is the end of the stream.

    Each read goes through :class:`_CheckedReader`, which says what a single read is refused for
    and how. It authenticates nothing and caps no total; :func:`_copy_capped` adds the cap. ``what``
    names the copy in the refusal."""
    reader = _CheckedReader(src, what)
    while buf := reader.read(_COPY_CHUNK_BYTES):
        yield buf


def _copy_capped(
    src: _ChunkSource,
    dst: BinaryIO,
    what: str,
    cap: int,
    over_cap: Exception,
) -> int:
    """Copy ``src`` to ``dst`` through :func:`_read_chunks` and return the bytes copied. Raises
    ``over_cap`` before writing the chunk that would take the count past ``cap``.

    Counting the streamed bytes is the enforcement: a tar header or a file's size on disk is a
    figure whoever supplied the archive chose, so the copy is bounded by what it reads."""
    streamed = 0
    for buf in _read_chunks(src, what):
        streamed += len(buf)
        if streamed > cap:
            raise over_cap
        dst.write(buf)
    return streamed


class _CheckedReader:
    """A ``read`` over ``src`` held to the codec's :func:`check_read`, the per-read checks the keyed
    copies apply. :func:`_read_chunks` reads through it, and so does ``shutil.copyfileobj`` in
    :func:`_place_restored_store`, which drives its own loop. A ``None`` read, a read that is not
    bytes-like and a read over the size asked for are refused (BACKLOG #6687); a ``bytearray`` or
    ``memoryview`` read is returned as ``bytes``. A ``None`` read comes from a non-blocking source
    with no data ready, and a bare ``if not buf: break`` loop, or ``copyfileobj``, reads it as the
    end of the stream and finishes the copy short.

    The refusal is raised as an ``OSError`` (``EIO``) with the codec's error chained to it, so each
    caller handles it as it handles any ``OSError`` from that copy, which the callers' own ``except``
    arms define. A ``BackupCodecError`` would instead be reported as an encrypt or decrypt failure,
    and a no-key copy does neither. Only the check is translated: whatever ``src.read`` itself
    raises reaches the caller as raised.

    ``size`` must be a positive ``int``. Anything else, the io convention ``-1`` for "read all"
    (the no-argument ``read()`` too) and ``0`` included, is refused as a ``ValueError`` before any read, so a caller
    that expects the whole stream from one call, or no read at all, fails loudly rather than
    getting one chunk or an empty read that looks like the end."""

    def __init__(self, src: _ChunkSource, what: str) -> None:
        self._src = src
        self._what = what

    # The default exists only because `copyfileobj` types its reader as one with a defaulted
    # `read`; it is refused below like any other size that is not positive.
    def read(self, size: int = -1, /) -> bytes:
        if not isinstance(size, int) or isinstance(size, bool) or size < 1:
            raise ValueError(f"the {self._what} is read in chunks: read(n) takes a positive int n")
        chunk = self._src.read(size)
        try:
            return check_read(chunk, size, self._what)
        except BackupCodecError as exc:
            raise OSError(errno.EIO, str(exc)) from exc


def _manifest_time(manifest: dict[str, object]) -> float | None:
    """The archive's ``created_utc`` as epoch seconds, or ``None`` when it is absent or not the
    ``YYYY-MM-DDTHH:MM:SSZ`` the backup writes (BACKLOG #2614)."""
    import calendar

    value = manifest.get("created_utc")
    if not isinstance(value, str):
        return None
    try:
        return float(calendar.timegm(time.strptime(value, "%Y-%m-%dT%H:%M:%SZ")))
    except ValueError:
        return None


class BackupRunner:
    """Engine-managed DR backup (ADR 0049). Construct with the store + ``[backup]`` settings + the store
    settings (for the key source) + the loaded config dir; call :meth:`start`/:meth:`stop` for the
    supervised daily loop, or :meth:`run_once` for a single deterministic pass (the CLI + tests).

    ``config_dir`` may be a callable, read once at the start of each pass. The engine passes its
    running config dir that way, so after an operator reload from another root the archive carries,
    and fingerprints, the directory the running graph came from (vault BACKLOG #3094)."""

    def __init__(
        self,
        store: Store,
        settings: BackupSettings,
        *,
        store_settings: object,
        config_dir: str | Path | Callable[[], str | Path | None] | None,
        engine_version: str = "",
        instance: str = "",
        alert_sink: AlertSink | None = None,
        clock: Callable[[], float] = time.time,
        coordinator: ClusterCoordinator | None = None,
        hop_posture: HopPosture | None = None,
        dr_paused: Callable[[], bool] = lambda: False,
    ) -> None:
        self._store = store
        self._settings = settings
        # Read before each pass starts; while it answers True, none starts (vault BACKLOG #5712).
        # The engine answers True on a passive DR standby, during an activation until its reload
        # has completed, and on an activated server-DB box with `[dr].restore_token` set (BACKLOG
        # #5965; owner ruling 2026-11-26). A pass writes a `dr_backup` audit row, and the server-DB
        # live seed probe reads any such row as proof the database was restored from a primary, so
        # a standby's own row would pass that probe on an unrestored database. It would also become
        # the latest anchor the restore-token check compares, and refuse a valid restore,
        # including a later re-activation of the restore an activated box is running on.
        # THIS IS THE ONE STATEMENT OF WHAT STILL WRITES SUCH A ROW ON A DR BOX; the probe's
        # docstrings point here. At least: the `messagefoundry backup` command, which builds its
        # runner without this gate; a pass already running when the gate turns True, which
        # finishes and records its row; and an activated box the engine does not pause, a SQLite
        # box or one with no `[dr].restore_token`, which backs up as any box does.
        self._dr_paused = dr_paused
        # The store settings carry the KeyProvider seam (ADR 0019) — the archive's KEY SOURCE. Typed
        # loosely to avoid importing StoreSettings here; resolve_active_key takes it.
        self._store_settings = store_settings
        # The instance posture, for the Vault hop a key resolve or a full verify can dial on every
        # pass (vault BACKLOG #2983). The engine and the `backup` command pass their own. `None`
        # counts as enforcing on that hop.
        self._hop_posture = hop_posture
        self._config_dir_source = config_dir
        self._engine_version = engine_version
        self._instance = instance
        self._alert_sink: AlertSink = alert_sink or LoggingAlertSink()
        self._clock = clock
        # Backup is a leader-only WRITE singleton: it reads PHI, writes audit rows, writes archives to a
        # SHARED destination, and prunes keep-N. Under active-passive HA only the leader backs up, or HA
        # nodes would race the destination dir + corrupt the keep-N prune. Default NullCoordinator (always
        # leader) keeps single-node byte-identical.
        self._coordinator: ClusterCoordinator = coordinator or NullCoordinator()
        self._stop = asyncio.Event()
        self._task: asyncio.Task[None] | None = None
        self._last_backup_day: str | None = None
        # ASVS 11.3.4: AES-GCM frame counts reported by the codec from the worker thread, drained and
        # charged to the key's persisted invocation bound after each run. Backup is a leader-only
        # singleton with one run in flight at a time, so a plain list is sufficient.
        #
        # Each entry carries the cipher_meta id of the key its frames were sealed under (ADR 0196
        # AC-6). A build cancelled on the loop keeps running on its worker thread and reports its
        # frames AFTER this run's charge has run; the next run then charges them under the id they
        # were sealed under, never under its own. The lock covers the append (worker thread) and the
        # drain (event loop), so a late report cannot land in a list that was just swapped out.
        self._frames: list[tuple[str, int]] = []
        self._frames_lock = threading.Lock()

    @property
    def enabled(self) -> bool:
        return self._settings.enabled

    @property
    def scheduled(self) -> bool:
        """Whether ``[backup]`` sets a daily time, so the loop runs passes of its own."""
        return self._settings.schedule_time() is not None

    # --- lifecycle -----------------------------------------------------------

    def start(self) -> None:
        """Spawn the supervised daily-clock loop (no-op when ``[backup].enabled`` is false, or when no
        schedule is set — on-demand-only deployments have nothing to loop)."""
        if self._task is not None:
            return
        if not self._settings.enabled or self._settings.schedule_time() is None:
            log.debug("DR backup loop not started (disabled or on-demand-only)")
            return
        self._preflight_destination()
        self._stop.clear()
        self._task = asyncio.create_task(self._run())
        log.info(
            "DR backup enabled: destination=%r schedule_at=%r retention_keep=%d snapshot_method=%r",
            self._settings.destination_for_log,
            self._settings.schedule_at,
            self._settings.retention_keep,
            self._settings.snapshot_method,
        )
        if self._dr_paused():
            log.info(
                "DR backup: no pass starts while this box is a passive DR standby; an activation "
                "starts them once its reload has completed, except on a server-DB box with "
                "[dr].restore_token set (BACKLOG #5965)"
            )

    async def stop(self) -> None:
        self._stop.set()
        task = self._task
        self._task = None
        if task is not None:
            task.cancel()
            try:  # noqa: SIM105
                await task
            except asyncio.CancelledError:
                pass

    async def _run(self) -> None:
        # One pass per due day; an error in a pass is alerted + logged and the loop continues (a backup
        # hiccup must never take the engine down). Cooperatively cancellable via _stop.
        while not self._stop.is_set():
            try:
                if self._backup_due(self._clock()):
                    await self.run_once()
            except asyncio.CancelledError:
                raise
            except Exception:
                # run_once already alerts + audits a failure; this catch is the last-resort guard so the
                # loop survives even an unexpected error path. No body is logged.
                log.exception("DR backup pass failed; will retry next interval")
            await self._sleep(60.0)  # check the daily clock once a minute

    async def _sleep(self, delay: float) -> None:
        try:  # noqa: SIM105
            await asyncio.wait_for(self._stop.wait(), delay)
        except TimeoutError:
            pass

    def _backup_due(self, now: float) -> bool:
        """True when the daily backup time is configured, the local clock has reached it, and we haven't
        already backed up today (at-most-once per local day; a late start that day still catches up)."""
        target = self._settings.schedule_time()
        if target is None:
            return False
        if not self._may_back_up():
            return False
        lt = time.localtime(now)
        reached = (lt.tm_hour, lt.tm_min) >= target
        return reached and self._last_backup_day != _day_key(now)

    def _may_back_up(self) -> bool:
        """Leader-gated, so a follower never backs up the shared destination (AC-12), and never
        while ``dr_paused`` answers True (vault BACKLOG #5712)."""
        return self._coordinator.is_leader() and not self._dr_paused()

    # --- one pass ------------------------------------------------------------

    async def run_once(
        self, now: float | None = None, *, force_config_only: bool = False
    ) -> BackupResult | None:
        """One backup pass: snapshot → bundle → encrypt → write → verify → publish → prune → audit.

        ``publish`` is the atomic rename onto the canonical archive name. It sits AFTER the verify
        on purpose, and that ordering is what keeps a failed archive out of keep-N (BACKLOG #1587);
        the rule it follows is stated once, at :data:`_STAGING_SUFFIX`.

        Leader-gated (AC-12): a non-leader returns ``None`` without touching the store or the shared
        destination (so in a cluster exactly one node backs up), and so does an engine-gated DR
        box (vault BACKLOG #5712, BACKLOG #5965; which boxes, at ``dr_paused``). On success
        records a ``dr_backup`` audit row + returns the :class:`BackupResult`; on failure records a ``dr_backup`` ERROR row, raises
        ``AlertSink.backup_failed``, leaves any prior good archive intact, and re-raises
        :class:`BackupError`. ``force_config_only`` (the CLI ``--config-only`` flag) backs up the config
        bundle only even on a SQLite store (a server-DB store is always config-only per the boundary)."""
        if not self._may_back_up():
            return None
        now = self._clock() if now is None else now
        self._last_backup_day = _day_key(now)  # advance the daily cadence even if this pass fails
        try:
            result = await self._do_backup(now, force_config_only=force_config_only)
        except BackupError as exc:
            await self._record_failure(exc.kind, exc, now)
            raise
        except Exception as exc:  # any unexpected failure → a generic backup_failed (no body leaks)
            await self._record_failure("backup", exc, now)
            raise BackupError(
                "backup", _error_reason(exc), staging_leftover=_notes_leftover(exc)
            ) from exc
        await self._record_success(result, now)
        return result

    async def _do_backup(self, now: float, *, force_config_only: bool = False) -> BackupResult:
        s = self._settings
        # Decide config-only vs full per backend + setting (AC-7). SQLite → full store snapshot; a
        # server-DB store → config-only (or skip) because the DB backup is DBA-delegated (#52). The CLI
        # --config-only flag forces config-only even on SQLite.
        config_only = force_config_only or self._is_server_db()
        # Read once, so the space check, the archive's config/ members and its fingerprint all name
        # one directory even if a reload lands during the pass.
        config_dir = self._current_config_dir()
        if self._is_server_db() and not s.config_only_on_server_db:
            raise BackupError(
                "snapshot",
                f"store backend {self._backend_value()!r} is DBA-delegated (BACKLOG #52) and "
                "[backup].config_only_on_server_db=false — nothing to back up; the DB is the DBA's job",
            )
        if config_only and (config_dir is None or not s.include_config):
            # A config-only archive without its config holds nothing to restore, yet it would verify
            # and take a keep-N slot from an archive that does (vault BACKLOG #5220). Refused before
            # any I/O; a dir that cannot be listed, and a walk that adds no file, are refused below.
            why = (
                "no config dir is loaded"
                if config_dir is None
                else "[backup].include_config is false"
            )
            raise BackupError("snapshot", f"config-only backup: {why}; nothing to archive")

        dest_dir = Path(s.destination)
        self._ensure_destination(dest_dir)

        # The key SOURCE is the existing store DEK (ADR 0019). Resolve it the same way open_store does,
        # off the loop where `_resolve_off_loop` allows, so a key service that does not answer stalls
        # this pass and not the engine (vault BACKLOG #5888).
        key = await _resolve_off_loop(self._store_settings, self._resolve_key)
        if key is None and not s.allow_unencrypted:
            # Fail-closed: a no-key instance refuses to write a cleartext archive unless the explicit,
            # audited [backup].allow_unencrypted escape is set (parallel to [store].allow_unencrypted_phi).
            raise BackupError(
                "encrypt",
                "no store encryption key is configured; refusing to write an UNENCRYPTED .mfbak archive "
                "(configure a store encryption key, such as MEFOR_STORE_ENCRYPTION_KEY, or set "
                "[backup].allow_unencrypted=true to accept a cleartext archive, which can hold PHI)",
            )
        key_id = key_fingerprint(key) if key is not None else None
        # ADR 0196: seal the frames under the live store's data sub-key (the header records the salt,
        # so the DR site derives it from the DEK alone). The build charges them to THAT key's row (AC-6).
        # A store on the frozen v1 writer has no salt: the frames are then sealed under the DEK and
        # charged to the DEK's row, which is where that store's own values are counted too.
        salt = self._store_salt() if key is not None else None
        # ASVS 11.3.4: the frames may spend only what the key's total leaves of the single-key
        # ceiling the store cipher enforces; the build and the codec hold the run to it (BACKLOG
        # #6266). The total is the persisted one plus the frames this runner sealed and has not
        # charged yet. Read before the snapshot, so a key with nothing left is refused before any
        # work. It is a reading, not a reservation: see `remaining_invocations`.
        frame_budget: int | None = None
        if key is not None:
            charge_id = _frame_key_id(key, salt)
            # Charged first, so frames an earlier run sealed reach the persisted row even when this
            # run is refused; any the charge leaves queued are added below.
            await self._charge_archive_invocations()
            try:
                spent = await self._store.cipher_invocations(charge_id)
            except Exception as exc:  # noqa: BLE001 -- any store fault; refused, never assumed zero
                # Remedy before cause, and short enough that the 200-character cut of the failure
                # record and the alert keeps at least the cause's class name too.
                raise BackupError(
                    "encrypt",
                    "could not read the key's invocation total; no archive frame was sealed. Check "
                    f"the store and run the backup again by hand. Cause: {safe_exc(exc)}",
                ) from exc
            with self._frames_lock:
                spent += sum(n for kid, n in self._frames if kid == charge_id)
            frame_budget = remaining_invocations(spent)
            try:
                invocation_limit(frame_budget)
            except BackupCodecError as exc:
                raise BackupError("encrypt", str(exc)) from exc

        ext = _ENCRYPTED_EXT if key is not None else _PLAINTEXT_EXT
        stamp = _utc_stamp(now)
        inst = _safe_segment(self._instance) or "instance"
        archive_path = dest_dir / f"mefor-backup-{inst}-{stamp}{ext}"
        # The bytes are written HERE, not at the canonical name; see _STAGING_SUFFIX for the rule.
        staging_path = archive_path.with_name(archive_path.name + _STAGING_SUFFIX)
        for occupied in (archive_path, staging_path):
            # Extremely unlikely (1s granularity) — never clobber a prior archive, nor a staging
            # file some other pass is still writing.
            if occupied.exists():
                raise BackupError("write", f"archive already exists: {occupied}")

        # Build everything in one staging directory: the data dir on a SQLite store, `.mefor-staging`
        # under the destination otherwise (BACKLOG #1174; see `_open_staging`). The sweep removes what
        # a crashed or killed run left in the staging root. It goes by each directory's lock, never by
        # age, so a sibling engine shard's live run survives it, and only by this account's owner:
        # `.mefor-staging` inherits whatever the destination grants, so another account could plant a
        # directory there for the teardown to run on (BACKLOG #2420). It runs first, keyed on the
        # owner a new entry in the staging root gets, learned by `_probe_owner` from a probe it creates
        # and removes there, and reads through the descriptor it created, so a rename in the staging
        # root cannot choose it. Not the process's own owner while a probe answers: on a share
        # whose server sets the owner, a directory carrying that one may have been made by another
        # principal (BACKLOG #4988). The probe is a write, so on a volume it cannot be created on,
        # such as one a killed run filled, `_fallback_root_owner` keys the sweep: on a volume proven
        # local, on the owner a new entry there gets, read without a write; elsewhere on the
        # process's owner, only when the staging root itself carries it, which a root this account
        # made on such a share does not (BACKLOG #6633).
        # When neither answers, this sweep is off; the space check below probes once more when
        # the run is short, and this run's own directory's owner sweeps once it is open. A run
        # whose open fails still sweeps. Off the loop, like the rest.
        staging_root, secure = self._staging_root(dest_dir)
        # A probe refused for its access list keeps the root-owner gate: the local-volume fallback
        # is for a volume proven local, and that one did not act as one (BACKLOG #6633). The refusal
        # holds for this run, so the staging root's probe and the OS temp
        # dir's are both made before either fallback reads without a write.
        refusals = _ListRefusedVolumes()
        probed, list_refused = await asyncio.to_thread(_probe_owner, staging_root, refusals)
        process_owner = await asyncio.to_thread(_process_owner, refusals)
        root_owner = probed
        if root_owner is None:
            root_owner = await asyncio.to_thread(
                _fallback_root_owner,
                staging_root,
                process_owner,
                list_refused=list_refused,
                refusals=refusals,
            )
        swept_by: list[object] = []
        if root_owner is not None:
            swept_by.append(root_owner)
            await asyncio.to_thread(_sweep_owned, staging_root, root_owner, own=None)
        # A standalone verify stages in the OS temp dir, so a killed cold-seed on this engine leaves
        # its decrypted copy there. Each backup sweeps it too, by the owner a new directory there
        # gets, as `_process_owner` reads it: a verify this account ran there made its directory
        # with that owner, whatever owner a share's server gives this run's staging directory. On
        # Windows that read is a probe in the OS temp dir. When that probe fails, the owner is read
        # without a write where the OS temp dir is on a volume proven local and no earlier
        # probe in this run was refused for its access list; when neither answers, this sweep is
        # off for this run.
        await asyncio.to_thread(_sweep_os_temp, process_owner)
        # After those sweeps, which free what dead runs left when they ran, and before this run's
        # directory is opened or any of its bytes is staged. It is not before every write: the
        # owner probes, above and below on a short run, are written first. A run that cannot fit
        # fails here with kind `space`, naming the volume, not half-way through a multi-GB write.
        shortfall = await asyncio.to_thread(
            self._space_shortfall,
            staging_root,
            dest_dir,
            config_only=config_only,
            config_dir=config_dir,
        )
        if shortfall is not None and probed is None:
            # The early probe answered None, so the early sweep may have missed what this account's
            # killed run left, and it would refuse every later run until someone deleted it. Probe
            # once more and, only when that owner is not one a sweep above already went by, sweep by
            # it and check once more whatever the sweep counted: a leftover it emptied but could not
            # remove is not counted, yet frees the space. No run directory is open yet, so a refusal
            # still leaves no lock or marker. When this probe cannot be created either, the refusal
            # stands.
            # No fallback follows this probe, so a refusal of its access list decides nothing more.
            again, _again_refused = await asyncio.to_thread(_probe_owner, staging_root, refusals)
            if again is not None and again not in swept_by:
                swept_by.append(again)
                await asyncio.to_thread(_sweep_owned, staging_root, again, own=None)
                shortfall = await asyncio.to_thread(
                    self._space_shortfall,
                    staging_root,
                    dest_dir,
                    config_only=config_only,
                    config_dir=config_dir,
                )
        if shortfall is not None:
            raise BackupError(
                "space", f"not enough free space to stage this backup: it {shortfall}"
            )
        loop = asyncio.get_running_loop()
        opening = loop.run_in_executor(
            None,
            functools.partial(_open_staging, staging_root, _BACKUP_STAGING_PREFIX, secure=secure),
        )
        try:
            work = await asyncio.shield(opening)
        except asyncio.CancelledError:
            # The open may still land after this cancel. Release it then, or its lock would stay held
            # and its directory would look live to every sweep for the life of the process.
            opening.add_done_callback(_release_when_opened)
            raise
        except StagingNotPrivateError as exc:
            # Its own text leads, whole: it names the directory and the fix, and holds no PHI.
            raise BackupError("write", str(exc)) from exc
        except OSError as exc:
            raise BackupError(
                "write",
                f"could not create a staging directory under {staging_root}: {safe_exc(exc)}",
            ) from exc

        # The CONSISTENT SNAPSHOT must run on the ENGINE event loop (store.snapshot_to takes the store
        # lock for its WAL checkpoint and drives aiosqlite, which is bound to this loop — it does its own
        # off-loop copy, off the store lock since BACKLOG #1937). The CPU/IO-heavy tar + AEAD then run
        # OFF the loop in a worker thread over the snapshot file (never blocking asyncio, never the whole
        # store in RAM).
        #
        # The staging directory holds plaintext, so it is released on every path. Once the worker has
        # claimed it, the WORKER releases it, after it has let go of the files: a build cancelled on the
        # loop keeps running on its thread, and tearing the directory down under it would leave what it
        # writes afterwards behind. The loop's own release covers only the paths the worker never ran.
        staging_leftover: str | None = None
        try:
            # Swept again by this run's own directory's owner only where no sweep above went by it,
            # such as where no staging-root probe above could be created. Read from the descriptor
            # of the lock file this run created there, never by path, so a rename in the staging
            # root cannot choose it.
            own_owner = await asyncio.to_thread(work.owner)
            if own_owner is None:
                log.warning(
                    "DR staging: cannot read the owner of %s, so %s is not swept",
                    work.path,
                    staging_root,
                )
            elif own_owner not in swept_by:
                await asyncio.to_thread(_sweep_owned, staging_root, own_owner, own=work.path)
            snap_path: Path | None = None
            if not config_only:
                snap_path = work.path / _STORE_MEMBER
                try:
                    await self._store.snapshot_to(snap_path, method=s.snapshot_method)
                except (
                    DbaDelegatedError
                ) as exc:  # defensive: config_only already handles the server DB
                    raise BackupError("snapshot", safe_exc(exc)) from exc
                except (OSError, ValueError, FileExistsError, sqlite3.Error) as exc:
                    # sqlite3.Error: since BACKLOG #1937 the copy opens its own read-only connection,
                    # and a failure there is a snapshot failure too, not a generic backup one.
                    raise BackupError("snapshot", _error_reason(exc)) from exc
                # The snapshot's real size is known now, and it is already on disk, so this asks only
                # for what is still to come: the tar beside it and the archive at the destination.
                # Inside the try, so a refusal here still releases the staging directory.
                shortfall = await asyncio.to_thread(
                    self._space_shortfall_after_snapshot,
                    snap_path,
                    work.path,
                    dest_dir,
                    config_dir=config_dir,
                )
                if shortfall is not None:
                    raise BackupError(
                        "space", f"not enough free space to finish this backup: it {shortfall}"
                    )
            # Read once, off the loop, and recorded in both the manifest and the audit row.
            bundle = await asyncio.to_thread(self._inspect_config, config_dir)
            if config_only and bundle.error is not None:
                # A config-only archive without its config holds nothing to restore, yet it would
                # verify and take a keep-N slot from an archive that does. It fails instead. A walk
                # that adds no file is refused in the build, which is where the walk runs.
                raise BackupError(
                    "snapshot",
                    f"config-only backup: the config dir {config_dir} could not be read "
                    f"({bundle.error}); nothing to archive",
                )
            try:
                (
                    snapshot_sha256,
                    row_counts,
                    archive_bytes,
                    # What the archive carries, as its manifest records it (vault BACKLOG #5220,
                    # #5233).
                    bundle,
                    staging_leftover,
                ) = await asyncio.to_thread(
                    self._build_in_staging,
                    work,
                    out_path=staging_path,
                    snap_path=snap_path,
                    key=key,
                    key_id=key_id,
                    salt=salt,
                    config_only=config_only,
                    now=now,
                    bundle=bundle,
                    frame_budget=frame_budget,
                )
            except (OSError, BackupCodecError) as exc:
                kind = "write" if isinstance(exc, OSError) else "encrypt"
                raise BackupError(kind, safe_exc(exc)) from exc
            finally:
                # In a `finally` (ADR 0196 AC-6): a build that dies after sealing some frames has still
                # spent them under this run's key. Charged after the run only on success, they stayed
                # queued in `_frames` and were charged by the NEXT run that finished -- under its own
                # key, if the key had been rotated in between -- or never, for a one-shot backup.
                await self._charge_archive_invocations()
        except BaseException as exc:
            # Submitted to the executor at once and shielded: a second cancellation must not cancel
            # the release before it starts, which would leave the lock held and the directory
            # looking live to every sweep for the life of the process.
            release = loop.run_in_executor(
                None, functools.partial(work.release, unless_claimed=True)
            )
            leftover = await asyncio.shield(release)
            if leftover is None:
                raise
            if isinstance(exc, BackupError):
                # First, so the 200-character cut the failure record applies keeps the directory.
                raise _with_leftover(exc, leftover, "the run failed: ") from exc
            _note_leftover(exc, leftover)
            raise

        verify: VerifyResult | None = None
        try:
            verify = await self._verify_and_publish(
                staging_path,
                archive_path,
                key=key,
                staging_root=staging_root,
                secure=secure,
            )
        except BaseException as exc:
            if staging_leftover is None:
                raise
            # The staging teardown failed too; that must not ride only in the log. It leads, so the
            # 200-character cut the failure record applies keeps the directory.
            if isinstance(exc, BackupError):
                raise _with_leftover(exc, staging_leftover, "the run failed: ") from exc
            _note_leftover(exc, staging_leftover)
            raise

        # keep-N prune runs only after that rename, so the candidate set contains this archive and
        # every earlier archive that also passed — and nothing that failed (AC-6).
        pruned = self._prune_keep_n(dest_dir, inst, just_written=archive_path)

        return BackupResult(
            archive_path=str(archive_path),
            archive_bytes=archive_bytes,
            snapshot_sha256=snapshot_sha256,
            config_only=config_only,
            snapshot_method=s.snapshot_method,
            key_id=key_id,
            config_fingerprint=bundle.fingerprint,
            row_counts=row_counts,
            verify=verify,
            pruned=pruned,
            encrypted=key is not None,
            staging_leftover=staging_leftover,
            config_bundled=bundle.bundled,
            config_dir=str(bundle.path) if bundle.path is not None else None,
            config_bundle_error=bundle.error,
            config_unreadable_files=bundle.left_out,
            config_skipped_files=bundle.skipped,
            config_skipped_count=bundle.skipped_count,
        )

    async def _verify_and_publish(
        self,
        staging_path: Path,
        archive_path: Path,
        *,
        key: bytes | None,
        staging_root: Path,
        secure: bool,
    ) -> VerifyResult | None:
        """Restore-verify the written archive when configured, then publish it under its canonical
        name. Raises :class:`BackupError` when either fails."""
        s = self._settings
        verify: VerifyResult | None = None
        if s.verify_after_backup:
            # The just-written archive is sealed under the active key, so the active key is the only
            # candidate the post-write verify needs (the retired-key keyring matters only for the
            # standalone restore-verify of an OLDER archive — run_restore_verify, AC-5).
            try:
                verify = await asyncio.to_thread(
                    _verify_archive_blocking,
                    archive_path=str(staging_path),
                    keys=[key] if key is not None else [],
                    full=s.full_restore_verify,
                    # The LIVE store settings, so a full verify opens the snapshot under this
                    # instance's real cipher/keyring/provider rather than a bare default (see
                    # _full_open_check).
                    store_settings=self._store_settings,
                    # The same staging root as the build, so the next backup's sweep covers both.
                    staging_root=staging_root,
                    secure=secure,
                    posture=self._hop_posture,
                )
            except StagingNotPrivateError as exc:
                # Not a verdict on the archive: it stays at its staging name, unpublished and not
                # quarantined, and the run fails naming both.
                # The archive's location leads, so the 200-character cut keeps it.
                raise BackupError(
                    "write",
                    f"archive written but not verified, left at {staging_path.name}: {exc}",
                ) from exc
            except sqlite3.Error as exc:
                # A SQLite fault the verify judged not to be the archive's (`_check_snapshot`):
                # like the staging refusal, not a verdict on it, so the same handling.
                message = (
                    f"archive written but not verified, left at {staging_path.name}: "
                    f"{_sqlite_error_reason(exc)}"
                )
                # A verify staging directory its teardown could not clear rides on the exception
                # as a note, and may hold decrypted bytes. It LEADS the message, ahead of the
                # archive's location, so an alert's cut reaches it first, and the audit row
                # records it whole in its own field, so the cut of that row's `error` keeps the
                # `.part` name, which under `allow_unencrypted` is itself a plaintext archive,
                # and the cause (vault BACKLOG #5887, added step 1).
                raise BackupError("write", message, staging_leftover=_notes_leftover(exc)) from exc
            if not verify.ok:
                # A verify FAIL means the archive is unusable, so it never earns the canonical name
                # (AC-6). Skipping only THIS run's prune — what this path used to do — does not
                # achieve that: the bad archive kept the canonical name, so the NEXT run's prune
                # counted it as a retention slot and evicted an older GOOD copy instead
                # (BACKLOG #1587). Deferring the eviction one run is not preventing it.
                kept = self._keep_failed_archive(staging_path, archive_path)
                # A verify staging directory its teardown could not clear ends the reason; it is
                # taken off there to lead instead, and to be a field of the audit row (#5887).
                left = verify.staging_leftover
                why = verify.reason or "archive did not verify"
                if left is not None:
                    why = why.removesuffix(f", but {left}")
                    why = f"{why}, but its verify staging directory could not be cleared"
                raise BackupError(
                    "verify",
                    join_before_checks(
                        f"restore-verify {verify.status}: {why}",
                        " ",
                        f"(kept for diagnosis as {kept.name}; it holds no retention slot, and "
                        "nothing in the engine expires it)",
                    ),
                    staging_leftover=left,
                )

        # Only now does the archive earn the canonical name.
        self._publish_archive(staging_path, archive_path)
        return verify

    def _store_salt(self) -> bytes | None:
        """The live store's salt, whose data sub-key the archive frames are sealed under (ADR 0196), or
        ``None`` when its cipher has none (the frozen v1 writer, a keyless or ``vault_transit`` store)."""
        bound = bounded_cipher(self._store.cipher())
        return bound.store_salt if bound is not None else None

    def _record_frames(self, key_id: str, count: int) -> None:
        """The codec's ``on_frames`` for one run, called on the worker thread."""
        with self._frames_lock:
            self._frames.append((key_id, count))

    async def _charge_archive_invocations(self) -> None:
        """Charge this run's DR-frame AES-GCM invocations to the PERSISTED invocation bound of the key
        they were sealed under (ASVS 11.3.4; ADR 0196 AC-6) — a post-run aggregate add, since the
        frames are written on a worker thread that holds no store handle. Each queued entry is charged
        to its own key id: the store data sub-key's for a salted archive, the DEK's for an unsalted
        one -- including frames a cancelled earlier run reported late.

        Without this the bound under-counts by every backup run: ``backup_codec`` constructs its own
        ``AESGCM`` over the same key bytes and never reaches ``AesGcmCipher._count_invocation``, yet a 10 GB
        store at the 1 MiB default chunk is ~10k invocations per run under that same key. Best-effort —
        a failure to charge frames after a run must never fail an otherwise-successful backup. A failed
        read of the key's invocation total before any frame is sealed is different: it refuses the run."""
        with self._frames_lock:
            pending, self._frames = self._frames, []
        per_key: dict[str, int] = {}
        for key_id, count in pending:
            per_key[key_id] = per_key.get(key_id, 0) + count
        unpaid = {key_id: frames for key_id, frames in per_key.items() if frames}
        try:
            for key_id, frames in list(unpaid.items()):
                try:
                    await self._store.add_cipher_invocations(key_id, frames)
                except Exception:  # noqa: BLE001 — advisory accounting; never fail a good backup
                    log.warning(
                        "DR backup: could not charge %d archive frame(s) to the AES-GCM invocation "
                        "bound; they stay queued for this runner's next run",
                        frames,
                        exc_info=True,
                    )
                    continue
                del unpaid[key_id]
        finally:
            # Put back what was not charged, on a failure or a cancellation mid-loop: dropped, the
            # key's persisted count would under-read by every frame, the one direction the bound must
            # not drift. A charge cancelled after it committed is charged twice, which errs high.
            if unpaid:
                with self._frames_lock:
                    self._frames.extend(unpaid.items())

    # --- publishing the canonical name ---------------------------------------

    def _publish_archive(self, staging_path: Path, archive_path: Path) -> None:
        """Publish a completed archive under its canonical name, by atomic rename.

        The rule that decides WHEN this may be called is stated once, at :data:`_STAGING_SUFFIX`.
        What this method adds: until the rename lands, nothing at the destination carries a name
        keep-N counts, so a crash mid-write leaves an excluded ``.part`` file rather than a
        truncated file wearing an archive's name."""
        try:
            os.replace(staging_path, archive_path)
        except OSError as exc:
            # Name the staging file. This arm strands an archive that PASSED every check under a
            # name keep-N cannot see, so an operator who is not told where it is has no way to find
            # a good backup that the run reported as failed.
            raise BackupError(
                "write",
                f"could not publish the completed archive as {archive_path.name}: "
                f"{safe_exc(exc)} (the verified archive is at {staging_path.name})",
            ) from exc

    def _keep_failed_archive(self, staging_path: Path, archive_path: Path) -> Path:
        """Move a verify-failed archive to its diagnostic name; return where it ended up.

        **Kept, never deleted** — the archive that would not verify is the evidence for why it would
        not. This is the half of the write-temp-then-publish pattern that deliberately diverges from
        :class:`~messagefoundry.transports.file.FileDestination`, which unlinks its temp in a
        ``finally``: a dropped delivery file is debris, a DR archive that failed its restore-verify
        is a diagnosis.

        The consequence, stated rather than quietly bounded: the name is outside the keep-N
        candidate set, so **nothing in the engine ever expires it**. A run of verify failures
        accumulates sealed archives at the destination until an operator clears them. Auto-deleting
        them on some second cap would defeat keeping them at all, and pruning them by keep-N is the
        defect this whole path exists to fix. ``docs/PHI.md`` carries the same caveat beside the
        keep-N claim, because these files are PHI-bearing (sealed under the store DEK, exactly like
        a good archive — the at-rest protection is unchanged; only the retention bound is)."""
        failed_path = archive_path.with_name(archive_path.name + _FAILED_SUFFIX)
        try:
            os.replace(staging_path, failed_path)
        except OSError:
            # The staging suffix is excluded from keep-N too, so a failed rename still leaves the
            # archive outside the candidate set — the diagnosis just has a less obvious filename.
            # Log it and return the real path; this must never displace the verify failure the
            # caller is about to raise.
            log.warning(
                "DR backup: could not rename the verify-failed archive to %s; it stays at %s",
                failed_path.name,
                staging_path.name,
                exc_info=True,
            )
            return staging_path
        return failed_path

    # --- archive build (worker thread; no event loop, no store await) --------

    def _build_in_staging(
        self,
        work: _Staging,
        *,
        out_path: Path,
        snap_path: Path | None,
        key: bytes | None,
        key_id: str | None,
        config_only: bool,
        now: float,
        bundle: _ConfigBundle,
        salt: bytes | None = None,
        frame_budget: int | None = None,
    ) -> tuple[str, dict[str, int], int, _ConfigBundle, str | None]:
        """Run :meth:`_build_archive_blocking` in ``work`` and release ``work`` on every exit, from this
        thread. Returns the build's four values, then the release's leftover sentence (``None`` when
        no file in the directory still holds plaintext). Releasing here, not on the loop, is what
        makes a cancelled build clean up after itself: it keeps running on this thread, and the
        directory goes only once it has let go of the files."""
        if not work.claim():
            raise OSError(f"the backup staging directory {work.path} was released before the build")
        try:
            built = self._build_archive_blocking(
                out_path=out_path,
                snap_path=snap_path,
                key=key,
                key_id=key_id,
                config_only=config_only,
                now=now,
                salt=salt,
                work_dir=work.path,
                secure=work.secure,
                bundle=bundle,
                frame_budget=frame_budget,
            )
        except BaseException as exc:
            leftover = work.release()
            if leftover is None:
                raise
            if isinstance(exc, BackupError):
                # A refusal the build raised itself (vault BACKLOG #5220): the leftover leads for the
                # same reason, and a note would not reach the audit row or the alert.
                raise _with_leftover(exc, leftover, "the build failed: ") from exc
            if isinstance(exc, OSError | BackupCodecError):
                # Named in the error itself, first, so the audit row and the alert carry it; a note
                # would not survive the loop wrapping this into a BackupError.
                kind = "write" if isinstance(exc, OSError) else "encrypt"
                raise BackupError(
                    kind, f"the build failed: {safe_exc(exc)}", staging_leftover=leftover
                ) from exc
            _note_leftover(exc, leftover)
            raise
        return (*built, work.release())

    def _build_archive_blocking(
        self,
        *,
        out_path: Path,
        snap_path: Path | None,
        key: bytes | None,
        key_id: str | None,
        config_only: bool,
        now: float,
        work_dir: Path,
        secure: bool,
        bundle: _ConfigBundle,
        salt: bytes | None = None,
        frame_budget: int | None = None,
    ) -> tuple[str, dict[str, int], int, _ConfigBundle]:
        """tar(store.db + config/ + manifest.json) → stream-encrypt to ``out_path``. Runs entirely
        OFF the event loop (the consistent snapshot at ``snap_path`` was already taken on the loop by the
        caller). Returns ``(snapshot_sha256, row_counts, archive_bytes, walked)``, the last
        ``bundle`` as the manifest records it once the walk has run. The tar goes to a file in
        ``work_dir`` (not RAM) so a multi-GB store never sits in memory; the codec then streams it to the
        archive. That tar is plaintext, so with ``secure`` it is locked to its owner before its first
        byte, the way the restore path locks its own staged tar.

        ``out_path`` is the STAGING path, not the canonical archive name — the caller publishes that
        name by rename once the archive has passed every configured check (see :data:`_STAGING_SUFFIX`).
        The final ``fsync`` below is what makes that rename safe to treat as the publish point when
        ``verify_after_backup`` is off: the bytes are durable before the name appears."""
        snapshot_sha256 = ""
        row_counts: dict[str, int] = {}
        if snap_path is not None:
            snapshot_sha256 = _sha256_file(snap_path)
            row_counts = _count_tables(snap_path)

        # In the run's own staging directory, which the caller releases on every exit.
        tar_path = work_dir / "archive.tar"
        with open(tar_path, "wb") as tar_fh:
            _secure_staged(tar_path, secure)
            with tarfile.open(fileobj=tar_fh, mode="w") as tar:
                if snap_path is not None:
                    tar.add(snap_path, arcname=_STORE_MEMBER)
                added = 0
                skipped: tuple[str, ...] = ()
                if bundle.bundled and bundle.path is not None:
                    added, skipped = self._add_config_dir(tar, bundle.path)
                walked = bundle.after_walk(added, skipped)
                if config_only and added == 0:
                    # Before the archive is written, so nothing is published or pruned: an archive of
                    # a manifest alone would verify and take a keep-N slot (vault BACKLOG #5220).
                    # The verdict leads the message, ahead of the path. A staging leftover, when
                    # there is one, is put ahead of both by `_build_in_staging`.
                    raise BackupError(
                        "snapshot",
                        "config-only backup: the config walk added no regular file, so there is "
                        f"nothing to archive (config dir {bundle.path})",
                    )
                # Built after the walk, so `config_bundled` says whether a config file was added,
                # not whether the walk was asked to run (vault BACKLOG #5220), and
                # `config_skipped_files` names what the walk passed over (vault BACKLOG #5233).
                manifest = {
                    "format": "mfbak",
                    # The .mfbak archive format version — parity with the AAD-bound codec header
                    # (ADR 0049 "What's in the archive"). The header's value is authoritative for
                    # decode; this is the human-/tooling-readable copy inside the manifest.
                    "format_version": FORMAT_VERSION,
                    "engine_version": self._engine_version,
                    "instance": self._instance,
                    "created_utc": _utc_iso(now),
                    "snapshot_method": self._settings.snapshot_method,
                    "config_only": config_only,
                    "backend": self._backend_value(),
                    "key_id": key_id,  # one-way fingerprint, NEVER key bytes
                    **walked.manifest_fields(),
                    "snapshot_sha256": snapshot_sha256,
                    "row_counts": row_counts,
                }
                manifest_bytes = json.dumps(manifest, sort_keys=True).encode("utf-8")
                info = tarfile.TarInfo(_MANIFEST_MEMBER)
                info.size = len(manifest_bytes)
                info.mtime = int(now)
                tar.addfile(info, io.BytesIO(manifest_bytes))

        out_path.parent.mkdir(parents=True, exist_ok=True)
        if key is not None:
            # Before the archive file is created, so a refusal leaves nothing at the destination.
            check_frames_within(frames_for(tar_path.stat().st_size), frame_budget)
        with open(tar_path, "rb") as src, open(out_path, "wb") as dst:
            if key is not None:
                # ASVS 11.3.4: every DR frame is an AES-GCM invocation under the key it is sealed
                # under -- the store data sub-key for a salted archive, the DEK for an unsalted one
                # (ADR 0196 AC-6) -- so it spends that key's budget. The id is derived here from the
                # same (key, salt) the codec seals under, so the two cannot disagree. Record the
                # count (the worker thread holds no store) and charge it after the run.
                encrypt_stream(
                    src,
                    dst,
                    key,
                    on_frames=functools.partial(self._record_frames, _frame_key_id(key, salt)),
                    salt=salt,
                    max_invocations=frame_budget,
                )
            else:
                # No key + allow_unencrypted: write the plaintext tar verbatim. It can hold PHI: no
                # instance is synthetic since BACKLOG #1279 (ADR 0186).
                for buf in _read_chunks(src, "plaintext tar"):
                    dst.write(buf)
            dst.flush()
            os.fsync(dst.fileno())
        archive_bytes = out_path.stat().st_size
        return snapshot_sha256, row_counts, archive_bytes, walked

    def _add_config_dir(self, tar: tarfile.TarFile, base: Path) -> tuple[int, tuple[str, ...]]:
        """Add the config dir ``base`` under ``config/`` — every regular file (incl. ``_*.py``,
        ``connections.toml``, ``codesets/``, fixtures). A link out of the bundle would smuggle an
        arbitrary host file into the archive, so the walk aims to add only regular files and does
        NOT follow at least: a symlinked file, a symlinked directory, and on Windows a junction or
        volume mount point below ``base`` (vault BACKLOG #5221), as :func:`_walk_unfollowed` reads
        them. A filesystem mounted below ``base`` on POSIX is not a link, and is walked. ``base``
        itself is the operator's configured directory and is walked whatever it is. At least each
        directory link the walk lists as a directory is named in one WARNING, since the loader and
        the config digest may read through it.

        Each file is added from the handle :func:`_open_config_file` opened (vault BACKLOG #6573),
        and its member is described and filled from that handle, never by its name again. What a
        link swapped in still reaches, which files are passed over and which fail the backup, is
        stated once, in the ``include_config`` row of ``docs/CONFIGURATION.md``.

        A config editor's lock file and candidate directories are skipped (vault BACKLOG #2782): a
        candidate lives only for one validation, so one listed here may be gone by the add, and a
        killed editor's leftover is not config. So is the backup's own staging, which a data dir
        inside the config dir puts there (BACKLOG #1174): its plaintext snapshot and the tar being
        written must not ride in the bundle.

        Returns how many regular files it added, which a config-only pass needs (vault BACKLOG
        #5220), and what it passed over, so the archive records what it does not carry (vault
        BACKLOG #5233): sorted paths relative to ``base``, ``.`` for ``base`` itself, as
        :func:`~messagefoundry.config.fingerprint.describe_left_out` reads them. What that names,
        and what it does not, is stated once, in the ``include_config`` row of
        ``docs/CONFIGURATION.md``."""
        pruned: list[str] = []
        unlisted: list[str] = []
        found: list[Path] = []
        for dirpath, dirs, files in _walk_unfollowed(base, pruned, unlisted):
            # Pruned here, before the walk descends them, so a link inside one is not reported.
            dirs[:] = [
                d
                for d in dirs
                if not (atomic_edit.is_candidate_dir_name(d) or _is_staging_dir(Path(dirpath, d)))
            ]
            found.extend(Path(dirpath, name) for name in files)
        links = sorted(Path(p).relative_to(base).as_posix() for p in pruned)
        if links:
            log.warning(
                "DR backup: the config bundle of %s does not follow a directory link, so it leaves "
                "out: %s",
                base,
                scrub_log_argument(", ".join(links)),
            )
        # What is passed over as neither a link nor config: unlisted folders, then files below.
        passed_over = {Path(p).relative_to(base).as_posix() for p in unlisted}
        # The names this walk added as regular members, which a second hard link may name; their
        # count is the regular files it added.
        regular_names: set[str] = set()
        # Resolved once: every file is opened down from it, never through a link below it. A
        # share that cannot resolve leaves the path as given, so on Windows its files' final
        # paths, where they can be read, do not match it and the files are passed over.
        try:
            root_real = base.resolve()
        except OSError:
            root_real = base.absolute()
        # The files added without the check that each was reached through no link (vault BACKLOG
        # #6573): Windows could not report the final path, or the volume reports it holds no
        # links and the file was opened by name. Then how many were opened by name, and the
        # codes seen.
        unverified_names: list[str] = []
        by_name_count = 0
        unverified_codes: set[str] = set()
        # Sorted whole, as the earlier `sorted(rglob)` was, so the member order is unchanged.
        for path in sorted(found):
            rel = path.relative_to(base)
            if _is_config_edit_artifact(rel):
                continue
            if tar.name is not None and os.path.abspath(path) == tar.name:
                continue  # the archive being written, which tar.add skipped too
            opened = _open_config_file(path, base, root_real)
            if isinstance(opened, str):
                # "gone" is gone since the listing, such as an editor's save probe: no longer
                # config.
                if opened == "passed-over":
                    passed_over.add(rel.as_posix())
                continue
            fd, unchecked = opened
            if unchecked is not None:
                unverified_names.append(rel.as_posix())
                by_name_count += unchecked.by_name
                unverified_codes.add(_error_code(unchecked.error))
            with _reader_over(fd) as handle:
                # The member is described and filled from the handle opened above, never by name
                # again, so a name swapped for a link after that open adds nothing behind it. A
                # read or write that fails here fails the backup naming the file.
                try:
                    info = tar.gettarinfo(
                        arcname=f"{_CONFIG_PREFIX}{rel.as_posix()}", fileobj=handle
                    )
                    # A second name of a file this walk already added is carried too, so it is
                    # not passed over: tar stores it as a link member naming that one, and a
                    # restore writes it as a copy of that file's bytes
                    # (`_extract_config_members`) (vault BACKLOG #5233).
                    if info.isreg():
                        tar.addfile(info, handle)
                        regular_names.add(info.name)
                    elif info.islnk() and info.linkname in regular_names:
                        tar.addfile(info)
                    else:
                        passed_over.add(rel.as_posix())
                except OSError as exc:
                    raise _config_file_error(path, base, exc) from exc
        if unverified_names:
            log.warning(
                "DR backup: the config bundle of %s added %d file(s) without the check that each "
                "was reached through no link: %d whose final path Windows could not report, and "
                "%d opened by name because a step of the confined open is unsupported on a volume "
                "that reports it holds no reparse points. At least these go undetected: for the "
                "first kind, a folder above the config dir swapped for a link after the backup "
                "resolved the dir, and a held folder swapped for a link and back between a file's "
                "open and the re-check of the held folders, which sees one instant; for the "
                "second, which held nothing, a folder above the config dir or the dir itself "
                "swapped for a link, and any link on a volume that reports its reparse-point "
                "support falsely. Codes seen for both kinds: %s. First %d by name: %s",
                base,
                len(unverified_names),
                len(unverified_names) - by_name_count,
                by_name_count,
                ", ".join(sorted(unverified_codes)),
                min(len(unverified_names), _MAX_SKIPPED_RECORDED),
                scrub_log_argument(", ".join(unverified_names[:_MAX_SKIPPED_RECORDED])),
            )
        if passed_over:
            from messagefoundry.config.fingerprint import describe_left_out

            log.warning(
                "DR backup: the config bundle of %s leaves out %d path(s) it could not list or add "
                "as a regular file, first %d by name: %s",
                base,
                len(passed_over),
                min(len(passed_over), _MAX_SKIPPED_RECORDED),
                scrub_log_argument(describe_left_out(sorted(passed_over)[:_MAX_SKIPPED_RECORDED])),
            )
        return len(regular_names), tuple(sorted(passed_over | set(links)))

    # --- keep-N retention ----------------------------------------------------

    def _prune_keep_n(self, dest_dir: Path, inst: str, *, just_written: Path) -> int:
        """Delete this instance's archives beyond the newest ``retention_keep`` at the destination.
        ``0`` = keep all. Only archives this runner writes (same instance prefix + extension) are
        candidates, so an operator's unrelated files at the destination are never touched.

        The candidate set is the CANONICAL name and nothing else, which is what stops a bad archive
        spending a retention slot: the caller publishes that name only to an archive that passed
        every configured check (BACKLOG #1587).

        RETENTION SPANS BOTH EXTENSIONS, which is BACKLOG #1724. This pruned only the extension the
        CURRENT pass wrote, and the two anchored patterns are disjoint -- neither matches the
        other's files. So configuring a store key on a box that had been writing ``.mfbak.plain``
        left every existing plaintext archive outside keep-N forever, and removing a key stranded
        the ``.mfbak`` ones the same way. The window silently stopped applying to a whole generation
        of archives, in either direction, with nothing reporting it.

        ``just_written`` is that published archive, and it is EXCLUDED FROM THE CANDIDATES AND
        COUNTED rather than relied upon to sort newest. This docstring used to say it simply is the
        newest candidate; that holds only while stamps rise with the wall clock, and widening the
        set to both extensions makes the assumption carry more weight because an older-generation
        archive can now evict. A clock stepping backwards -- an NTP correction, a restored VM
        snapshot -- would otherwise let a pass delete the archive it had just published.

        The exclusion is COUNTED, not assumed. Reserving its retention slot unconditionally keeps
        ``keep - 1`` archives whenever the published file is not actually at the destination, and at
        ``retention_keep = 1`` that keeps ZERO while the pass reports success -- a data-loss defect,
        not an off-by-one in a report."""
        keep = self._settings.retention_keep
        if keep <= 0:
            return 0
        prefix = f"mefor-backup-{inst}-"
        # Two independent things keep a bad archive out of this set, and they are not equally
        # load-bearing:
        #
        # 1. The WRITE PATH. A staging or verify-failed archive carries a `.part` / `.failed`
        #    suffix AFTER the extension, so it cannot match a pattern that ends in `ext` — anchored
        #    or loose. This is the half that actually fixes BACKLOG #1587.
        # 2. The ANCHORING. Pinning the middle to the exact _utc_stamp shape (YYYYMMDDThhmmssZ)
        #    rather than a loose f"{prefix}*{ext}" additionally rejects a name carrying an extra
        #    token BEFORE the extension, which a `*` would span and count.
        #
        # The comment here used to justify (2) with a `mefor-backup-dev-<stamp>.corrupt.mfbak` file
        # "left behind" by the verify path. That attribution was wrong — no engine path has ever
        # written a `.corrupt.mfbak`, and before the fix above the verify path left its failure at
        # the CANONICAL name, which is the defect, not a name the anchoring could have caught. The
        # name itself is real, though: `tests/test_restore_verify.py`, `tests/test_dr_seeding.py`
        # and `tests/test_cli_backup_dispatch.py` each write one beside a live archive via
        # `with_suffix(".corrupt.mfbak")`. So (2) is not hypothetical margin — a loose glob would
        # count those fixtures — it is simply protecting against a different name than the comment
        # claimed.
        # One anchored pattern PER EXTENSION, never a single loose one. A loose `*` would cover both
        # extensions too and would undo (2) above.
        candidates = [
            p
            for archive_ext in _ARCHIVE_EXTS
            for p in dest_dir.glob(f"{prefix}????????T??????Z{archive_ext}")
            if p.is_file()
        ]
        # COUNT the exclusion, do not assume it -- see the docstring. The published archive can be
        # absent for ordinary reasons: antivirus quarantining a freshly written multi-GB opaque file
        # on a share, a cleanup script, or a second engine sharing the instance and destination,
        # which the default NullCoordinator does not prevent.
        reserved = sum(1 for p in candidates if p == just_written)
        archives = sorted(
            (p for p in candidates if p != just_written),
            # The stamp is fixed-width and precedes the extension, so a lexical sort over the
            # name is chronological across extensions too, not just within one.
            #
            # NORMCASE, and not decoration: `Path.glob` is case-INSENSITIVE on Windows, the
            # platform this ships on, so `...Z.MFBAK` enters the candidate set -- and a
            # case-SENSITIVE sort puts `M` (0x4D) before `m` (0x6D) and reads the newest
            # archive as the oldest. That deleted the newest archive and kept two older ones
            # at keep=3.
            key=lambda p: os.path.normcase(p.name),
            reverse=True,
        )
        # The first pass after an encryption change deletes a whole generation at once -- measured,
        # 18 archives in one run at keep=7 -- and the only record of that was a `pruned` integer
        # inside one audit row. One line naming the count and the extensions makes it greppable.
        doomed = archives[keep - reserved :]
        crossing = {p.suffixes[-1] for p in doomed} - {just_written.suffixes[-1]}
        if crossing:
            log.info(
                "DR backup: keep-N is pruning %d archive(s) written with a different extension "
                "(%s); expected on the first pass after a store key was configured or removed",
                len(doomed),
                ", ".join(sorted(crossing)),
            )
        pruned = 0
        for stale in doomed:
            try:
                stale.unlink()
                pruned += 1
            except OSError:
                log.warning("DR backup: could not prune stale archive %s", stale.name)
        return pruned

    # --- audit + alert -------------------------------------------------------

    async def _record_success(self, result: BackupResult, now: float) -> None:
        verify = result.verify
        detail = {
            "archive": Path(result.archive_path).name,  # filename, not contents
            "archive_bytes": result.archive_bytes,
            "snapshot_method": result.snapshot_method,
            "config_only": result.config_only,
            "encrypted": result.encrypted,
            "key_id": result.key_id,  # one-way fingerprint — never key bytes
            "config_fingerprint": result.config_fingerprint,
            "config_bundled": result.config_bundled,
            "config_dir": result.config_dir,
            "config_bundle_error": result.config_bundle_error,
            "config_unreadable_files": list(result.config_unreadable_files),
            "config_skipped_files": list(result.config_skipped_files),
            "config_skipped_count": result.config_skipped_count,
            "snapshot_sha256": result.snapshot_sha256,
            "row_counts": result.row_counts,
            "verify": verify.status if verify is not None else "skipped",
            "verify_integrity_ok": verify.integrity_ok if verify is not None else None,
            # A COUNT of cipher-covered cells the full verify opened — PHI-free, and the one field that
            # distinguishes "the snapshot opened" from "its PHI was readable".
            "verify_decrypted_cells": verify.decrypted_cells if verify is not None else None,
            "pruned": result.pruned,
        }
        if result.staging_leftover is not None:
            detail["staging_leftover"] = result.staging_leftover  # a path and file names, PHI-free
        await self._store.record_audit(
            "dr_backup", actor="system", detail=json.dumps(detail, sort_keys=True), now=now
        )
        if result.staging_leftover is not None:
            # The archive is good, so the run succeeds; the plaintext left in staging is what an
            # operator must still hear about, through the same alert a failed run raises.
            try:
                self._alert_sink.backup_failed(
                    CLEANUP_ALERT_SUBJECT, kind="cleanup", detail=result.staging_leftover
                )
            except Exception:
                log.warning("DR backup: backup_failed alert sink raised", exc_info=True)

    async def _record_failure(self, kind: str, exc: BaseException, now: float) -> None:
        reason = _error_reason(exc) if isinstance(exc, BaseException) else str(exc)
        detail = {"outcome": "error", "kind": kind, "error": reason}
        leftover = exc.staging_leftover if isinstance(exc, BackupError) else _notes_leftover(exc)
        if leftover is not None:
            # Whole, in its own field, as a good run's row records it: a path and file names,
            # PHI-free. `error` is then the cause alone, so its cut keeps the `.part` name and the
            # cause, which the leftover leading the message pushed past it (vault BACKLOG #5887).
            # Any other error carries its leftover as a note, which `safe_exc` does not render,
            # so the alert gets it put first here.
            detail["staging_leftover"] = leftover
            if isinstance(exc, BackupError):
                detail["error"] = _error_reason(BackupError(exc.kind, exc.cause))
            else:
                reason = safe_text(_lead(leftover, reason))
        try:
            await self._store.record_audit(
                "dr_backup", actor="system", detail=json.dumps(detail, sort_keys=True), now=now
            )
        except Exception:
            # Recording the failure must itself never raise into the loop — the alert below is the
            # backstop signal. (A store that can't even write the audit row is already in deep trouble.)
            log.warning("DR backup: could not record the dr_backup ERROR audit row", exc_info=True)
        # The sink never raises (contract), but be defensive — an alert failure must not mask the backup
        # failure we're reporting.
        try:
            self._alert_sink.backup_failed("dr_backup", kind=kind, detail=reason)
        except Exception:
            log.warning("DR backup: backup_failed alert sink raised", exc_info=True)

    # --- helpers -------------------------------------------------------------

    def _resolve_key(self) -> bytes | None:
        """The 32-byte store DEK via the ADR 0019 KeyProvider seam, or ``None`` (identity cipher)."""
        key_b64 = resolve_active_key(self._store_settings, posture=self._hop_posture)  # type: ignore[arg-type]
        if not key_b64:
            return None
        return _decode_store_key(key_b64)

    def _current_config_dir(self) -> Path | None:
        """The config dir this pass backs up: the constructor's value, or what its callable names
        now."""
        source = self._config_dir_source
        current = source() if callable(source) else source
        return Path(current) if current is not None else None

    def _inspect_config(self, config_dir: Path | None) -> _ConfigBundle:
        """Whether this pass can bundle ``config_dir``, and its ADR 0041 D1 digest. Blocking; the
        caller runs it off the loop.

        A directory that is gone or cannot be listed is not bundled, and the archive records that
        with the fault's class name (vault BACKLOG #3094). The fold and the archive walk both list
        through calls that swallow that error (``glob``, ``os.walk``), so without this check the
        archive would carry an empty ``config/``, and an empty-bundle digest, under a clean
        success. A full pass still
        goes on, because the store snapshot is worth keeping; a config-only pass fails, in
        :meth:`_do_backup`. The digest itself catches what
        :meth:`Engine.fingerprint_bundle_blocking` catches, its rule's source of record, so a bundle
        a load tolerates cannot fail a backup, though the archive walk can: ``tar.add`` opens each
        file itself, so a file still locked there fails the run. What the digest left out as
        unreadable is recorded beside it, so the record does not read as the digest of the whole
        bundle (vault BACKLOG #3765), and logged at WARNING when the bundle is being archived. On a
        bundled pass that list reaches a record only for what the walk passes over, at least a
        folder it cannot list, and for a lock gone by the walk. What the walk itself passes over is
        recorded apart, by :meth:`_add_config_dir` (vault BACKLOG #5233), since this digest is
        taken before the walk runs and can read through a link. Each warning names the directory
        and an error class, a scrubbed reason or a relative file name, never config content. With
        ``include_config`` off nothing is bundled, so a listing fault is not one the operator needs
        to hear about, and none is recorded; the digest is still taken, so its left-out list is."""
        if config_dir is None:
            return _ConfigBundle(path=None, bundled=False, fingerprint=None, error=None)
        from messagefoundry.config.fingerprint import describe_left_out, snapshot_fingerprint
        from messagefoundry.config.snapshot import read_config_snapshot

        include = self._settings.include_config
        try:
            # Raises the real reason (gone, not a directory, access denied) where glob would not.
            with os.scandir(config_dir):
                pass
        except OSError as exc:
            error = type(exc).__name__
            if not include:
                return _ConfigBundle(path=config_dir, bundled=False, fingerprint=None, error=None)
            log.warning(
                "DR backup: config dir %s could not be read (%s); this archive carries no config "
                "and no config fingerprint",
                config_dir,
                error,
            )
            return _ConfigBundle(path=config_dir, bundled=False, fingerprint=None, error=error)
        fingerprint: str | None = None
        left_out: tuple[str, ...] = ()
        try:
            snapshot = read_config_snapshot(config_dir, strict=False)
            fingerprint = snapshot_fingerprint(snapshot)
            left_out = snapshot.unreadable
        except (OSError, ValueError) as exc:
            log.warning(
                "DR backup: config fingerprint failed for %s: %s", config_dir, safe_exc(exc)
            )
        if left_out and include:
            log.warning(
                "DR backup: the config fingerprint of %s left out what it could not read: %s",
                config_dir,
                scrub_log_argument(describe_left_out(left_out)),
            )
        return _ConfigBundle(
            path=config_dir,
            bundled=include,
            fingerprint=fingerprint,
            error=None,
            left_out=left_out,
        )

    def _is_server_db(self) -> bool:
        return self._backend_value() in (StoreBackend.POSTGRES.value, StoreBackend.SQLSERVER.value)

    def _staging_root(self, dest_dir: Path) -> tuple[Path, bool]:
        """Where this runner stages plaintext, and whether it secures the files; see
        :func:`_staging_root_for`."""
        path = getattr(self._store, "path", None)
        return _staging_root_for(
            server_db=self._is_server_db(),
            store_path=path if isinstance(path, str) else None,
            destination=dest_dir,
        )

    def _space_shortfall(
        self, staging_root: Path, dest_dir: Path, *, config_only: bool, config_dir: Path | None
    ) -> str | None:
        """Whether this run fits, as :func:`_space_shortfall` answers it. Runs off the loop.

        The peak, with ``S`` the store file and ``C`` the config bundle: the staging root holds the
        snapshot and the tar at once (``2S + C``), and so does the backup's own verify later (the
        decrypted tar and the extracted store); the destination holds the archive (``S + C``, the
        tar plus a small framing overhead). On one volume that is ``3S + 2C``.

        The WAL is left out on purpose. SQLite never shrinks it without a truncating checkpoint, so
        its file can stand at a high-water size far above what the snapshot will carry, and counting
        it would refuse runs that fit. :meth:`_space_shortfall_after_snapshot` checks again with the
        snapshot's real size once it exists."""
        store_bytes = 0
        path = getattr(self._store, "path", None)
        if not config_only and isinstance(path, str) and path != ":memory:":
            store_bytes = _file_size(Path(path))
        config_bytes = self._config_bytes(config_dir)
        return _space_shortfall(
            [
                (staging_root, 2 * store_bytes + config_bytes),
                (dest_dir, store_bytes + config_bytes),
            ]
        )

    def _space_shortfall_after_snapshot(
        self, snap_path: Path, staging: Path, dest_dir: Path, *, config_dir: Path | None
    ) -> str | None:
        """The second free-space check, once the snapshot is on disk. It asks only for what is still
        to be written: the tar in staging (``S' + C``) and the archive at the destination
        (``S' + C``), with ``S'`` the snapshot's real size. The backup's own verify later holds no
        more on the staging volume than the build did, because the build's staging is released
        first."""
        rest = _file_size(snap_path) + self._config_bytes(config_dir)
        return _space_shortfall([(staging, rest), (dest_dir, rest)])

    def _config_bytes(self, config_dir: Path | None) -> int:
        """The bytes of the config bundle the archive will carry, or 0 when it carries none."""
        if self._settings.include_config and config_dir is not None:
            return _tree_size(config_dir)
        return 0

    def _backend_value(self) -> str:
        backend = getattr(self._store, "backend", None)
        return getattr(backend, "value", str(backend)) if backend is not None else "sqlite"

    def _preflight_destination(self) -> None:
        """Startup advisory: warn (don't fail) when the destination is unwritable or low on free space,
        so an operator learns of an unreachable UNC share at boot, not silently at 02:00 (AC-10). Fires
        the existing ``storage_threshold`` alert on low space (reuses that sink method)."""
        dest = Path(self._settings.destination)
        try:
            dest.mkdir(parents=True, exist_ok=True)
            probe = dest / ".mefor-backup-write-probe"
            probe.write_bytes(b"")
            probe.unlink()
        except OSError as exc:
            log.warning(
                "DR backup destination %s is not writable at startup: %s "
                "(the scheduled backup will fail until this is fixed)",
                self._settings.destination_for_log,
                safe_exc(
                    OSError(exc.errno, exc.strerror)
                    if getattr(exc, "winerror", None) is None
                    else OSError(exc.errno, exc.strerror, None, getattr(exc, "winerror", None))
                )
                if exc.strerror
                else shown_class_name(exc),
            )
            return
        try:
            usage = shutil.disk_usage(dest)
        except OSError:
            return
        # Advisory low-space signal: under ~1 GB free is worth surfacing (reuse storage_threshold).
        low = 1024 * 1024 * 1024
        if usage.free < low:
            try:
                self._alert_sink.storage_threshold(
                    str(dest), size_bytes=usage.used, limit_bytes=usage.total
                )
            except Exception:
                log.warning("DR backup: storage_threshold preflight alert raised", exc_info=True)

    def _ensure_destination(self, dest_dir: Path) -> None:
        try:
            dest_dir.mkdir(parents=True, exist_ok=True)
        except OSError as exc:
            raise BackupError(
                "destination",
                f"backup destination {dest_dir} is unreachable/unwritable: {safe_exc(exc)}",
            ) from exc


# --- module-level verify (also the restore-verify CLI entry point) -----------


def _select_decrypt_key(keys: list[bytes], header_key_id: str) -> bytes | None:
    """From the decrypt-capable keyring (active + retired, ADR 0049 AC-5 "incl. retired keys"), pick the
    key whose ``key_id`` fingerprint matches the archive header, or ``None`` if none does. So a backup
    taken under a now-retired key still verifies after a routine key rotation (WP-5), instead of a false
    ``KEY_MISMATCH``.

    The walk visits EVERY key and compares each with ``hmac.compare_digest``, with no return on the
    first match, so the work done does not depend on where in the keyring the match sits (ASVS 11.2.4,
    BACKLOG #1167). The first matching key still wins, as it did."""
    # `surrogatepass`: the header is read before anything authenticates it, and a forged `key_id`
    # holding a lone surrogate must be a non-match, not a UnicodeEncodeError.
    target = header_key_id.encode("utf-8", "surrogatepass")
    match: bytes | None = None
    for key in keys:
        # The compare runs before the `match is None` test, so it runs for every key.
        if hmac.compare_digest(key_fingerprint(key).encode("ascii"), target) and match is None:
            match = key
    return match


def _as_store_settings(settings: object) -> StoreSettings | None:
    """Narrow the loosely-typed ``store_settings`` seam to the real model, or ``None``.

    The public entry points (:class:`BackupRunner`, :func:`run_restore_verify`) type it as ``object``,
    and that annotation is left alone so no caller has to change. The FULL verify needs the real model
    to reach the cipher/keyring/provider, and anything else must fail the verify rather than quietly
    fall back to defaults."""
    return settings if isinstance(settings, StoreSettings) else None


def _verify_archive_blocking(
    *,
    archive_path: str,
    keys: list[bytes],
    full: bool,
    staging_root: Path | None,
    secure: bool = False,
    store_settings: object | None = None,
    posture: HopPosture | None = None,
) -> VerifyResult:
    """Lightweight (or full) restore-verify of a ``.mfbak`` archive — runs OFF the event loop.

    ``staging_root`` is where the decrypted archive is staged (BACKLOG #1174). A backup's own verify
    passes its build's root, a SQLite store's data directory or ``.mefor-staging`` under the backup
    destination (see :func:`_staging_root_for`). A standalone verify passes ``None``: it stages in the
    OS temp dir, and first sweeps that dir of this account's own abandoned staging (see
    :func:`_standalone_staging_root` and the staging-location block above :class:`_Staging`).
    ``secure`` locks each staged file to its owner before its first byte,
    which every case passes.

    ``keys`` is the decrypt-capable keyring (active + retired, ADR 0049 AC-5 "incl. retired keys") — the
    archive is matched against the whole set so one taken under a now-retired key still verifies after a
    rotation; an empty list means "no key configured" (only valid for a plaintext archive).

    ASVS 5.2.3 downgrade guard: when a store key IS configured a **plaintext** archive is a downgrade
    signal (an attacker swapping the AEAD-sealed archive for an unauthenticated one) and is refused here
    as ``KEY_MISMATCH``. **There is deliberately no ``allow_unencrypted`` here** (BACKLOG #5818), as on
    :func:`run_restore`: it carried one, and no ``restore-verify`` or DR-activation caller set it, so
    the refusal's remedy (*"set [backup].allow_unencrypted"*) named a setting those paths do not read.
    ``[backup].allow_unencrypted`` governs only the write side, with no key; a keyed box always seals
    its own archive, so its post-write verify never meets a plaintext one. The guard runs only where
    ``keys`` is non-empty: a process that resolves no store key verifies a plaintext archive as
    any other, and its ``PASS`` does not say the archive was unauthenticated.

    ``store_settings`` is this instance's live :class:`StoreSettings`. It is what a ``full`` verify opens
    the snapshot with, so the snapshot is read under the real cipher, keyring and key provider; without
    it a ``full`` verify FAILs rather than opening keyless (see :func:`_full_open_check`).

    Steps (ADR 0049): (1) key-fingerprint precheck — a mismatch is a clean ``KEY_MISMATCH`` BEFORE any
    decrypt; (2) decrypt the archive; (3) extract + open ``store.db`` read-only, run
    ``PRAGMA integrity_check``; (4) compare per-table row counts to the manifest. ``full`` additionally
    decrypts + authenticates the cipher-covered cells the snapshot holds as archived, re-opens it
    through the real ``open_store`` path (cipher + migrations), then decrypts + authenticates the
    cells of the opened copy — heavier. The first walk reads the archive's own schema, before the
    open's at-open sweep can seal a value it would judge; it reads a cell only where that schema holds
    the cell's table and every column its tag binds. The second walk reads the migrated schema, so it
    also reads a cell that only a migration adds or renames, at least ``queue.payload`` on a schema
    without ``body_ref``, ``search_presets.criteria`` on one without ``owner_user_id``, and a value the
    outbox fold moves into ``queue``. The first walk's verdict leads the second's, and the cell count
    is the first walk's. The full leg returns its own
    ``KEY_MISMATCH`` when the settings resolve no key for a snapshot that holds sealed cells or is
    recorded as keyed (see :func:`_full_open_check`), so an archive that is fine and a key
    configuration that is not are not both reported as ``FAIL``.

    Steps 2 to 4 write the decrypted archive into a ``mefor-verify-*`` staging directory, locked for
    the run (see :func:`_open_staging`), which is discarded on every exit path by
    :func:`_discard_verify_staging`. When decrypted bytes survive that, the result says so: a ``PASS``
    becomes ``FAIL``, and any other verdict keeps its status and gains the directory in its reason. Its
    lock is released either way, so the next sweep of the same root removes what survived."""
    standalone = staging_root is None
    try:
        # (1) Pre-decryption key check (only meaningful for an encrypted archive). For a plaintext
        # archive (no codec header) there is no key to mismatch.
        match_key: bytes | None = None
        encrypted = _looks_encrypted(archive_path)
        if not encrypted and keys and Path(archive_path).is_file():
            # A store key is configured but the archive is plaintext — refuse (possible downgrade/tamper),
            # symmetric to the write-side fail-closed. No setting opts a keyed box back in (#5818).
            # is_file() gates this to a real plaintext archive (a MISSING file also has no MAGIC, but that
            # is a plain FAIL, not a downgrade).
            return VerifyResult(
                "KEY_MISMATCH",
                reason="archive is plaintext but a store key is configured; refusing to verify a "
                "plaintext archive (possible downgrade). Treat it as possibly tampered: no setting "
                "on a keyed box accepts it.",
            )
        if encrypted:
            with open(archive_path, "rb") as fh:
                header_key_id = read_header(fh).key_id
            if not keys:
                return VerifyResult(
                    "KEY_MISMATCH",
                    reason="archive is encrypted but no store key is configured to decrypt it",
                )
            match_key = _select_decrypt_key(keys, header_key_id)
            if match_key is None:
                return VerifyResult(
                    "KEY_MISMATCH",
                    reason=f"no resolved key (active or retired) matches archive key_id={header_key_id}",
                )

        if staging_root is None:
            staging_root = _standalone_staging_root()
        work = _open_staging(staging_root, _VERIFY_STAGING_PREFIX, secure=secure)
    except StagingNotPrivateError as exc:
        if not standalone:
            # A backup's own verify: the volume is at fault, not the archive, so this must not reach
            # `_keep_failed_archive`, which would quarantine a good archive. The caller turns it into
            # a `write` failure and leaves the archive unpublished.
            raise
        return VerifyResult("FAIL", reason=f"not a fault in the archive: {exc}")
    except (BackupCodecError, OSError, tarfile.TarError) as exc:
        return _verify_failure(exc)

    # Everything from here writes decrypted plaintext into the staging directory, so its teardown is
    # explicit and not a `TemporaryDirectory`: that `__exit__` raised when one unlink was refused (on
    # Windows, a handle still open on the extracted store), which REPLACED the verdict or the error in
    # flight and left the directory, holding the decrypted store, permanently behind (BACKLOG #1721).
    # `release` never raises, so whatever the verify concluded is what reaches the caller, and an
    # exception escaping the verify is still the verify's own.
    try:
        if standalone:
            # After the key precheck, so a verify that was never going to stage pays for no scan, and
            # before the decrypt, so a dead run's plaintext is gone before this one needs the space.
            # Inside this block, so even a fault in the sweep still releases this run's directory.
            _sweep_abandoned_staging(staging_root, owner=work.owner(), own=work.path)
        # A standalone verify holds the decrypted tar and the extracted store at once, each about the
        # archive's size (BACKLOG #1174, PR 1771 defect 3). The backup's own verify is covered by the
        # backup's check, which counts this peak on its staging root.
        shortfall = (
            _space_shortfall([(work.path, 2 * _file_size(Path(archive_path)))])
            if standalone
            else None
        )
        try:
            if shortfall is not None:
                # The reason says it is the volume, not the archive, so this FAIL is not read as a
                # verdict on the archive.
                result = VerifyResult(
                    "FAIL",
                    reason=f"not enough free space to verify this archive (not a fault in it): "
                    f"it {shortfall}",
                )
            else:
                result = _verify_in_staging(
                    work.path,
                    archive_path=archive_path,
                    encrypted=encrypted,
                    match_key=match_key,
                    full=full,
                    store_settings=store_settings,
                    secure=secure,
                    posture=posture,
                )
        except (BackupCodecError, OSError, tarfile.TarError) as exc:
            result = _verify_failure(exc)
        except sqlite3.Error as exc:
            # A SQLite error `_check_snapshot` did not classify as the snapshot's own bytes, or one
            # from another read in `_verify_in_staging` that maps none. A backup's own verify
            # re-raises it, so THIS arm does not quarantine the archive; a standalone verify
            # reports it as not the archive's, as it does a staging refusal above. Neither half is
            # exact: `_SNAPSHOT_FAULT_CODES` names an error of the file's that still lands here and
            # the paths that still FAIL a good archive on a volume fault.
            if not standalone:
                raise
            result = VerifyResult(
                "FAIL", reason=f"not a fault in the archive: {_sqlite_error_reason(exc)}"
            )
    except BaseException as exc:
        # Unexpected, an interrupt, or a fault while mapping an expected one. The teardown still
        # runs, and a directory it could not clear rides on the exception as a note rather than
        # living only in the log.
        leftover = work.release()
        if leftover is not None:
            _note_leftover(exc, leftover)
        raise
    leftover = work.release()
    if leftover is None:
        return result
    # Decrypted bytes outlived the teardown. That is not a fact about the archive, but it is the one
    # outcome an operator must hear about, so a PASS does not stay a PASS.
    status = "FAIL" if result.status == "PASS" else result.status
    prefix = "the archive verified" if result.status == "PASS" else "the verify failed"
    detail = f" ({result.reason})" if result.reason else ""
    return replace(
        result,
        status=status,
        reason=f"{prefix}{detail}, but {leftover}",
        staging_leftover=leftover,
    )


def _verify_failure(exc: BaseException) -> VerifyResult:
    """The verdict for an exception the verify expects. ``BackupKeyMismatch`` subclasses
    ``BackupCodecError``, so it is tested first."""
    if isinstance(exc, BackupKeyMismatch):
        return VerifyResult("KEY_MISMATCH", reason=safe_exc(exc))
    if isinstance(exc, BackupCodecError):
        return VerifyResult("FAIL", reason=f"decrypt failed: {safe_exc(exc)}")
    # `json.JSONDecodeError` is not expected here: `_read_manifest_from_tar` reports a manifest that
    # will not parse as `TarError`, and nothing else in the verify parses JSON (`read_header` raises
    # `BackupCodecError` for its own). A name for a type that cannot arrive reads as a guard and
    # guards nothing.
    return VerifyResult("FAIL", reason=_error_reason(exc))


#: The pauses between attempts to remove a verify's staging directory (BACKLOG #1721). A refused unlink
#: is usually brief: on Windows a scanner or the indexer opens a file it has just seen written, and
#: closes it again. About two seconds in all, on a worker thread, and only when an attempt failed.
_STAGING_REMOVE_DELAYS: tuple[float, ...] = (0.05, 0.1, 0.25, 0.5, 1.0)


def _clear_readonly_and_retry(func: Callable[..., object], path: str, exc: BaseException) -> None:
    """``shutil.rmtree``'s ``onexc``: clear a read-only entry and retry its removal, which
    ``TemporaryDirectory`` did and a plain ``rmtree`` does not. Only an unlink or rmdir is retried,
    and never through a link; anything else re-raises, so ``rmtree`` fails rather than skipping a
    subtree it could not read. A sharing violation is also a ``PermissionError``: its retry raises
    again, and the caller's own schedule takes over.

    Windows only. POSIX re-raises: its retry would change the entry's mode and remove it by its full
    path, which follows a directory above it that was swapped for a link, while ``rmtree`` itself
    removes relative to directory descriptors there. A POSIX unlink or rmdir is refused by the mode
    of the directory holding the entry, which a change to the entry's own mode does not lift
    (BACKLOG #2420)."""
    if isinstance(exc, FileNotFoundError):
        return
    if (
        sys.platform != "win32"
        or not isinstance(exc, PermissionError)
        or func not in (os.unlink, os.remove, os.rmdir)
        or os.path.islink(path)
    ):
        raise exc
    os.chmod(path, stat.S_IWRITE | stat.S_IREAD | (stat.S_IEXEC if os.path.isdir(path) else 0))
    func(path)


def _remove_tree(path: Path) -> bool:
    """Remove ``path`` and everything in it. ``True`` only when it is gone, including when it
    already was: a clean return from ``rmtree`` is checked rather than trusted.

    On Windows it removes through the verbatim path (:func:`_win_verbatim`), so each name below
    ``path`` is opened exactly as listed. By the plain path Win32 rewrites a name such as ``sub.`` to
    ``sub``, and a junction planted at ``sub`` then took the removal outside ``path`` (BACKLOG #2420).
    A path whose verbatim form cannot be made is not removed."""
    target: str | Path = path
    if sys.platform == "win32":
        try:
            target = _win_verbatim(path)
        except (OSError, ValueError):
            return False
    try:
        shutil.rmtree(target, onexc=_clear_readonly_and_retry)
    except FileNotFoundError:
        pass
    except OSError:
        return False
    return not os.path.lexists(target)


def _fd_walk(
    top: Path, onerror: Callable[[OSError], object]
) -> Iterator[tuple[str, list[str], list[str], int]]:
    """``os.fwalk``'s shape, top down, for the POSIX fail-safe: each directory comes with a descriptor
    and every child is opened relative to its parent's with ``O_NOFOLLOW``. Unlike ``os.fwalk`` it
    reports every listing and open failure to ``onerror`` and walks on: a directory that will not list
    or open, or one swapped for a link after it was listed, is reported and is never the end of the
    walk. An entry whose ``is_dir`` raises is listed as a file, so if it is a directory it is never
    walked; the fail-safe's ``lstat`` of it then finds a directory and reports it (BACKLOG #4989)."""
    if sys.platform == "win32":  # pragma: no cover - guard for the type checker on Windows
        raise OSError("the descriptor walk runs only on POSIX")
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
    try:
        stack = [(os.fspath(top), os.open(top, flags))]
    except OSError as exc:
        onerror(exc)
        return
    try:
        while stack:
            path, fd = stack.pop()
            try:
                try:
                    entries = list(os.scandir(fd))
                except OSError as exc:
                    onerror(OSError(exc.errno, exc.strerror, path))
                    continue
                dirs: list[str] = []
                files: list[str] = []
                for entry in entries:
                    try:
                        is_dir = entry.is_dir(follow_symlinks=False)
                    except OSError:
                        is_dir = False
                    (dirs if is_dir else files).append(entry.name)
                yield path, dirs, files, fd
                for name in reversed(dirs):
                    child = os.path.join(path, name)
                    try:
                        stack.append((child, os.open(name, flags, dir_fd=fd)))
                    except OSError as exc:
                        onerror(OSError(exc.errno, exc.strerror, child))
            finally:
                os.close(fd)
    finally:
        for _path, fd in stack:
            os.close(fd)


#: The POSIX walk the truncate fail-safe uses, named here so a test can refuse a listing without
#: patching every caller's walk. Windows walks by held handle instead (:func:`_win_held_walk`).
_walk = _fd_walk


def _empty_files_in_place(staging: Path, *, spared: Mapping[str, str] | None = None) -> list[str]:
    """Truncate every regular file under ``staging`` to zero bytes. Returns what could NOT be shown
    empty: a file that refused, or a directory that could not be listed.

    A name in ``spared``, directly under ``staging``, is never truncated, and is reported with the
    note it maps to; its spare marker is kept too, unreported. In a restore's directory any other
    marker holding one of the restore's reasons is kept unreported, ``released`` included
    (:func:`_release_spare_marker`), since emptied it would read as a spare; one that cannot be read
    at that moment is kept and reported. A restore spares its staged store when that name could not be removed after placement and is
    still the restored store's own file, which a volume that misreports its link count would
    otherwise let this empty (BACKLOG #5617; see :func:`_spared_items`).

    Walked with a walk that reports a listing error, and an ``lstat``, rather than ``Path.rglob`` and
    ``Path.is_file``, which on Python 3.14 swallow ``OSError``: a directory that cannot be listed would
    read as empty, and a file that cannot be stat'ed as absent, and both would be reported clean while
    still full.

    The sweep runs this on directories it did not make this run, so it truncates the object it
    checked, never a name it checked a moment earlier (BACKLOG #2420). Each file is opened without
    following a link, and the OPEN handle must be a regular file with one link before it is truncated:

    - POSIX: :func:`_fd_walk` hands over a descriptor per directory and opens each child directory with
      ``O_NOFOLLOW``; each file is opened with ``O_NOFOLLOW`` relative to its directory's descriptor.
    - Windows: :func:`_win_held_walk` holds each directory, and the ones above it, while it is checked,
      listed and emptied. Each file is opened as itself and checked (:func:`_open_unfollowed`), and
      its final path must be its directory's joined with the name listed. A name Windows would open
      as another object (:func:`_win_opens_another`) is reported.

    A listed file that is gone from its name before it is opened is reported, never read as nothing to
    empty: a rename leaves its bytes under another name. So is one whose name, by its open, names
    another file than the one its screen found there.

    What this leaves open is listed once, in docs/PHI.md section 2's ``mefor-backup-*`` /
    ``mefor-verify-*`` staging row."""
    unproven: list[str] = []

    def _unlisted(exc: OSError) -> None:
        unproven.append(f"{Path(exc.filename or staging).name}/ (not listed)")

    def _report(reason: str | None) -> None:
        # The reason for something reached through a link carries no name, so it is said once.
        if reason is not None and not (reason == _OUTSIDE_REASON and reason in unproven):
            unproven.append(reason)

    spares = spared or {}
    # Only a restore writes a spare marker, so only a restore's directory is read for one.
    reads_markers = staging.name.startswith(_RESTORE_STAGING_PREFIX)

    def _is_spared(at_root: bool, name: str) -> bool:
        if not at_root:
            return False
        if name in spares:
            unproven.append(f"{name} ({spares[name]})")
            return True
        target = _marker_target(name)
        if target is None:
            return False
        if target in spares:
            return True
        if not reads_markers:
            return False
        # A marker holding one of the restore's reasons holds that word alone, and emptied it would
        # read as a spare, `released` included. One that cannot be read at this moment may be
        # either, so it is kept and reported; only one that reads as something else is emptied.
        found = _read_spare_marker(staging / name)
        if found is None:
            unproven.append(f"{name} {_UNREAD_MARKER}")
            return True
        return found in _SPARE_REASONS

    walked = False
    if sys.platform == "win32":
        for dirpath, dirnames, filenames, here in _win_held_walk(staging, unproven, _report):
            # Both walks are top-down, so the first directory they yield is `staging` itself.
            at_root = not walked
            walked = True
            kept: list[str] = []
            for d in dirnames:
                child = Path(dirpath) / d
                # Screened first: a name Windows rewrites would have the link test below, and the
                # walk, reach another directory.
                if _win_opens_another(child):
                    unproven.append(f"{d}/ {_REWRITTEN_DIR}")
                # Never descend through a link or a junction, which `os.walk` follows even with
                # `followlinks=False`.
                elif not _is_dir_link(os.fspath(child)):
                    kept.append(d)
            dirnames[:] = kept
            for name in filenames:
                if not _is_spared(at_root, name):
                    _report(_truncate_unfollowed(Path(dirpath) / name, None, here))
    else:
        for dirpath, _dirnames, filenames, dirfd in _walk(staging, onerror=_unlisted):
            at_root = not walked
            walked = True
            for name in filenames:
                if not _is_spared(at_root, name):
                    _report(_truncate_unfollowed(Path(dirpath) / name, dirfd, None))
    if not walked and not unproven:
        # A walk that yields nothing at all and reports nothing still did not show the root empty.
        unproven.append(f"{staging.name}/ (not listed)")
    return unproven


#: What the fail-safe reports for something it reached through a link. Not named: it lives outside
#: the staging directory, wherever the link pointed, and its name may be anyone's.
_OUTSIDE_REASON = "an entry outside the directory (reached through a link, not truncated)"
#: What the Windows fail-safe reports, after the name, for a file or a directory whose name
#: :func:`_win_opens_another` flags.
_REWRITTEN_FILE = "(a name Windows opens as another object, not truncated)"
_REWRITTEN_DIR = "(a name Windows opens as another object, not walked)"
#: What the fail-safe reports, after the name, for a listed file gone from its name before its open.
_GONE_REASON = "(moved or removed before it was emptied, not truncated)"


def _win_opens_another(path: Path) -> bool:
    """Windows: whether an open of ``path`` by name would reach an object other than the one listed
    as ``path.name`` (BACKLOG #2420).

    Win32 rewrites a path before it opens it. At least it drops a trailing dot or space from a name,
    so ``a.tar.`` opens ``a.tar`` or nothing, and it opens a bare reserved device name as the
    device.
    This asks the OS's own path rewrite (``os.path.abspath``, which is ``GetFullPathNameW``) rather
    than keep a list. A name it changes is reported: the open would reach some other object, and the
    listed file would keep its bytes while the report called it empty.

    Of ``NUL``, ``AUX``, ``COM1``, ``CONIN$`` and ``con.txt``, ``GetFullPathNameW`` on Windows 11
    build 26300 changed only ``NUL`` (measured), and the set differs by build. On that build a bare
    ``AUX``, ``COM1`` or ``PRN``, with no directory, still opened the device, but each joined to a
    directory opened a regular file there, and of the names joined to a directory only ``NUL``
    reached the device (measured). This checks a name joined to its directory. The final-path
    compare on the opened handle backs this up (:func:`_open_unfollowed`)."""
    # The trailing dot or space is tested as such too: `abspath` falls back to a pure-Python join that
    # rewrites nothing if `GetFullPathNameW` raises, and this must not then pass the name.
    if path.name.endswith((".", " ")):
        return True
    plain = os.path.join(os.path.abspath(path.parent), path.name)
    return os.path.abspath(plain) != plain


def _win_rewritten(path: Path) -> bool:
    """:func:`_win_opens_another` on Windows; never on POSIX, which opens every name as itself."""
    return sys.platform == "win32" and _win_opens_another(path)


class _HardLinked(OSError):
    """The opened file has a second link, so it is not truncated (see :func:`_vet_for_truncate`).
    Never carries a name."""


class _Outside(OSError):
    """Windows: the file opened as itself has a final path outside the directory listed, so it is
    not truncated and is reported as :data:`_OUTSIDE_REASON`. Never carries a name."""


def _truncate_unfollowed(entry: Path, dir_fd: int | None, here: str | None) -> str | None:
    """Truncate ``entry`` if it is a regular file with one link, checked on the handle that truncates
    it. ``None`` when it was emptied or holds nothing to empty, else what to report.

    ``dir_fd`` is its directory's descriptor on POSIX; ``here`` is that directory's final path on
    Windows, as :func:`_win_held_walk` yields it. The ``lstat`` first skips a link or a hard link
    without opening it, and names the file the open handle must be; the type and link checks that
    decide are the ones on the open handle.

    A name that is gone at the ``lstat`` or the open is reported, not read as nothing to empty: it
    was listed, so it was renamed or removed since, and a rename leaves the file full under a name
    this walk may never list (BACKLOG #2420)."""
    name = entry.name
    if _win_rewritten(entry):
        return f"{name} {_REWRITTEN_FILE}"
    try:
        if dir_fd is not None:
            st = os.stat(name, dir_fd=dir_fd, follow_symlinks=False)
        elif sys.platform == "win32":
            # Not `os.lstat`, which opens a cloud, deduplicated or tiered file through its filter.
            st, tag = _win_lstat(entry)
            if tag & _NAME_SURROGATE:
                return None  # a link, skipped as below; `os.fstat` calls a file symlink regular
        else:
            st = os.lstat(entry)
    except FileNotFoundError:
        return f"{name} {_GONE_REASON}"
    except OSError:
        return name
    # A directory here is one the walk took for a file because reading its type raised, so nothing
    # in it was walked or emptied: report it, or the teardown would call the tree clean and raise no
    # cleanup alert while it may still hold plaintext (BACKLOG #4989). A junction, which Windows
    # reports as a directory, never reaches here: it names another path, so the Windows screen above
    # skips it by its reparse tag, which `os.fstat` does not carry.
    if stat.S_ISDIR(st.st_mode):
        return f"{name}/ (not walked)"
    # A link is never followed: truncating through one would empty a file outside the directory, and
    # the link itself holds no plaintext.
    if not stat.S_ISREG(st.st_mode):
        return None
    # Nor is a HARD link truncated: it shares its bytes with a name outside this directory. The one
    # file the engine stages with a second link is a restore's extracted store once it is placed by
    # a link, whose other name IS the restored store (BACKLOG #5617); any other was put there by
    # someone else.
    if st.st_nlink > 1:
        return f"{name} (hard-linked, not truncated)"
    try:
        fd = _open_unfollowed(entry, dir_fd, here)
    except FileNotFoundError:
        return f"{name} {_GONE_REASON}"
    except OSError as exc:
        return _not_truncated(name, exc)
    try:
        # Checked on the handle that truncates: POSIX's only check, and on Windows the reopened
        # handle of a file a filter serves (the handle opened as itself was checked before that,
        # inside test included, and the reopen must be that same file).
        opened = _vet_for_truncate(fd)
        # And it must be the file screened above: a file renamed away after its screen, with a new
        # one made under its name, would otherwise have the new one emptied and the directory
        # reported clean while the renamed one keeps its bytes (BACKLOG #2420).
        if _file_id(opened) != _file_id(st):
            raise _Replaced("not the file screened")
        os.ftruncate(fd, 0)
    except OSError as exc:
        return _not_truncated(name, exc)
    finally:
        os.close(fd)
    return None


def _not_truncated(name: str, exc: OSError) -> str:
    """What the fail-safe reports for the file ``name`` it did not truncate, by why."""
    if isinstance(exc, _Outside):
        return _OUTSIDE_REASON
    if isinstance(exc, _HardLinked):
        return f"{name} (hard-linked, not truncated)"
    if isinstance(exc, (_Unconfined, _Replaced)):
        # The name became a link or not a regular file, or the Windows reopen that lets a filter
        # serve the file reached another one. A swap, not something reached through a link.
        return f"{name} (changed while being emptied, not truncated)"
    return name


def _open_unfollowed(entry: Path, dir_fd: int | None, here: str | None) -> int:
    """Open ``entry`` for writing without following a link at its last component, and return a
    descriptor. A test seam. ``dir_fd`` and ``here`` are as :func:`_truncate_unfollowed` takes
    them.

    POSIX opens ``entry.name`` relative to ``dir_fd`` (``entry`` itself without one) with
    ``O_NOFOLLOW``, so a link there fails with ``ELOOP``. ``O_NONBLOCK`` too, so a FIFO swapped in
    after the check fails at once rather than holding the teardown's thread until a reader comes; it
    also makes an open that breaks a file lease fail rather than wait, and that file is reported.

    Windows opens ``entry`` through ``transports/file.py``'s :func:`_win_open_file`, the file
    connector's own open: as itself, refusing a link or junction there (``_Unconfined``), and
    refusing a reopen that reaches another file (``_Replaced``). Before a filter is let serve the
    file, the file opened as itself must have a final path under ``here``, the directory listed
    (``_Outside``), and equal to ``here`` joined with the name listed (``_Replaced``), and pass
    :func:`_vet_for_truncate`. So a file reached outside the directory, through a directory turned
    into a junction in place, is never served by its filter (BACKLOG #4992), and a name Windows
    rewrote on the way to the open is never truncated as another file (BACKLOG #2420), the exact
    compare ``transports/file.py``'s ``_open_confined`` makes.

    A name that is gone once the file was opened as itself, as when it is renamed away before the
    reopen, raises ``_Replaced``, not ``FileNotFoundError``, so the caller reports it as changed
    rather than as gone before its open."""
    if sys.platform == "win32":
        # GENERIC_READ | GENERIC_WRITE, what `open(..., "r+b")` asked for before.
        access = 0x80000000 | 0x40000000
        opened: list[bool] = []

        def vet(fd: int) -> None:
            opened.append(True)
            if here is not None:
                final = _win_final_path(_os_handle(fd))
                if not final.startswith(here):
                    raise _Outside("outside the directory")
                if final != here + os.path.normcase(entry.name):
                    raise _Replaced("not the name listed")
            _vet_for_truncate(fd)

        try:
            return _win_open_file(entry, access, vet=vet, fd_flags=os.O_RDWR)
        except FileNotFoundError as exc:
            if opened:
                raise _Replaced("gone after it was opened") from exc
            raise
    flags = os.O_WRONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_NOCTTY | os.O_CLOEXEC
    if dir_fd is None:
        return os.open(entry, flags)
    return os.open(entry.name, flags, dir_fd=dir_fd)


#: ``O_NOFOLLOW`` where the platform has it, at least for the spare-marker read
#: (:func:`_read_spare_marker`). Windows has none.
_O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
#: ``O_NONBLOCK`` where the platform has it, for the spare-marker read too.
_O_NONBLOCK = getattr(os, "O_NONBLOCK", 0)
#: The bit a Windows reparse tag carries when it names another path (a symbolic link, a junction),
#: read at least by :func:`_owner_of`, :func:`_names_another_path` and :func:`_stat_names_another_path`.
#: :func:`_truncate_unfollowed` reads the same bit as ``_NAME_SURROGATE``.
_WIN_NAME_SURROGATE = _NAME_SURROGATE

# The Windows half of the fail-safe opens, holds and checks through `transports/file.py`'s own
# helpers (`_win_hold_dirs`, `_win_open_file`, `_handle_final_path`), the ones the file connector
# confines its drops with, so one copy of that code serves both (BACKLOG #4992).


def _vet_for_truncate(fd: int) -> os.stat_result:
    """Refuse, on the open file, what the fail-safe never truncates: something that is not a regular
    file, or a file with a second link.

    On Windows :func:`_win_open_file` calls this on the file opened as itself, before it lets a
    filter serve a reparse point that names no path, and the screen before that open is
    :func:`_win_lstat`, not ``os.lstat`` (BACKLOG #4992). What still reaches a filter first is
    listed in docs/PHI.md section 2's ``mefor-backup-*`` / ``mefor-verify-*`` staging row.

    Returns the file's ``fstat``, for a caller's identity check."""
    st = os.fstat(fd)
    if not stat.S_ISREG(st.st_mode):
        raise _Unconfined("not a regular file")
    if st.st_nlink > 1:
        raise _HardLinked("a second link")
    return st


def _win_final_path(handle: int) -> str:
    """The final path of the object open on the OS ``handle``, every link and junction resolved, in
    ``os.path.normcase`` form. A test seam: the one call whose failure can mean the volume cannot
    report a final path at all."""
    return os.path.normcase(_handle_final_path(handle))


def _win_unlisted(
    unproven: list[str], where: Path, exc: OSError, *, final_path: bool = False
) -> None:
    """Report the directory ``where`` as not listed, by its own name, and log the error it met as
    itself (BACKLOG #4992).

    Only a failed final-path query (``final_path``) with ``ERROR_INVALID_FUNCTION``,
    ``ERROR_NOT_SUPPORTED`` or ``ERROR_INVALID_PARAMETER`` is read as a volume that cannot report a
    final path. The same codes from an open or an attribute query mean something else, and are logged
    as what they are."""
    unproven.append(f"{where.name}/ (not listed)")
    if final_path and getattr(exc, "winerror", None) in _WIN_UNSUPPORTED:
        # Some redirectors and file systems (VirtualBox shared folders, WebDAV, some RAM disks)
        # cannot name a handle's final path, so nothing here can be shown to lie inside the
        # directory. Truncating by path instead is what BACKLOG #2420 removed, so nothing is
        # emptied, and that is said, without any file's name.
        log.warning(
            "DR staging: the truncate fail-safe cannot run on the volume holding %s, which "
            "cannot report a file's final path, so no file in it was emptied",
            where,
        )
        return
    log.warning(
        "DR staging: the truncate fail-safe could not open or list %s, so no file in it was "
        "emptied: %s",
        where,
        safe_exc(exc),
    )


def _win_held_walk(
    staging: Path, unproven: list[str], report: Callable[[str | None], None]
) -> Iterator[tuple[str, list[str], list[str], str]]:
    """Windows: walk ``staging`` top down, as ``os.walk`` does, yielding ``(dirpath, dirnames,
    filenames, here)`` for each directory, where ``here`` is that directory's final path with a
    trailing separator, for the compare :func:`_open_unfollowed` makes. Below ``staging`` it must
    equal ``staging``'s final path joined with the names walked (BACKLOG #2420). A caller that prunes
    ``dirnames`` in place prunes the walk.

    Each directory is HELD by :func:`_win_hold_dirs`, with every directory between it and
    ``staging``, and ``staging`` itself: opened as themselves, refused if one names another path, and
    shared for reading and writing but not for delete, so that, at least, none can be renamed or
    replaced by another directory or a junction. The hold does not stop a held directory that is
    empty being turned into a junction in place, which needs only write-attributes access; the
    backup staging row of docs/PHI.md section 2 names that residual. It is held before it is
    checked and listed, and until the caller has emptied its files and resumes the walk (BACKLOG
    #4992), the order :func:`_fd_walk` keeps with its descriptors.

    A directory that cannot be opened or listed is added to ``unproven`` by its own name, never
    ``staging``'s, and its error is logged as itself (:func:`_win_unlisted`). One that is a link, a
    junction or no directory, or whose final path lies outside ``staging``, is passed to ``report``
    as :data:`_OUTSIDE_REASON`, without a name; one inside it at another path than the one walked is
    reported by its name. None of them is descended into."""
    held_root = _win_hold_root(staging, unproven)
    if held_root is None:
        return
    root, inside = held_root
    try:
        stack = [staging]
        while stack:
            where = stack.pop()
            below = _win_hold_below(staging, where, inside, unproven, report)
            if below is None:
                continue
            held, here = below
            try:
                try:
                    with os.scandir(where) as listing:
                        entries = list(listing)
                except OSError as exc:
                    _win_unlisted(unproven, where, exc)
                    continue
                dirnames: list[str] = []
                filenames: list[str] = []
                for entry in entries:
                    # Not followed: a link to a directory is listed as a file, and its lstat skips it.
                    (dirnames if entry.is_dir(follow_symlinks=False) else filenames).append(
                        entry.name
                    )
                yield os.fspath(where), dirnames, filenames, here
                stack.extend(where / name for name in reversed(dirnames))
            finally:
                _win_release(held)
    finally:
        _win_release(root)


def _win_hold_root(staging: Path, unproven: list[str]) -> tuple[list[int], str] | None:
    """Hold ``staging`` itself and return its handle with its final path, or ``None`` once what
    stopped it is reported. A link or a junction there is never walked, nor a name Windows would
    open as another directory (:func:`_win_opens_another`), as a planted ``mefor-backup-x.`` would
    open ``mefor-backup-x``, nor a held directory whose final path does not end in ``staging``'s
    name, the backstop the walk below it keeps too (BACKLOG #2420)."""
    if _win_opens_another(staging):
        unproven.append(f"{staging.name}/ {_REWRITTEN_DIR}")
        return None
    try:
        root = _win_hold_dirs(staging.parent, (staging.name,))
    except _Unconfined:
        unproven.append(f"{staging.name}/ (not listed)")
        log.warning(
            "DR staging: the truncate fail-safe did not walk %s, which is a link, a junction or not "
            "a directory, so no file in it was emptied",
            staging,
        )
        return None
    except OSError as exc:
        _win_unlisted(unproven, staging, exc)
        return None
    try:
        final = _win_final_path(root[0]).rstrip("\\")
    except OSError as exc:
        _win_release(root)
        _win_unlisted(unproven, staging, exc, final_path=True)
        return None
    if os.path.basename(final) != os.path.normcase(staging.name):
        _win_release(root)
        unproven.append(f"{staging.name}/ (changed while being emptied, not walked)")
        return None
    return root, final + "\\"


def _win_hold_below(
    staging: Path,
    where: Path,
    inside: str,
    unproven: list[str],
    report: Callable[[str | None], None],
) -> tuple[list[int], str] | None:
    """Hold every directory from below ``staging`` down to ``where`` and return their handles with
    ``where``'s final path, ending in a separator, or ``None`` once what refused it is reported.
    ``staging`` itself is held by the caller, and ``inside`` is its final path."""
    parts = where.relative_to(staging).parts
    try:
        held = _win_hold_dirs(staging, parts)
    except _Unconfined:
        report(_OUTSIDE_REASON)
        return None
    except OSError as exc:
        _win_unlisted(unproven, where, exc)
        return None
    if not held:  # `staging` itself, checked by _win_hold_root
        return held, inside
    try:
        here = _win_final_path(held[-1]).rstrip("\\") + "\\"
    except OSError as exc:
        _win_release(held)
        _win_unlisted(unproven, where, exc, final_path=True)
        return None
    if not here.startswith(inside):
        _win_release(held)
        report(_OUTSIDE_REASON)
        return None
    if here != inside + os.path.normcase(os.sep.join(parts)) + "\\":
        # Inside, but not at the path walked: a rewritten name the screen missed, or a directory
        # turned into a junction to another one inside (BACKLOG #2420). Nothing in it is emptied
        # under names that may be another directory's; this line reports it instead.
        _win_release(held)
        unproven.append(f"{where.name}/ (changed while being emptied, not walked)")
        return None
    return held, here


def _win_verbatim(path: Path) -> str:
    """``path`` behind Win32's verbatim prefix (``\\\\?\\``, or ``\\\\?\\UNC\\`` for a share), which
    has Windows open each name exactly as written. Its parent is resolved as the engine resolves it."""
    plain = os.path.join(os.path.abspath(path.parent), path.name)
    if plain.startswith(("\\\\?\\", "\\\\.\\")):
        return "\\\\?\\" + plain[4:]
    if plain.startswith("\\\\"):
        return "\\\\?\\UNC\\" + plain[2:]
    return "\\\\?\\" + plain


def _rewritten_staging_refusal(staging: Path) -> str | None:
    """What the teardown reports, untouched, for a staging directory whose name Windows would open as
    another directory (:func:`_win_rewritten`), or whose screen faulted; ``None`` for any other.
    Never raises: the teardown runs from ``_Staging.release`` after a verdict, or while an error is
    in flight, and must replace neither. A fault is read as a name not to touch.

    The ban on the plain path comes before any path. So the first 200 characters a failure record
    keeps hold it, whatever the path's length, where this sentence leads the error or follows only
    a passing verify's bare ``the archive verified, but``. A verify that gives a reason of its own,
    a failed one or a config-only pass, puts that reason first, and it can push the ban, or its
    ``without the \\\\?\\ prefix``, past the cut. The cut rarely keeps the path. The ERROR log line
    holds the whole text, but after redaction, which can rewrite a path in it, hence the
    instruction to run no command when a path shows a redaction marker. Those markers are at
    least ``<redacted>``, which ``CredentialScrubFilter`` and ``CredentialQueryScrubFilter`` write
    (``secretscrub.CREDENTIAL_PLACEHOLDER``); ``[redacted]``, which ``RedactionFilter``, and
    ``safe_exc`` on the failure record and alert, write (``redaction._REDACTED``); and
    ``[REDACTED]``, which the support bundle writes over its copy of the log
    (``support/redact.py``). The text names the first two and covers the third as "any other
    redaction marker", since a log line that already holds ``[REDACTED]`` takes
    ``redact_log_line``'s whole-line credential pass, and engine prose must not choose that.

    It names the directory by its verbatim path only, as a PowerShell single-quoted literal
    (:func:`_ps_literal`, through :func:`_ps_path`), whose closing quote shows a trailing space
    and in which nothing expands,
    names any trailing dot or space in words, and names ``Remove-Item -LiteralPath`` and
    ``Test-Path -LiteralPath`` on that literal as the only removal and its check. The check is a
    two-step control: the same ``Test-Path`` command prints ``True`` before the removal and
    ``False`` after, since a ``False`` before it cannot tell a command that names nothing from a
    directory that is gone or cannot be read. The command ends this text, after ``_CHECKS_LEAD``,
    and every character of the text passes ``str.isprintable``, which :func:`redact` requires
    before its encoded-HL7 pass (:func:`join_before_checks` says why that binds). A path holding a
    character that does not, a line break among them, is named by :func:`_ps_path`'s exact
    expression, which spells that character as ``[char]0x....``. Text that names no command, the
    fault's detail and the fallback's names, is escaped (``escape_for_terminal``). A caller that
    adds to a
    message holding this text adds before the checks, through :func:`join_before_checks`. At least
    the run's and the build's errors, ``_verify_and_publish``'s, and ``pipeline/dr.py``'s
    ``KEY_MISMATCH`` and failed restore-verify aborts do; its errored and timed-out aborts carry no
    refusal at all. With two refusals in one message both checks end it, joined by `` ; ``, so the
    text points at the check on this same path, not at the last one. The ``Remove-Item`` command
    is set off by a colon before it and a `` ;`` after it, and text follows it. No ``cmd.exe``
    form is given: interactive ``cmd.exe`` expands ``%VAR%`` even inside double quotes. A screen
    fault's detail comes before the commands and after the verbatim path, since it can carry the
    plain path.

    Measured on Windows 11 build 26300, with synthetic files: a removal by the plain path, by
    ``rd /s /q`` or ``Remove-Item -Recurse``, removes the OTHER directory and leaves this one, and
    reports nothing. The printed ``Remove-Item`` command, run from a script in Windows PowerShell
    5.1 and in PowerShell 7 on a name ending in ``%PATH%`` and a space, removed only this
    directory, rewritten names inside it included, and left the other; the printed ``Test-Path``
    command, taken from after ``_CHECKS_LEAD``, read ``True`` before it and ``False`` after, and
    two checks joined by `` ; `` and run as one line printed one value each. The same held for
    names holding U+2028 and U+00A0, spelled by :func:`_ps_path`'s ``[char]`` expression. With no other directory there, that check read ``True``
    where the same check by the plain path read ``False``; with a file in it held open, the removal
    printed its errors and the check still read ``True``. On an existing path it could not read,
    ``Test-Path`` printed ``False`` and an access-denied error, even with ``-ErrorAction Stop``,
    hence "and no error" (BACKLOG #2420)."""
    fault = ""
    try:
        if not _win_rewritten(staging):
            return None
        why = "Windows opens that path as another directory"
    except Exception as exc:  # never raise over the verdict or the error in flight
        why = "whether that path reaches another directory could not be checked"
        fault = f" (the engine's screen of its name failed: {safe_exc(exc)})"
    ban = (
        "a plaintext staging directory was not removed or emptied; never remove it by its plain "
        f"path, without the \\\\?\\ prefix, since {why}"
    )
    trailing = staging.name[len(staging.name.rstrip(". ")) :]
    ends = (
        ", whose name ends in "
        + " then ".join("a dot" if c == "." else "a space" for c in trailing)
        if trailing
        else ""
    )
    fault = escape_for_terminal(fault, single_line=True)
    try:
        literal = _ps_path(_win_verbatim(staging))
    except Exception as exc:  # never raise over the verdict or the error in flight
        # No command: one assembled by hand from a name and a parent is the mistake this prevents.
        return (
            f"{ban}; it is named {_ps_path(staging.name)}{ends}, in "
            f"{_ps_path(str(staging.parent))}, and since its verbatim path could not be formed, "
            f"no removal can be named for it here; leave it in place{fault} (forming the path "
            f"failed: {escape_for_terminal(safe_exc(exc), single_line=True)})"
        )
    return (
        f"{ban}; it is {literal}{ends}{fault}; a path here that shows <redacted>, [redacted] "
        "or any other redaction marker was rewritten by redaction and is not the "
        "directory's path, so run no command here; otherwise, in PowerShell, not cmd.exe, first "
        "run the Test-Path command on this same path that ends this message, and only that "
        "command; it must print True, and a False means that command does not reach this "
        "directory, whether it is gone, cannot be read or is named wrong, so run nothing more; "
        "only after a True, remove it only with this command: Remove-Item -LiteralPath "
        f"{literal} -Recurse -Force ; then run that Test-Path command again, which must print "
        f"False and no error{_CHECKS_LEAD}{_TEST_PATH} {literal}"
    )


#: The check :func:`_rewritten_staging_refusal` names, last in its text and in any message holding it.
_TEST_PATH = "Test-Path -LiteralPath"
#: What sets the checks off at the end of a message, ahead of the first.
_CHECKS_LEAD = "; to check, in PowerShell: "
#: Each character PowerShell reads as a single quote, which :func:`_ps_literal` doubles.
_PS_QUOTES = "'\u2018\u2019\u201a\u201b"
_PS_LITERAL = f"'(?:[^{_PS_QUOTES}]|" + "|".join(re.escape(q * 2) for q in _PS_QUOTES) + ")*+'"
_PS_PART = rf"(?:{_PS_LITERAL}|\[char\]0x[0-9A-F]{{4}})"
#: One check as :func:`_rewritten_staging_refusal` writes it, on a :func:`_ps_path` path.
_CHECK = rf"{re.escape(_TEST_PATH)} (?:{_PS_LITERAL}|\({_PS_PART}(?: \+ {_PS_PART})*+\))"
#: The checks that end a message, from the first lead after which nothing else follows. The search
#: takes the leftmost such lead, so one inside a path is not taken for it. A Windows name cannot
#: hold the lead, whose colon NTFS refuses, but the split does not rest on that. Every unbounded
#: repetition here is possessive. The ReDoS gate's pin for this file, in
#: tests/test_security_static.py, says what checks that and why possessive keeps the matches.
_CHECKS_AT_END = re.compile(rf"{re.escape(_CHECKS_LEAD)}({_CHECK}(?: ; {_CHECK})*+)\Z")


def _split_checks(text: str) -> tuple[str, str]:
    """``text`` without the checks that end it, and those checks; ``(text, "")`` when none do."""
    found = _CHECKS_AT_END.search(text)
    return (text, "") if found is None else (text[: found.start()], found.group(1))


def join_before_checks(text: str, sep: str, more: str) -> str:
    """``text``, ``sep`` and ``more``, with the ``Test-Path`` checks either ends in moved to the end
    of the whole, after ``_CHECKS_LEAD`` and joined by `` ; ``, so no text this joins follows a
    check. The message needs no line break for that, which matters: :func:`redact` skips its
    encoded-HL7 pass on a whole text that fails ``str.isprintable``, and a line break fails it."""
    head, checks = _split_checks(text)
    more_head, more_checks = _split_checks(more)
    joined = f"{head}{sep}{more_head}"
    every = " ; ".join(c for c in (checks, more_checks) if c)
    return f"{joined}{_CHECKS_LEAD}{every}" if every else joined


def _ps_literal(text: str) -> str:
    """``text`` as a PowerShell single-quoted string literal: nothing in it expands, and each
    character PowerShell reads as a single quote is doubled, the escape PowerShell's own
    ``EscapeSingleQuotedStringContent`` applies."""
    for quote in _PS_QUOTES:
        text = text.replace(quote, quote * 2)
    return f"'{text}'"


def _ps_path(text: str) -> str:
    """``text`` as an exact PowerShell expression whose own characters all pass
    ``str.isprintable``: :func:`_ps_literal` where ``text`` does, and otherwise a parenthesised
    concatenation of literals with each other UTF-16 code unit spelled ``[char]0x....``, since a
    message that holds the raw character turns off :func:`redact`'s encoded-HL7 pass."""
    if text.isprintable():
        return _ps_literal(text)
    parts = ["''"]
    run = ""
    for char in text:
        if char.isprintable():
            run += char
            continue
        if run:
            parts.append(_ps_literal(run))
            run = ""
        # surrogatepass: a Windows name can hold an unpaired UTF-16 unit, which Python keeps as a
        # lone surrogate and strict encoding refuses; passed through, it is that same unit.
        units = char.encode("utf-16-le", errors="surrogatepass")
        parts.extend(
            f"[char]0x{int.from_bytes(units[i : i + 2], 'little'):04X}"
            for i in range(0, len(units), 2)
        )
    if run:
        parts.append(_ps_literal(run))
    return "(" + " + ".join(parts) + ")"


def _discard_verify_staging(
    staging: Path, *, spared: Mapping[str, str] | None = None
) -> str | None:
    """Remove a DR staging directory -- a backup's snapshot and plaintext tar, or a verify's decrypted
    archive. Never raises.

    With ``spared`` (:func:`_spared_items`) the directory is never removed, since a removal unlinks
    every name in it: every other file is emptied in place, the spared ones are not, and the
    sentence returned names them with their notes (BACKLOG #5617).

    Returns ``None`` when no file there still holds plaintext, or a PHI-free sentence naming the
    directory when one might. When the first removal is refused it empties every file in place at
    once, then retries the removal on a short schedule. A file another process holds open cannot be
    unlinked on Windows, but it can usually still be truncated, because Python's own ``open`` and
    SQLite both share write access; a holder that denies write sharing, or has the file mapped,
    refuses that too. Emptying first keeps the plaintext's time on disk to the one failed attempt
    rather than the whole retry schedule.

    Truncation rather than an overwrite with zeros: on an SSD or a copy-on-write volume an overwrite
    lands on new blocks and proves nothing, so the promise that can be kept is that the FILE no
    longer holds the plaintext. The blocks it freed still do until reused, and only full-disk
    encryption on the staging volume covers them (docs/PHI.md section 10).

    Its caller, :func:`_teardown_staging`, screens first for a name Windows would open as another
    directory, and never hands one here."""
    unproven: list[str] = []
    try:
        if spared:
            # A spared name gone by the walk (its own restore unlinked it meanwhile) leaves
            # nothing reported, but the directory was still not removed.
            unproven = _empty_files_in_place(staging, spared=spared) or [
                f"{staging.name}/ (spared by a restore, not removed)"
            ]
        else:
            if _remove_tree(staging):
                return None
            unproven = _empty_files_in_place(staging)
            for delay in _STAGING_REMOVE_DELAYS:
                time.sleep(delay)
                if _remove_tree(staging):
                    return None
    except Exception as exc:  # never raise over the verdict or the error in flight
        log.error("DR staging directory %s could not be cleared: %s", staging, safe_exc(exc))
        return (
            f"the plaintext staging directory {staging} could not be cleared; "
            "delete it once nothing holds it open"
        )
    if unproven:
        log.error(
            "DR staging directory %s could not be removed, and %s in it could not be emptied; "
            "delete it once nothing holds it open",
            staging,
            ", ".join(unproven),
        )
        return (
            f"the plaintext staging directory {staging} could not be removed, and "
            f"{', '.join(unproven)} could not be emptied; delete it once nothing holds it open"
        )
    log.warning(
        "DR staging directory %s had every file emptied but could not be removed; no file in it "
        "holds plaintext, and it can be deleted once nothing holds it open",
        staging,
    )
    return None


# --- staging location, per-run lock, and the orphan sweep (BACKLOG #1174, #1721) ---------------------
#
# A backup stages a plaintext tar of the store snapshot, and a verify stages the decrypted archive.
# Both used to live under the OS temp dir. They now live where the engine's own controls reach:
#
# * A SQLite store stages in its own DATA DIRECTORY, beside the store, and applies the store's
#   best-effort `_secure_file` to each staged tar and extracted store before its first byte, the way
#   `mefor-restore-*` does. The snapshot file gets it from `snapshot_to` once its copy completes.
#   What `_secure_file` leaves on Windows is stated once, in its docstring (ADR 0163).
# * A server-DB store has no data directory, so it stages in `.mefor-staging` under the backup
#   destination, secured the same way: an owner-only per-run directory and `_secure_file` on each
#   staged file. A share that will not keep the directory owner-only refuses the run (see
#   `_open_staging`) rather than staging plaintext it cannot protect.
# * A STANDALONE verify (`restore-verify`, the DR cold-seed activation) is neither. It stages in a
#   private `mkdtemp` directory under the OS temp dir: mode 0700 on POSIX, and on Windows the
#   protected DACL Python 3.13+ writes for that mode (SYSTEM, Administrators, OWNER RIGHTS), with
#   `_secure_file` on each staged file. So it does not stage in the archive's directory, which on a
#   DR box may be a read-only share with no engine ACL. Nor does it stage beside `[store].path`,
#   the current directory under the default relative path. The exception is when one of those IS
#   the OS temp dir. Each standalone verify, and each backup, sweeps the temp dir of the
#   directories this account owns, and only those, since the temp dir can be shared.
#
# Every staging directory holds a lock file, locked for the whole run. A crash or SIGKILL releases the
# lock with the process, and that is the ONLY proof of abandonment the sweep accepts. Age is not proof:
# a sibling engine shard sharing the destination can be mid-backup in a directory of any age.

#: The staging directory prefixes. The sweep looks for these and nothing else.
_BACKUP_STAGING_PREFIX = "mefor-backup-"
_VERIFY_STAGING_PREFIX = "mefor-verify-"
#: A restore's, beside its destination (BACKLOG #5617): locked, torn down and swept like the other two.
_RESTORE_STAGING_PREFIX = "mefor-restore-"
_SWEPT_PREFIXES = (_BACKUP_STAGING_PREFIX, _VERIFY_STAGING_PREFIX, _RESTORE_STAGING_PREFIX)
#: The probe :func:`_probe_owner` makes to learn the owner a new entry gets: an empty file. Never a
#: staging directory; a leaked one is empty, and the sweep removes it only while it is empty. The
#: sweep also removes an empty probe-named directory by ``rmdir`` alone.
_OWNER_PROBE_PREFIX = "mefor-owner-probe-"

#: The server-DB staging root, a dot-prefixed directory under the backup destination.
_SERVER_DB_STAGING_DIR = ".mefor-staging"

#: The per-run lock file inside each staging directory, and the empty marker a run creates only once
#: it holds that lock. The marker is a file of its own, not bytes in the lock file, because a teardown
#: that cannot remove the directory truncates every file in it: a marker written INTO the lock file
#: would be emptied with the rest, and the sweep could then never prove the directory abandoned.
_LOCK_NAME = ".lock"
_HELD_MARKER_NAME = ".lock-held"

#: ``errno`` values that mean the file system cannot lock at all (an NFS mount without a lock daemon,
#: some FUSE and SMB mounts), as opposed to a lock someone else holds.
_LOCK_UNSUPPORTED = frozenset({errno.ENOLCK, errno.EOPNOTSUPP, errno.ENOTSUP})

#: A restore's spare marker, beside a file in its staging directory (BACKLOG #5617): the file's
#: name plus this suffix, holding one of the reasons below. The staging teardown reads it, the
#: one a sweep runs on a leftover included. Held in memory alone, a restore's decision to spare a
#: file lasted one run, and the next run's sweep of the leftover handed the file to the fail-safe,
#: which on a volume that hard-links and reports one link truncated the restored store through it.
_SPARE_SUFFIX = ".mefor-spared"
#: The file is still a name for the restored store.
_SPARE_RESTORED = "restored-store"
#: The file is a name for a store a failed restore placed and its rollback could not remove, and so
#: the only decrypted copy once that store is deleted by hand.
_SPARE_ROLLBACK_FAILED = "rollback-failed"
#: The file is the only decrypted copy of a store a failed restore placed and then removed.
_SPARE_ROLLED_BACK = "rolled-back"
#: The file is spared no longer: written where the marker itself will not go, so the decision lasts
#: past this run. A marker that reads so spares nothing, and is never emptied, since an empty marker
#: reads as a spare for a reason that could not be read.
_SPARE_RELEASED = "released"
#: What a teardown reports beside each spared file. Each says only what is certain of the file
#: when its marker was written; none predicts what a sweep will do, which races can change.
_SPARE_NOTES = {
    _SPARE_RESTORED: "the restored store, not truncated",
    _SPARE_ROLLBACK_FAILED: (
        "a second name for the placed store the failed restore's rollback could not remove, not "
        "truncated: delete it by hand with that store"
    ),
    _SPARE_ROLLED_BACK: (
        "the only decrypted copy of the store the failed restore rolled back, not truncated: "
        "delete it by hand"
    ),
}
_SPARE_NOTE_UNREAD = "spared by a restore for a reason that could not be read, not truncated"
#: Every reason a restore writes into a marker.
_SPARE_REASONS = frozenset({*_SPARE_NOTES, _SPARE_RELEASED})
#: What the fail-safe reports, after the name, for a marker it could not read (see
#: :func:`_empty_files_in_place`).
_UNREAD_MARKER = "(a spare marker that could not be read, not truncated)"


def _spare_marker(item: Path) -> Path:
    return item.with_name(item.name + _SPARE_SUFFIX)


def _marker_target(name: str) -> str | None:
    """The name a spare marker called ``name`` spares, or ``None`` when ``name`` is no marker."""
    target = name.removesuffix(_SPARE_SUFFIX)
    return target if target and target != name else None


def _still_there(path: Path) -> bool:
    """Whether ``path`` names something, itself unfollowed. ``True`` when that is not known."""
    try:
        os.lstat(path)
    except FileNotFoundError:
        return False
    except OSError:
        return True
    return True


def _fsync_dir(directory: Path) -> None:
    """Make a rename in ``directory`` durable, on POSIX. Windows exposes no directory handle to
    flush through :func:`os.open`, so this does nothing there. Never raises: a failure, as on a
    network mount that refuses a directory fsync, is logged at WARNING, and the rename it was to
    make durable then survives a process crash but not necessarily a power loss."""
    if sys.platform == "win32":
        return
    try:
        fd = os.open(directory, os.O_RDONLY)
    except OSError as exc:
        log.warning(
            "could not open %s to flush a spare marker's rename: %s", directory, safe_exc(exc)
        )
        return
    try:
        os.fsync(fd)
    except OSError as exc:
        log.warning("could not flush a spare marker's rename in %s: %s", directory, safe_exc(exc))
    finally:
        try:
            os.close(fd)
        except OSError as exc:
            log.warning("could not close %s after flushing it: %s", directory, safe_exc(exc))


def _write_spare_marker(item: Path, reason: str) -> bool:
    """Write ``item``'s spare marker, holding ``reason``, beside it. The staging teardown reads
    the marker, the one a sweep runs included.
    Atomic: written whole to a temporary name and renamed over the marker, so a reader finds the
    old reason or the new one, never part of one. Never raises; ``False``, logged, when it did not
    land."""
    marker = _spare_marker(item)
    try:
        fd, tmp = tempfile.mkstemp(prefix=f".{marker.name}.", suffix=".tmp", dir=item.parent)
    except OSError as exc:
        log.error("could not record that %s must not be removed: %s", item, safe_exc(exc))
        return False
    try:
        try:
            os.write(fd, reason.encode("ascii"))
            os.fsync(fd)
        finally:
            os.close(fd)
        os.replace(tmp, marker)
    except OSError as exc:
        try:
            os.unlink(tmp)
        except OSError as unlink_exc:
            # It holds a reason word, no plaintext; the teardown removes or empties it.
            log.warning(
                "could not remove the temporary spare marker %s: %s", tmp, safe_exc(unlink_exc)
            )
        log.error("could not record that %s must not be removed: %s", item, safe_exc(exc))
        return False
    # The rename too, before the caller links: else a power loss could keep a link the restore
    # makes next and lose the marker that spares its second name. Outside the `try` above, so
    # nothing it does can report a marker that landed as one that did not.
    _fsync_dir(item.parent)
    return True


def _withhold_from_sweep(staging: Path) -> None:
    """Try to remove the ``.lock-held`` marker a sweep needs before it takes ``staging``: for a
    spare whose marker could not be written, which no later teardown could read. The lock file
    stays, so a config walk still prunes the directory (:func:`_is_staging_dir`). A restore calls
    this twice while it still holds the lock: where a relabel fails (:func:`_record_spare`), and
    in :meth:`_Staging.release`. Two callers run after the lock dropped, when a sweep can already
    hold the directory: the teardown, for a spare the release could not read, and the relabel to
    ``rolled-back`` a late rollback makes (:func:`_finish_rollback`). Never raises; a marker that
    could not be removed is logged at ERROR. The directory stays sweepable in at least that case:
    a removal that worked can also be undone, as by a sweep that already held the directory and
    re-marks it."""
    try:
        os.unlink(staging / _HELD_MARKER_NAME)
    except FileNotFoundError:
        pass
    except OSError as exc:
        log.error(
            "could not remove the %s marker of DR staging directory %s, which holds a file a "
            "restore spared but could not record: %s",
            _HELD_MARKER_NAME,
            staging,
            safe_exc(exc),
        )


def _record_spare(item: Path, reason: str) -> bool:
    """:func:`_write_spare_marker`, and where it does not land, :func:`_withhold_from_sweep`.
    ``True`` when the marker landed."""
    if _write_spare_marker(item, reason):
        return True
    _withhold_from_sweep(item.parent)
    return False


def _clear_spare_marker(item: Path, *, level: int = logging.ERROR) -> bool:
    """Remove ``item``'s spare marker, once nothing needs it spared. Never raises; ``False``,
    logged at ``level``, when the marker is still there and so still spares ``item`` (a caller
    for which that has no consequence, or that recovers it, passes a lower level)."""
    try:
        os.unlink(_spare_marker(item))
    except FileNotFoundError:
        pass
    except OSError as exc:
        log.log(level, "could not remove the spare marker of %s: %s", item, safe_exc(exc))
        return False
    return True


def _release_spare_marker(item: Path) -> bool:
    """Put on disk that ``item`` is spared no longer: remove its marker, or where that is refused,
    rewrite it in place to read ``released``, which spares nothing. Held in memory alone, the
    decision lasted one run, and the teardown then emptied the marker, which every later sweep
    reads as a spare (BACKLOG #5617). In place, because a holder that refuses the unlink usually
    shares write access, and an atomic rename over the marker needs what the unlink did. Written
    before it is cut to length, so a failure leaves the old reason or an unknown one, both still a
    spare, and never an empty marker. Never raises; ``False``, logged, when the marker may still
    spare ``item``."""
    if _clear_spare_marker(item, level=logging.WARNING):
        return True
    marker = _spare_marker(item)
    refused: str | None = None
    try:
        # Opened as the fail-safe opens what it truncates (no link followed), and vetted on the
        # handle, so the rewrite never reaches another file through a link.
        fd = _open_unfollowed(marker, None, None)
        try:
            _vet_for_truncate(fd)
            os.write(fd, _SPARE_RELEASED.encode("ascii"))
            os.ftruncate(fd, len(_SPARE_RELEASED))
            os.fsync(fd)
        finally:
            os.close(fd)
    except FileNotFoundError:
        return True  # gone since the refused unlink, as a delete-pending one goes
    except OSError as exc:
        refused = safe_exc(exc)
    if refused is None:
        if _read_spare_reason(marker) == _SPARE_RELEASED:
            return True
        refused = "it did not read back"
    log.error(
        "could not record that %s is spared no longer, so its marker may still mark it spared; it "
        "may hold decrypted data: delete it, and its directory, by hand: %s",
        item,
        refused,
    )
    return False


def _not_a_plain_marker(marker: Path) -> str | None:
    """Why ``marker`` must not be opened by name to read it as a spare marker, or ``None``: it must
    be a regular file, unfollowed, and on Windows neither a name Windows opens as another object,
    such as a device (:func:`_win_rewritten`), nor any reparse point (``_O_NOFOLLOW`` is 0 there).
    Screened on Windows with :func:`_win_lstat`, not ``os.lstat``, which opens a cloud, dedup or
    tiered file through its filter (BACKLOG #4992). Raises ``OSError`` when it cannot be
    screened."""
    if _win_rewritten(marker):
        return "a name Windows opens as another object"
    if sys.platform == "win32":
        st, tag = _win_lstat(marker)
        if tag:
            return "a reparse point"
    else:
        st = os.lstat(marker)
    return None if stat.S_ISREG(st.st_mode) else "not a regular file"


def _read_spare_reason(marker: Path) -> str:
    """The reason a spare marker holds, or ``""`` when it is not there or cannot be read as one
    (:func:`_read_spare_marker`)."""
    return _read_spare_marker(marker) or ""


def _read_spare_marker(marker: Path) -> str | None:
    """What a spare marker holds: ``""`` when it is not there, and ``None``, logged, when it is
    there but cannot be read as one. A name :func:`_not_a_plain_marker` refuses is not opened."""
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | _O_NOFOLLOW | _O_NONBLOCK
    try:
        refused = _not_a_plain_marker(marker)
        if refused is not None:
            log.warning("did not read the spare marker %s: %s", marker, refused)
            return None
        fd = os.open(marker, flags)
        try:
            return os.read(fd, 64).decode("ascii")
        finally:
            os.close(fd)
    except FileNotFoundError:
        return ""
    except (OSError, UnicodeDecodeError) as exc:
        log.warning("could not read the spare marker %s: %s", marker, safe_exc(exc))
        return None


def _spare_recorded(item: Path, reason: str) -> bool | None:
    """Whether ``item``'s spare marker records ``reason``: ``False`` when it is not there or reads
    another reason, and ``None`` when it is there but cannot be read, or reads empty, at the
    moment: unknown, and a later sweep reads such a marker as a spare whatever it holds."""
    marker = _spare_marker(item)
    if not _still_there(marker):
        return False
    found = _read_spare_marker(marker)
    return None if not found else found == reason


def _records_another_reason(item: Path, reason: str) -> bool:
    """Whether ``item``'s spare marker is known not to record ``reason`` (:func:`_spare_recorded`)."""
    return _spare_recorded(item, reason) is False


def _spared_items(staging: Path, in_memory: Mapping[str, str] | None) -> dict[str, str] | None:
    """The files directly in ``staging`` that its teardown must neither unlink nor truncate, each
    mapped to the note that reports it (:func:`_empty_files_in_place`, which keeps their markers
    too): every name a marker records, and the names in ``in_memory``, each with this run's
    reason, while that name is still there. An empty reason in ``in_memory`` unspares its name
    whatever a marker says: the restore that wrote the marker knows it no longer applies. A marker
    that reads ``released`` spares nothing (:func:`_release_spare_marker`). A marker whose file is
    gone spares nothing and goes with the directory, so deleting a spared file by hand lets the
    next sweep finish.

    Only a restore writes a marker, so only a restore's directory is read for one. ``None`` when that
    directory could not be listed: whether anything in it is spared is then not known."""
    spared: dict[str, str] = {}
    if staging.name.startswith(_RESTORE_STAGING_PREFIX):
        try:
            with os.scandir(staging) as entries:
                names = {entry.name for entry in entries}
        except FileNotFoundError:
            names = set()
        except OSError as exc:
            log.error("DR staging: could not list %s for spare markers: %s", staging, safe_exc(exc))
            return None
        for name in names:
            target = _marker_target(name)
            if target is not None and target in names:
                reason = _read_spare_reason(staging / name)
                if reason != _SPARE_RELEASED:
                    spared[target] = _SPARE_NOTES.get(reason, _SPARE_NOTE_UNREAD)
    for name, reason in (in_memory or {}).items():
        if not reason:
            spared.pop(name, None)
        elif _still_there(staging / name):
            spared[name] = _SPARE_NOTES.get(reason, _SPARE_NOTE_UNREAD)
    return spared


def _unlock_and_close(fd: int) -> None:
    """Drop the lock and close the handle. Never raises."""
    # A failed unlock is harmless: closing the handle below drops the lock anyway.
    with contextlib.suppress(OSError):
        file_lock.unlock(fd)
    with contextlib.suppress(OSError):
        os.close(fd)


#: The Win32 access right :func:`_win_create_new` asks for.
_GENERIC_WRITE = 0x40000000


def _win_create_new(path: Path) -> None:
    """Windows: create the empty file ``path``, opening any entry already there as itself, so a
    link there, dangling or not, is a name in use (``FileExistsError``) and is never followed."""
    if sys.platform != "win32":  # pragma: no cover - guard for the type checker on POSIX
        raise OSError("the Windows file API runs only on Windows")
    kernel32 = _win_api()
    handle = kernel32.CreateFileW(
        str(path), _GENERIC_WRITE, _SHARE_ALL, None, 1, _FLAG_OPEN_REPARSE_POINT, None
    )  # 1 is CREATE_NEW
    if handle is None or handle == ctypes.c_void_p(-1).value:
        error = ctypes.get_last_error()
        if error in (80, 183):  # ERROR_FILE_EXISTS, ERROR_ALREADY_EXISTS
            raise FileExistsError(errno.EEXIST, "a name in use")
        raise ctypes.WinError(error)
    kernel32.CloseHandle(handle)


class _HeldStagingDir:
    """A staging directory through which the sweep reads its owner, opens its lock and tests its
    marker, and the teardown puts both back (BACKLOG #2420). Used as a context manager.

    POSIX opens it with ``O_NOFOLLOW`` and goes relative to that descriptor, so a directory swapped
    for a link has neither its lock opened nor its marks made in the link's target. Where the
    platform has no ``O_PATH`` and the read-only open that stands in for it is refused for want of
    read permission, it goes by path instead, as the opens it replaced did, so such a directory is
    still swept and re-marked.

    Windows opens nothing here and goes by path, as the opens it replaced did; only its re-mark
    differs, by an exclusive create (:meth:`mark`).

    What this leaves open is listed once, in docs/PHI.md section 2's ``mefor-backup-*`` /
    ``mefor-verify-*`` staging row."""

    def __init__(self, path: Path) -> None:
        self.path = path
        #: None where the directory goes by path (Windows, and POSIX as said above).
        self.fd: int | None = None
        if sys.platform != "win32":
            flags = os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
            o_path = getattr(os, "O_PATH", None)
            if o_path is not None:
                # Linux: needs only search permission, as the by-path opens it replaced did.
                self.fd = os.open(path, o_path | flags)
            else:
                try:
                    self.fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | flags)
                except PermissionError:
                    self.fd = None  # by path, as before (see the class docstring)

    def __enter__(self) -> _HeldStagingDir:
        return self

    def __exit__(self, *exc: object) -> None:
        if self.fd is not None:
            try:
                os.close(self.fd)
            except OSError as exc:  # never raised over the caller's own outcome
                log.warning("DR staging: could not close a staging directory: %s", safe_exc(exc))

    def owner(self) -> object | None:
        """The directory's owner, read from the open directory (:func:`_owner_of_fd`), or by path
        (:func:`_owner_of`) where it goes by path."""
        if self.fd is None:
            return _owner_of(self.path)
        return _owner_of_fd(self.fd, self.path)

    def open_lock(self) -> int:
        """Open the lock file for reading and writing and return a descriptor. ``O_NONBLOCK``
        where the platform has it, so a FIFO planted there does not hold the sweep; ``O_NOFOLLOW``
        where it has that, which Windows does not."""
        if sys.platform == "win32" or self.fd is None:
            return os.open(
                self.path / _LOCK_NAME,
                os.O_RDWR | getattr(os, "O_BINARY", 0) | _O_NOFOLLOW | _O_NONBLOCK,
            )
        return os.open(
            _LOCK_NAME,
            os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC,
            dir_fd=self.fd,
        )

    def has(self, name: str) -> bool:
        """Whether an entry named ``name`` is in the directory, a link included; ``False`` when that
        cannot be read."""
        if self.fd is None:
            return os.path.lexists(self.path / name)
        try:
            os.stat(name, dir_fd=self.fd, follow_symlinks=False)
        except OSError:
            return False  # as `os.path.lexists`, which the by-path arm uses, reads a fault
        return True

    def mark(self, name: str) -> None:
        """Create the empty file ``name`` unless an entry has that name.

        On Windows, and on POSIX where the directory is open, the create is exclusive, so it never
        follows a link planted at that name, a dangling one included: on POSIX ``O_EXCL`` with
        ``O_CREAT`` never follows a final link, and on Windows ``CREATE_NEW`` with
        ``FILE_FLAG_OPEN_REPARSE_POINT`` takes the link itself as the name in use, where an
        ``os.open`` create would make the file at a dangling link's target. Where that create finds
        the name taken, the entry there is checked (on Windows by :func:`_win_lstat`, which opens it
        as itself for its attributes), and ``OSError`` is raised when it is not a plain file.
        Windows still reaches that name by path. An entry that goes between the refused create and
        its check is created once more.

        Where POSIX goes by path, the open is the one it replaced: ``O_CREAT`` with ``O_NOFOLLOW``
        and ``O_NONBLOCK``, by path, which opens an entry already there and checks nothing more."""
        if sys.platform != "win32" and self.fd is None:
            flags = os.O_WRONLY | os.O_CREAT | _O_NOFOLLOW | _O_NONBLOCK
            os.close(os.open(self.path / name, flags, 0o600))
            return
        for attempt in (1, 2):
            try:
                if sys.platform == "win32":
                    _win_create_new(self.path / name)
                else:
                    os.close(
                        os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600, dir_fd=self.fd)
                    )
                return
            except FileExistsError:
                pass
            try:
                if sys.platform == "win32":
                    st, tag = _win_lstat(self.path / name)
                    plain = stat.S_ISREG(st.st_mode) and not tag & _WIN_NAME_SURROGATE
                else:
                    plain = stat.S_ISREG(
                        os.stat(name, dir_fd=self.fd, follow_symlinks=False).st_mode
                    )
            except FileNotFoundError:
                if attempt == 2:
                    raise
                continue
            if not plain:
                raise OSError(errno.EEXIST, f"{name} is there, but is not a plain file")
            return


class _Staging:
    """One staging directory and the lock that proves it is live. Released exactly once.

    ``claim``, ``release`` and ``owner`` share one mutex so a worker thread and the event loop can
    hand the directory between them: a worker that has claimed it releases it itself, once it has
    let go of the files, and a release from the loop then does nothing. The mutex is held to read
    and set those flags and for an owner read, never for a teardown, so a second release does not
    wait for the first one's teardown. It can still wait for the mutex while :meth:`owner` holds it
    for an owner read, which on Windows is a security-descriptor read on the lock file's handle."""

    def __init__(self, path: Path, fd: int, *, secure: bool) -> None:
        self.path = path
        self.secure = secure
        self._fd = fd
        self._mutex = threading.Lock()
        self._released = False
        self._claimed = False

    def owner(self) -> object | None:
        """The owner of the lock file this run created in the directory, read from its descriptor
        (:func:`_owner_of_fd`), never by path. ``None`` once the directory is released: its
        descriptor is closed, and its number may name another file by then. Read under the mutex
        :meth:`release` takes, so a worker's release does not close the descriptor mid-read
        (BACKLOG #6633 item 10)."""
        with self._mutex:
            if self._released:
                return None
            return _owner_of_fd(self._fd, self.path / _LOCK_NAME)

    def claim(self) -> bool:
        """Called by a worker before it touches the directory. ``False`` if it is already gone."""
        with self._mutex:
            if self._released:
                return False
            self._claimed = True
            return True

    def release(
        self, *, unless_claimed: bool = False, spared: Mapping[str, str] | None = None
    ) -> str | None:
        """Drop the lock and remove the directory. Never raises. Returns ``None`` when no file there
        still holds plaintext, or a PHI-free sentence naming the directory when one might (see
        :func:`_discard_verify_staging`). The lock is dropped first because Windows will not delete a
        file that is still open. ``spared`` maps files directly in the directory that the
        teardown must neither unlink nor truncate to why, beside those a spare marker there
        records (:func:`_spared_items`).

        Where a spare in ``spared`` is unrecorded (:func:`_spare_records`), removing the
        directory's ``.lock-held`` is tried again here, BEFORE the lock drops. What this read
        found is handed to the teardown, which neither reads those spares again nor re-marks the
        directory (BACKLOG #5617). The unlock and the teardown run whatever this does."""
        with self._mutex:
            if self._released or (unless_claimed and self._claimed):
                return None
            self._released = True
        records: _SpareRecords | None = None
        leftover: str | None = None
        try:
            try:
                if spared:
                    records = _spare_records(self.path, spared)
            except Exception as exc:  # the unlock and the teardown must still run
                log.error(
                    "DR staging directory %s: could not check its spares before releasing it: %s",
                    self.path,
                    safe_exc(exc),
                )
        finally:
            _unlock_and_close(self._fd)
            # `spared` is passed only when set, so a stand-in for a seam keeps its one-argument
            # shape.
            leftover = (
                _teardown_staging(self.path, spared=spared, records=records)
                if spared
                else _teardown_staging(self.path)
            )
        return leftover


@dataclass(frozen=True)
class _SpareRecords:
    """What a release read of a restore's spares while it held the lock (:func:`_spare_records`):
    the names whose marker is known not to record their reason, and the names whose marker could
    not be read."""

    unrecorded: tuple[str, ...]
    unknown: tuple[str, ...]


def _spare_records(path: Path, spared: Mapping[str, str]) -> _SpareRecords:
    """Read which spares in ``spared``, still in ``path``, their markers record
    (:func:`_spare_recorded`), and where one is known not to, try :func:`_withhold_from_sweep`.
    The marker's reason, not its existence, since a relabel that failed leaves an older reason,
    which a later sweep would read in place of this run's."""
    unrecorded: list[str] = []
    unknown: list[str] = []
    for n, reason in sorted(spared.items()):
        if not reason or not _still_there(path / n):
            continue
        recorded = _spare_recorded(path / n, reason)
        if recorded is None:
            unknown.append(n)
        elif not recorded:
            unrecorded.append(n)
    if unrecorded:
        _withhold_from_sweep(path)
    return _SpareRecords(tuple(unrecorded), tuple(unknown))


def _teardown_staging(
    path: Path,
    *,
    spared: Mapping[str, str] | None = None,
    records: _SpareRecords | None = None,
) -> str | None:
    """:func:`_discard_verify_staging`, then, if the directory survived, put its lock file and marker
    back so the next sweep can prove it abandoned. Never raises. A file a restore spares, in
    ``spared`` or by a marker in the directory, is neither unlinked nor truncated
    (:func:`_spared_items`).

    A directory holding a spare this run could not record, or whose marker still reads another
    reason, is never re-marked (BACKLOG #5617). ``records`` is what :meth:`_Staging.release` read
    of the spares while it held the lock, when it also tried to withhold the directory; it is
    taken as final, never read again. A spare whose marker could not be read then, every spare
    when ``records`` is ``None``, is read once more here, after the lock dropped, and where it is
    now known unrecorded the withholding is tried here too. Nothing here words what a sweep will
    do: a failed withholding is logged at ERROR by :func:`_withhold_from_sweep`, and the notes
    name each spared file and that it is to be deleted by hand.

    A refused removal can take the lock file and marker with it, because ``rmtree`` removes entries in
    listing order and on NTFS the dot-names list first. Left like that, the directory would hold
    plaintext and no proof, and every later sweep would skip it. Nobody holds the lock now, so the
    files are all the proof needs.

    On Windows a directory whose name Windows would open as another (:func:`_win_opens_another`) is
    not removed, emptied or re-marked at all, nor one whose screen faulted: its removal by path
    would remove that other directory and then find the name gone, and so report it clean while it
    keeps its files, and its marks would land in the other directory (BACKLOG #2420). The engine
    never names a staging directory that way, so one reaches here only from a sweep of a shared
    root. It is screened once, here, and reported by :func:`_rewritten_staging_refusal`."""
    refusal = _rewritten_staging_refusal(path)
    if refusal is not None:
        log.error("DR staging: %s", refusal)
        return refusal
    # Read here, the one teardown every path runs (a release and the sweep alike), so no path can
    # unlink or truncate a file a restore spared in an earlier run (BACKLOG #5617).
    held = _spared_items(path, spared)
    # A spare whose marker could not be written holds for this run alone; its restore tried to
    # withhold the directory when the write failed (`_record_spare`), and again in `release` while
    # it still held the lock.
    unrecorded = list(records.unrecorded) if records else []
    if spared and not unrecorded:
        unread = records.unknown if records else tuple(n for n, r in spared.items() if r)
        unrecorded = [
            n
            for n in unread
            if spared.get(n)
            and _still_there(path / n)
            and _records_another_reason(path / n, spared[n])
        ]
        if unrecorded:
            _withhold_from_sweep(path)
    leftover: str | None
    if held is None:
        leftover = (
            f"the plaintext staging directory {path} could not be listed, so it was left as it is; "
            "delete it once nothing holds it open"
        )
    else:
        leftover = (
            _discard_verify_staging(path, spared=held) if held else _discard_verify_staging(path)
        )
    if not os.path.lexists(path):
        return leftover
    if unrecorded:
        log.error(
            "DR staging directory %s keeps %s, which a restore spared but could not record, so it "
            "is not re-marked; each may hold decrypted data: delete it by hand",
            path,
            ", ".join(unrecorded),
        )
    else:
        # Through `_HeldStagingDir`, which says where it goes by path; on POSIX, where the
        # directory is open, the exclusive create does not follow a planted link (BACKLOG #2420).
        try:
            with _HeldStagingDir(path) as held_dir:
                for name in (_LOCK_NAME, _HELD_MARKER_NAME):
                    held_dir.mark(name)
        except OSError as exc:
            log.warning(
                "DR staging directory %s survived its teardown and could not be marked for the next "
                "sweep: %s",
                path,
                safe_exc(exc),
            )
    return leftover


def _release_when_opened(opening: asyncio.Future[_Staging]) -> None:
    """Done-callback for an open whose awaiter was cancelled: release what it opened, off the loop."""
    if opening.cancelled() or opening.exception() is not None:
        return
    work = opening.result()
    asyncio.get_running_loop().run_in_executor(None, work.release)


def _file_size(path: Path) -> int:
    """The size of ``path``, or 0 when it does not exist or cannot be read."""
    try:
        return os.stat(path).st_size
    except OSError:
        return 0


def _is_config_edit_artifact(rel: Path) -> bool:
    """Whether ``rel`` (relative to the config dir) is a config editor's lock file, or sits in one
    of its candidate directories (:mod:`messagefoundry.config.atomic_edit`)."""
    return rel.name == atomic_edit.LOCK_FILE_NAME or any(
        atomic_edit.is_candidate_dir_name(part) for part in rel.parts[:-1]
    )


def _walk_unfollowed(
    root: Path, pruned: list[str] | None = None, unlisted: list[str] | None = None
) -> Iterator[tuple[str, list[str], list[str]]]:
    """``os.walk(root)``, top-down, that does not descend a directory link below ``root``, as
    :func:`_is_dir_link` reads one: at least a symlinked directory and, on Windows, a junction or
    volume mount point, which ``os.walk`` descends even with ``followlinks=False`` (vault BACKLOG
    #5221). A directory whose ``lstat`` fails is not descended either. Each pruned directory's path
    is appended to ``pruned`` when one is given, and each folder ``os.walk`` could not list, ``root``
    included, to ``unlisted`` (vault BACKLOG #5233). A caller may prune the yielded directory list
    further, as with ``os.walk``. The read and the descent are by name, so a directory swapped for a
    link between them is descended."""

    def record_unlisted(exc: OSError) -> None:
        # os.walk names the folder it failed to list. With no name the folder is unknown, so root
        # is recorded: that overstates the loss rather than let it pass unrecorded.
        if unlisted is None:
            return
        name = os.fsdecode(exc.filename) if exc.filename is not None else str(root)
        # A subfolder gone since its parent was listed is no longer config; root gone is a loss.
        if isinstance(exc, FileNotFoundError) and name != str(root):
            return
        unlisted.append(name)

    for dirpath, dirs, files in os.walk(root, onerror=record_unlisted, followlinks=False):
        kept = []
        for d in dirs:
            full = os.path.join(dirpath, d)
            if not _is_dir_link(full, unreadable=True):
                kept.append(d)
            elif pruned is not None:
                pruned.append(full)
        dirs[:] = kept
        yield dirpath, dirs, files


def _is_dir_link(path: str, *, unreadable: bool = False) -> bool:
    """Whether ``path`` names another path: a symlink, or on Windows a name-surrogate reparse point,
    at least a junction or a volume mount point. Read by ``lstat``, never by a following ``stat``. A
    reparse point that names no other path, such as a cloud placeholder or a deduplicated file, is
    not one, so it is walked as what it holds; the same rule as :func:`_owner_of`. ``unreadable`` is
    the answer when the ``lstat`` fails: the config walk prunes such an entry, and the staging walk,
    which reports what it cannot list, lets ``os.walk`` try it as it did before."""
    try:
        st = os.lstat(path)
    except OSError:
        return unreadable
    return _stat_names_another_path(st)


def _stat_names_another_path(st: os.stat_result) -> bool:
    """Whether an ``lstat`` result is a link as :func:`_is_dir_link` reads one, for a file or a
    folder. On Windows a name-surrogate reparse point other than a symlink, such as a WSL link,
    reads as ``S_IFREG``, so the mode alone does not say."""
    reparse = getattr(st, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT
    return stat.S_ISLNK(st.st_mode) or bool(
        reparse and getattr(st, "st_reparse_tag", 0) & _WIN_NAME_SURROGATE
    )


class _Unchecked(NamedTuple):
    """Why a config file was added without the check that it was reached through no link (vault
    BACKLOG #6573): ``by_name`` is true when it was opened by name on a volume that reports it
    holds no reparse points, false when Windows could not report its final path; ``error`` is the
    failure that left the check unrun."""

    by_name: bool
    error: OSError


def _open_config_file(
    path: Path, base: Path, root_real: Path
) -> tuple[int, _Unchecked | None] | Literal["gone", "passed-over"]:
    """Open the config file ``path``, listed under ``base``, to read, through no link below
    ``base`` (vault BACKLOG #6573), and return its descriptor, which the caller closes, with why
    the check that it was reached through no link did not run, else None. ``root_real`` is
    ``base`` resolved. ``"gone"`` means the file is gone since it was listed, and
    ``"passed-over"`` that the walk passes it over.

    The open is the file connector's confined open
    (:func:`~messagefoundry.transports.file._open_confined`), opted in to return a handle whose
    final path Windows cannot report. Which outcome each fault gets, and what a link swapped in
    still reaches, is stated once, in the ``include_config`` row of ``docs/CONFIGURATION.md``. A
    failure raised names the file relative to ``base``, which is operator configuration, or
    ``base`` itself when the config dir could not be held."""
    try:
        st = path.lstat()
    except OSError as exc:
        if is_absent(exc):
            return "gone"
        if isinstance(exc, FileNotFoundError):
            raise _config_file_error(path, base, exc) from exc
        return "passed-over"
    if not stat.S_ISREG(st.st_mode) or _stat_names_another_path(st):
        return "passed-over"
    unverified: list[OSError] = []
    dir_step = False
    try:
        fd, _st = _open_confined(path, base, root_real, unverified=unverified)
    except (_Unconfined, _Replaced):
        return "passed-over"
    except _RootUnheld as exc:
        if getattr(exc, "winerror", None) not in _WIN_UNSUPPORTED:
            # Another process holding the config dir open for delete, say: the dir's fault. A dir
            # gone since the listing leaves its files gone too, but a step of the hold can report
            # a name it did not find although the dir is there, so the dir is screened again.
            if is_absent(exc.error):
                try:
                    root_real.lstat()
                except OSError as screen_exc:
                    if is_absent(screen_exc):
                        return "gone"
            # A sharing violation is given in short with its remedy, so the 200-character cut
            # the dr_backup audit row's error makes keeps both and still names the dir.
            held_open = getattr(exc, "winerror", None) == _WIN_SHARING_VIOLATION
            reason = _HELD_OPEN_REASON if held_open else None
            raise _config_dir_error(base, exc, reason) from exc
        # The volume does not do what the hold asked: a step of the open, as below, except that a
        # refusal names the config dir, whose step it was.
        failed: OSError = exc
        dir_step = True
    except OSError as exc:
        # The final-path query's own failure is wrapped in the class that names its step.
        cause = exc.error if isinstance(exc, _FinalPathUnread) else exc
        if isinstance(cause, FileNotFoundError) and not is_absent(cause):
            # A share or network path that cannot be reached, which Windows maps to ENOENT: the
            # file was there at the screen, so this is a fault, as the add by name met it before.
            raise _config_file_error(path, base, exc) from exc
        failed = exc
    else:
        return fd, _Unchecked(False, unverified[0]) if unverified else None
    # Windows refuses to open a folder or a junction as a file with ERROR_ACCESS_DENIED, and a
    # step of the confined open can report a name it did not find although the file is there, so
    # the name is screened again rather than read from the error.
    try:
        again = path.lstat()
    except OSError as screen_exc:
        if is_absent(screen_exc):
            return "gone"
        raise _config_file_error(path, base, screen_exc) from screen_exc
    if not stat.S_ISREG(again.st_mode) or _stat_names_another_path(again):
        return "passed-over"
    winerror = getattr(failed, "winerror", None)
    if winerror in _WIN_UNSUPPORTED:
        # The volume does not do what a step of the open asked.
        return _open_where_no_link_can_be(path, base, root_real, failed, dir_step=dir_step)
    if isinstance(failed, _FinalPathUnread) and winerror == _WIN_PATH_NOT_FOUND:
        # The file was open and regular; only the query for its final path failed, which at least
        # a volume with no drive letter does for every file, so the text names that and a remedy,
        # before the name (_open_where_no_link_can_be says which cut that is for). As safe_exc
        # renders it, a name of up to 41 characters survives that cut whole.
        reason = (
            "final path unreadable; if the volume has no drive letter, "
            "assign it one, or set include_config = false"
        )
        raise _refusal(failed, "config file not added", reason, _rel_name(path, base)) from failed
    raise _config_file_error(path, base, failed) from failed


def _open_where_no_link_can_be(
    path: Path, base: Path, root_real: Path, exc: OSError, *, dir_step: bool = False
) -> tuple[int, _Unchecked] | Literal["gone", "passed-over"]:
    """The config file ``path``, whose confined open failed with ``exc``, a code that says the
    volume does not do what a step of the open asked, opened by name as it was before vault
    BACKLOG #6573, but only where the config dir's volume reports it holds no reparse points, so
    no link can be there to follow. The file is opened down from ``root_real``, the dir whose
    volume answered, not through ``base`` again. Nothing is held, so at least a folder above
    ``root_real``, or ``root_real`` itself, swapped for a link before the open is still followed.
    A volume that reports it holds reparse points, or whose answer cannot be read, fails the
    backup, naming the file, the cause and the remedy; where ``dir_step`` says the step was the
    hold of the config dir, it names the config dir instead. The error keeps ``exc``'s codes.
    The name comes last (:func:`_refusal`), so the cause and the remedy survive the
    200-character cut the ``dr_backup`` audit row's error makes, whatever the name's length. As
    ``safe_exc`` renders the error, its class included, with a Windows code of up to two digits
    for the step and for the volume query, the text before the name is at most 145 characters,
    so a name of up to 55 characters survives whole beside them, and a longer one with no space
    in it is dropped whole (``tests/test_backup_runner.py`` pins each arm's length). Where the
    failed run also left its staging behind, that row's error starts with 18 more characters,
    and the alert's text starts with the leftover, so neither is measured here."""

    def refused(reason: str) -> OSError:
        if dir_step:
            return _config_dir_error(base, exc, reason)
        return _refusal(exc, "config file not added", reason, _rel_name(path, base))

    try:
        flags = _win_volume_flags(root_real)
    except OSError as query_exc:
        reason = (
            f"volume link support unreadable ({_error_code(query_exc)}); "
            "use local NTFS or ReFS or include_config = false"
        )
        raise refused(reason) from query_exc
    if flags & _FILE_SUPPORTS_REPARSE_POINTS:
        # A local filter driver, or a share's client, refused the step.
        reason = (
            "volume holds links but refused a no-link open; "
            "fix its filter or share, or include_config = false"
        )
        raise refused(reason) from exc
    try:
        fd = os.open(
            root_real.joinpath(*path.relative_to(base).parts),
            os.O_RDONLY | getattr(os, "O_BINARY", 0),
        )
    except OSError as open_exc:
        if is_absent(open_exc):
            return "gone"
        # Windows refuses to open a folder as a file with an access error, so a name swapped
        # for a folder since the screen is passed over, as the confined open's failure is.
        try:
            again = path.lstat()
        except OSError:
            raise _config_file_error(path, base, open_exc) from open_exc
        if not stat.S_ISREG(again.st_mode) or _stat_names_another_path(again):
            return "passed-over"
        raise _config_file_error(path, base, open_exc) from open_exc
    # What was opened is checked by its descriptor, as the confined open checks it, before a
    # reader is built on it: a reader over a folder fails the whole backup. Only Windows reaches
    # this open, where os.open refuses a folder, so this guards at least an object such as a
    # device; POSIX os.open would open a folder, which the tests fake here.
    try:
        regular = stat.S_ISREG(os.fstat(fd).st_mode)
    except OSError as stat_exc:
        os.close(fd)
        raise _config_file_error(path, base, stat_exc) from stat_exc
    if not regular:
        os.close(fd)
        return "passed-over"
    return fd, _Unchecked(True, exc)


def _error_code(exc: OSError) -> str:
    """``exc``'s Windows code, else its errno, else its class name, for a log line."""
    winerror = getattr(exc, "winerror", None)
    if isinstance(winerror, int):
        return f"WinError {winerror}"
    return f"errno {exc.errno}" if exc.errno is not None else shown_class_name(exc)


def _reader_over(fd: int) -> io.BufferedReader:
    """A buffered reader that owns ``fd`` and closes it. ``fd`` is closed here if the reader
    cannot be built, and never twice: ``FileIO`` does not close a descriptor it was handed when
    it fails, and once it is built the reader is closed through it."""
    try:
        raw = io.FileIO(fd, "rb")
    except BaseException:
        os.close(fd)
        raise
    try:
        return io.BufferedReader(raw)
    except BaseException:
        raw.close()
        raise


def _config_file_error(path: Path, base: Path, exc: OSError) -> OSError:
    """The error that fails the backup for the config file ``path``, naming it relative to
    ``base`` and keeping ``exc``'s errno, its Windows code where it has one, and its text."""
    what = f"the config file {_rel_name(path, base)} could not be added to the backup"
    return _error_like(exc, what, None)


#: Windows ERROR_SHARING_VIOLATION: another process holds the config dir open without the sharing
#: the hold asks for.
_WIN_SHARING_VIOLATION = 32
#: The config dir refusal's cause and remedy for a sharing violation. As ``safe_exc`` renders the
#: error, a dir of up to 68 characters survives the ``dr_backup`` audit row's 200-character cut
#: whole beside them, as long a dir as Windows' own text left room for
#: (``tests/test_backup_runner.py`` pins that length, and that the docs row quotes this text).
_HELD_OPEN_REASON = "in use by another process; close what holds it open, or include_config = false"


def _config_dir_error(base: Path, exc: OSError, reason: str | None = None) -> OSError:
    """The error that fails the backup when the config dir ``base`` itself could not be held as
    itself (vault BACKLOG #6573), naming the dir rather than a file under it, and keeping
    ``exc``'s codes. It gives ``reason``, else ``exc``'s text less the period Windows ends it
    with. The dir comes after that (:func:`_refusal`), so the 200-character cut the ``dr_backup``
    audit row's error makes takes a long path before the cause."""
    cause = reason if reason is not None else exc.strerror if exc.strerror is not None else str(exc)
    return _refusal(
        exc, "config dir not held", cause.rstrip().removesuffix("."), scrub_log_argument(str(base))
    )


def _rel_name(path: Path, base: Path) -> str:
    """The config file ``path`` named relative to ``base``, scrubbed for a log line."""
    return scrub_log_argument(path.relative_to(base).as_posix())


def _refusal(exc: OSError, what: str, reason: str, where: str) -> OSError:
    """An ``OSError`` reading ``what: reason: where``, with ``exc``'s codes as :func:`_error_like`
    keeps them. ``where``, a name whose length is not fixed, comes last, so the cut a failure
    record makes takes it before the cause and the remedy in ``reason``."""
    return _error_like(exc, what, f"{reason}: {where}")


def _error_like(exc: OSError, what: str, reason: str | None) -> OSError:
    """An ``OSError`` reading ``what: reason``, ``reason`` defaulting to ``exc``'s text, with
    ``exc``'s errno and its Windows code where it has one."""
    if reason is None:
        reason = exc.strerror if exc.strerror is not None else str(exc)
    text = f"{what}: {reason}"
    winerror = getattr(exc, "winerror", None)
    if isinstance(winerror, int):
        return OSError(exc.errno, text, None, winerror)
    return OSError(exc.errno, text)


def _tree_size(root: Path) -> int:
    """The total size of the regular files under ``root``, on the walk ``_add_config_dir`` uses
    (:func:`_walk_unfollowed`), so a directory link it passes over is not counted. Unlike that
    walk it does not skip the backup's own staging or a config editor's lock file. 0 when ``root``
    cannot be walked. It reads each file by name, not through the handle the walk adds it from
    (:func:`_open_config_file`, vault BACKLOG #6573)."""
    total = 0
    for dirpath, dirs, files in _walk_unfollowed(root):
        # Candidate directories are pruned, as _add_config_dir skips their files.
        dirs[:] = [d for d in dirs if not atomic_edit.is_candidate_dir_name(d)]
        for name in files:
            try:
                st = os.lstat(os.path.join(dirpath, name))
            except OSError:
                continue
            if stat.S_ISREG(st.st_mode):
                total += st.st_size
    return total


def _nearest_existing(path: Path) -> Path:
    """``path``, or its nearest ancestor that exists: a staging root may not be created yet."""
    for candidate in (path, *path.parents):
        if candidate.exists():
            return candidate
    return path


def _mib(n: int) -> str:
    return f"{max(n, 0) / (1024 * 1024):,.0f} MiB"


def _space_shortfall(needs: list[tuple[Path, int]]) -> str | None:
    """A PHI-free sentence naming the first volume without room for what will be written there, or
    ``None`` when every volume has room (BACKLOG #1174, PR 1771 defect 3).

    ``needs`` pairs each directory with the bytes a run will hold there at its peak. Two directories
    on one volume add up, which is the case that matters most: a server-DB store stages under its
    own backup destination. A volume whose free space cannot be read is skipped, not failed: the
    check exists to fail early and clearly, and a run it cannot judge still fails at the write."""
    by_volume: dict[int, tuple[Path, int]] = {}
    for path, needed in needs:
        existing = _nearest_existing(path.absolute())
        try:
            volume = os.stat(existing).st_dev
        except OSError:
            continue
        where, total = by_volume.get(volume, (existing, 0))
        by_volume[volume] = (where, total + needed)
    for where, total in by_volume.values():
        try:
            free = shutil.disk_usage(where).free
        except OSError:
            continue
        if free < total:
            return (
                f"needs about {_mib(total)} free on the volume holding {where}, "
                f"and {_mib(free)} is free"
            )
    return None


class StagingNotPrivateError(OSError):
    """A secured staging directory did not come out owner-only, so nothing was staged in it.
    ``path`` names it, and ``removed`` says whether it is gone again."""

    def __init__(self, message: str, *, path: Path, removed: bool) -> None:
        super().__init__(message)
        self.path = path
        self.removed = removed


def _staging_is_private(path: Path) -> bool:
    """Whether a staging directory admits only its own account.

    POSIX: no group or other permission bits. Windows: a protected DACL whose allow entries name only
    SYSTEM, Administrators, OWNER RIGHTS or the directory's own owner, which is what ``mkdtemp``
    writes on Python 3.13+. A DACL that cannot be read or parsed is not private. Deny entries are
    ignored: they only narrow access.

    What it does not see, stated rather than implied: it trusts the owner the file system reports,
    so a share whose server sets the owner (a CIFS ``uid=`` mount, Samba ``force user``) can pass
    while admitting that principal; and on POSIX it reads mode bits only, so an inherited macOS or
    NFSv4 extended ACL, which applies whatever the mode says, is invisible to it. Linux POSIX ACLs
    are covered, because their mask follows the group bits of mode ``0700``."""
    if sys.platform != "win32":
        try:
            return stat.S_IMODE(os.stat(path).st_mode) & 0o077 == 0
        except OSError:
            return False
    from messagefoundry.store.store import _SDDL_DENY_TYPES, _parse_sddl_dacl, _read_dacl_sddl

    sddl = _read_dacl_sddl(path, owner=True)
    dacl = _parse_sddl_dacl(sddl) if sddl else None
    if dacl is None or not dacl.protected or not dacl.aces:
        return False
    allowed = {"S-1-5-18", "S-1-5-32-544", "OW", "S-1-3-4"}
    if dacl.owner:
        allowed.add(dacl.owner)
    return all(sid in allowed for kind, _f, _r, sid in dacl.aces if kind not in _SDDL_DENY_TYPES)


def _make_staging_root(root: Path) -> None:
    """Make ``root`` if it is missing. On POSIX the directory this creates is ``0o755`` at most,
    whatever the umask: a restore's ``--to`` directory is created here, and it is the store
    directory the engine then mints its TLS key into, which the key-file check refuses in a
    directory a group or other may write (vault BACKLOG #5636, #5656). It is the rule
    ``api.tls._make_state_dir`` applies. A missing parent above it gets the umask's mode. On
    Windows no mode is passed, as there, so the directory inherits its parent's access list. An
    existing directory is left as it is."""
    if sys.platform == "win32":
        root.mkdir(parents=True, exist_ok=True)
    else:
        root.mkdir(mode=0o755, parents=True, exist_ok=True)


def _open_staging(root: Path, prefix: str, *, secure: bool) -> _Staging:
    """Create a staging directory under ``root`` and take its lock before anything is written there.

    The marker is created only AFTER the lock is held. A sweep that takes the lock and finds no marker
    cannot tell a crash in that instant from a run about to take its lock, so it leaves the directory
    alone. Nothing in such a directory holds plaintext yet.

    With ``secure``, the new directory must be owner-only (BACKLOG #1174). ``mkdtemp`` asks for that,
    but a share can ignore the request, for example an SMB or NFS mount whose modes or ACLs the
    server sets. Then this removes the directory and raises :class:`StagingNotPrivateError`: the run
    fails with a reason naming the directory, rather than staging plaintext the engine cannot
    protect. Falling back to a local directory was the other choice, and was not taken: the run's
    free-space check and its verify both name one staging root, and a second one would split them."""
    _make_staging_root(root)
    path = Path(tempfile.mkdtemp(prefix=prefix, dir=root))
    if secure and not _staging_is_private(path):
        # Empty, so a leftover holds no plaintext; but it has no lock file, so no sweep will take it.
        removed = _remove_tree(path)
        # Short first: the failure record and the alert keep only the first 200 characters.
        raise StagingNotPrivateError(
            f"staging dir {path} is not owner-only"
            + ("" if removed else " (empty, could not be removed; delete it)")
            + "; the engine stages no plaintext there. Use a volume that keeps a directory's mode "
            "or ACL: move the SQLite store's data directory, [backup].destination for a server-DB "
            "store, or TMP/TEMP/TMPDIR for a standalone restore-verify",
            path=path,
            removed=removed,
        )
    try:
        fd = os.open(
            path / _LOCK_NAME,
            os.O_RDWR | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0),
            0o600,
        )
    except OSError:
        _remove_tree(path)
        raise
    try:
        file_lock.lock_exclusive(fd, wait=True)
    except OSError as exc:
        if exc.errno not in _LOCK_UNSUPPORTED:
            _unlock_and_close(fd)
            _remove_tree(path)
            raise
        # No lock is possible here, so no marker either: the sweep can then never prove this
        # directory abandoned, and a crash leaves it for the operator. That is still safe, and it
        # keeps a backup working on a destination that cannot lock.
        log.warning(
            "DR staging root %s cannot be locked (%s); staging there without a lock, so a directory "
            "a crash leaves behind will not be swept",
            root,
            safe_exc(exc),
        )
        return _Staging(path, fd, secure=secure)
    try:
        os.close(os.open(path / _HELD_MARKER_NAME, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600))
    except OSError:
        _unlock_and_close(fd)
        _remove_tree(path)
        raise
    return _Staging(path, fd, secure=secure)


def _is_staging_dir(path: Path) -> bool:
    """Whether ``path`` is a directory this module stages in: ``.mefor-staging``, or a prefixed
    directory holding a lock file. The lock file is what keeps an operator's own directory that
    happens to share a prefix, such as ``codesets/mefor-verify-maps``, in the config bundle."""
    if path.name == _SERVER_DB_STAGING_DIR:
        return True
    return path.name.startswith(_SWEPT_PREFIXES) and os.path.lexists(path / _LOCK_NAME)


def _secure_staged(path: Path, secure: bool) -> None:
    """Apply the store's ``_secure_file`` to a just-created, still-empty staged file when ``secure``."""
    if secure:
        from messagefoundry.store.store import _secure_file

        _secure_file(path)


def _staging_root_for(
    *, server_db: bool, store_path: str | None, destination: Path
) -> tuple[Path, bool]:
    """Where to stage, and whether to lock the files with ``_secure_file``.

    A SQLite store on disk stages in its own data directory. Anything else stages in
    ``.mefor-staging`` under ``destination``: a server-DB store has no data directory, and an
    in-memory store has none either. Both are secured (BACKLOG #1174): each run's directory must be
    owner-only, which :func:`_open_staging` checks, and each staged file gets ``_secure_file``."""
    if not server_db and store_path and store_path != ":memory:":
        return Path(store_path).absolute().parent, True
    return destination.absolute() / _SERVER_DB_STAGING_DIR, True


def _standalone_staging_root() -> Path:
    """The OS temp dir, where a standalone verify stages, and which each backup also sweeps.

    Whatever ``tempfile.gettempdir`` answers. When no temp candidate is writable Python falls back to
    the current directory, and this does not second-guess that: telling the fallback apart from a
    temp dir that is also the current directory needs ``tempfile``'s private candidate list."""
    return Path(tempfile.gettempdir()).absolute()


def _sweep_os_temp(owner: object | None) -> int:
    """The backup's sweep of the OS temp dir, for what a killed standalone verify on this account
    left there, keyed on ``owner``, the process's own as :func:`_process_owner` reads it. Never
    raises: a temp dir that cannot be found, or an owner that could not be read, is a reason to skip,
    not to fail."""
    try:
        root = _standalone_staging_root()
    except OSError as exc:
        log.warning("DR staging: no OS temp dir to sweep: %s", safe_exc(exc))
        return 0
    if owner is None:
        # Not only "the process's owner is unreadable": on Windows this is also, at least, a probe
        # there that failed or was refused for its access list, a temp dir that is a link or
        # junction, one not on a volume proven local, or one where another probe this
        # run, such as the staging root's, was refused for its access list. Those log their cause
        # first, though not every path to a None does, such as a temp dir that no longer exists.
        log.warning(
            "DR staging: no owner to sweep %s by was learned for this run, so it is not swept", root
        )
        return 0
    return _sweep_owned(root, owner, own=None)


def _process_owner(refusals: _ListRefusedVolumes) -> object | None:
    """The owner a directory this process creates gets, as :func:`_owner_of` reports it, read
    without creating one in the staging root. ``None`` when it cannot be read. ``refusals`` is the
    run's record of probes refused for their access list: on Windows the OS temp dir's probe
    records into it (:func:`_probe_owner`), and once it covers, no read without a write is made.

    POSIX: the effective uid, which is a new directory's ``st_uid``. Windows: the owner of a probe
    file made in the OS temp dir by :func:`_probe_owner`, since a local NTFS entry takes the token's
    default owner wherever it is made. On a share whose server sets the owner this answer differs
    from what a directory there gets, so the backup keys its OS-temp sweep on it, and sweeps its
    staging root by :func:`_probe_owner` of that root, or, when that probe fails, as
    :func:`_fallback_root_owner` says (BACKLOG #4988, #6633). When the OS temp dir's probe cannot be
    made, as on a full volume, the answer is read without a write where the OS temp dir is on a
    volume proven local and no earlier probe in this run was refused for its access list
    (:func:`_local_owner_without_a_write`); otherwise, and when the probe was refused for its access
    list (:class:`_ProbeListRefused`), which is not a full volume, it is ``None`` and the backup
    skips its OS-temp sweep."""
    if sys.platform != "win32":
        return os.geteuid()
    probed, list_refused = _probe_owner(None, refusals)
    if probed is not None:
        return probed
    if list_refused:
        return None
    try:
        temp = _standalone_staging_root()
    except OSError as exc:
        log.warning("DR staging: no OS temp dir to read an owner in: %s", safe_exc(exc))
        return None
    return _local_owner_without_a_write(temp, refusals)


class _ListRefusedVolumes:
    """Whether an owner probe in one backup run was refused for its access list
    (:class:`_ProbeListRefused`). Its volume did not act as a local NTFS or ReFS volume does, so
    the local-volume fallback, which the owner ruling of 2026-11-04 allows only on a volume proven
    local, is off for every directory for the rest of the run, whatever another probe failed for
    (BACKLOG #6633). :func:`_probe_owner` records each refusal of a run's probes here."""

    def __init__(self) -> None:
        self._refused = False

    def record(self) -> None:
        """Record a list refusal."""
        self._refused = True

    def covers(self) -> bool:
        """Whether a refusal was recorded."""
        return self._refused


def _local_owner_without_a_write(root: Path, refusals: _ListRefusedVolumes) -> object | None:
    """The owner a new entry under the directory ``root`` gets, read without making one
    (:func:`_local_entry_owner`), where ``root`` is not a link or junction, is on a volume
    :func:`_volume_is_local` proves local, and ``refusals`` covers nothing. ``None``
    otherwise, or when it cannot be read; every ``None`` is logged with its cause. Read through a
    descriptor opened on ``root`` (:func:`_open_for_owner`)."""
    try:
        fd = _open_for_owner(root)
    except OSError as exc:
        log.warning("DR staging: could not open %s to read its volume: %s", root, safe_exc(exc))
        return None
    try:
        if _names_another_path(fd):
            log.warning(
                "DR staging: %s is a link or junction, so the owner a new entry there gets is not "
                "read without a write",
                root,
            )
            return None
        if refusals.covers():
            log.warning(
                "DR staging: an owner probe this run was refused for its access list, so the owner "
                "a new entry in %s gets is not read without a write",
                root,
            )
            return None
        if not _volume_is_local(fd, root):
            return None
        return _local_entry_owner()
    except OSError as exc:
        log.warning("DR staging: could not read the volume of %s: %s", root, safe_exc(exc))
        return None
    finally:
        os.close(fd)


@functools.cache
def _win_api() -> Any:
    """``kernel32`` with the prototypes the Windows owner probe uses (:func:`_win_create_owner_probe`,
    :func:`_win_sd_as_sddl`). The staging fail-safe's opens go through ``transports/file.py``'s own
    helpers instead (BACKLOG #4992)."""
    if sys.platform != "win32":  # pragma: no cover - guard for the type checker on POSIX
        raise OSError("the Windows file API runs only on Windows")
    from ctypes import wintypes

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.CreateFileW.restype = wintypes.HANDLE
    kernel32.CreateFileW.argtypes = [
        wintypes.LPCWSTR,
        wintypes.DWORD,
        wintypes.DWORD,
        ctypes.c_void_p,
        wintypes.DWORD,
        wintypes.DWORD,
        wintypes.HANDLE,
    ]
    kernel32.CloseHandle.restype = wintypes.BOOL
    kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
    kernel32.LocalFree.restype = ctypes.c_void_p
    kernel32.LocalFree.argtypes = [ctypes.c_void_p]
    return kernel32


@functools.cache
def _win_security_api() -> Any:
    """``advapi32`` with the prototypes :func:`_win_owner_of_handle` uses."""
    if sys.platform != "win32":  # pragma: no cover - guard for the type checker on POSIX
        raise OSError("the Windows security API runs only on Windows")
    from ctypes import wintypes

    advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
    pvoid_p = ctypes.POINTER(ctypes.c_void_p)
    advapi32.GetSecurityInfo.restype = wintypes.DWORD
    advapi32.GetSecurityInfo.argtypes = [
        wintypes.HANDLE,
        ctypes.c_int,
        wintypes.DWORD,
        pvoid_p,
        pvoid_p,
        pvoid_p,
        pvoid_p,
        pvoid_p,
    ]
    advapi32.ConvertSecurityDescriptorToStringSecurityDescriptorW.restype = wintypes.BOOL
    advapi32.ConvertSecurityDescriptorToStringSecurityDescriptorW.argtypes = [
        ctypes.c_void_p,
        wintypes.DWORD,
        wintypes.DWORD,
        ctypes.POINTER(wintypes.LPWSTR),
        ctypes.c_void_p,
    ]
    advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW.restype = wintypes.BOOL
    advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW.argtypes = [
        wintypes.LPCWSTR,
        wintypes.DWORD,
        pvoid_p,
        ctypes.c_void_p,
    ]
    return advapi32


def _win_sd_as_sddl(descriptor: Any, info: int) -> str | None:
    """The ``info`` parts of the security descriptor ``descriptor`` as SDDL, or ``None`` (logged)
    when it cannot be rendered."""
    if sys.platform != "win32":  # pragma: no cover - guard for the type checker on POSIX
        raise OSError("the Windows security API runs only on Windows")
    from ctypes import wintypes

    text = wintypes.LPWSTR()
    if not _win_security_api().ConvertSecurityDescriptorToStringSecurityDescriptorW(
        descriptor, 1, info, ctypes.byref(text), None
    ):
        log.warning(
            "DR staging: a security descriptor could not be rendered as SDDL: Win32 status %d",
            ctypes.get_last_error(),
        )
        return None
    try:
        return text.value
    finally:
        _win_api().LocalFree(ctypes.cast(text, ctypes.c_void_p))


def _win_handle_sddl(handle: int, info: int) -> str | None:
    """The ``info`` parts of the security descriptor of the object open as ``handle``, read with
    ``GetSecurityInfo`` on the handle, never by path, as SDDL. ``None`` (logged) when it cannot be
    read. The handle needs ``READ_CONTROL``."""
    if sys.platform != "win32":  # pragma: no cover - guard for the type checker on POSIX
        raise OSError("the Windows security API runs only on Windows")
    descriptor = ctypes.c_void_p()
    status = _win_security_api().GetSecurityInfo(
        handle,
        1,  # SE_FILE_OBJECT
        info,
        None,
        None,
        None,
        None,
        ctypes.byref(descriptor),
    )
    if status != 0:
        log.warning("DR staging: GetSecurityInfo could not read a handle: Win32 status %d", status)
        return None
    try:
        return _win_sd_as_sddl(descriptor, info)
    finally:
        _win_api().LocalFree(descriptor)


def _win_owner_of_handle(handle: int) -> object | None:
    """The owner SID of the object open as ``handle``, read with ``GetSecurityInfo`` on the handle,
    never by path, in the form :func:`_owner_of` reports (SDDL, aliases resolved), so the two compare.
    ``None`` when it cannot be read. The handle needs ``READ_CONTROL``."""
    return _owner_from_sddl(_win_handle_sddl(handle, 0x00000001))  # OWNER_SECURITY_INFORMATION


def _owner_from_sddl(sddl: str | None) -> object | None:
    """The owner SID an SDDL string names, aliases resolved, so :func:`_owner_of` and
    :func:`_owner_of_fd` answer in one form. ``None`` when it names none."""
    from messagefoundry.store.store import _SDDL_OWNER, _resolve_sid

    found = _SDDL_OWNER.search(sddl) if sddl else None
    return _resolve_sid(found.group(1)) if found else None


@contextlib.contextmanager
def _owner_probe(root: Path | None) -> Iterator[tuple[int, Path]]:
    """Create an empty ``mefor-owner-probe-*`` file under ``root`` (the OS temp dir when ``None``)
    with ``O_CREAT | O_EXCL``, yield its descriptor and path, and remove it on exit. A test seam.
    Raises ``OSError`` on entry when it cannot be created.

    POSIX: ``mkstemp``, removed on exit by name only when, at a check just before, its name still
    names the object it created: after a rename swap the name holds someone else's object, which is
    theirs to remove. A swap between that check and the unlink can still remove the swapped-in
    object. A removal that fails is logged and left for the next sweep. Windows:
    :func:`_win_create_owner_probe`, created with a protected access list and opened
    delete-on-close, so the file is deleted when its handle closes, wherever a rename has put it by
    then, and nothing is ever removed by its name."""
    if sys.platform == "win32":
        fd, probe = _win_create_owner_probe(Path(tempfile.gettempdir()) if root is None else root)
        try:
            yield fd, probe
        finally:
            os.close(fd)
        return
    fd, name = tempfile.mkstemp(prefix=_OWNER_PROBE_PREFIX, dir=root)
    try:
        yield fd, Path(name)
    finally:
        try:
            made, named = os.fstat(fd), os.lstat(name)
            if (made.st_dev, made.st_ino) == (named.st_dev, named.st_ino):
                os.unlink(name)
        except FileNotFoundError:
            pass  # a sibling's sweep, or a rename, already took the name
        except OSError as exc:
            log.warning("DR staging: could not remove owner probe %s: %s", name, safe_exc(exc))
        os.close(fd)


class _ProbeListRefused(OSError):
    """An owner probe that was created but refused because its access list did not read back as
    asked, or could not be read back at all (:func:`_win_create_owner_probe`). Unlike a probe that
    could not be created, as on a full volume, this does not show the volume doing what a local
    NTFS or ReFS volume does with a create, so no fallback that rests on the volume being local runs
    after it (BACKLOG #6633). An unreadable list is counted here on purpose: it fails closed."""


def _win_create_owner_probe(directory: Path) -> tuple[int, Path]:
    """Create the Windows owner probe under ``directory`` and return a descriptor owning its handle,
    and its path. Raises ``OSError`` when it cannot be created as asked.

    The probe carries, from the ``CreateFileW`` call that creates it, the protected access list
    :mod:`messagefoundry.restricted_file` writes on a key file: full control for SYSTEM,
    Administrators and the creating account, and nothing inherited from ``directory``. So no access
    entry inherited from the staging root gives another account ``WRITE_OWNER`` on it, and none can
    re-own it before its owner is read and choose the owner the sweep goes by (BACKLOG #4988). The
    list is read back from the handle before the probe is used, and a probe whose list is not
    protected, or is not exactly the list the create asked for, as on a server that does not
    apply the list a create asks for, is closed and refused with :class:`_ProbeListRefused`.
    ``CREATE_NEW`` with
    ``FILE_FLAG_OPEN_REPARSE_POINT`` refuses the probe's own name already taken, by a file or by a
    link, though a link or junction in a directory above it is followed (BACKLOG #6633), and
    ``FILE_FLAG_DELETE_ON_CLOSE`` deletes the probe when the handle closes, wherever a rename has
    put it by then."""
    if sys.platform != "win32":  # pragma: no cover - guard for the type checker on POSIX
        raise OSError("the Windows owner probe runs only on Windows")
    import msvcrt
    from ctypes import wintypes

    from messagefoundry.config.wiring import _win32_config_source_probes
    from messagefoundry.restricted_file import _expected_access, _protected_sddl
    from messagefoundry.store.store import _parse_sddl_dacl

    self_sid = _win32_config_source_probes().self_sid
    if self_sid is None:
        raise OSError("this process's own account could not be read, so no probe was made")
    advapi32, kernel32 = _win_security_api(), _win_api()
    dacl_info = 0x00000004  # DACL_SECURITY_INFORMATION

    class _SecurityAttributes(ctypes.Structure):
        _fields_ = (
            ("nLength", wintypes.DWORD),
            ("lpSecurityDescriptor", ctypes.c_void_p),
            ("bInheritHandle", wintypes.BOOL),
        )

    descriptor = ctypes.c_void_p()
    if not advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW(
        _protected_sddl(_expected_access(self_sid, ())), 1, ctypes.byref(descriptor), None
    ):
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        # The list as Windows renders it, so the read-back below compares like with like.
        rendered = _win_sd_as_sddl(descriptor, dacl_info)
        asked = _parse_sddl_dacl(rendered) if rendered is not None else None
        if asked is None:
            raise OSError("the probe's access list could not be built")
        attributes = _SecurityAttributes(
            ctypes.sizeof(_SecurityAttributes), descriptor.value, False
        )
        for _attempt in range(100):
            probe = directory / f"{_OWNER_PROBE_PREFIX}{os.urandom(8).hex()}"
            handle = kernel32.CreateFileW(
                str(probe),
                0x00020000 | 0x00010000,  # READ_CONTROL, for the owner read; DELETE, for the close
                0x00000007,  # FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE
                ctypes.byref(attributes),
                1,  # CREATE_NEW
                # FILE_ATTRIBUTE_TEMPORARY | FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_DELETE_ON_CLOSE
                0x00000100 | _FLAG_OPEN_REPARSE_POINT | 0x04000000,
                None,
            )
            if handle is not None and handle != ctypes.c_void_p(-1).value:
                break
            error = ctypes.get_last_error()
            if error not in (80, 183):  # ERROR_FILE_EXISTS, ERROR_ALREADY_EXISTS: another name
                raise ctypes.WinError(error)
        else:
            raise FileExistsError(f"no free owner probe name under {directory}")
    finally:
        kernel32.LocalFree(descriptor)
    try:
        fd = msvcrt.open_osfhandle(handle, os.O_RDONLY | os.O_BINARY)
    except BaseException:
        kernel32.CloseHandle(handle)
        raise
    try:
        sddl = _win_handle_sddl(handle, dacl_info)
        got = _parse_sddl_dacl(sddl) if sddl is not None else None
        if got is None or not got.protected or set(got.aces) != set(asked.aces):
            raise _ProbeListRefused(
                f"owner probe in {directory} does not carry the protected access list it was "
                "created with, so its owner is not read"
            )
        return fd, probe
    except BaseException:
        # The descriptor owns the handle, and closing it deletes the probe. A failed close must not
        # replace the refusal in flight, which would read as a probe that could not be created.
        try:
            os.close(fd)
        except OSError as exc:
            log.warning("DR staging: could not close an owner probe: %s", safe_exc(exc))
        raise


def _probe_owner(root: Path | None, refusals: _ListRefusedVolumes) -> tuple[object | None, bool]:
    """The owner a new entry this process makes under ``root`` gets, as :func:`_owner_of` reports
    it, learned from a ``mefor-owner-probe-*`` file made there (:func:`_owner_probe`) and removed
    again, and whether a ``None`` owner was a probe refused for its access list. ``root`` ``None`` is
    the OS temp dir. The owner is ``None`` when the probe cannot be created or its owner read;
    nothing is created when ``root`` does not exist.

    The flag is ``True`` only for a probe refused for its access list (:class:`_ProbeListRefused`,
    which covers a list that could not be read back), not for one that could not be created, or
    whose owner could not be read. Such a refusal is recorded in ``refusals``, the run's record, and
    no fallback that rests on the volume being local runs for the rest of the run
    (:class:`_ListRefusedVolumes`, BACKLOG #6633).

    The owner is read from the descriptor that created the probe (:func:`_owner_of_fd`): ``fstat`` on
    POSIX, ``GetSecurityInfo`` on its handle on Windows. It is never read by path, so an account that
    can rename entries in ``root`` cannot swap another object in at its name and choose the answer;
    nor can a sibling engine shard's sweep removing it first. An empty file needs no data block, so
    it can often be created on a volume full to the last block, though not on one out of inodes or
    MFT records (BACKLOG #4988).

    The probe holds no lock and no marker, so it is never a staging directory. One whose removal
    fails is left empty, and the next sweep of that root by its owner removes it
    (:func:`_sweep_owned`)."""
    owner: object | None = None
    list_refused = False
    try:
        with _owner_probe(root) as (fd, name):
            owner = _owner_of_fd(fd, name)
    except FileNotFoundError:
        pass  # no such root (or no temp dir): nothing to probe, and nothing to sweep there
    except OSError as exc:
        if isinstance(exc, _ProbeListRefused):
            list_refused = True
            refusals.record()
        # The probe's creation, or its close once the owner was read, which keeps that owner.
        # `_owner_of_fd` itself never raises.
        log.warning(
            "DR staging: owner probe in %s failed: %s",
            "the OS temp dir" if root is None else root,
            safe_exc(exc),
        )
    return owner, list_refused and owner is None


def _owner_of_fd(fd: int, opened_as: Path) -> object | None:
    """The owner of the object open as ``fd``, read from the descriptor, never by path: ``fstat`` on
    POSIX, ``GetSecurityInfo`` on its handle on Windows, in the form :func:`_owner_of` reports.
    ``None`` when it cannot be read.

    ``opened_as`` is the path ``fd`` was opened at. It is never read here: it is the seam a test's
    stand-in for a share whose server sets the owner keys on, as it keys :func:`_owner_of` on a
    path."""
    del opened_as
    if sys.platform == "win32":
        import msvcrt

        try:
            return _win_owner_of_handle(msvcrt.get_osfhandle(fd))
        except OSError as exc:
            log.warning("DR staging: could not read an owner from a handle: %s", safe_exc(exc))
            return None
    try:
        return os.fstat(fd).st_uid
    except OSError as exc:
        log.warning("DR staging: could not read an owner from a descriptor: %s", safe_exc(exc))
        return None


def _open_for_owner(root: Path) -> int:
    """Open the directory ``root`` for :func:`_owner_of_fd` and return a descriptor. POSIX follows a
    link, as the sweep and the staging open do. Windows opens a link or junction as itself, with
    ``READ_CONTROL`` and ``FILE_READ_ATTRIBUTES``, so the caller can refuse it."""
    if sys.platform == "win32":
        # READ_CONTROL | FILE_READ_ATTRIBUTES, through `transports/file.py`'s own open; its
        # FILE_FLAG_BACKUP_SEMANTICS lets a directory open at all.
        return _fd_for(
            _win_create(
                root,
                0x00020000 | 0x00000080,
                _SHARE_ALL,
                _FLAG_OPEN_REPARSE_POINT | _FLAG_BACKUP_SEMANTICS,
            )
        )
    return os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)


def _names_another_path(fd: int) -> bool:
    """Whether the object open on ``fd`` is a Windows reparse point that names another path: a
    symbolic link or a junction opened as itself. Always ``False`` on POSIX, where the caller's open
    follows a link as the sweep does."""
    if sys.platform != "win32":
        return False
    attributes, tag = _attribute_tag(_os_handle(fd))
    return bool(attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT and tag & _WIN_NAME_SURROGATE)


def _fallback_root_owner(
    root: Path, process: object | None, *, list_refused: bool, refusals: _ListRefusedVolumes
) -> object | None:
    """The owner the backup's early staging-root sweep goes by when :func:`_probe_owner` of ``root``
    answers ``None``, such as on a volume a killed run filled (owner ruling of 2026-11-04 on engine
    PR 2764, BACKLOG #6633). On a volume :func:`_volume_is_local` proves local, the owner a new entry
    there gets, read without making one (:func:`_local_entry_owner`), whoever owns the root. That
    branch never runs when ``list_refused`` says the probe was created there but refused for its
    access list (:class:`_ProbeListRefused`), nor when ``refusals`` covers, as
    when a probe elsewhere was refused in this run: the ruling covers a volume proven local, and a volume
    that does not apply the list a create asks for has not behaved as one, so the root is then
    gated as on a share. On any
    other volume, a network share and one whose kind cannot be read included, ``process``, the
    process's own owner as :func:`_process_owner` reads it, and only when ``root`` itself carries
    it. ``None`` otherwise, and the early sweep is then off. Each outcome is logged, what the sweep
    goes by at INFO and an early sweep that is off at WARNING, except a root that does not exist,
    which answers ``None`` with no log line, since there is nothing to sweep. The failed probe has
    logged its own cause.

    The gate on a share is what keeps BACKLOG #4988 closed there. On a share whose server sets the
    owner, what this account makes there, its staging root among it, carries the server's choice, so
    the gate fails and no directory carrying the process's own owner, which another principal may
    have made there, is swept by it. On a local volume a new entry takes the owner
    :func:`_local_entry_owner` reads, so a directory carrying it is one an account that gets that
    owner made, or one an account able to give an object another account's owner made, and the
    sweep frees a killed run's leftover before the space check whoever owns the root, as the
    default Windows install's data dir is owned by Administrators. That read is not a write, so a
    full volume holding the OS temp dir too does not stop it. The root is opened
    (:func:`_open_for_owner`) and its volume, and on a share its owner, are read from that
    descriptor; on Windows a link or junction root is refused, as :func:`_owner_of` refuses one.
    What the fallback leaves open is listed once, in docs/PHI.md section 2's ``mefor-backup-*`` /
    ``mefor-verify-*`` staging row."""
    if not os.path.isdir(root):
        return None
    try:
        fd = _open_for_owner(root)
    except OSError as exc:
        log.warning(
            "DR staging: could not open staging root %s to read its owner, so its early sweep is "
            "off: %s",
            root,
            safe_exc(exc),
        )
        return None
    try:
        if _names_another_path(fd):
            log.warning(
                "DR staging: staging root %s is a link or junction; its owner is not read, so its "
                "early sweep is off",
                root,
            )
            return None
        if list_refused:
            log.info(
                "DR staging: the owner probe in %s was refused for its access list, so the "
                "local-volume fallback does not apply and the root-owner gate does",
                root,
            )
        elif refusals.covers():
            log.info(
                "DR staging: an owner probe elsewhere this run was refused for its access list, so "
                "the local-volume fallback does not apply to %s and the root-owner gate does",
                root,
            )
        elif _volume_is_local(fd, root):
            local = _local_entry_owner()
            if local is None:
                log.warning(
                    "DR staging: no owner probe answered in %s, a local volume, and the owner a new "
                    "entry there gets could not be read, so its early sweep is off",
                    root,
                )
                return None
            log.info(
                "DR staging: no owner probe answered in %s, a local volume, so its early sweep goes "
                "by the owner a new entry there gets",
                root,
            )
            return local
        if process is None:
            log.warning(
                "DR staging: no owner probe answered in %s, which is not on a volume proven local, "
                "or not one the local-volume fallback applies to this run, and no owner of this "
                "process was learned for this run, so its early sweep is off",
                root,
            )
            return None
        if _owner_of_fd(fd, root) == process:
            log.info(
                "DR staging: no owner probe answered in %s, which carries this process's owner, so "
                "its early sweep goes by that owner",
                root,
            )
            return process
        log.warning(
            "DR staging: no owner probe answered in %s, which is not on a volume proven local, or "
            "not one the local-volume fallback applies to this run, and does not carry this "
            "process's owner, so its early sweep is off",
            root,
        )
        return None
    except OSError as exc:
        log.warning(
            "DR staging: could not read the owner of staging root %s, so its early sweep is off: %s",
            root,
            safe_exc(exc),
        )
        return None
    finally:
        os.close(fd)


def _volume_is_local(fd: int, opened_as: Path) -> bool:
    """Whether the object open as ``fd`` is on a volume this host's own kernel keeps, where a new
    entry takes the owner :func:`_local_entry_owner` reads. ``False`` whenever that is not proven:
    a network share, a volume whose kind cannot be read, and every POSIX platform but Linux; why is
    logged. Read from the descriptor, never by path, so a junction in a parent directory is
    followed to the volume it reaches. Never raises.

    Windows: :mod:`messagefoundry.restricted_file`'s rule for a key file's volume, a local disk
    device that is not remote and holds NTFS or ReFS; as that rule says, a user-mode file system
    that calls itself NTFS on a local device is not caught. Linux: by its ``fstatfs`` magic, a local disk
    file system that module allows for a key host file, or tmpfs or ramfs, so a network, cluster,
    FUSE or overlay file system is not local. ``opened_as`` only names the directory in the log
    line; it is also the seam a test's stand-in for a share keys on, as it keys
    :func:`_owner_of_fd`."""
    reason: str | None
    try:
        if sys.platform == "win32":
            from messagefoundry.restricted_file import _read_handle_volume, _volume_problem

            # The decision is the key file rule's, so a tightening there reaches this sweep too. Its
            # own sentence is about key files, so what was read is logged instead.
            volume = _read_handle_volume(_os_handle(fd))
            reason = None
            if _volume_problem(volume) is not None:
                reason = volume.error or (
                    f"file system {volume.file_system!r}, device type {volume.device_type:#04x}, "
                    f"characteristics {volume.characteristics:#010x}"
                )
        elif sys.platform == "linux":
            from messagefoundry.restricted_file import (
                LINUX_CREDENTIAL_FILE_SYSTEMS,
                LINUX_HOST_FILE_SYSTEMS,
                linux_file_system_refusal,
            )

            allowed = {**LINUX_HOST_FILE_SYSTEMS, **LINUX_CREDENTIAL_FILE_SYSTEMS}
            reason = linux_file_system_refusal(fd, allowed, "local volume")
        else:
            reason = "no volume is proven local on this platform"
    except OSError as exc:
        reason = safe_exc(exc)
    if reason is not None:
        log.info("DR staging: the volume of %s is not proven local: %s", opened_as, reason)
    return reason is None


def _local_entry_owner() -> object | None:
    """The owner a new entry this process makes on a local volume gets, as :func:`_owner_of`
    reports it, read without making one, so a full volume does not stop it. ``None`` when it cannot
    be read (logged). POSIX: the effective uid. Windows: the default owner in the process token
    (``TokenOwner``), which for an elevated process is Administrators."""
    if sys.platform != "win32":
        return os.geteuid()
    try:
        return _win_token_default_owner()
    except OSError as exc:
        log.warning("DR staging: could not read this process's default owner: %s", safe_exc(exc))
        return None


def _win_token_default_owner() -> object | None:
    """:func:`_local_entry_owner` on Windows. The token's SID is rendered through an SDDL owner, as
    :func:`_owner_of` reads one, so the two answer in one form. Raises ``OSError`` when the token
    cannot be read."""
    if sys.platform != "win32":  # pragma: no cover - guard for the type checker on POSIX
        raise OSError("the token's default owner is read only on Windows")
    from ctypes import wintypes

    from messagefoundry.win32_sid import sid_libraries, sid_text

    advapi32, kernel32 = sid_libraries()
    token = wintypes.HANDLE()
    if not advapi32.OpenProcessToken(kernel32.GetCurrentProcess(), 0x0008, ctypes.byref(token)):
        raise ctypes.WinError(ctypes.get_last_error())  # TOKEN_QUERY, above
    try:
        token_owner = 4  # TOKEN_INFORMATION_CLASS TokenOwner
        size = wintypes.DWORD(0)
        # The sizing call fails by design and fills ``size``.
        advapi32.GetTokenInformation(token, token_owner, None, 0, ctypes.byref(size))
        buf = ctypes.create_string_buffer(max(size.value, 1))
        if not advapi32.GetTokenInformation(
            token, token_owner, buf, size.value, ctypes.byref(size)
        ):
            raise ctypes.WinError(ctypes.get_last_error())
        # TOKEN_OWNER is { PSID Owner; }.
        sid = sid_text(advapi32, kernel32, ctypes.cast(buf, ctypes.POINTER(ctypes.c_void_p))[0])
    finally:
        kernel32.CloseHandle(token)
    if sid is None:
        raise OSError("the token's default owner could not be rendered")
    descriptor = ctypes.c_void_p()
    if not _win_security_api().ConvertStringSecurityDescriptorToSecurityDescriptorW(
        f"O:{sid}", 1, ctypes.byref(descriptor), None
    ):
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        return _owner_from_sddl(_win_sd_as_sddl(descriptor, 0x00000001))  # OWNER
    finally:
        _win_api().LocalFree(descriptor)


def _owner_of(path: Path) -> object | None:
    """Who owns ``path``: a uid on POSIX, an owner SID on Windows. ``None`` when it cannot be read,
    and ``None`` for a link or a junction, whose owner is never reported: Windows would read through
    it to its target. A reparse point that names no other path, such as a cloud placeholder, is read
    as itself (BACKLOG #2420). Compared only with another ``_owner_of`` answer.

    On Windows an elevated process's default owner is Administrators, not its user, so every elevated
    account on the box, and SYSTEM, can share one owner here."""
    try:
        st = os.lstat(path)
    except OSError:
        return None
    reparse = getattr(st, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT
    if stat.S_ISLNK(st.st_mode) or (
        reparse and getattr(st, "st_reparse_tag", 0) & _WIN_NAME_SURROGATE
    ):
        return None
    if sys.platform != "win32":
        return st.st_uid
    from messagefoundry.store.store import _read_dacl_sddl

    return _owner_from_sddl(_read_dacl_sddl(path, owner=True))


def _sweep_abandoned_staging(root: Path, *, owner: object | None, own: Path) -> int:
    """Remove the staging directories under ``root`` that a dead run left behind. Never raises.

    A directory is removed only when its lock file exists, its lock can be taken, and it holds the
    marker a run creates once it holds the lock. That set means the run that made it is
    gone: the OS dropped its lock with the process. Everything else is left alone -- a live run holds
    its lock, and a directory with no lock or no marker has not had plaintext written to it. Age is
    never consulted. Returns how many directories were removed.

    ``own`` names a directory this run just created, left alone, and only a directory with ``owner``
    is a candidate; nothing is swept when ``owner`` is ``None``, an owner that could not be read. It
    is required (BACKLOG #2420). A standalone verify passes, for the OS temp dir, which can be
    shared, :meth:`_Staging.owner` of its own directory: the owner of the lock file it created
    there, read from its descriptor, never by path, so a rename in ``root`` cannot choose it
    (BACKLOG #4988). A backup sweeps both the OS
    temp dir and its own staging root, whose `.mefor-staging` inherits what the destination grants,
    with :func:`_sweep_owned` by the same rule: the staging root keyed on the owner a probe there
    gets (:func:`_probe_owner`), or, when that probe fails, on the owner
    :func:`_fallback_root_owner` answers, and the OS temp dir on :func:`_process_owner`.
    Another account could plant a directory in either holding a lock file and a marker, and the
    teardown must never run on a tree it controls."""
    if owner is None:
        log.warning(
            "DR staging: this run's owner for %s could not be read, so %s is not swept", own, root
        )
        return 0
    return _sweep_owned(root, owner, own=own)


def _sweep_owned(root: Path, owner: object, *, own: Path | None) -> int:
    """:func:`_sweep_abandoned_staging` for a known ``owner``, as :func:`_owner_of` reports it,
    leaving ``own`` alone."""
    swept = 0
    try:
        entries = list(os.scandir(root))
    except FileNotFoundError:
        return 0
    except OSError as exc:
        log.warning("DR staging: could not list staging root %s: %s", root, safe_exc(exc))
        return 0
    for entry in entries:
        probe = entry.name.startswith(_OWNER_PROBE_PREFIX)
        if not probe and not entry.name.startswith(_SWEPT_PREFIXES):
            continue
        path = Path(entry.path)
        try:
            if probe and entry.is_file(follow_symlinks=False):
                # A probe file `_probe_owner` failed to remove. Only an empty one with this
                # owner goes, and `unlink` removes the name itself, never what a link names.
                st = entry.stat(follow_symlinks=False)
                if st.st_size == 0 and _owner_of(path) == owner:
                    try:
                        os.unlink(path)
                    except FileNotFoundError:
                        pass
                    except OSError as exc:
                        log.warning(
                            "DR staging: could not remove leaked owner probe %s: %s",
                            path,
                            safe_exc(exc),
                        )
                continue
            if not entry.is_dir(follow_symlinks=False) or os.path.isjunction(entry.path):
                continue
        except OSError:
            continue
        if path == own:
            continue  # this run's own directory, held live
        if probe:
            # A probe-named directory. `rmdir` alone, which refuses a directory that
            # holds anything and never follows a link, so nothing but an empty directory goes.
            if _owner_of(path) == owner:
                with contextlib.suppress(OSError):
                    os.rmdir(path)
            continue
        # No lock file is no proof either way. Checked before the owner, which on Windows costs a
        # security-descriptor read, so a temp dir full of other programs' leftovers stays cheap.
        if not os.path.lexists(path / _LOCK_NAME):
            continue
        if not _proven_abandoned(path, owner):
            continue
        leftover = _teardown_staging(path)
        if leftover is not None:
            log.error("DR staging: an abandoned staging directory survived the sweep: %s", leftover)
        elif os.path.lexists(path):
            log.warning(
                "DR staging: emptied abandoned staging directory %s but could not remove it; the "
                "next sweep of this root retries it",
                path,
            )
        else:
            swept += 1
            log.info("DR staging: removed abandoned staging directory %s", path)
    return swept


def _another_owner(path: Path) -> None:
    # Not this account's, or an owner that could not be read: another account's run, such as an
    # administrator's interactive one, or a plant. Said, not skipped silently.
    log.warning("DR staging: staging directory %s has another owner, so the sweep leaves it", path)


def _proven_abandoned(path: Path, owner: object) -> bool:
    """Whether the sweep may tear down the candidate ``path``, which holds a lock file: it has
    ``owner``, its lock can be taken, and it holds the marker. What it refuses is
    logged, except at least a live run's lock, a missing lock or marker, and a candidate gone by its
    open.

    The owner is read by path first; when it cannot be read, the sweep logs it as another owner.
    Where :class:`_HeldStagingDir` has the directory open, the owner is read again from it, and that
    read decides; where it goes by path, the first read is the only one, as before. What that class
    leaves to a path is said there (BACKLOG #2420)."""
    if _owner_of(path) != owner:
        _another_owner(path)
        return False
    try:
        held_dir = _HeldStagingDir(path)
    except FileNotFoundError:
        return False
    except OSError as exc:
        log.warning(
            "DR staging: cannot open staging directory %s as itself, so the sweep leaves it: %s",
            path,
            safe_exc(exc),
        )
        return False
    with held_dir:
        if held_dir.fd is not None and held_dir.owner() != owner:
            _another_owner(path)
            return False
        try:
            fd = held_dir.open_lock()
        except FileNotFoundError:
            return False  # no lock file: no proof either way
        except OSError as exc:
            # A directory with this account's owner whose lock file this account still cannot
            # open, or on POSIX one planted there as a link; another owner's directory never
            # reaches here, since the owner is checked first. Said, not skipped silently.
            log.warning(
                "DR staging: cannot open the lock of staging directory %s, so the sweep leaves it: %s",
                path,
                safe_exc(exc),
            )
            return False
        try:
            if not file_lock.lock_exclusive(fd, wait=False):
                return False  # a live run holds it
            # Locked by nobody, but no marker: not proven abandoned.
            return held_dir.has(_HELD_MARKER_NAME)
        except OSError as exc:
            log.warning(
                "DR staging: could not test the lock of staging directory %s: %s",
                path,
                safe_exc(exc),
            )
            return False
        finally:
            _unlock_and_close(fd)


def _verify_in_staging(
    staging: Path,
    *,
    archive_path: str,
    encrypted: bool,
    match_key: bytes | None,
    full: bool,
    store_settings: object | None,
    secure: bool = False,
    posture: HopPosture | None = None,
) -> VerifyResult:
    """Steps 2 to 4 of :func:`_verify_archive_blocking`, writing into ``staging``, which the caller
    creates and always discards. With ``secure``, each plaintext file is locked to its owner before its
    first byte."""
    tar_path = staging / "archive.tar"
    # (2) decrypt (or copy a plaintext archive) to the tar.
    with open(archive_path, "rb") as src, open(tar_path, "wb") as dst:
        _secure_staged(tar_path, secure)
        if encrypted:
            assert match_key is not None
            # Post-authentication resource bound on the temp dir (see the constant). An over-cap
            # archive raises BackupCodecError, which the caller's `_verify_failure` arm
            # already turns into a FAIL — no new failure arm, and the caller's staging
            # teardown discards the partial tar on the way out.
            decrypt_stream(src, dst, match_key, max_plaintext_bytes=_MAX_RESTORE_PLAINTEXT_BYTES)
        else:
            # The same bound as the decrypt above, and the limb that needs it more: nothing
            # authenticates a plaintext archive before it is staged.
            _copy_capped(
                src,
                dst,
                "plaintext archive",
                _MAX_RESTORE_PLAINTEXT_BYTES,
                tarfile.TarError(
                    "the plaintext archive exceeds the verify staging cap "
                    f"({_MAX_RESTORE_PLAINTEXT_BYTES} bytes)"
                ),
            )
    manifest = _read_manifest_from_tar(tar_path)
    if manifest.get("config_only"):
        # A config-only archive (server-DB store) has no store.db to integrity-check; verifying
        # it means "the tar decrypts + carries the manifest + config", which steps 1-2 proved.
        return VerifyResult(
            "PASS",
            integrity_ok=True,
            reason="config-only archive (server-DB store, DBA-delegated DB)",
        )
    snap = _extract_member(tar_path, _STORE_MEMBER, staging, secure=secure)
    if snap is None:
        return VerifyResult("FAIL", reason="archive has no store.db member")

    # (3) integrity_check (the fuller PRAGMA integrity_check, off the hot path).
    # A store.db that will not read is a FAIL here, not an escaping sqlite3 error (`_check_snapshot`).
    check = _check_snapshot(snap)
    row_counts = check.row_counts
    manifest_counts, count_refusal = _compare_row_counts(manifest, row_counts)
    if not check.integrity_ok:
        return VerifyResult(
            "FAIL",
            integrity_ok=False,
            row_counts=row_counts,
            manifest_counts=manifest_counts,
            reason=f"integrity_check failed: {check.integrity_msg}",
        )
    if check.count_error is not None:
        # integrity_check passed, so the result says so; it is the count that failed.
        return VerifyResult(
            "FAIL",
            integrity_ok=True,
            row_counts=row_counts,
            manifest_counts=manifest_counts,
            reason=f"the row-count check failed: {check.count_error}",
        )
    # (4) row-count sanity vs the manifest (catches a torn/truncated snapshot, and a compare that
    # read nothing); :func:`_compare_row_counts` says why it is keyed off the manifest's tables.
    if count_refusal is not None:
        return VerifyResult(
            "FAIL",
            integrity_ok=True,
            row_counts=row_counts,
            manifest_counts=manifest_counts,
            reason=count_refusal,
        )
    decrypted_cells = 0
    if full:
        # The heavier end-to-end restore: decrypt + authenticate its PHI as archived, open the
        # snapshot through the real open_store path (cipher + migrations) to prove it restores,
        # then discard it.
        full_status, full_msg, decrypted_cells = _full_open_check(
            snap,
            _as_store_settings(store_settings),
            engine_version=str(manifest.get("engine_version") or ""),
            posture=posture,
        )
        if full_status != "PASS":
            return VerifyResult(
                full_status,
                integrity_ok=True,
                row_counts=row_counts,
                manifest_counts=manifest_counts,
                # No status word in the prefix: the caller that turns this into a BackupError
                # already prints `verify.status`, and repeating it reads as two verdicts.
                reason=f"full restore-verify: {full_msg}",
            )
    return VerifyResult(
        "PASS",
        integrity_ok=True,
        row_counts=row_counts,
        manifest_counts=manifest_counts,
        decrypted_cells=decrypted_cells,
    )


def _decode_store_key(key_b64: str) -> bytes:
    """One base64 store key as the 32 bytes it names, by the rule ``open_store`` applies.

    A key that is not strict base64 of 32 bytes raises :class:`StoreCipherConfigError`, which the
    ``restore-verify`` and ``restore`` commands report as "could not start" and exit 2, and a backup
    run records as a failed backup (BACKLOG #4878). Its text is the decoder's fixed sentence. The
    decoder, ``_decode_key``, already raises its ``ValueError`` with no chain (BACKLOG #3471); this
    wrapper changes only the type, so the callers' ``StoreCipherConfigError`` handling reaches it,
    and raises outside the handler so the new error carries no chain either."""
    try:
        decoded = _decode_key(key_b64, "a store encryption key")
    except ValueError as exc:
        reason = str(exc)
    else:
        key = bytes(decoded)
        # Clears the decoder's own buffer, and nothing else. Other copies of the key stay in memory,
        # at least: the bytes returned, which cannot be wiped and live while a caller keeps them,
        # the base64 text passed in, and the decoder's intermediate, freed unwiped (BACKLOG #6633
        # item 11).
        decoded[:] = bytes(len(decoded))
        return key
    raise StoreCipherConfigError(reason)


#: The ``[store].key_provider`` names whose key resolve may leave the event loop whatever else is
#: set (vault BACKLOG #5888): ``env`` reads settings and ``vault`` asks Transit for a key's type and
#: a decrypt, and neither loads a key file.
_OFF_LOOP_KEY_PROVIDERS: tuple[str, ...] = ("env", "vault")
#: The names that leave it only with no ``encryption_key_file`` set, even one ``auto`` would not
#: load beside an env key: a key file's read runs that file's once-per-process access check
#: (``secrets_dpapi.load_protected_key``), which a thread left behind would hold. Every other name
#: stays on the loop: ``host``, whose resolve can convert and delete a custody handoff, so a thread
#: a timeout leaves behind would still write custody after the caller gave up, and could be killed
#: part way at exit; and any name the resolve refuses at once.
_OFF_LOOP_WITHOUT_A_KEY_FILE: tuple[str, ...] = ("auto", "dpapi")


def _key_resolves_off_loop(store_settings: object) -> bool:
    """Whether :func:`_resolve_off_loop` may take this store's key resolve to its own thread."""
    if not isinstance(store_settings, StoreSettings):
        return False
    name = store_settings.key_provider
    if name in _OFF_LOOP_KEY_PROVIDERS:
        return True
    return name in _OFF_LOOP_WITHOUT_A_KEY_FILE and not store_settings.encryption_key_file


async def _resolve_off_loop[T](store_settings: object, resolve: Callable[[], T]) -> T:
    """``resolve()``, run in a daemon thread of its own when :func:`_key_resolves_off_loop` allows
    it, else on the loop (vault BACKLOG #5888).

    A slow key provider, a Vault that does not answer, then blocks only that thread, so the engine
    keeps serving and a caller's timeout, the DR takeover's among them, can fire. The timeout ends
    the wait, never the thread: one left behind runs until the provider returns. Its result, the
    key included, never reaches anything the caller's exception or this frame holds: the thread
    hands it over only while the caller still waits, under a lock the caller's give-up takes too,
    and drops it otherwise, so once that thread ends the result is unreachable from here. The
    futures that signal the hand-off carry no result. It is a daemon thread outside the shared
    executor, so it holds no pool worker and does not hold up process exit; what such a thread
    can do part way is why the two provider lists above are short. A thread that will not start
    resolves on the loop, as before. Errors reach the caller as the resolve raised them, so its
    key-error handling is unchanged; the key seam's errors carry no key (BACKLOG #3471, #4882)."""
    if not _key_resolves_off_loop(store_settings):
        return resolve()
    signal: concurrent.futures.Future[None] = concurrent.futures.Future()
    lock = threading.Lock()
    handed: list[T] = []  # the result, while the caller still waits for it
    abandoned = threading.Event()
    context = contextvars.copy_context()

    def work() -> None:
        if not signal.set_running_or_notify_cancel():
            return
        try:
            result = context.run(resolve)
        except BaseException as exc:  # noqa: BLE001 -- handed to the waiting caller, unchanged
            signal.set_exception(exc)
            return
        with lock:
            if not abandoned.is_set():
                handed.append(result)
        del result  # a caller that gave up gets nothing, and this frame keeps nothing
        signal.set_result(None)

    try:
        threading.Thread(target=work, name="mefor-dr-key-resolve", daemon=True).start()
    except RuntimeError:
        started = False
    else:
        started = True
    if started:
        try:
            await asyncio.wrap_future(signal)
        except BaseException:
            with lock:
                abandoned.set()
                handed.clear()  # one that landed as the wait ended
            raise
        with lock:
            return handed.pop()
    # Outside the handler, so a key refusal carries no context of the failed start (BACKLOG #3471).
    log.warning(
        "DR key resolve: no thread could be started, so the store key resolves on the event "
        "loop, and a caller's timeout cannot fire until it returns"
    )
    return resolve()


def _decrypt_keyring(store_settings: object, *, posture: HopPosture | None) -> list[bytes]:
    """The store's decrypt-capable keyring, active key first, each key decoded."""
    return [
        _decode_store_key(k)
        for k in resolve_decrypt_keys(
            store_settings,  # type: ignore[arg-type]
            posture=posture,
        )
    ]


async def run_restore_verify(
    archive_path: str,
    *,
    store_settings: object,
    full: bool = False,
    posture: HopPosture | None = None,
) -> VerifyResult:
    """Verify an existing ``.mfbak`` archive WITHOUT activating it (ADR 0049 — 0049's owned primitive,
    which ADR 0048's cold-seed activation *calls*). Resolves the store's decrypt-capable keyring (active
    + retired, AC-5 "incl. retired keys"), runs the key-fingerprint precheck → decrypt → integrity_check
    → row-count compare, and returns a structured ``PASS``/``FAIL``/``KEY_MISMATCH``
    :class:`VerifyResult`. All heavy work runs off the event loop.

    A plaintext archive is refused (``KEY_MISMATCH``) whenever a store key resolves (ASVS 5.2.3
    downgrade guard); :func:`_verify_archive_blocking` states the guard (BACKLOG #5818)."""
    # The decrypt-capable keyring, NOT just the active key: a backup taken under a key that has since
    # been retired (a routine WP-5 rotation) must still verify, or ADR 0048's cold-seed activation would
    # falsely refuse a perfectly recoverable archive (AC-5: compare to the resolved key, incl. retired).
    # `posture` is the caller's, for the Vault hop the key resolve and a full verify can dial
    # (vault BACKLOG #2983). The engine's DR activation passes its own; the `restore-verify`
    # command holds none, and `None` counts as enforcing on that hop. Off the loop where
    # `_resolve_off_loop` allows, so the activation's takeover timeout can fire on a key service
    # that does not answer (vault BACKLOG #5888).
    keys = await _resolve_off_loop(
        store_settings, functools.partial(_decrypt_keyring, store_settings, posture=posture)
    )
    # `staging_root=None` is a standalone verify: a private directory under the OS temp dir, never
    # where the backup runner stages. See the staging-location block above `_Staging` (BACKLOG #1174).
    return await asyncio.to_thread(
        _verify_archive_blocking,
        archive_path=archive_path,
        keys=keys,
        full=full,
        staging_root=None,
        secure=True,
        # Threaded through so a full verify opens the snapshot under the SAME cipher/keyring/provider
        # the keyring above was resolved from, instead of a bare default (see _full_open_check).
        store_settings=store_settings,
        posture=posture,
    )


# --- small pure helpers (no store/loop) --------------------------------------


def _frame_key_id(key: bytes, salt: bytes | None) -> str:
    """The id of the key an archive's frames are sealed under, whose persisted invocation total
    they spend: the store data sub-key's for a salted archive, the DEK's for an unsalted one (ADR
    0196 AC-6)."""
    return store_data_key_id(key, salt) if salt else key_fingerprint(key)


def _looks_encrypted(archive_path: str) -> bool:
    """Whether the file begins with the ``.mfbak`` magic (an encrypted/codec archive) vs a plaintext tar
    or an unreadable file (both ``False``). It reads the header only and cannot tell who wrote the
    file. Cheap header sniff."""
    from messagefoundry.store.backup_codec import MAGIC

    try:
        with open(archive_path, "rb") as fh:
            # Filled across short reads and held to the codec's per-read checks.
            magic, _ = read_up_to(fh, len(MAGIC), "archive magic")
    except OSError:
        return False
    except BackupCodecError as exc:
        # False like an unreadable file, but logged: a caller then reads a sealed archive as a
        # plaintext one, and its refusal would otherwise name the wrong cause.
        log.warning(
            "could not read the magic of %s, so it is read as plaintext: %s", archive_path, exc
        )
        return False
    return magic == MAGIC


def _sha256_file(path: Path) -> str:
    import hashlib

    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for block in _read_chunks(fh, f"file {path.name}"):
            h.update(block)
    return h.hexdigest()


#: sqlite3's own default. Nothing else writes a snapshot these checks open, the backup's own or an
#: extracted one, so it never waits.
_SNAPSHOT_BUSY_TIMEOUT = 5.0


def _count_tables(db_path: Path) -> dict[str, int]:
    """Row counts for EVERY table in ``db_path``'s own schema, via a plain read-only sqlite3
    connection (no engine store). The table set is DERIVED from ``sqlite_master`` at count time
    rather than a hand-picked sample (BACKLOG #1722): the old fixed four-table list
    (``messages``/``queue``/``message_events``/``audit_log``) covered 4 of this schema's 30 tables —
    a truncated or absent table among the other 26 (at least the auth tables ``users``/``sessions``/
    ``roles``/``webauthn_credentials``) passed
    restore-verify PASS undetected, and the old list could not have named all of them: it predates
    several of those tables entirely, and the next one added to the schema would have been silently
    out of scope again. Called once against the just-taken snapshot when the manifest is written and
    once against the restored snapshot at verify time.

    Both calls read the identical file (the ``.mfbak`` codec is authenticated encryption, not a
    transform), so for a manifest and archive written by the SAME build of this function the two
    calls always return the same keys. They can still return DIFFERENT keys across a build boundary
    — a manifest written before this table set was widened (or before a later table existed at all)
    has fewer keys than a snapshot's schema really has — and that is expected, not tampering:
    ``run_restore_verify`` is a standalone check of an archive from any earlier point (AC-5), so an
    older, narrower manifest is an ordinary thing to verify. The compare in
    :func:`_compare_row_counts` is written to tolerate exactly that (keyed off the manifest's
    own keys, not dict equality) — this function only ever reports what IS in the schema, and does
    not itself guarantee cross-build equality.

    ``sqlite_%`` names are excluded: they are sqlite's own bookkeeping (e.g. ``sqlite_sequence`` for
    an ``AUTOINCREMENT`` column), not store data, and are not guaranteed to exist at all until some
    other operation (a first autoincrement insert, an ``ANALYZE``) creates them.

    Opened through :func:`connect_readonly`, so a ``#`` or ``?`` in the staging path cannot cut the
    URI and count an empty stand-in (BACKLOG #2186)."""
    conn = connect_readonly(db_path, busy_timeout=_SNAPSHOT_BUSY_TIMEOUT)
    try:
        names = sorted(
            r[0]
            for r in conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite\\_%' ESCAPE '\\'"
            )
        )
        counts: dict[str, int] = {}
        for table in names:
            # table is a real identifier read back from this same file's own sqlite_master, but
            # quote + escape it anyway rather than trust that no engine table name will ever need
            # quoting (ASVS: parameterize/escape identifiers, don't rely on today's schema).
            quoted = table.replace('"', '""')
            (n,) = conn.execute(f'SELECT COUNT(*) FROM "{quoted}"').fetchone()
            counts[table] = int(n)
    finally:
        conn.close()
    return counts


def _integrity_check(db_path: Path) -> tuple[bool, str]:
    """``PRAGMA integrity_check`` on a snapshot, opened through :func:`connect_readonly`, so a ``#``
    or ``?`` in the staging path cannot cut the URI and check an empty stand-in (BACKLOG #2186)."""
    conn = connect_readonly(db_path, busy_timeout=_SNAPSHOT_BUSY_TIMEOUT)
    try:
        results = [str(r[0]) for r in conn.execute("PRAGMA integrity_check")]
    finally:
        conn.close()
    ok = results == ["ok"]
    return ok, "ok" if ok else "; ".join(results)[:500]


#: SQLite primary result codes that are a verdict on the snapshot's own bytes: a file that is not a
#: database, a corrupt one, or a schema this engine cannot read. ``SQLITE_ERROR`` is in the list
#: because the reads here run on a read-only file, and their SQL is fixed except for the table
#: names ``_count_tables`` reads back from the file itself and quotes, so what raises it is the
#: file's: at least an unsupported file format, a collation or virtual-table module nobody
#: registered, a malformed schema row, or a table name the count's SQL cannot read. Other codes
#: are not turned into a verdict on the archive by this classifier, but that does not keep every
#: volume fault from being one, nor every unlisted error from being the file's. At least these
#: break it: ``integrity_check`` reports an unreadable page as a result row, which fails the check;
#: the full verify's ``_walk``, ``forget_store_salt`` and ``_open`` (``_full_open_check``) turn
#: any SQLite error into a FAIL; and a NUL in a table name makes ``_count_tables`` raise
#: ``ProgrammingError``, which is the file's but is classified as this code's.
_SNAPSHOT_FAULT_CODES = frozenset(
    {sqlite3.SQLITE_NOTADB, sqlite3.SQLITE_CORRUPT, sqlite3.SQLITE_ERROR}
)

#: The text of the decode error the sqlite3 module raises for a TEXT value that is not UTF-8. It is a
#: Python-side error, so it carries no result code, and it is the snapshot's bytes.
_DECODE_ERROR_PREFIX = "Could not decode to UTF-8"


def _is_snapshot_fault(exc: sqlite3.Error) -> bool:
    """Whether a read of a snapshot failed because of the snapshot's own bytes: a file that is not a
    database, a corrupt one, a schema it cannot read, or text that does not decode. An allowlist
    (:data:`_SNAPSHOT_FAULT_CODES`), so a code nobody listed is not turned into a verdict HERE; what
    that does and does not cover is stated there. A ``ProgrammingError`` is treated as this code's
    fault; the exception is stated there too."""
    if not isinstance(exc, sqlite3.DatabaseError) or isinstance(exc, sqlite3.ProgrammingError):
        return False
    code = getattr(exc, "sqlite_errorcode", None)
    if code is None:
        return isinstance(exc, sqlite3.OperationalError) and str(exc).startswith(
            _DECODE_ERROR_PREFIX
        )
    # The low byte is the primary code, so an extended code is read by its family.
    return code & 0xFF in _SNAPSHOT_FAULT_CODES


class _SnapshotCheck(NamedTuple):
    """What :func:`_check_snapshot` found. ``count_error`` is set, and ``row_counts`` empty, when
    ``integrity_check`` passed but the tables could not be counted."""

    integrity_ok: bool
    integrity_msg: str
    row_counts: dict[str, int]
    count_error: str | None = None


#: The reason for a ``UnicodeDecodeError`` from a snapshot read. CPython raises one, not a
#: ``sqlite3.Error``, when SQLite's own error message quotes schema bytes that are not UTF-8; the
#: bytes are the file's, so the reason quotes none of them.
_UNDECODABLE_SCHEMA = "UnicodeDecodeError: its schema holds text that is not UTF-8"


def _check_snapshot(snap: Path) -> _SnapshotCheck:
    """:func:`_integrity_check` then :func:`_count_tables` on a snapshot. A snapshot whose bytes
    cannot be read fails the check rather than raising (:func:`_is_snapshot_fault`, and a schema
    that does not decode); the counts are empty when they could not be taken. A failed
    ``integrity_check`` stays the verdict whatever the count then raises, and the count's error is
    logged. Any other SQLite error still raises."""
    try:
        ok, msg = _integrity_check(snap)
    except UnicodeDecodeError:
        return _SnapshotCheck(False, f"the file could not be read: {_UNDECODABLE_SCHEMA}", {})
    except sqlite3.Error as exc:
        if not _is_snapshot_fault(exc):
            raise
        return _SnapshotCheck(False, f"the file could not be read: {_sqlite_error_reason(exc)}", {})
    try:
        counts = _count_tables(snap)
    except UnicodeDecodeError:
        reason = _UNDECODABLE_SCHEMA
    except sqlite3.Error as exc:
        reason = _sqlite_error_reason(exc)
        if ok and not _is_snapshot_fault(exc):
            raise
    else:
        return _SnapshotCheck(ok, msg, counts)
    if not ok:
        # integrity_check already judged the file, so that verdict stands; the count's error goes
        # to the log rather than nowhere.
        log.warning("snapshot row count failed after a failed integrity_check: %s", reason)
        return _SnapshotCheck(False, msg, {})
    return _SnapshotCheck(True, msg, {}, f"its tables could not be counted: {reason}")


def _full_open_check(
    snap: Path,
    settings: StoreSettings | None,
    *,
    engine_version: str = "",
    posture: HopPosture | None = None,
) -> tuple[str, str, int]:
    """Decrypt + authenticate the snapshot's PHI as archived, open it through the real
    ``open_store`` path, then decrypt + authenticate the opened, migrated copy's PHI.
    Returns ``(status, message, decrypted_cells)`` — the ``VerifyResult`` status this leg earned, so the
    caller can hand it straight on. Heavier; only run for ``full_restore_verify``.

    ``KEY_MISMATCH`` is reserved for the one cause the keyring is unambiguously to blame for: these
    settings resolve **no** key for a snapshot that needs one, because it holds sealed (``mfenc:``)
    cells or its ``keyed_surface`` rows record it as keyed, so nothing could have read it. An
    operator reading that fixes their key configuration; reading ``FAIL`` they would go looking for
    a bad archive. A BLOB found before the decision is named in the reason too, since no key will
    clear it (:func:`_decrypt_check`). A cell that will not decrypt under
    a keyring that DOES hold keys stays ``FAIL``, because :class:`CipherError` cannot tell a corrupted
    ciphertext from a key that was never supplied (see its own docstring) and corruption is the reading
    that must not be talked down.

    ``settings`` must be the LIVE store settings, with **only** the path (and the backend, below)
    substituted. A bare ``StoreSettings(path=...)`` resolves no key, so an ENCRYPTED snapshot opens under
    the identity cipher: the open succeeds, ``quick_check`` passes, and the verify reports PASS having
    proved nothing about whether a single PHI cell is readable. Substituting only the path is what keeps
    every field that governs HOW the bytes are read — ``cipher_provider``, ``key_provider``, the active +
    retired keyring, ``aad_bind`` — and it is why this is a ``model_copy`` rather than a rebuilt object:
    a field added to ``StoreSettings`` later rides along instead of being silently dropped.

    ``backend`` is the one other substitution. The extracted member is a SQLite file by construction
    (``Store.snapshot_to`` writes one, and the integrity/row-count steps above already read it with
    ``sqlite3``), so an instance that has since moved to a server DB must still verify its older SQLite
    archive against SQLite rather than dialling Postgres/SQL Server with a file path.

    ``engine_version`` is the manifest's, named in the refusal of a snapshot this build cannot open
    (BACKLOG #2101). The store's own remedy for that case, recreating the store, is wrong here: the
    archive is not damaged, and what restores it is the version that wrote it."""
    from messagefoundry.store.base import open_store

    if settings is None:
        # Fail-closed. The only thing available without the live settings is a keyless open, and a PASS
        # from one says nothing about an encrypted archive — which is the archive worth verifying.
        return "FAIL", "no live store settings were supplied for the full restore-verify", 0
    snap_settings = settings.model_copy(update={"path": str(snap), "backend": StoreBackend.SQLITE})

    # Whether the last `_walk` returned `_decrypt_check`'s own verdict, rather than one for a raise.
    walk_read: list[bool] = [False]
    # The last walk's `WalkVerdict.kind`, or None for one that raised or carries no kind.
    walk_kind: list[WalkKind | None] = [None]

    def _walk() -> tuple[str, str, int]:
        walk_read[0] = False
        walk_kind[0] = None
        try:
            result = _decrypt_check(snap, snap_settings, posture=posture)
        except (RuntimeError, ValueError, OSError, sqlite3.Error) as exc:
            # Its cipher build and its read-only connect are the open's own, so a failure there (a
            # key provider or DPAPI, a cipher config or a refused hop, a file the connect cannot
            # read) is reported as the FAIL the open's handler gives the same failure. Before the
            # open it is still behind an incompatible snapshot's verdict, so the open runs and the
            # order below decides; after the open it is the verdict.
            return "FAIL", _error_reason(exc), 0
        walk_read[0] = True
        walk_kind[0] = getattr(result, "kind", None)
        return result

    # The cells are read FIRST, from the snapshot as the archive holds it (BACKLOG #1719). The open
    # below is a keyed open, and its at-open sweep seals what it reads as legacy plaintext: under
    # the opt-out, or on a surface no keyed open recorded, that includes a value whose marker is
    # damaged, which would then open cleanly and PASS. Read first, the walk judges that value as
    # it was archived, and the verdict matches `cipher-audit`'s on the same store.
    walked = _walk()
    walked_cells = walk_read[0]
    # ADR 0196 AC-8: the snapshot is a copy of the LIVE store and carries its salt. Opened as it is,
    # anything the open seals (the at-open sweep) would land under the live store's data sub-key and
    # be counted only in this throwaway copy's row. Where the open binds a salt, dropping it makes
    # the open mint a new one, so whatever it seals is under a key nothing else uses. An open that
    # binds none (forget_store_salt names them, at least `[store].aad_bind = false`) is not helped:
    # the hazard above stays open there. Dropping it does not change how an existing value opens
    # (forget_store_salt says why), so neither walk is affected. The copy is discarded afterwards
    # either way.
    from messagefoundry.store.store import forget_store_salt

    try:
        forget_store_salt(snap)
    except sqlite3.Error as exc:
        # The walk's verdict, read before this, still leads (the order below).
        return walked if walked[0] != "PASS" else ("FAIL", _sqlite_error_reason(exc), 0)

    async def _open() -> tuple[bool, str]:
        # Bind the store BEFORE the try. An open that raises — a keyless or wrong-key open, an
        # unreachable key provider — must surface ITS OWN cause, not a NameError from a finally closing
        # a store that was never created. A handle left open here would also hold the extracted store
        # on Windows and send the staging teardown to its fail-safe (see _discard_verify_staging).
        # A throwaway snapshot copy, integrity-checked and deleted, so nothing it writes outlives
        # the check (BACKLOG #1916). A keyed open of a snapshot whose audit_log is EMPTY writes that
        # copy's genesis row, like any keyed open of an empty log, and tees it; a snapshot of a
        # store that holds a key already has one.
        # `posture` is the caller's, for the Vault hop the cipher build can dial; `None` counts
        # as enforcing there (vault BACKLOG #2983). The snapshot itself is always SQLite.
        store = await open_store(snap_settings, keyless_chain_refusal=None, posture=posture)
        try:
            return await store.integrity_check()
        finally:
            await store.close()

    # Verdict order: an incompatible snapshot first, since its cells may read wrongly only because
    # this build reads them differently, and the remedy is the version that wrote it; then the
    # walk's verdict, which read the archive before the open could change it; then the open's; then
    # the second walk's, over the migrated copy.
    try:
        ok, msg = run_guarded(_open())
    except SchemaMismatchError as exc:
        # The walk's finding rides along, so it is not lost behind the remedy (BACKLOG #1719 item
        # 3). `_walk` turns an exception that escapes `_decrypt_check` (its cipher build, its
        # connect, or a RuntimeError, ValueError or OSError partway) into a FAIL of its own, which
        # says nothing here. A sqlite3.Error or CipherWalkInterrupted partway is
        # `_decrypt_check`'s own FAIL, and does ride along.
        walk = None
        if walked_cells:
            # No count here: this arm reports none (`decrypted_cells` stays 0 on it).
            if walked[0] != "PASS":
                # Which findings get the misread reading, and what it does not claim, is
                # `_MISREADABLE_KINDS`'s to say.
                why = (
                    " (the remedy leads because this build can misread another version's cells"
                    " or schema)"
                    if walk_kind[0] in _MISREADABLE_KINDS
                    else ""
                )
                # Redacted by `_incompatible_snapshot` under `_WALK_REASON_LIMIT`, not safe_text's
                # 200-character default, which the prefix and a reading's line together can pass.
                walk = (
                    f"Before the open, the walk of the cells this build knows reported {walked[0]}"
                    f"{why}: {walked[1]}"
                )
            elif walked[2]:
                walk = (
                    "Before the open, the walk of the cells this build knows passed: every sealed"
                    " value it read decrypted and authenticated."
                )
            else:
                walk = (
                    "Before the open, the walk of the cells this build knows passed, holding no"
                    " sealed value to decrypt."
                )
        return "FAIL", _incompatible_snapshot(exc, engine_version, walk=walk), 0
    except StoreKeylessError as exc:
        # The store's own eager `state`/`reference` warm-ups fail closed on a keyless open of an
        # encrypted store. Same cause, same verdict — an absent keyring, not a bad archive — as
        # before the walk ran first, whatever the walk found. Its text names the setting to fix, so
        # it leads, and a walk that found anything keeps its line after it.
        reason = safe_exc(exc) if walked[0] == "PASS" else f"{safe_exc(exc)}; {walked[1]}"
        return "KEY_MISMATCH", reason, 0
    except Exception as exc:  # a restore that won't even open is the thing we're trying to catch
        return walked if walked[0] != "PASS" else ("FAIL", _error_reason(exc), 0)
    if walked[0] != "PASS":
        return walked
    if not ok:
        return "FAIL", msg, 0
    # The open ran the migrations on this copy, so this walk also reads a cell they add or rename.
    # It decides a verdict only. Its count would include a value the open's own sweep sealed, which
    # the archive did not hold sealed, so the count reported is the first walk's: the archive's
    # cells that decrypted as it holds them.
    status, reason, _rewalked_cells = _walk()
    return status, reason, walked[2]


#: Longer than safe_exc's default, so the remedy and at least the first differences survive.
_INCOMPATIBLE_REASON_LIMIT = 600

#: The most characters of the walk's sentence the incompatible-snapshot refusal quotes. Its parts
#: are bounded where they are made: at least a cell's locator values, at 64 characters and an
#: elision mark each (`cipher_cells._shown`), and error text, cut at safe_text's 200 plus its
#: notes. safe_exc's ordinary arm adds the class name and ": " outside that 200; the SQLite arm's
#: text is bounded by safe_text in `_sqlite_error_reason`, with its class name inside the 200. A
#: reading's line, the foreign-key note included, is then expected to stay well inside this,
#: verdict and reason words included, so the cut is there to stop a defect from making the
#: sentence unbounded.
_WALK_REASON_LIMIT = 2000

#: How :func:`_decrypt_check` opens the reason for a decrypt the key service gave no verdict on.
_OUTAGE_LEAD = "the key service did not return a usable answer"


def _error_classes(error: BaseException) -> str:
    """The error's class, and its cause's when it has one, as a PHI-free label."""
    cause = error.__cause__
    named = type(error).__name__
    return named if cause is None else f"{named} from {type(cause).__name__}"


def _incompatible_snapshot(
    exc: SchemaMismatchError, engine_version: str, *, walk: str | None = None
) -> str:
    """The restore-verify refusal of a snapshot this build's schema cannot open (BACKLOG #2101).

    The store's own message tells an operator to move the store aside and recreate it, and for an
    encrypted store to change its key first. Neither applies to an archive, so this names the
    version to restore it with instead. The remedy leads, the differences follow, and ``walk``,
    the cell walk's sentence when one read the cells before the open, comes last, so a short
    display loses only the detail."""
    # The manifest is inside the authenticated archive, but it is still a string this build did not
    # write, so only a short, printable version label is quoted back.
    version = "".join(c for c in engine_version[:40] if c.isprintable())
    wrote = f"engine {version!r}" if version else "the engine version that wrote it"
    if exc.differences:
        tail = f"Differences: {'; '.join(exc.differences)}."
    else:
        tail = f"The schema step failed: {exc.cause or ''}."
    # Redacted and bounded like every other arm's reason (safe_exc there): the tail is driver text
    # and a difference list with no length of its own. The remedy leads, so a cut loses only detail.
    head = safe_text(
        "the archive's store is from an incompatible version, so this build cannot open it: restore"
        f" it with {wrote}. The archive opened and passed its integrity and row-count checks."
        f" {tail}",
        limit=_INCOMPATIBLE_REASON_LIMIT,
    )
    # Redacted here, and appended after the head's cut, so a long differences list cannot cut it
    # away.
    return f"{head} {safe_text(walk, limit=_WALK_REASON_LIMIT)}" if walk else head


def _sqlite_error_reason(exc: sqlite3.Error) -> str:
    """A SQLite error as a FAIL reason that quotes no row. Its decode error quotes the column's
    bytes (``... with text '...'``), which are a row's content and which ``safe_text`` keeps, so
    that tail is cut, as ``cipher-audit``'s report cuts it. ``safe_exc`` would withhold the whole
    message (vault BACKLOG #8153, item 23); this keeps the rest of SQLite's text. An engine class
    that stands in for SQLite's error prints SQLite's class name (``shown_class_name``)."""
    text = re.sub(r" with text '.*\Z", " (its text is not shown)", str(exc), flags=re.DOTALL)
    return safe_text(f"{shown_class_name(exc)}: {text}")


def _error_reason(exc: BaseException) -> str:
    """A FAIL or backup reason for ``exc``: :func:`_sqlite_error_reason` for a SQLite error, as the
    reasons before vault BACKLOG #8153 kept SQLite's text, else ``safe_exc``."""
    return _sqlite_error_reason(exc) if isinstance(exc, sqlite3.Error) else safe_exc(exc)


#: What decided a :func:`_decrypt_check` verdict. ``cell`` is, under a key, at least a sealed value
#: that did not open, other than one :func:`gave_no_verdict` reads as the key service's
#: (``outage``). Which Transit replies give no verdict is for
#: :meth:`~messagefoundry.store.crypto_transit.TransitCipher.decrypt` and
#: :meth:`~messagefoundry.store.crypto_transit.TransitCipher.decrypt_many` to say, and the two do
#: not always agree: at least a reply hvac returns unparsed (a 2xx other than 200, a 200 body that
#: is not JSON, or one cut short where no length framed it) is ``cell`` for a value asked for alone
#: and ``outage`` for a value asked for in a batch. ``cell`` is also a value that opened
#: but its reader refuses (a ``QueueTagError``); a value whose AAD the open refused (an
#: ``AADComponentError``); a marker in another ASCII case; and, on a surface the keyed store sealed
#: and without ``allow_unmarked_ciphertext``, a value with no marker. ``damaged`` is a BLOB, or a
#: TEXT value that is not UTF-8, for which Python's sqlite3 module raises a decode error; at least
#: this build's own writer stores neither. ``sqlite_schema`` is a statement the snapshot's schema
#: could not answer, by :func:`is_schema_step_error`, other than a virtual table's missing module;
#: ``sqlite`` any other SQLite fault; ``interrupted`` a schema change mid-walk; ``outage`` a key
#: service that gave no verdict; ``key_mismatch`` a keyed snapshot read with no key; ``pass`` none.
WalkKind = Literal[
    "pass",
    "cell",
    "damaged",
    "sqlite_schema",
    "sqlite",
    "interrupted",
    "outage",
    "key_mismatch",
]

#: The kinds, by this set exactly, for which the incompatible-snapshot refusal offers the reading
#: that a walk under this build read another version's cells or schema differently, as well as
#: real damage. The reading is a possible cause there, never a finding that the cells are sound.
#: They are not every kind a fault of that shape can reach, and a fault of any other kind gets no
#: such framing. At least two such gaps are known, each a misread where another version wrote the
#: snapshot. One is kind ``damaged`` (see :data:`WalkKind`), should another version's writer store
#: what that kind names. The other is a keyed walk of a cipher column with an unregistered
#: collation ("no such collation sequence"), kind ``sqlite`` where the collation's name holds no
#: ``schema_verify._SHAPE_MESSAGES`` entry, or holds "no such module", which :func:`_sqlite_kind`
#: excludes. :func:`is_schema_step_error` matches those entries as substrings of the whole
#: message, so it rejects the first, and :func:`_sqlite_kind` falls through to ``sqlite`` for both.
_MISREADABLE_KINDS: frozenset[WalkKind] = frozenset({"cell", "sqlite_schema"})


class WalkVerdict(tuple[str, str, int]):
    """A :func:`_decrypt_check` verdict: ``(status, reason, cells)``, as every caller unpacks it,
    with the :data:`WalkKind` that decided it on ``kind``."""

    kind: WalkKind

    def __new__(cls, status: str, reason: str, cells: int, kind: WalkKind) -> WalkVerdict:
        verdict = super().__new__(cls, (status, reason, cells))
        verdict.kind = kind
        return verdict

    def __getnewargs__(self) -> tuple[str, str, int, WalkKind]:
        # So copy and pickle rebuild it with its kind; tuple's own supplies only the three items.
        return (self[0], self[1], self[2], self.kind)

    def __repr__(self) -> str:
        return f"WalkVerdict({self[0]!r}, {self[1]!r}, {self[2]!r}, kind={self.kind!r})"


def _sqlite_kind(exc: sqlite3.Error) -> WalkKind:
    """``sqlite_schema`` where the store's own schema classifier (:func:`is_schema_step_error`)
    calls the fault a wrong shape, except a virtual table's missing module, which is an object
    another tool left rather than another version's schema; ``damaged`` for a TEXT value Python's
    sqlite3 module could not decode; else ``sqlite``."""
    text = str(exc)
    if is_schema_step_error(exc) and "no such module" not in text:
        return "sqlite_schema"
    if isinstance(exc, sqlite3.OperationalError) and text.startswith(_DECODE_ERROR_PREFIX):
        return "damaged"
    return "sqlite"


def _decrypt_check(
    snap: Path, settings: StoreSettings, *, posture: HopPosture | None = None
) -> WalkVerdict:
    """Decrypt AND authenticate every cipher-covered cell retained in the snapshot, under the store's own
    cipher. Returns a :class:`WalkVerdict`, ``(status, message, cells)`` with the :data:`WalkKind`
    that decided it — a COUNT and a PHI-free reason, never a plaintext.

    Opening the store proves the file is a readable SQLite database. It does not prove the PHI inside it
    is readable, and those are the two different claims a disaster-recovery check gets confused about: a
    bit-flipped AEAD cell passes ``PRAGMA quick_check`` and every row count, so without this pass a full
    verify would report PASS on an archive whose bodies no longer decrypt. Each value is opened with the
    same cell-bound AAD the store writes (ASVS 11.3.3), so a ciphertext moved between cells fails its tag
    here exactly as it would at a live read.

    The cell list is :data:`~messagefoundry.store.cipher_cells.SQLITE_CIPHER_CELLS`, the id-keyed and
    the composite-key cells alike (BACKLOG #1719). It is declared beside the store rather than here,
    and a parity test pins it to at least every literal ``cell_aad`` call in ``store.py``. A failure
    names the table, the column and the cell's ``locator``, never a key column that can itself be PHI.

    The walk is :func:`~messagefoundry.store.cipher_cells.read_cipher_cells`, which ``cipher-audit``
    shares, and so is its verdict precedence: a keyed snapshot read with no key
    (:func:`~messagefoundry.store.cipher_cells.keyed_store_mismatch`), then a sealed text value no
    key opened, then a failure. Under a key no keyless reading can come, so this pass stops at the
    first value that does not open. With no key it reads on past a BLOB, which fails under any
    cipher, so a sealed value later in the walk still decides KEY_MISMATCH, as ``cipher-audit``
    decides it, whichever row comes first. When a full verify runs this pass, and why, is
    :func:`_full_open_check`'s to say.

    It also reads the non-blank values with no marker, as ``cipher-audit`` does: one on a surface
    the keyed store has sealed fails, unless ``allow_unmarked_ciphertext`` is set, because the
    store refuses it at read. Selecting by the marker alone never read such a value, which is where
    a damaged marker lands. One on a surface no keyed open recorded is legacy plaintext, and passes.
    """
    cipher = build_store_cipher(settings, posture=posture)
    cells = 0
    first_blob: str | None = None
    # The store's own read-only URI builder, not `f"file:{snap}"`: a path can hold `#` or `?`, and
    # an unquoted `#` cut the path short, so the old open read a different, empty file and passed.
    conn = connect_readonly(snap, busy_timeout=_SNAPSHOT_BUSY_TIMEOUT)
    try:
        mismatch = keyed_store_mismatch(conn, cipher, store_tables(conn), source="snapshot")
        if mismatch is not None:
            return WalkVerdict("KEY_MISMATCH", mismatch, cells, "key_mismatch")
        for reading in read_cipher_cells(conn, cipher, unmarked=True):
            if reading.kind == "unmarked":
                # A non-blank value with no marker on a surface the keyed store sealed: the store
                # refuses it at read, so it is a damaged or stripped marker or a planted row, as
                # `cipher-audit` reports it. Under the audited opt-out the store reads it as
                # plaintext, and so does this. Only a keyed walk yields one.
                if settings.allow_unmarked_ciphertext:
                    continue
                return WalkVerdict(
                    "FAIL",
                    f"{reading.cell.table}.{reading.cell.column} {reading.where} carries no "
                    "at-rest marker on a surface this keyed store has sealed, so the store "
                    "refuses it at read: a damaged or stripped marker, or a planted row",
                    cells,
                    "cell",
                )
            if reading.kind == "legacy":
                # Plaintext on a surface no keyed open recorded, which the next keyed open seals.
                continue
            if reading.kind == "keyless":
                # The #241 F2 keyless-open trap: the snapshot holds sealed text and these settings
                # resolved no key for it. Nothing could have opened it, so the keyring is
                # unambiguously the cause. Keylessness is the CIPHER's, never a plaintext's: a
                # decrypted value may itself begin with the marker. A BLOB never comes here.
                mismatch = with_first_failure(reading.failure(source="snapshot"), first_blob)
                return WalkVerdict("KEY_MISMATCH", mismatch, cells, "key_mismatch")
            elif reading.kind == "blob":
                # FAIL under any cipher, and never the keyring's: no key makes a BLOB readable.
                if cipher.encrypts:
                    return WalkVerdict("FAIL", reading.failure(source="snapshot"), cells, "damaged")
                first_blob = first_blob or reading.failure(source="snapshot")
            elif reading.kind == "failed":
                if reading.error is not None and gave_no_verdict(reading.error):
                    # The key service failed, not the value: the walk stops here, as
                    # `cipher-audit` stops on an outage, and the reason says so rather than
                    # calling the cell undecryptable (BACKLOG #1719 item 12). Still no PASS.
                    return WalkVerdict(
                        "FAIL",
                        f"{_OUTAGE_LEAD} ({_error_classes(reading.error)}) while "
                        f"{reading.cell.table}.{reading.cell.column} {reading.where} was read, so "
                        f"the walk stopped without a verdict on it: {safe_exc(reading.error)}",
                        cells,
                        "outage",
                    )
                # Only under a key: a keyless walk never decrypts. FAIL, not KEY_MISMATCH:
                # CipherError cannot separate a corrupted ciphertext from a key that was never
                # supplied, so the softer verdict on a bit-flipped PHI cell is the reading that
                # must not be talked down.
                return WalkVerdict("FAIL", reading.failure(source="snapshot"), cells, "cell")
            elif reading.kind == "opened":
                cells += 1
        if first_blob is not None:
            return WalkVerdict("FAIL", first_blob, cells, "damaged")
    except sqlite3.Error as exc:
        return WalkVerdict("FAIL", _sqlite_error_reason(exc), cells, _sqlite_kind(exc))
    except CipherWalkInterrupted as exc:  # nothing else writes a snapshot, but never PASS a part
        return WalkVerdict("FAIL", str(exc), cells, "interrupted")
    finally:
        conn.close()
    return WalkVerdict("PASS", "ok", cells, "pass")


def _read_manifest_from_tar(tar_path: Path) -> dict[str, object]:
    # ASVS 5.2.3: pin the UNCOMPRESSED reader ("r:", not "r"). The writer only ever writes an
    # uncompressed tar, so auto-detecting/decompressing gzip/bz2/xz here is pure attack surface (a
    # decompression-bomb vector) — "r:" refuses a compressed archive with tarfile.ReadError.
    #
    # ASVS 5.2.3 bound (BACKLOG #1570). The manifest is the one member parsed INTO MEMORY rather
    # than streamed to disk (json.loads holds the decoded object on top of the raw bytes), so it
    # needs a cap of its own; _extract_member bounds the store member separately.
    #
    # Two checks, and they are NOT independent — said plainly so nobody re-derives a stronger claim
    # from the shape. In random-access mode ("r:") tarfile bounds the reader it hands back by the
    # member's declared `size`, so the read can never return more than that: reject an over-cap
    # `size` first and the length check below cannot fire. Each check bounds memory on its own (the
    # first refuses before reading; the second reads at most cap+1 whatever the header claims), and
    # keeping both means neither the header nor the read is the single point the bound rests on.
    # What it does NOT buy is a defence against "a lying stream" — for this reader there is no such
    # thing, because the header IS the stream bound.
    #
    # Scope, stated so it is not over-claimed: on the encrypted path this read is
    # POST-AUTHENTICATION. `decrypt_stream` has already verified every AES-GCM frame tag under the
    # store DEK, so reaching this line means the archive was sealed by a holder of the key. The cap
    # is defence in depth — against a locally damaged or tampered archive, and against the
    # `allow_unencrypted` plaintext path, which has no tag to check. It is NOT a pre-auth exposure.
    #
    # Every way the manifest can be unusable is reported as ONE type, `tarfile.TarError`, from here.
    # It used to raise `KeyError` for an absent member and let `json.loads` raise its own
    # `ValueError` (a `JSONDecodeError`, or a `UnicodeDecodeError` on bytes that are not UTF-8),
    # and only the restore call site translated those; `_verify_archive_blocking` caught neither,
    # so `messagefoundry restore-verify` on the identical forged archive -- the command the runbook
    # says to run FIRST -- raised a traceback where `restore` refused. Both callers already catch
    # `TarError` for this function's own cap refusals, so normalising here covers both at once.
    #
    # A manifest that reads back as something other than an object -- a directory wearing the
    # member's name (`extractfile` returns None), or valid JSON such as `[]` or `null` -- used to
    # fold to `{}`, which RESTORED with no manifest check at all while an absent manifest refused.
    # Those are the same state to an operator (no manifest to verify the store against), so they
    # refuse the same way.
    with tarfile.open(tar_path, "r:") as tar:
        try:
            info = tar.getmember(_MANIFEST_MEMBER)
        except KeyError as exc:
            raise tarfile.TarError(
                f"archive has no {_MANIFEST_MEMBER} member, so there is nothing to verify the store "
                "against"
            ) from exc
        if info.size > _MAX_MANIFEST_BYTES:
            raise tarfile.TarError(
                f"archive manifest exceeds the read cap ({_MAX_MANIFEST_BYTES} bytes)"
            )
        member = tar.extractfile(info)
        if member is None:
            raise tarfile.TarError(f"archive {_MANIFEST_MEMBER} member is not a regular file")
        try:
            # Filled across short reads, so a short non-EOF read does not cut the manifest.
            data, _ = read_up_to(
                cast(BinaryIO, member), _MAX_MANIFEST_BYTES + 1, f"{_MANIFEST_MEMBER} member"
            )
        except BackupCodecError as exc:
            raise tarfile.TarError(f"archive {_MANIFEST_MEMBER} could not be read: {exc}") from exc
        if len(data) > _MAX_MANIFEST_BYTES:
            raise tarfile.TarError(
                f"archive manifest stream exceeds the read cap ({_MAX_MANIFEST_BYTES} bytes)"
            )
    # The helper covers both parse-side ValueErrors (not JSON, not UTF-8) and json's depth-limit
    # RecursionError, and returns a content-free hint so nothing chains the manifest (BACKLOG #2085).
    obj, refused = json_loads_or_refusal(bytes(data))
    if refused is not None:
        raise tarfile.TarError(f"archive {_MANIFEST_MEMBER} could not be parsed: {refused}")
    if not isinstance(obj, dict):
        raise tarfile.TarError(
            f"archive {_MANIFEST_MEMBER} is not a JSON object (got {type(obj).__name__})"
        )
    return obj


def _extract_member(
    tar_path: Path,
    name: str,
    dest_dir: Path,
    *,
    max_member_bytes: int = _MAX_RESTORE_MEMBER_BYTES,
    secure: bool = False,
) -> Path | None:
    """Extract a single archive member to ``dest_dir`` and return its path, or ``None`` when absent.

    ``secure`` hands the output file to the store's own best-effort ``_secure_file`` the moment it
    exists, BEFORE the first byte is streamed into it; its docstring states what that leaves on
    Windows (ADR 0163). The restore path passes it: its staging directory sits on the destination
    volume, and the file is the whole decrypted store. Securing it after the stream, the way
    :func:`_place_restored_store` secures the file it publishes, would leave a multi-GB write of PHI
    under the inherited ACL for as long as the write takes. The verify path passes it on each staging
    root it uses, ``.mefor-staging`` included (BACKLOG #1174).

    Path-traversal-safe by construction, NOT by an after-the-fact check: the member's *stored name* is
    never used as a filesystem path — we look the member up by name, then stream its CONTENT to a fixed
    output path (``dest_dir/extracted_store.db``). So a tampered tar whose member name is
    ``../../etc/passwd`` cannot escape ``dest_dir`` (the classic tar-extract CVE), because we never call
    ``tar.extract``/``extractall`` with the member's path. Keep it that way: if a future change extracts
    by the member's own name, add an explicit ``resolved.is_relative_to(dest_dir)`` guard first.

    ASVS 5.2.3 bound: the reader is pinned to the UNCOMPRESSED format (``"r:"``, never ``"r"`` — a
    compressed archive is refused rather than decompressed), the member's declared ``size`` is rejected
    *before* any streaming when it exceeds ``max_member_bytes``, and the bytes actually streamed are
    counted and enforced against the same cap — so neither a lying header nor a lying stream can exhaust
    the extract temp dir. An over-cap member raises :class:`tarfile.TarError` (surfaced by the caller as a
    restore-verify ``FAIL``)."""
    out = (dest_dir / "extracted_store.db").resolve()
    with tarfile.open(tar_path, "r:") as tar:
        try:
            member = tar.getmember(name)
        except KeyError:
            return None
        # A member of that name that is not a file is refused, not read as absent: absent, it sent
        # the config-only restore route and this one to each other (vault BACKLOG #5233), since
        # :func:`_tar_has_member` counts it as present. Nor is a link member followed, which would
        # read another member's bytes as this one's.
        if not member.isreg():
            raise tarfile.TarError(f"archive {name} member is not a regular file")
        if member.size > max_member_bytes:
            raise tarfile.TarError(
                f"archive member exceeds the restore extract cap ({max_member_bytes} bytes)"
            )
        src = tar.extractfile(member)
        if src is None:
            return None
        with open(out, "wb") as fh:
            # Reuse the store's own PHI-at-rest primitive, on the empty file, before any of the
            # member's bytes reach it.
            _secure_staged(out, secure)
            _copy_capped(
                src,
                fh,
                f"{name} member",
                max_member_bytes,
                tarfile.TarError(
                    "archive member stream exceeds the restore extract cap "
                    f"({max_member_bytes} bytes)"
                ),
            )
    return out


def _utc_stamp(now: float) -> str:
    """A filesystem-safe, lexically-sortable UTC timestamp for the archive filename (sort == chrono)."""
    return time.strftime("%Y%m%dT%H%M%SZ", time.gmtime(now))


def _utc_iso(now: float) -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now))


def _day_key(now: float) -> str:
    lt = time.localtime(now)
    return f"{lt.tm_year:04d}-{lt.tm_mon:02d}-{lt.tm_mday:02d}"


def _safe_segment(value: str) -> str:
    """Reduce a free-form instance name to a filename-safe segment (letters/digits/._-)."""
    return "".join(ch for ch in value if ch.isalnum() or ch in "._-")


# --- restore (the `messagefoundry restore` entry point) ----------------------
#
# The engine could WRITE a .mfbak archive and VERIFY one, and had no way to RESTORE one. A backup you
# cannot restore is not a backup, so the whole DR story rested on an operator hand-extracting the tar,
# which no shipped code or doc described. This section is that missing half; ADR 0048's cold-seed
# activation is the consumer (the DR box restores here, then activates onto the restored store).

#: A WAL-mode store is three files. Restoring `store.db` beside a leftover `store.db-wal` from a
#: DIFFERENT database would let SQLite replay that stale WAL over the restored pages, so a taken
#: sidecar name is refused too, not just the main file: a file, a directory or a link, a dangling one
#: included. When the names are read, and what that misses, is :func:`_refuse_taken_store_names`.
#: ``-journal`` is here for the same reason: SQLite replays a hot rollback journal on first open, even
#: into a WAL-mode store (measured).
_SIDECAR_SUFFIXES = ("-wal", "-shm", "-journal")

#: ASVS 5.2.3 bounds on the restored CONFIG bundle, which the per-member cap alone cannot give: N
#: members each just under that cap would still fill the destination volume. A real config dir is a
#: handful of Python modules, a TOML and some codesets, so these are generous by orders of magnitude.
_MAX_CONFIG_BYTES = 1024 * 1024 * 1024  # 1 GiB across the whole bundle
_MAX_CONFIG_MEMBERS = 10_000

#: The one place the never-overwrite refusal is worded, so the operator who loses the create race reads
#: the same sentence as the one who was refused up front.
_OVERWRITE_REFUSAL = (
    "refusing to overwrite an existing path at {path} — restoring over a live store is unrecoverable; "
    "choose an empty --to path, or stop the engine and move the existing store aside with its -wal, "
    "-shm and -journal as one set"
)

#: The one place the RESTORE path words a codec-level archive failure, so the operator whose header will
#: not parse reads the same sentence as the one whose GCM tag failed. ``{reason}`` keeps the codec's own
#: scrubbed message rather than summarizing it: a failed AEAD tag cannot tell bad bytes from the wrong
#: key, and the codec is the only thing that says so.
#:
#: **Scope is restore only.** :func:`_verify_archive_blocking` words its own codec branch
#: (``decrypt failed: ...``), so ``restore-verify`` — the command an operator runs FIRST to triage —
#: does not carry the remediation sentence. Rendering both from here is the right end state, left to
#: whoever next edits the verify path.
_DECRYPT_REFUSAL = (
    "the archive did not verify: {reason}. Nothing was written to the destination. Confirm the .mfbak "
    "is intact (size and checksum against the source) and that the configured store key is the DEK the "
    "archive was sealed under"
)


def restored_accounts_notice(sessions_revoked: int) -> str:
    """The CLI summary's whole notice: what to re-apply (BACKLOG #5094), and what the restore
    already did. Worded from the count the restore's own revoke returned, so it never claims more
    than it ended."""
    return (
        f"{RESTORE_ROLLBACK_NOTICE} The restore ended {sessions_revoked} unrevoked session(s), "
        "expired ones included, in the store it placed. The first engine start on this store "
        "revokes again the sessions it finds and raises the global session epoch, within the "
        "limits docs/SECURITY.md, Limits of the session sweep, names, and records the restore."
    )


#: How far ahead of this host's clock an archive's date may be before it counts as undated: a
#: backup host whose clock leads by a little is ordinary, one a day ahead is not (BACKLOG #2614).
_ARCHIVE_CLOCK_SKEW_SECONDS = 3600.0


def _refuse_an_old_archive(
    *,
    archive_created_at: float | None,
    last_audit_at: float | None,
    max_age_seconds: float,
    now: float,
    config_only: bool = False,
) -> None:
    """Refuse an archive taken more than ``max_age_seconds`` before ``now``, or one that does not
    say when it was taken (BACKLOG #2614). A restore undoes every account change made after the
    archive, so the older it is the more an operator must re-apply, and the refusal names the
    time after which that is so. The caller words how to override it; the CLI's
    ``--allow-old-archive`` skips this check.

    ``config_only`` words the refusal for the config-only route (vault BACKLOG #5233), which places
    no store: there is no audit row to name and no account change to undo, and what an old bundle
    brings back is old config."""
    kind = "age"
    if archive_created_at is None:
        taken = "the archive does not say when it was taken"
        kind = "age_undated"
    elif archive_created_at > now + _ARCHIVE_CLOCK_SKEW_SECONDS:
        # A date in the future says the backup host's clock was wrong, so the age is not known.
        taken = (
            f"the archive says it was taken {utc_or_unknown(archive_created_at)}, after now, so "
            "its age is not known"
        )
        kind = "age_undated"
    else:
        age = now - archive_created_at
        if age <= max_age_seconds:
            return
        taken = (
            f"the archive was taken {utc_or_unknown(archive_created_at)}, "
            f"{age / 86400:.1f} days ago, past the {max_age_seconds / 86400:g}-day limit"
        )
    if config_only:
        raise BackupError(
            kind,
            f"Nothing was written: {taken}. Its config bundle brings back the connection settings, "
            "router and handler code and any secrets the config dir held when the archive was "
            "taken, so a config change made after that must be re-applied by hand.",
        )
    # Short, and pointing at the notice rather than carrying it (BACKLOG #5094): the refusal's
    # point is that nothing was written. The CLI adds how to override it.
    raise BackupError(
        kind,
        f"Nothing was written: {taken}. Its newest audit row is {utc_or_unknown(last_audit_at)}. "
        "A restore undoes what was changed after the archive was taken, and that must be "
        f"re-applied by hand. {RESTORE_NOTICE_POINTER}",
    )


def _codec_refusal(exc: BackupCodecError) -> BackupError:
    """Translate a ``.mfbak`` codec failure into the restore path's refusal — the single seam, so both
    the header read and the decrypt word it once and order the arms once.

    ``BackupKeyMismatch`` is a SUBCLASS of :class:`BackupCodecError`, so it must be separated here or it
    reads as a generic bad archive. :func:`_verify_archive_blocking` keeps that distinction in its own
    ordered arms and the two paths must not disagree about it. It is reachable despite the fingerprint
    precheck: ``archive_key_id`` reads the header, ``decrypt_stream`` re-reads it, and an archive
    replaced between those two reads authenticates against a key the precheck already approved. Telling
    that operator "the archive did not verify" would point at the bytes when the key is the subject."""
    if isinstance(exc, BackupKeyMismatch):
        return BackupError("verify", f"KEY_MISMATCH: {safe_exc(exc)}")
    return BackupError("verify", _DECRYPT_REFUSAL.format(reason=safe_exc(exc)))


async def run_restore(
    archive_path: str,
    *,
    dest_store_path: str | Path | None,
    store_settings: object,
    config_dest: str | Path | None = None,
    max_age_seconds: float | None = None,
    posture: HopPosture | None = None,
) -> RestoreResult:
    """Restore a ``.mfbak`` archive's store member to ``dest_store_path`` (ADR 0049's missing half; the
    primitive ADR 0048's cold seed consumes).

    ``max_age_seconds`` refuses an archive taken longer ago than that, or one whose manifest does
    not say when, before anything is written (BACKLOG #2614). ``None`` checks no age: the
    ``restore`` CLI passes its limit unless the operator gave ``--allow-old-archive``.

    Resolves the store's decrypt-capable keyring exactly as :func:`run_restore_verify` does (active +
    retired, AC-5 "incl. retired keys"), then decrypts the archive ONCE and verifies the extracted
    ``store.db`` — ``integrity_check`` plus the manifest row-count compare, the same checks
    :func:`run_restore_verify` runs — before handing those exact bytes to the destination. All heavy work
    runs off the event loop.

    **It never overwrites** an existing destination (see :func:`_refuse_existing_destination`).

    ``config_dest`` additionally restores the archive's ``config/`` bundle into that directory. It is a
    **refusal**, not a no-op, when the archive carries no config member: an operator who asked for the
    config back and silently got an empty directory would believe the config was restored. The bundle is
    written AFTER the store, so a member aimed at the store's own path would overwrite it: that is
    refused before the store is extracted (see :func:`_refuse_colliding_config_members`), as is a
    ``config_dest`` sitting under ``dest_store_path`` (:func:`_refuse_config_dest_under_the_store`).

    ``dest_store_path=None`` with a ``config_dest`` restores ONLY the config bundle of a CONFIG-ONLY
    archive, which carries no store (vault BACKLOG #5233); an archive that carries one is refused
    there. See :func:`_restore_blocking`.

    **There is deliberately no ``allow_unencrypted`` here**, as on :func:`run_restore_verify`
    (BACKLOG #5818 removed it there too). It carried such a
    parameter and nothing ever set it: the CLI documented in a comment that it withheld it on purpose,
    so the refusal's own remedy (*"set [backup].allow_unencrypted"*) named a setting this path does not
    read — a prescription an operator would have followed to no effect. The parameter is gone and the
    refusal now says the true thing: a plaintext archive restores only on a box with no store key.

    ``posture`` is the caller's, for the Vault hop the key resolve can dial, as on
    :func:`run_restore_verify`. ``None`` counts as enforcing on that hop; the ``restore`` command
    passes none.

    Unlike :func:`run_restore_verify`, the keyring resolves on the loop (vault BACKLOG #5888): the
    ``restore`` command is the one caller, and nothing else runs on its loop, so a slow key provider
    holds up only the restore it would hold up anyway."""
    keys = _decrypt_keyring(store_settings, posture=posture)
    return await asyncio.to_thread(
        _restore_blocking,
        archive_path=archive_path,
        dest_store_path=Path(dest_store_path) if dest_store_path is not None else None,
        config_dest=Path(config_dest) if config_dest is not None else None,
        keys=keys,
        max_age_seconds=max_age_seconds,
    )


def _restore_blocking(
    *,
    archive_path: str,
    dest_store_path: Path | None,
    config_dest: Path | None,
    keys: list[bytes],
    max_age_seconds: float | None,
) -> RestoreResult:
    """The off-loop half of :func:`run_restore`: refuse -> decrypt -> extract -> verify -> place. Raises
    :class:`BackupError` with the failing ``kind`` (``archive``/``destination``/``verify``/``restore``,
    ``age`` for an archive past ``max_age_seconds`` and ``age_undated`` for one whose age is not
    known (BACKLOG #2614), and ``cleanup`` for the one
    failure that follows a whole restore -- see below).

    It runs the verify's checks itself rather than calling :func:`_verify_archive_blocking` first, for
    two reasons. A .mfbak archive is the size of the store, so a verify pass followed by a restore pass
    would decrypt and extract every byte TWICE on the one path where an operator is already waiting. And
    the verify owns its own temp dir, so the file it checked is deleted and a second, unchecked
    extraction is what would reach the destination — here the bytes checked are the bytes placed.

    **Nothing this function publishes survives its own failure.** Everything it writes to the
    destination is removed on any exception after the store is placed, so a failed restore leaves the
    destination as it found it and the operator can simply run the command again — rather than meeting
    the never-overwrite refusal on the retry and having to delete a PHI-bearing file by hand. The
    cleanup runs AFTER the staging directory's teardown and removes only the paths this restore
    recorded writing (:func:`_discard_partial_restore`), so it cannot reach the staging directory, or
    a leftover of it the teardown could not remove, or anything else that shares the destination's
    parent.

    **A restore that is whole is never rolled back, whatever happens after it.** The one thing that
    runs after the config bundle lands is the staging directory's own teardown (:meth:`_Staging.release`,
    BACKLOG #5617), and its removal can fail: on Windows an antivirus scanner or the indexer holding
    the just-written store open. The teardown then empties what it can in place and leaves the
    directory marked for the next sweep. That is a leftover, not a restore to undo -- undoing it would
    delete a placed, verified store to answer a directory that could not be deleted. Where a file in
    it could not be emptied, as the extracted store hard-linked to the placed one cannot be, it raises
    :class:`RestoreCleanupError` (kind ``cleanup``) naming the directory and carrying the whole
    restore's result, with the store and bundle intact; where
    every file was emptied, it returns the result and the teardown logs the empty leftover.

    **``dest_store_path`` is ``None`` only for a CONFIG-ONLY archive's bundle (vault BACKLOG #5233).**
    A server-DB store's archive carries no store, so ``--to`` has nothing to name, and the refusal that
    meets ``--to`` on such an archive used to offer ``--config-to``, an option of this same command that
    reached the same refusal first. With ``config_dest`` alone, the archive is decrypted under the
    same key, downgrade and size checks, its manifest is read, the age refusal applies, and then only
    its config bundle is extracted, under every check :func:`_extract_config_members` applies. An
    archive that carries a store is refused on this route, at its first tar member where the store
    leads it (:class:`_StoreMemberGuard`), and after the decrypt in any case, by the store member
    itself: its store is the restore. One whose manifest does not mark it config-only is refused
    there too. One whose manifest marks it config-only while it carries a store is refused as
    malformed on both routes once the manifest is read. Where its store leads the tar, the guard
    on the config-only route refuses it before the manifest is read and sends the operator to
    ``--to``, which then refuses it as malformed, so the two routes end in that refusal rather
    than sending the operator back and forth."""
    import sqlite3

    from messagefoundry.store.store import (
        _secure_file,
        forget_store_salt,
        newest_audit_time,
        write_restore_marker,
    )

    # Where the staging directory goes: beside the store, or on the config-only route beside the
    # bundle's directory, for the same reason (the decrypted archive stays on the destination volume).
    anchor = dest_store_path if dest_store_path is not None else config_dest
    if anchor is None:
        raise BackupError("destination", RESTORE_NEEDS_A_DESTINATION)
    if not Path(archive_path).is_file():
        raise BackupError("archive", f"no archive at {archive_path}")
    _refuse_existing_destination(dest_store_path, config_dest)

    # Key precheck BEFORE any decrypt, and the same ASVS 5.2.3 downgrade guard the verify applies: with a
    # store key configured, a PLAINTEXT archive is a downgrade signal (an attacker swapping the
    # AEAD-sealed archive for an unauthenticated one), not an archive to restore.
    encrypted = _looks_encrypted(archive_path)
    key_id: str | None = None
    match_key: bytes | None = None
    if encrypted:
        # The header read is already a codec operation: a .mfbak whose magic survived but whose version
        # or JSON header did not fails HERE, one step before the decrypt, and must refuse the same way.
        try:
            key_id = archive_key_id(archive_path)
        except BackupCodecError as exc:
            raise _codec_refusal(exc) from exc
        if not keys:
            raise BackupError(
                "verify", "archive is encrypted but no store key is configured to decrypt it"
            )
        match_key = _select_decrypt_key(keys, key_id)
        if match_key is None:
            raise BackupError(
                "verify",
                f"KEY_MISMATCH: no resolved key (active or retired) matches archive key_id={key_id}",
            )
    elif keys:
        raise BackupError(
            "verify",
            "KEY_MISMATCH: the archive is plaintext but a store key is configured; refusing to restore "
            "a plaintext archive (possible downgrade). This path has no opt-out: a plaintext archive "
            "restores only on a box with no store key configured.",
        )

    # The config-only route stages in the RESOLVED parent: an unresolved `.` (or `""`) is its own
    # parent, which would stage the decrypted archive inside the bundle's own directory.
    # Absolute and normalized on the store route too: the sweep below tells this run's own
    # directory from a dead run's by comparing the paths it lists under this root with the one
    # `mkdtemp` returned, which `os.path.abspath` makes, so a relative `--to` or one holding `..`
    # must read the same way.
    staging_parent = (
        Path(os.path.abspath(anchor)).parent
        if dest_store_path is not None
        else anchor.resolve().parent
    )
    if dest_store_path is None and staging_parent == anchor.resolve():
        raise BackupError(
            "destination",
            f"--config-to {anchor} is a filesystem root, so there is no directory beside it to stage "
            "the decrypted archive in; choose a directory below it",
        )
    # The directories this call creates, for its staging and for the bundle, read before the first
    # mkdir, so a restore that does not complete removes them again: a refusal that says nothing was
    # written must not leave a new --config-to, or a new ancestor of it or of --to, behind (vault
    # BACKLOG #5233). A directory that was already there is never in this list.
    made_dirs = _missing_dirs(staging_parent, config_dest)
    # The rollback's three facts, kept outside the staging block so the `finally` can read them after
    # it: whether the store was published (before that, every refusal already leaves nothing behind),
    # which config paths this restore created, and whether the restore itself completed. `finally`
    # rather than `except` for the rollback: nothing is caught on its account, so no failure mode is
    # missed -- a cancelled or interrupted restore rolls back too.
    #
    # `completed` flips on the LAST LINE INSIDE the staging block, before the staging directory is
    # torn down. A flag set after the teardown would read a failed teardown as a failed restore and
    # roll back a store that was placed, verified and published -- the one outcome worse than the
    # leftover it was reporting. So a teardown that leaves the directory is reported, never rolled
    # back.
    published = False
    completed = False
    store_removed = False
    rolled_back = False
    # What the staging teardown must neither unlink nor truncate: the staged store, while it is
    # or may become a name for the placed one (set just before the placement, and unset or given
    # an empty reason, which unspares it, on every path that finds it no such name).
    # A spare marker beside it records that for every later teardown and sweep too (BACKLOG #5617).
    spared_item: Path | None = None
    spared_reason = _SPARE_RESTORED
    config_written: list[Path] = []
    # Set where the restore completes, so a teardown that fails after it can still hand the
    # caller what was restored (BACKLOG #5097).
    result: RestoreResult | None = None
    try:
        # Stage on the DESTINATION volume, not the system temp dir: the extracted store is then placed
        # by a hard link rather than a second multi-GB copy, and the decrypted PHI never lands on a
        # shared temp volume that may be less protected than the store's own.
        #
        # "Less protected than the store's own" is a claim about the VOLUME, and it does not carry to
        # the files. `_open_staging` refuses a directory that did not come out owner-only: `mkdtemp`
        # restricts it on POSIX, and on Windows under Python 3.13+ writes its own protected DACL
        # (SYSTEM, Administrators, OWNER RIGHTS -- measured on 3.14.6) rather than inheriting the
        # parent's. The files staged inside it are the whole decrypted archive and, on the store
        # route, the whole extracted store. Both can be full-body PHI at rest (docs/PHI.md section
        # 3), the archive on the config-only route too when a store-carrying archive is decrypted whole before it is refused, and an archive can also
        # carry a config bundle that holds secrets. So each is handed to the store's own `_secure_file` the
        # moment it exists and before its first byte is written. Best-effort and non-fatal, per that
        # primitive's contract.
        # The file `_place_restored_store` PUBLISHES gets the store-trio rule instead (ADR 0183 Wave 0b).
        # archive.tar and extracted_store.db keep what `_secure_file` leaves; its docstring states
        # what that is on Windows (ADR 0163). A hard-linked placement then shares the published DACL. ADR 0163 records it.
        #
        # Staged under the backup's and verify's lock-and-sweep, not in a `TemporaryDirectory`
        # (BACKLOG #5617). That `__exit__` raised when one unlink was refused (on Windows, a scanner
        # holding the extracted store open) and left the whole decrypted archive behind, with no
        # later run that would ever remove it. `release` never raises; a directory it cannot remove
        # has its files emptied where they can be, keeps its lock file and marker, and the next
        # restore, backup or verify that sweeps this directory removes it. `_open_staging` makes
        # `staging_parent`, inside the `try`, so the `finally` removes what that made before it
        # failed.
        try:
            work = _open_staging(staging_parent, _RESTORE_STAGING_PREFIX, secure=True)
        except StagingNotPrivateError as exc:
            # Its own words, not `_open_staging`'s: that text names the backup's and verify's
            # settings, none of which moves a restore's staging directory.
            left = "" if exc.removed else " (empty, could not be removed; delete it)"
            raise BackupError(
                "destination",
                f"the restore's staging directory {exc.path} did not come out owner-only{left}, "
                "so nothing was decrypted there. Choose a --to or --config-to on a volume that "
                "keeps a directory's mode or ACL",
            ) from exc
        except OSError as exc:
            # The staging directory itself could not be made (an unwritable parent, say), so
            # nothing was decrypted or written: a refusal line, not a traceback.
            raise BackupError("destination", _staging_refusal(staging_parent, anchor, exc)) from exc
        staging = work.path
        try:
            # Before the decrypt, so a dead run's plaintext is gone before this one needs the space.
            _sweep_abandoned_staging(staging_parent, owner=work.owner(), own=staging)
            tar_path = staging / "archive.tar"
            with open(archive_path, "rb") as raw_src, open(tar_path, "wb") as tar_fh:
                src = _HashingReader(raw_src)
                _secure_file(tar_path)
                # On the config-only route a store-carrying archive is refused at its first tar
                # member, not after the whole store is decrypted beside --config-to only to be
                # refused after it; the checks after the decrypt stay the authority (vault BACKLOG
                # #5233).
                guard = _StoreMemberGuard(tar_fh) if dest_store_path is None else None
                dst: BinaryIO = cast(BinaryIO, guard) if guard is not None else tar_fh
                if match_key is not None:
                    # A failed GCM tag is the point of the AEAD framing, so it is an ORDINARY outcome
                    # here, not a bug: refuse the way the destination check does rather than escape as
                    # a codec exception. Narrowed to the codec's own type so an OSError stays an
                    # OSError.
                    #
                    # Capped for the same ASVS 5.2.3 reason as the verify path's call: this decrypt is
                    # the first thing to write into the staging dir, so an oversized archive is refused
                    # before `_extract_member`'s per-member cap is ever reached. The staging dir is on
                    # the DESTINATION volume here, which makes the bound matter more than it does on
                    # verify -- an unbounded decrypt would fill the very volume the restored store is
                    # about to land on. POST-AUTHENTICATION, like the verify site: see
                    # _MAX_RESTORE_PLAINTEXT_BYTES.
                    try:
                        decrypt_stream(
                            cast(BinaryIO, src),
                            dst,
                            match_key,
                            max_plaintext_bytes=_MAX_RESTORE_PLAINTEXT_BYTES,
                        )
                    except BackupCodecError as exc:
                        raise _codec_refusal(exc) from exc
                else:
                    # The plaintext (no-key box) branch carries the SAME bound, and did not: it was a
                    # bare `copyfileobj` while `_MAX_RESTORE_PLAINTEXT_BYTES` said of itself that it
                    # "moves the bound to the first write". It is the branch that needs the bound most,
                    # because it has no AEAD tag to fail on first -- a forged archive is simply copied.
                    # `_copy_capped` counts the streamed bytes, which is the enforcement.
                    _copy_capped(
                        src,
                        dst,
                        "plaintext archive",
                        _MAX_RESTORE_PLAINTEXT_BYTES,
                        BackupError(
                            "verify",
                            "the plaintext archive exceeds the restore staging cap "
                            f"({_MAX_RESTORE_PLAINTEXT_BYTES} bytes); refusing to fill the "
                            "destination volume",
                        ),
                    )
                if guard is not None:
                    guard.finish()

            # `_read_manifest_from_tar` reports every way the manifest can be unusable -- absent, a
            # directory, over the cap, not UTF-8, not JSON, not an object -- as `tarfile.TarError`
            # (see its comment), so one arm covers the set here and the verify path's existing
            # `TarError` arm covers it there. Unguarded, a forged archive left this path as a CLI
            # traceback from the last-resort excepthook instead of the refusal every other archive
            # fault here gets; translating at this site alone left `restore-verify` with the
            # traceback.
            try:
                manifest = _read_manifest_from_tar(tar_path)
            except (tarfile.TarError, OSError) as exc:
                raise BackupError(
                    "restore", f"archive manifest could not be read: {safe_exc(exc)}"
                ) from exc
            config_only = bool(manifest.get("config_only"))
            # The members themselves, then the manifest's word, on BOTH routes and by one check. A
            # manifest that says config-only over an archive that carries a store is malformed:
            # each route used to send the operator to the other, `--to` trusting the manifest and
            # `--config-to` the member (vault BACKLOG #5233). Neither restores it, store dropped or
            # bundle dropped. On the config-only route `_StoreMemberGuard` can still meet a store
            # that leads the tar before the manifest is read; it sends the operator to `--to`,
            # which then refuses here.
            # Read only where the answer is used: a store route that is not config-only finds a
            # missing or non-file store member in `_extract_member` anyway.
            carries_store = (config_only or dest_store_path is None) and _tar_has_member(
                tar_path, _STORE_MEMBER
            )
            if config_only and carries_store:
                raise BackupError("restore", _CONTRADICTORY_ARCHIVE_REFUSAL)
            if dest_store_path is None:
                if carries_store:
                    raise BackupError("destination", _CARRIES_A_STORE_REFUSAL)
                if not config_only:
                    # No store, and no word that there should be none: neither route restores it,
                    # so the refusal does not send the operator to --to.
                    raise BackupError(
                        "restore",
                        "the archive's manifest does not mark it CONFIG-ONLY, yet it carries no "
                        f"{_STORE_MEMBER}; refusing to restore it on either route",
                    )
                # The age refusal binds here too: an old bundle brings back old credentials and old
                # router and handler code, and --max-age-days / --allow-old-archive say what they
                # say on every route (BACKLOG #2614).
                archive_created_at = _manifest_time(manifest)
                if max_age_seconds is not None:
                    _refuse_an_old_archive(
                        archive_created_at=archive_created_at,
                        last_audit_at=None,
                        max_age_seconds=max_age_seconds,
                        now=time.time(),
                        config_only=True,
                    )
                # `published` before the first write, as the store route sets it once the store is
                # placed: from here a failure leaves files this restore made, and the `finally`
                # removes exactly the ones `config_written` records.
                published = True
                config_files = _restore_config_members(tar_path, anchor, written=config_written)
                result = RestoreResult(
                    archive_path=archive_path,
                    store_path=None,
                    store_bytes=0,
                    row_counts={},
                    encrypted=encrypted,
                    key_id=key_id,
                    config_dir=str(anchor),
                    config_files=config_files,
                    archive_sha256=src.digest.hexdigest(),
                    archive_created_at=archive_created_at,
                )
                # The restore is whole from here, as on the store route below.
                completed = True
                return result
            if config_only:
                raise BackupError(
                    "restore",
                    "this is a CONFIG-ONLY archive (a server-DB store's backup is DBA-delegated, "
                    "BACKLOG #52) — it carries no store to restore; restore the database from the "
                    "DBA's own backup, and restore the config bundle with this command's "
                    "--config-to <dir> and no --to",
                )
            # Before the store is extracted, let alone published: a config member aimed at the store's
            # own path is a destination refusal, and finding it here costs neither the extract nor a
            # restore that half-finished (BACKLOG #1717).
            if config_dest is not None:
                _refuse_colliding_config_members(tar_path, dest_store_path, config_dest)

            try:
                # The BOUNDED extractor: its declared-size and streamed-byte caps are what keep a
                # forged archive from exhausting the staging dir (ASVS 5.2.3). `secure` locks the
                # extracted store to its owner before the first byte lands (see the block comment
                # above the staging directory).
                snap = _extract_member(tar_path, _STORE_MEMBER, staging, secure=True)
            except tarfile.TarError as exc:
                raise BackupError("restore", safe_exc(exc)) from exc
            if snap is None:
                raise BackupError("restore", f"archive has no {_STORE_MEMBER} member to restore")

            row_counts = _verify_extracted_store(snap, manifest)
            # BACKLOG #2614: when the archive was taken, and its newest audit row, read from the
            # checked bytes. Both feed the age refusal, the restore marker and the summary.
            archive_created_at = _manifest_time(manifest)
            try:
                last_audit_at = newest_audit_time(snap)
            except sqlite3.Error as exc:
                raise BackupError("restore", _sqlite_error_reason(exc)) from exc
            if max_age_seconds is not None:
                _refuse_an_old_archive(
                    archive_created_at=archive_created_at,
                    last_audit_at=last_audit_at,
                    max_age_seconds=max_age_seconds,
                    now=time.time(),
                )
            # ADR 0196 (C+): the restored store must not seal a single value under the archive's data
            # sub-key. That key's persisted count is the archive's, which may trail the key's real use
            # -- the primary kept sealing after the backup, and the ADR 0048 cold seed can run beside
            # it. Dropping the salt here, after the checks and before the store is placed, makes a
            # salt-binding first open mint a new salt and so a new key. An open that binds none, at
            # least under `[store].aad_bind = false`, still seals under the DEK with the archive's
            # count, so this requirement is not met there. forget_store_salt names those opens and
            # says why old values open as before; nothing about the key the DR site must hold
            # changes.
            try:
                dropped = forget_store_salt(snap)
            except sqlite3.Error as exc:
                raise BackupError("restore", _sqlite_error_reason(exc)) from exc
            if dropped and "store_salt" in row_counts:
                # The counts were taken to check the archive; the summary reports the placed store.
                row_counts = {**row_counts, "store_salt": 0}
            # BACKLOG #2614: the archive's accounts, password hashes, roles, factors and sessions
            # come back as they were. Mark the store so its first engine start ends every session
            # and records the restore (`MessageStore.consume_restore_record`). Written after the
            # checks, like the salt drop, so the bytes checked are the archive's; the marker is
            # this restore's own row.
            archive_sha256 = src.digest.hexdigest()
            try:
                sessions_revoked = write_restore_marker(
                    snap,
                    archive_sha256=archive_sha256,
                    archive_created_at=archive_created_at,
                    last_audit_at=last_audit_at,
                    restored_at=time.time(),
                )
            except sqlite3.Error as exc:
                raise BackupError("restore", _sqlite_error_reason(exc)) from exc
            row_counts = {**row_counts, "restore_marker": 1}
            # The second read of the store's names, while nothing is placed; its docstring says why
            # and what it misses.
            _refuse_taken_store_names(dest_store_path)
            # The exclusive create sits OUTSIDE the rollback on purpose: a lost create race raises
            # FileExistsError, and the file then at the destination belongs to the winner -- deleting
            # it would turn a refusal into the unrecoverable overwrite the refusal exists to prevent.
            # `published` flips only once the store at `dest_store_path` is one THIS call made.
            # The staged store is marked spared just BEFORE the placement's link can make it a
            # second name for the restored store, so no crash point leaves that name unmarked for a
            # later sweep's fail-safe, and unspared before a copy placement, which makes it no
            # such name (BACKLOG #5617). A marker that cannot be written, or removed before a copy,
            # refuses the placement while nothing is placed yet. `published` flips the moment the
            # link or the copy lands, so a placement that raises after that is rolled back like any
            # later failure, and the staged store stays spared while it is a name for that file.

            def _placed() -> None:
                nonlocal published
                published = True

            copying = False

            def _before_copy() -> None:
                nonlocal copying
                _unspare_before_copy(snap)
                copying = True

            spared_item = snap
            try:
                try:
                    store_bytes, linked = _place_restored_store(
                        snap,
                        dest_store_path,
                        before_link=lambda: _spare_before_link(snap),
                        before_copy=_before_copy,
                        on_placed=_placed,
                    )
                except BaseException:
                    if copying and published:
                        # The file at --to is the copy this placement created, never a second
                        # name for the staged store, whatever a same-file test that cannot answer
                        # would keep it as; its marker went before the copy.
                        spared_item = None
                    elif not (
                        _still_there(dest_store_path) and _names_same_file(snap, dest_store_path)
                    ):
                        spared_item, spared_reason = _unspare(snap)
                    raise
            except FileExistsError as exc:
                raise BackupError(
                    "destination", _OVERWRITE_REFUSAL.format(path=dest_store_path)
                ) from exc
            except OSError as exc:
                raise BackupError("destination", safe_exc(exc)) from exc
            published = True
            if not linked:
                spared_item = None  # its marker went before the copy (`_unspare_before_copy`)
            # The staged name goes at once: placed by a hard link, it is a second name for the
            # restored store, and the teardown's fail-safe must never be handed it. It refuses a
            # file with two links, but a volume that hard-links and reports one link would have
            # it truncate the restored store itself. Placed by a copy, it is a second plaintext
            # copy with no further use. Where the unlink is refused (a scanner holding it) after a
            # link placement, it stays spared, by the marker written above, which every later
            # teardown and sweep reads as well as this run's, rather than left to the link count
            # or to a same-file test that volume could answer wrongly.
            try:
                snap.unlink()
            except OSError as exc:
                log.warning(
                    "could not remove the staged copy %s of the placed store: %s",
                    snap,
                    safe_exc(exc),
                )
            else:
                # The name is gone, so its marker spares nothing even where it will not clear.
                _clear_spare_marker(snap, level=logging.WARNING)
                spared_item = None

            # The config bundle is written AFTER the store, and every way it can fail used to leave
            # the store published anyway: a refused member name, a cap, a collision, an archive with
            # no config member at all. The operator then had a reported failure, a PHI-bearing store
            # at the destination, and a retry blocked by the never-overwrite refusal -- with a manual
            # delete the only way forward. `_place_restored_store` already guards its own half this
            # way; the `finally` below is the missing sibling, and `config_written` is what it reads.
            config_files = 0
            if config_dest is not None:
                config_files = _restore_config_members(
                    tar_path, config_dest, written=config_written
                )
            result = RestoreResult(
                archive_path=archive_path,
                store_path=str(dest_store_path) if dest_store_path is not None else None,
                store_bytes=store_bytes,
                row_counts=row_counts,
                encrypted=encrypted,
                key_id=key_id,
                config_dir=str(config_dest) if config_dest is not None else None,
                config_files=config_files,
                archive_sha256=archive_sha256,
                archive_created_at=archive_created_at,
                last_audit_at=last_audit_at,
                sessions_revoked=sessions_revoked,
            )
            # The restore is whole from here. Nothing after this line may roll it back.
            completed = True
        except BaseException as exc:
            if published and dest_store_path is not None:
                # The placed store goes before the teardown, not with the rest of the rollback
                # after it: hard-linked to the staged one, it keeps that file at two links, which
                # the teardown's fail-safe never truncates, and the rollback would then leave the
                # staged name as the one full copy. Once this unlink succeeds the rollback must not
                # unlink that path again: through the teardown it is free, and a file there by the
                # time the rollback runs is another restore's, which won the exclusive create.
                try:
                    dest_store_path.unlink(missing_ok=True)
                    store_removed = True
                except OSError as unlink_exc:
                    log.warning(
                        "could not remove the partially restored store at %s: %s",
                        dest_store_path,
                        safe_exc(unlink_exc),
                    )
            if spared_item is None or not spared_reason:
                pass  # nothing spared, or already unspared above
            elif store_removed:
                # Once the placed store is gone the staged copy is the only one, so it is unspared,
                # on disk too, and the teardown removes or empties it on its own retry schedule. A
                # marker that will not say so is overridden for this run by an empty reason.
                spared_item, spared_reason = _unspare(spared_item)
            elif _drop_staged_name(spared_item):
                spared_item = None
            elif not published:
                # The placement raised before its link or copy landed, and whether the staged name
                # is a name for the file at --to, which is not this restore's, could not be told:
                # it stays spared as it is, under the reason already written.
                pass
            else:
                # The rollback could not remove the placed store, so the staged name stays a name
                # for it, and once the operator deletes that store it is the only decrypted copy.
                # Relabelled where the write lands, and reported; a sweep spares it only while its
                # marker reads anything but `released`. The refusal below names it through the
                # teardown's leftover.
                spared_reason = _SPARE_ROLLBACK_FAILED
                _record_spare(spared_item, spared_reason)
                log.error(
                    "the failed restore's rollback could not remove the placed store at %s, so "
                    "the staged copy %s, a second name for it, is kept unemptied; it still holds "
                    "the decrypted store once that store is deleted: delete both by hand",
                    dest_store_path,
                    spared_item,
                )
            leftover = work.release(spared=_spare_of(spared_item, spared_reason))
            # The rest of the rollback runs here, after the teardown and before the refusal is
            # worded, so the refusal states what the rollback left rather than what it might.
            left_at_dest = False
            if published:
                rolled_back = True
                left_at_dest = _finish_rollback(
                    dest_store_path, store_removed, config_written, spared_item, spared_reason
                )
            if left_at_dest:
                kept = _kept_store(dest_store_path)
                leftover = kept if leftover is None else f"{leftover}. Separately, {kept}"
            refusal: BaseException = exc
            if isinstance(exc, OSError):
                # A refusal already leaving a `with` block, found in the chain: an OSError raised on
                # its way out (a close-time flush on a full volume) would otherwise replace it.
                # With no refusal behind it the OSError is the failure itself, such as a full
                # volume mid-decrypt: a refusal line rather than a traceback, on both routes; the
                # `finally` still rolls back what was published.
                refusal = _refusal_in_flight(exc) or BackupError(
                    "restore", f"the restore failed: {safe_exc(exc)}"
                )
            if leftover is not None:
                if isinstance(refusal, BackupError):
                    joined = join_before_checks(
                        str(refusal).rstrip("."), ". Separately, ", leftover
                    )
                    if not _split_checks(joined)[1]:
                        # A sentence the CLI can append its own remedy to, such as the age hint.
                        joined = f"{joined.rstrip('.')}."
                    refusal = BackupError(refusal.kind, joined)
                else:
                    _note_leftover(exc, leftover)
            if refusal is exc:
                raise
            raise refusal from exc
        finally:
            # A `finally` rather than an `else`, because the config-only route returns from inside
            # the `try`. On the exception path `release` already ran above and this returns None,
            # so a restore that completed is what normally reaches the report below. The store and
            # bundle are intact; what is left is the staging directory, which its own remover
            # could not delete. A BackupError of a kind of its own, carrying the result, so the
            # CLI reports what was restored and then the leftover, never a failed restore
            # (BACKLOG #5097). The outer `finally` sees `completed` and leaves the restore alone.
            # Where the handler above raised before its own release, this release is the first,
            # and the restore did not complete: its leftover is noted on that failure instead.
            # The release runs in a `finally` of its own: an interrupt during the retry's sleeps
            # must not skip it, and an unfinished retry leaves the name spared.
            try:
                if completed and spared_item is not None and _drop_staged_name(spared_item):
                    spared_item = None
            finally:
                leftover = work.release(spared=_spare_of(spared_item, spared_reason))
            if leftover is None:
                pass
            elif not completed or result is None:
                # Not logged again here: the staging teardown already logged this leftover at
                # ERROR, as it does every one it returns. Noted on the failure for a caller that
                # reads notes; no CLI arm prints one.
                in_flight = sys.exception()
                if in_flight is not None:
                    _note_leftover(in_flight, leftover)
            else:
                intact: list[str] = []
                if dest_store_path is not None:
                    intact.append(f"the restored store at {dest_store_path}")
                if config_dest is not None:
                    intact.append(f"the config bundle at {config_dest}")
                raise RestoreCleanupError(
                    join_before_checks(
                        f"the restore completed, but {leftover}",
                        ". ",
                        f"Intact: {', and '.join(intact)}. Do not re-run the restore; the "
                        "destination is now in use.",
                    ),
                    result=result,
                )
    finally:
        if published and not completed and not rolled_back:
            # Only where the staging block's own handler did not reach its rollback. What it
            # leaves at --to is noted on the failure, as the handler's refusal would name it.
            rolled_back = True
            if _finish_rollback(
                dest_store_path, store_removed, config_written, spared_item, spared_reason
            ):
                in_flight = sys.exception()
                if in_flight is not None:
                    in_flight.add_note(_kept_store(dest_store_path))
        if not completed:
            # After the staging directory's own teardown and the rollback, so each is empty again.
            _remove_made_dirs(made_dirs)

    # Only a completed restore gets here, and the completion set the result.
    return result


def _staging_refusal(parent: Path, anchor: Path, exc: OSError) -> str:
    """The refusal for a restore that could not make ``parent``, or its staging directory in it."""
    return (
        f"could not create {parent}, or the restore's staging directory in it ({safe_exc(exc)}). "
        f"The restore stages the decrypted archive there, beside {anchor}, so that directory must "
        "exist or be creatable, and be writable. Nothing was decrypted"
    )


def _kept_store(dest_store_path: Path | None) -> str:
    """What a failed restore says of a placed store its rollback could not remove."""
    return (
        f"the partially restored store at {dest_store_path} could not be removed: delete it by "
        "hand, or a retry refuses to overwrite it"
    )


def _refusal_in_flight(exc: BaseException) -> BackupError | None:
    """The first :class:`BackupError` in ``exc``'s ``__context__`` chain, or ``None``."""
    seen: set[int] = set()
    link = exc.__context__
    while link is not None and id(link) not in seen:
        if isinstance(link, BackupError):
            return link
        seen.add(id(link))
        link = link.__context__
    return None


def _missing_dirs(*paths: Path | None) -> list[Path]:
    """Each of ``paths`` that is not ``None``, and each of their ancestors, that does not exist yet,
    resolved and deepest first: what a ``mkdir(parents=True)`` of each is about to create."""
    missing: set[Path] = set()
    for path in paths:
        if path is None:
            continue
        probe = path.resolve()
        while probe != probe.parent and not probe.exists():
            missing.add(probe)
            probe = probe.parent
    return sorted(missing, key=lambda p: len(p.parts), reverse=True)


def _remove_made_dirs(dirs: list[Path]) -> None:
    """Remove the directories :func:`_missing_dirs` recorded, deepest first, each only while it is
    empty. Best-effort, like :func:`_discard_partial_restore`, because it runs while a failure is
    already propagating. A directory that holds something stays, and so do its ancestors, because
    ``rmdir`` refuses each of them in turn."""
    for path in dirs:
        # A path the mkdir never got to (an ancestor is a regular file, say) is not a directory,
        # and there is nothing of this restore's to remove or to report there.
        if not path.is_dir():
            continue
        try:
            path.rmdir()
        except FileNotFoundError:
            continue
        except OSError as exc:
            log.warning("left the directory %s this restore created: %s", path, safe_exc(exc))


class _StoreMemberGuard:
    """Writes the decrypted tar through to ``raw``, and refuses before any of it lands when its first
    member is the store (vault BACKLOG #5233). Used only on the config-only route, where a
    store-carrying archive is refused anyway: the backup writes the store first, so this catches it
    at the first frames instead of after a multi-GB decrypt. The member scan after the decrypt stays
    the authority, for an archive that puts its store anywhere else.

    It HOLDS every write until :data:`_GUARD_HEAD_BYTES` have arrived (or :meth:`finish` is called
    at the end of a shorter stream), then reads the first member from them with :mod:`tarfile`, not
    from the first 512-byte block, because ``tar.add`` can open with a PAX extended header that
    carries the member's real name (measured on Windows). Holding is what makes "before any of it
    lands" true whatever frame size the archive was sealed with. A head that does not parse is left
    to the checks after the decrypt.

    It offers :meth:`write` and :meth:`finish` and nothing else, so any other file method raises
    ``AttributeError``. It once forwarded the rest to the raw file, which would answer without the
    held bytes: ``writelines`` would land bytes past the check, and ``tell`` would report a position
    short of what was written. Nothing called them: the decrypt and the plaintext copy only write."""

    def __init__(self, raw: BinaryIO) -> None:
        self._raw = raw
        self._held: list[bytes] = []
        self._held_bytes = 0
        self._released = False

    def write(self, data: bytes) -> int:
        if self._released:
            return self._raw.write(data)
        self._held.append(bytes(data))
        self._held_bytes += len(data)
        if self._held_bytes >= _GUARD_HEAD_BYTES:
            self._release()
        return len(data)

    def finish(self) -> None:
        """Check and write what is still held: the end of a stream shorter than the head."""
        if not self._released:
            self._release()

    def _release(self) -> None:
        self._released = True
        head = b"".join(self._held)
        self._held = []
        if _first_member_name(head) == _STORE_MEMBER:
            raise BackupError("destination", _CARRIES_A_STORE_REFUSAL)
        self._raw.write(head)


def _first_member_name(head: bytes) -> str | None:
    """The name of the first member of the tar that ``head`` opens, or ``None`` if it does not parse."""
    try:
        with tarfile.open(fileobj=io.BytesIO(head), mode="r:") as tar:
            first = tar.next()
    except (tarfile.TarError, OSError, ValueError) as exc:
        # The type alone, never the message: these bytes are decrypted archive content, and a
        # parse error's message is not known never to quote them.
        log.debug(
            "the config-only restore could not read the decrypted tar's first member (%s); the "
            "checks after the decrypt decide whether it carries a store",
            type(exc).__name__,
        )
        return None
    return None if first is None else first.name


def _tar_has_member(tar_path: Path, name: str) -> bool:
    """Does the tar at ``tar_path`` carry a member of exactly ``name``, of any type? Looked up the
    way :func:`_extract_member` looks the store up, which refuses a member of that name that is not
    a regular file rather than read it as absent, so the two cannot disagree (vault BACKLOG
    #5233)."""
    try:
        with tarfile.open(tar_path, "r:") as tar:
            tar.getmember(name)
    except KeyError:
        return False
    except (tarfile.TarError, OSError) as exc:
        raise BackupError("restore", safe_exc(exc)) from exc
    return True


#: How much of the decrypted tar :class:`_StoreMemberGuard` reads its first member from: room for a
#: PAX extended header and the header after it, many times over.
_GUARD_HEAD_BYTES = 64 * 1024


#: A restore given neither destination (vault BACKLOG #5233). The CLI checks it before it loads
#: any settings; this primitive refuses it for every other caller.
RESTORE_NEEDS_A_DESTINATION = (
    "a restore needs --to <new store path>, or --config-to <dir> alone for a CONFIG-ONLY "
    "archive's config bundle"
)

#: The config-only route's refusal of an archive that carries a store (vault BACKLOG #5233).
_CARRIES_A_STORE_REFUSAL = (
    "this archive carries a store, so restoring it needs --to <new store path>; --config-to "
    "alone restores only a CONFIG-ONLY archive's config bundle"
)

#: Both routes' refusal of an archive whose manifest marks it config-only over a store member
#: (vault BACKLOG #5233). It names no other route, because each route would send it to the other.
_CONTRADICTORY_ARCHIVE_REFUSAL = (
    f"the archive is malformed: its manifest marks it CONFIG-ONLY, yet it carries a {_STORE_MEMBER} "
    "member; refusing to restore it on either route"
)


def _spare_of(item: Path | None, reason: str) -> dict[str, str]:
    return {} if item is None else {item.name: reason}


def _unspare(item: Path) -> tuple[Path | None, str]:
    """What a restore holds for its teardown once its staged store is spared no longer: nothing
    where :func:`_release_spare_marker` put that on disk, and otherwise the name with an empty
    reason, which unspares it for this run's teardown at least."""
    return (None if _release_spare_marker(item) else item), ""


def _spare_before_link(item: Path) -> None:
    """Mark a restore's staged store spared before the placement's link, or refuse the placement
    while nothing is placed: a link with no marker beside it could, through a crash, leave a
    later sweep's fail-safe a second name for the restored store (BACKLOG #5617)."""
    if not _write_spare_marker(item, _SPARE_RESTORED):
        raise BackupError(
            "destination",
            f"could not record, in {item.parent}, that the staged store must not be removed once "
            "the restored store is placed, so nothing was placed",
        )


def _unspare_before_copy(item: Path) -> None:
    """Unspare a restore's staged store before a copy placement, which makes it no name for the
    placed store, or refuse the placement while nothing is placed: a marker left beside it through
    a crash mid-copy would keep the whole decrypted store from every later sweep."""
    if not _release_spare_marker(item):
        raise BackupError(
            "destination",
            f"could not remove, in {item.parent}, the record that the staged store must not be "
            "removed before copying it into place, so nothing was placed",
        )


def _names_same_file(item: Path, other: Path) -> bool:
    """Whether ``item`` and ``other`` name one file. ``True``, logged, when that is not known: for
    a spare, the safe answer."""
    try:
        return os.path.samefile(item, other)
    except OSError as exc:
        log.warning(
            "could not tell whether %s is a name for %s, so it is kept as one: %s",
            item,
            other,
            safe_exc(exc),
        )
        return True


def _drop_staged_name(item: Path) -> bool:
    """Retry the unlink of a restore's staged store, refused once after placement, on the staging
    teardown's schedule, and remove its spare marker once the name is gone. ``True`` when it is.
    Unlinking a name never empties the store the name shares, whatever the link count reads; the
    teardown is not trusted with the name, because its fail-safe truncates (BACKLOG #5617)."""
    refused: OSError | None = None
    for delay in (0.0, *_STAGING_REMOVE_DELAYS):
        time.sleep(delay)
        try:
            item.unlink(missing_ok=True)
        except OSError as exc:
            refused = exc
            continue
        # The name is gone, so its marker spares nothing even where it will not clear.
        _clear_spare_marker(item, level=logging.WARNING)
        return True
    log.warning(
        "the staged copy %s of the placed store still could not be removed: %s",
        item,
        safe_exc(cast(OSError, refused)),  # the loop runs at least once, and each miss sets it
    )
    return False


def _finish_rollback(
    dest_store_path: Path | None,
    store_removed: bool,
    written: list[Path],
    spared_item: Path | None,
    spared_reason: str,
) -> bool:
    """The rest of a failed :func:`_restore_blocking`'s rollback, run once after its staging
    teardown: :func:`_discard_partial_restore`, never on a placed store the rollback already
    removed, then the staged name a late removal of that store leaves as the only decrypted copy.
    Returns whether the store this restore placed is still at ``dest_store_path``."""
    _discard_partial_restore(None if store_removed else dest_store_path, written)
    left = dest_store_path is not None and not store_removed and _still_there(dest_store_path)
    # Where this second attempt removed the placed store after the teardown had spared the staged
    # name, that name is now the only decrypted copy of it. The rollback finishes the job where it
    # can, and otherwise relabels and reports it.
    if spared_item is None or not spared_reason or dest_store_path is None or store_removed or left:
        return left
    if _drop_staged_name(spared_item):
        log.warning(
            "the failed restore's rollback removed the placed store at %s and its staged copy %s "
            "on a later attempt: neither is left to delete by hand",
            dest_store_path,
            spared_item,
        )
        return left
    # A marker that kept its older reason would mislabel the copy as a name for a store that is
    # gone, so where the relabel fails, removing the directory's `.lock-held` is tried instead
    # (`_record_spare`).
    relabelled = _record_spare(spared_item, _SPARE_ROLLED_BACK)
    log.error(
        "the failed restore's rollback removed the placed store at %s only after its staging "
        "teardown, so the staged copy %s is the only decrypted copy of it, kept unemptied%s: "
        "delete it by hand",
        dest_store_path,
        spared_item,
        "" if relabelled else ", and its marker could not be relabelled",
    )
    return left


def _discard_partial_restore(dest_store_path: Path | None, written: list[Path]) -> None:
    """Remove what a failed :func:`_restore_blocking` published -- the store it placed, then every
    config member and directory it recorded creating, newest first -- so the destination is left as the
    restore found it and the retry is the same command again.

    Only the recorded paths are in scope, and that scope is the whole of the safety argument. An
    earlier draft emptied ``config_dest`` instead, on the reasoning that
    :func:`_refuse_existing_destination` had proved it empty or absent. But that check runs BEFORE the
    staging directory exists, and in the one-directory form (``--to D/store.db --config-to D``, which
    :func:`_refuse_colliding_config_members` defends by name) the staging directory sits INSIDE
    ``config_dest`` -- so "everything in here is ours" deleted the live staging directory out from under
    the restore that was still using it. A ledger of what was written has no such gap: it needs no
    precondition about the directory's contents, and a path nobody recorded is a path nobody deletes.

    The store is unlinked, never overwritten-and-truncated: :func:`_place_restored_store` creates it
    exclusively, so a file at that path when this runs is one the failed restore made. ``config_dest``
    itself is never in the ledger (see :func:`_extract_config_members`). A directory this restore
    created is removed only while empty; one that gained a stranger's file since is kept and logged.

    Best-effort by construction. It runs while an exception is already propagating, so a cleanup error
    must never replace the failure the operator needs to read -- it is logged and swallowed. A restore
    that could not clean up is a worse report, not a different outcome.

    ``dest_store_path`` is ``None`` on the config-only route, which places no store (vault BACKLOG
    #5233), so only the recorded config paths are removed."""
    if dest_store_path is not None:
        try:
            dest_store_path.unlink(missing_ok=True)
        except OSError as exc:
            log.warning(
                "could not remove the partially restored store at %s: %s", dest_store_path, exc
            )
    for path in reversed(written):
        try:
            if path.is_dir() and not path.is_symlink():
                path.rmdir()  # a directory this restore created, and only while it is empty
            else:
                path.unlink(missing_ok=True)
        except OSError as exc:
            log.warning("could not remove the partially restored config member %s: %s", path, exc)


def _compare_row_counts(
    manifest: dict[str, object], row_counts: dict[str, int]
) -> tuple[dict[str, int], str | None]:
    """The manifest's recorded counts, and the reason the snapshot's ``row_counts`` fail the compare
    against them (``None`` when they agree). The one compare both :func:`_verify_in_staging` (the
    archive verify) and :func:`_verify_extracted_store` (restore's pre-place check) run.

    Keyed off the MANIFEST's own tables, not dict equality (BACKLOG #1722 follow-up).
    :func:`_count_tables` derives its table set from the file it is given, so ``row_counts`` reflects
    the snapshot's own schema, which can legitimately be a superset of what an OLDER manifest
    recorded: one written before this table set was widened (or before a later table existed) has
    fewer keys than the archive really has tables. Verifying or restoring an archive taken by an
    earlier build is ordinary (AC-5), so dict equality would refuse every such archive on sight. A
    table the manifest tracked that the snapshot's schema lacks reads as 0, so a manifest count of 0
    for it still agrees and a nonzero one is real data loss. A table the snapshot has that the
    manifest never tracked is not compared at all.

    Because the compare walks the manifest's tables, it reads nothing when the manifest records none
    (``row_counts`` empty or missing), and nothing of the snapshot when the two share no table, the
    case of a snapshot whose schema holds no table at all: every manifest count then reads as 0. A PASS there would certify counts nobody compared, the shape BACKLOG #2186 produced
    when the backup and the verify both counted an empty stand-in, so at least those refuse (BACKLOG
    #5056). A full archive never legitimately has either: its manifest lists every table of its
    store, and even the oldest, four-table manifest names ``messages``. A config-only archive carries
    no snapshot and returns before this compare. A ``row_counts`` that is not a mapping, or a count
    that is not a non-negative integer, refuses too, rather than being coerced (``3.9`` read as
    ``3``) or raising out of the verify."""
    raw_counts = manifest.get("row_counts")
    manifest_counts: dict[str, int] = {}
    if raw_counts is not None and not isinstance(raw_counts, dict):
        return manifest_counts, (
            f"the manifest's row counts are a {type(raw_counts).__name__}, not a mapping of table "
            "to count, so they cannot be compared"
        )
    malformed: list[str] = []
    for table, count in (raw_counts or {}).items():
        # bool is an int subclass, and a float, a string or a null is not a row count.
        if isinstance(count, int) and not isinstance(count, bool) and count >= 0:
            manifest_counts[str(table)] = count
        else:
            malformed.append(str(table))
    if malformed:
        return manifest_counts, (
            f"the manifest's row counts for {sorted(malformed)} are not non-negative integers, so "
            "they cannot be compared"
        )
    if not manifest_counts:
        return manifest_counts, (
            "the manifest records no row counts, so the row-count compare would read nothing; a "
            "full archive's manifest lists every table of its store"
        )
    mismatches = sorted(
        table for table in manifest_counts if row_counts.get(table, 0) != manifest_counts[table]
    )
    if mismatches:
        return manifest_counts, (
            f"row-count mismatch on {mismatches} (a torn snapshot or a wrong manifest): "
            f"snapshot={row_counts} manifest={manifest_counts}"
        )
    # After the mismatch check, so a truncated snapshot against nonzero counts still reads as the
    # data loss it is; what reaches here is an all-zero manifest agreeing with tables it never saw.
    if not manifest_counts.keys() & row_counts.keys():
        return manifest_counts, (
            f"the manifest's {len(manifest_counts)} table(s) share none with the archive's store.db "
            f"({len(row_counts)} table(s)), so the row-count compare would read nothing"
        )
    return manifest_counts, None


def _verify_extracted_store(snap: Path, manifest: dict[str, object]) -> dict[str, int]:
    """``integrity_check`` + the manifest row-count compare (:func:`_compare_row_counts`) on the
    extracted ``store.db``, run on the exact file about to be placed. Same two checks (and the same
    helpers) as :func:`_verify_archive_blocking` steps 3-4; returns the counts for the restore
    summary. A store whose bytes will not read is a ``verify`` refusal (:func:`_check_snapshot`), and
    a volume fault while reading it a ``restore`` one, as the restore's later reads report theirs."""
    try:
        check = _check_snapshot(snap)
    except sqlite3.Error as exc:
        raise BackupError("restore", _sqlite_error_reason(exc)) from exc
    if not check.integrity_ok:
        raise BackupError(
            "verify", f"the archive's store failed integrity_check: {check.integrity_msg}"
        )
    if check.count_error is not None:
        raise BackupError(
            "verify", f"the archive's store failed the row-count check: {check.count_error}"
        )
    row_counts = check.row_counts
    _manifest_counts, count_refusal = _compare_row_counts(manifest, row_counts)
    if count_refusal is not None:
        raise BackupError("verify", count_refusal)
    return row_counts


#: The ``--to`` refusals of :func:`_refuse_existing_destination`, one per trigger, so each is true
#: on every host it can fire on. The ':' one fires on every host; the other two only on Windows.
_COLON_TO_REFUSAL = (
    "refusing --to {path}: its file name holds a ':'. It is refused on every host, so one --to means "
    "the same everywhere: on Windows, and on some NTFS volumes reached from other systems, a ':' "
    "names an alternate data stream, where the never-overwrite check could miss the store's real "
    "-wal, -shm and -journal — choose a --to whose file name holds no ':'"
)
_TRAILING_TO_REFUSAL = (
    "refusing --to {path}: its file name ends in a {what}, which Windows does not keep as part of "
    "the name, so the never-overwrite check could miss the store's real -wal, -shm and -journal — "
    "choose a --to whose file name does not end in a dot or a space"
)
_DEVICE_TO_REFUSAL = (
    "refusing --to {path}: Windows would not open that name as a file of its own, for example a "
    "device name such as NUL, or a path with no file name — choose another --to file name"
)
#: The fault refusal of :func:`_occupied` for WinError 123, an invalid name.
_INVALID_NAME_REFUSAL = (
    "cannot use {path}: {exc} — Windows refuses the path as invalid, for example for a character "
    "such as < > | ? or * in its file name or in one of its directories; choose another --to path"
)
_FAULT_REFUSAL = (
    "cannot tell whether {path} is free: {exc} — choose another --to path, or check that this "
    "account can read its directory"
)


def _rewritten_to_refusal(path: Path) -> str:
    """The refusal for a ``--to`` that :func:`_refuse_existing_destination` refuses by its spelling."""
    if ":" in path.name:
        return _COLON_TO_REFUSAL.format(path=path)
    if path.name.endswith((".", " ")) and path.name not in (".", ".."):
        what = "dot" if path.name.endswith(".") else "space"
        return _TRAILING_TO_REFUSAL.format(path=path, what=what)
    return _DEVICE_TO_REFUSAL.format(path=path)


def _occupied(path: Path) -> bool:
    """Whether anything has the name ``path``, a link included, dangling or not. Read without
    following a link, so a dangling ``store.db-wal`` symlink, which SQLite would write through,
    counts as taken. ``FileNotFoundError`` and ``NotADirectoryError`` read as free; on Windows
    ``FileNotFoundError`` also covers at least network, invalid-drive, bad-path and too-long-path
    errors (WinError 53, 67, 15, 161 and 206). Any other fault is a refusal, where
    ``os.path.lexists`` would answer ``False``."""
    try:
        os.lstat(path)
    except (FileNotFoundError, NotADirectoryError):
        return False
    except (OSError, ValueError) as exc:  # ValueError: an embedded NUL, from a programmatic caller
        text = _INVALID_NAME_REFUSAL if getattr(exc, "winerror", None) == 123 else _FAULT_REFUSAL
        raise BackupError("destination", text.format(path=path, exc=safe_exc(exc))) from exc
    return True


def _store_names(dest_store_path: Path) -> tuple[Path, ...]:
    """The store's name, then the ``-wal``, ``-shm`` and ``-journal`` names SQLite derives from it."""
    return (
        dest_store_path,
        *(dest_store_path.with_name(dest_store_path.name + s) for s in _SIDECAR_SUFFIXES),
    )


def _refuse_taken_store_names(dest_store_path: Path) -> None:
    """Refuse a ``--to`` whose store name or any sidecar name is taken, by a file, a directory or a link
    (:func:`_occupied`), naming the first one taken.

    Run up front by :func:`_refuse_existing_destination` and again just before the placement in
    :func:`_restore_blocking`, because the decrypt between them can take minutes. A sidecar planted
    then would be replayed over the verified pages on first open. A dangling link planted at the
    store's own name would be followed by the copy fallback's exclusive create on Windows, which
    writes the store to the link's target (measured), so the store name is read again too.

    After the second read, a regular file at the store name is still refused, by the placement's
    exclusive create. Not caught, at least: a sidecar created after the second read, including while
    the store is copied into place; and, on Windows when the store is copied rather than hard-linked
    into place, a dangling link planted at the store name after it, which that create follows."""
    for path in _store_names(dest_store_path):
        if _occupied(path):
            raise BackupError("destination", _OVERWRITE_REFUSAL.format(path=path))


def _refuse_existing_destination(dest_store_path: Path | None, config_dest: Path | None) -> None:
    """Refuse every destination that already holds something, BEFORE any decrypt work. Restoring over a
    live store is unrecoverable and a CLI cannot ask for permission, so the answer is no and the message
    names the path the operator must move or choose differently.

    The store arm refuses at least: an existing store name, and an existing ``-wal``, ``-shm`` or
    ``-journal`` beside it, whether file, directory or link, a dangling link included
    (:func:`_occupied`); and a ``--to`` whose last component holds a ``:``, or that Windows would open
    as another name, such as one ending in a dot or a space (:func:`_win_rewritten`). On Windows those
    spellings derive sidecar names SQLite never uses, so the sidecar check would read the wrong files.
    The ``:`` is refused on every host, so one ``--to`` means the same everywhere; a POSIX host can
    reach an NTFS volume, where a ``:`` can name a stream. The names are read again just before the
    placement (:func:`_refuse_taken_store_names`).

    The last arm refuses a pair of destinations that are individually empty and still collide, because
    this restore writes BOTH of them: see :func:`_refuse_config_dest_under_the_store`. Its mirror image
    needs the archive's member list and so runs later, in :func:`_refuse_colliding_config_members`.

    ``dest_store_path`` is ``None`` on the config-only route (vault BACKLOG #5233): there is no store
    to place, so only the config destination is checked."""
    if dest_store_path is not None:
        if ":" in dest_store_path.name or _win_rewritten(dest_store_path):
            raise BackupError("destination", _rewritten_to_refusal(dest_store_path))
        _refuse_taken_store_names(dest_store_path)
    if config_dest is not None:
        # is_file() BEFORE iterdir(): a --config-to that names an existing FILE is a typo to report, and
        # iterdir() on one raises NotADirectoryError, which escapes the CLI's BackupError handler as a
        # traceback.
        if config_dest.is_file():
            raise BackupError(
                "destination",
                f"--config-to names an existing file at {config_dest}, not a directory — choose an "
                "empty or absent directory for the config bundle",
            )
        if config_dest.is_dir() and any(config_dest.iterdir()):
            raise BackupError(
                "destination",
                f"refusing to restore the config bundle into the non-empty directory {config_dest} — "
                "choose an empty or absent --config-to path",
            )
        if dest_store_path is not None:
            _refuse_config_dest_under_the_store(dest_store_path, config_dest)


def _refuse_config_dest_under_the_store(dest_store_path: Path, config_dest: Path) -> None:
    """Refuse a ``--config-to`` directory at or under the ``--to`` store's own path.

    ``--to D --config-to D/cfg`` passes both emptiness checks, because both destinations really are
    absent when they are read. The restore then publishes the verified store as the regular file ``D``,
    and the config bundle's ``mkdir(parents=True)`` needs ``D`` to be a directory -- so it dies with an
    uncaught ``FileExistsError`` while a restored store already sits at ``D`` and the retry is blocked by
    the never-overwrite refusal.

    No legitimate invocation has this shape: a directory cannot live under a regular file. Refusing the
    pair up front costs nothing and there is no decrypt to waste. The other direction (a ``--config-to``
    that CONTAINS the store) is a real invocation and is checked per member instead, against the
    archive's own member list -- see :func:`_refuse_colliding_config_members`."""
    if not _is_within(dest_store_path, config_dest):
        return
    raise BackupError(
        "destination",
        f"refusing to restore the config bundle into {config_dest}, which sits under the restored "
        f"store's own path {dest_store_path} — the store is written first, as a file, so the bundle "
        "could not be created beneath it. Choose a --config-to directory outside the --to path",
    )


def _refuse_colliding_config_members(
    tar_path: Path, dest_store_path: Path, config_dest: Path
) -> None:
    """Refuse an archive whose config bundle would land ON a file this restore publishes.

    This is the control for the P1 (BACKLOG #1717). ``--to D/store.db --config-to D`` passes every
    emptiness check, because both destinations really are absent when they are read. The restore then
    publishes the verified store at ``D/store.db`` and extracts the config bundle over the top of it, so
    a ``config/store.db`` member -- which the backup writer happily includes, since
    :meth:`BackupRunner._add_config_dir` takes every regular file under the config dir -- replaces the
    database that just passed ``integrity_check`` and the row-count compare. The summary still reports
    the pre-overwrite counts, so the operator is told a store was restored that is no longer there.

    It asks the PRECISE question -- does a member's output path equal one this restore writes -- rather
    than the proxy "does ``--config-to`` contain ``--to``". The proxy would refuse
    ``--to /srv/dr/store.db --config-to /srv/dr``, which is the one-directory form the early-adopter
    drill documents and which is perfectly safe for an archive with no colliding member.

    Run before the store is extracted, so a refusal costs neither the extract nor a half-finished
    restore. Traversal names are compared like any other: a ``../store.db`` member resolving back onto
    the store is the same collision, and refusing it here beats refusing it after placement. The
    exclusive create in :func:`_extract_config_members` is the backstop under this, not the control.

    On a Windows host the question is also asked under Win32 naming, of the member and of each
    directory above it (:func:`_win32_path_key`). There ``config/store.db-wal.`` compares unequal to
    ``store.db-wal`` and is then created AS it once the store is placed, and the exclusive create
    cannot catch that, because no WAL exists yet. A planted WAL would change verified rows on first
    open, after ``integrity_check`` and the row-count compare."""
    published = {
        _norm_for_compare(p)
        for p in (
            dest_store_path,
            *(dest_store_path.with_name(dest_store_path.name + s) for s in _SIDECAR_SUFFIXES),
        )
    }
    seen: set[str] = set()
    try:
        win32_root_key: tuple[str, ...] = ()
        win32_published: set[tuple[str, ...]] = set()
        store_key: tuple[str, ...] = ()
        win32_depth = 0  # the store key's length; 0 off Windows, where this comparison never runs
        if sys.platform == "win32":
            win32_root_key = _win32_path_key(str(config_dest.resolve()))
            store_key = _win32_path_key(str(dest_store_path.resolve()))
            # Sidecars are suffixed AFTER normalizing: SQLite names them from the path spelling the
            # store is opened with, and `--to D/store.db.` places `store.db`, whose plain spelling
            # has its WAL at `store.db-wal`, not `store.db.-wal`.
            win32_published = {
                store_key,
                *(store_key[:-1] + (store_key[-1] + s,) for s in _SIDECAR_SUFFIXES),
            }
            win32_depth = len(store_key)
        with tarfile.open(tar_path, "r:") as tar:
            for member in tar.getmembers():
                if not _is_config_payload_member(member):
                    continue
                # A hard link the extractor will refuse is refused here, before the store is
                # extracted, verified and placed only to be rolled back (vault BACKLOG #5233).
                # The whole restore is refused, store included; the refusal says the store alone
                # restores, because this check runs only when --config-to was given.
                if member.islnk() and member.linkname not in seen:
                    raise BackupError(
                        "restore",
                        f"{_dangling_link_refusal(member)}. The store alone restores: run the "
                        "same command without --config-to",
                    )
                seen.add(member.name)
                rel = member.name[len(_CONFIG_PREFIX) :]
                out = config_dest / rel
                exact = _norm_for_compare(out) in published
                if not exact and win32_depth:
                    # Resolved first, so an 8.3 spelling of an existing parent is expanded.
                    resolved = ntpath.normpath(str(out.resolve()))
                    prefix = _win32_path_key(resolved)[:win32_depth]
                    # The short-name case applies to the COPY-FALLBACK placement: a hard-linked
                    # store has no 8.3 name (measured), so there `RESTOR~1.DB` is an unrelated new
                    # file. A copied store gets its 8.3 name only when placed, so it cannot be
                    # resolved here. A plain spelling of it then meets the exclusive create; a
                    # STREAM on it would not, and would write onto the store. So a stream on any
                    # `~` name in the store's directory is refused under BOTH placements, failing
                    # closed because which one will run is not known yet. The generated name itself
                    # is not predicted.
                    # LIMIT, on the copy path: this does not cover a plain `RESTOR~1.DB-wal` member.
                    # It lands, and becomes the store's WAL if the store is later opened by its 8.3
                    # path, because SQLite names sidecars from the spelling the store was opened with.
                    at_store_dir = len(prefix) == win32_depth and prefix[:-1] == store_key[:-1]
                    component = resolved.split("\\")[win32_depth - 1] if at_store_dir else ""
                    stem, stream_mark, _ = component.partition(":")
                    # A prefix equal to the root's own is the operator's path, not the member's.
                    if (prefix in win32_published and prefix != win32_root_key[:win32_depth]) or (
                        stream_mark and "~" in stem
                    ):
                        # The member's name is not echoed, because this check runs before the name
                        # gate and a name can still carry control characters. The exact-match
                        # refusal below does echo it, so it is not safe against such a name.
                        raise BackupError(
                            "destination",
                            "the archive's config bundle carries a member that may resolve, on "
                            "Windows, to or under a path this restore would publish for the store "
                            f"({dest_store_path}), so it could replace or corrupt the restored "
                            "database. Nothing was extracted. The name may be a forgery or may simply "
                            "alias on Windows. If --config-to contains the --to path, choose a "
                            "--config-to directory that does not contain the --to path; a name "
                            "that climbs out of --config-to is refused wherever it is restored",
                        )
                if not exact:
                    continue
                raise BackupError(
                    "destination",
                    f"the archive's config bundle carries a member that would be written to {out}, "
                    f"which is where this restore publishes the store ({dest_store_path}) — it would "
                    "overwrite the database this restore just verified, and the summary would still "
                    "report the verified row counts. Choose a --config-to directory that does not "
                    "contain the --to path",
                )
    except (OSError, ValueError, tarfile.TarError) as exc:
        # The same catch-all shape :func:`_verify_archive_blocking` uses. ValueError is in it because
        # this reads ATTACKER-SUPPLIED member names into ``Path``: a name the platform cannot parse
        # must be a refusal, not a traceback out of a check whose whole job is to refuse.
        raise BackupError("restore", safe_exc(exc)) from exc


def _win32_path_key(path: str) -> tuple[str, ...]:
    """A deliberately CONSERVATIVE key for "could this name reach that path on Windows", one
    lower-cased entry per component. Pure, on every platform. It is not how Win32 names a path.

    Each component loses an alternate-stream suffix and then its trailing dots and spaces. Win32
    does less (measured): it keeps a trailing space on an intermediate component, and ``name.:x``
    is a stream on a literal ``name.``. So this key OVER-REFUSES ``store.db-wal /x.toml`` and
    ``store.db-wal.:x``, which name other paths; failing closed on a forged-looking name is the
    intent. A component of ONLY dots or spaces keeps its spelling, so it cannot fuse its neighbours,
    although Win32 can collapse one in final position; this key does not model that. Case is lowered ONE
    CHARACTER AT A TIME, because ``str.lower`` on a whole string picks final sigma by context and would
    separate two names NTFS treats as one. Per character, measured against ``RtlUpcaseUnicodeChar``
    over the BMP on one Windows 11 host, it separates no two characters that function folds together."""
    key: list[str] = []
    for part in ntpath.normpath(path).split("\\"):
        stem = part.split(":", 1)[0]
        key.append("".join(map(str.lower, stem.rstrip(". ") or stem)))
    return tuple(key)


def _dangling_link_refusal(member: tarfile.TarInfo) -> str:
    """The refusal for a hard-link config member that names no config file extracted before it."""
    return (
        f"archive carries a config member {member.name!r} that is a hard link to "
        f"{member.linkname!r}, which names no config member earlier in the archive; "
        "refusing to restore it rather than leave that name out"
    )


def _is_config_payload_member(member: tarfile.TarInfo) -> bool:
    """Is ``member`` one the restore writes into the config bundle: a ``config/`` member that is a
    regular file or a hard link (vault BACKLOG #5233)? One predicate, because the pre-extract
    collision check (:func:`_refuse_colliding_config_members`) must see every member the extractor
    (:func:`_extract_config_members`) writes."""
    return (member.isfile() or member.islnk()) and member.name.startswith(_CONFIG_PREFIX)


def _norm_for_compare(path: Path) -> Path:
    """``path`` resolved and lower-cased, for comparison against another destination path.

    Neither path need exist yet, so the comparison has to be lexical; ``resolve`` first, so ``..``, a
    relative spelling and a symlinked destination all reduce to one form.

    Case is folded UNCONDITIONALLY, not via :func:`os.path.normcase`, which is the identity function on
    POSIX and would therefore miss case-insensitive macOS and every case-insensitive mount. The cost is
    a false refusal where two paths differing only in case really are two files; that costs the operator
    a rename, where a missed collision costs the restored database. ``lower`` rather than ``casefold``
    because ``casefold`` maps ``ss`` onto the sharp s and would fuse two genuinely distinct paths."""
    return Path(str(path.resolve()).lower())


def _is_within(root: Path, path: Path) -> bool:
    """Is ``path`` at or under ``root``? Both reduced by :func:`_norm_for_compare` first."""
    return _norm_for_compare(path).is_relative_to(_norm_for_compare(root))


def _place_restored_store(
    src: Path,
    dest: Path,
    *,
    before_link: Callable[[], object] | None = None,
    before_copy: Callable[[], object] | None = None,
    on_placed: Callable[[], object] | None = None,
) -> tuple[int, bool]:
    """Put the verified ``store.db`` at ``dest`` without ever overwriting, and return its size and
    whether it was placed by a link, so that ``src`` is a second name for it.

    A hard link first: ``src`` was staged on the destination's own volume, so this costs nothing where
    a multi-GB copy would, and ``os.link`` raises ``FileExistsError`` on a collision — closing the
    check-then-write race that a concurrent creator could otherwise slip through. Where links are
    unavailable (FAT, some SMB shares) the fallback is an EXCLUSIVE-create copy, which has the same
    never-overwrite property. Either way the restored file is a full copy of the PHI-bearing store, so
    it is locked down the way ``Store.snapshot_to`` locks its own output down.

    ``before_link`` runs just before the link, and may raise to refuse the placement;
    ``before_copy`` just before the copy fallback. The restore marks and unmarks ``src`` spared
    with them (BACKLOG #5617). ``on_placed`` runs once the link or the copy has made ``dest`` this
    call's own file, and also when a failed copy's partial file at ``dest`` cannot be removed. Once
    it has returned, the caller owns the rollback of ``dest``, and a failure after that leaves
    ``dest`` for it, so ``dest`` is not unlinked by both. Until then, a failure after the placement
    removes ``dest`` here, logged where that removal fails."""
    # Reuse the store's own PHI-at-rest primitive rather than a second chmod/icacls path. It is the
    # store-trio rule, not bare _secure_file: restored into a hardened data directory, an owner-only
    # file would lock the service account out of the store it is about to open (ADR 0183 Wave 0b).
    from messagefoundry.store.store import _secure_store_file, _store_dir_grants

    size = src.stat().st_size
    if before_link is not None:
        before_link()
    linked = False
    try:
        os.link(src, dest)
        linked = True
    except FileExistsError:
        raise
    except OSError:
        if before_copy is not None:
            before_copy()
        # The exclusive create sits OUTSIDE the cleanup guard on purpose: a lost create race raises
        # FileExistsError here, and the file then at ``dest`` belongs to the winner — deleting it would
        # turn a refusal into the unrecoverable overwrite the refusal exists to prevent.
        out = open(dest, "xb")  # noqa: SIM115 — held open across the guard below
        placed = False
        try:
            with out, open(src, "rb") as fh:
                # Through `_CheckedReader`, since `copyfileobj` reads a None read as the end.
                shutil.copyfileobj(_CheckedReader(fh, "staged store"), out, _COPY_CHUNK_BYTES)
                # An end of stream short of the staged size would otherwise place a truncated
                # store as placed; the cleanup below handles this as any failed copy.
                copied = out.tell()
                if copied != size:
                    raise OSError(
                        errno.EIO,
                        f"the copy of the staged store holds {copied} bytes, not its {size}",
                    )
                out.flush()
                os.fsync(out.fileno())
            placed = True
        finally:
            # A copy that dies mid-stream (a full volume, a dropped share) would otherwise leave a
            # TRUNCATED store beside a reported failure: a valid-looking SQLite file an operator could
            # activate, and debris that then fails the retry's never-overwrite check. ``finally``, not
            # ``except``, so nothing is caught and no failure mode is missed. It runs after ``with out``
            # has closed the handle, which Windows requires before an unlink.
            if not placed:
                try:
                    dest.unlink(missing_ok=True)
                except OSError as exc:
                    # Logged, never raised: it would replace the copy's own failure. The truncated
                    # file is this call's, so a caller that owns rollbacks is handed it to retry.
                    log.error(
                        "could not remove the partial copy of the store at %s, a truncated store "
                        "a retry refuses to overwrite: %s",
                        dest,
                        safe_exc(exc),
                    )
                    if on_placed is not None:
                        on_placed()
    owned = False
    try:
        if on_placed is not None:
            on_placed()
            owned = True
        _secure_store_file(dest, dir_grants=_store_dir_grants(dest.parent))
    except BaseException:
        # Best-effort and non-raising by contract, so this is an interrupt: the file at ``dest``
        # is this call's, and goes, as a copy that dies mid-stream does above, unless the caller
        # has taken over its rollback, which it has only once ``on_placed`` returned.
        if not owned:
            try:
                dest.unlink(missing_ok=True)
            except OSError as exc:
                log.error("could not remove the store just placed at %s: %s", dest, safe_exc(exc))
        raise
    return size, linked


def _restore_config_members(
    tar_path: Path, config_dest: Path, *, written: list[Path] | None = None
) -> int:
    """:func:`_extract_config_members`, with an ``OSError``, ``ValueError`` or ``tarfile.TarError``
    it does not word itself made a refusal (vault BACKLOG #5233). At least these are covered: a
    ``PermissionError`` from a ``mkdir``, a full volume, and a member that ends early. Any other
    exception type still escapes as it did. Unguarded, each left the restore as a CLI
    traceback, on the config-only route and the store route alike. The caller's ``finally`` still
    rolls back what ``written`` records."""
    try:
        return _extract_config_members(tar_path, config_dest, written=written)
    except (OSError, ValueError, tarfile.TarError) as exc:
        raise BackupError(
            "restore", f"could not restore the config bundle into {config_dest}: {safe_exc(exc)}"
        ) from exc


def _extract_config_members(
    tar_path: Path, config_dest: Path, *, written: list[Path] | None = None
) -> int:
    """Extract the archive's ``config/`` members into ``config_dest`` and return how many files landed.

    ``written`` is the caller's ledger of what this call created -- every directory it made under
    ``config_dest`` and every file it opened, each appended BEFORE any bytes land in it and in creation
    order, so :func:`_discard_partial_restore` can walk it backwards. ``config_dest`` itself is never
    recorded: one the operator prepared may carry ACLs worth more than the tidiness of deleting it.
    An absent one that a failed restore created is removed while still empty, by
    :func:`_restore_blocking` from its own list of the directories it made (vault BACKLOG #5233). A
    file the exclusive create refused is not recorded either, because it is not this call's to
    remove.

    It cannot reuse :func:`_extract_member`, which streams ONE member to a single fixed output name;
    a config bundle is many files that must keep their relative layout. It carries the same ASVS 5.2.3
    bound (the uncompressed-pinned ``"r:"`` reader, the declared size rejected before streaming, the
    streamed bytes counted). Member names are gated by the shared ASVS 5.3.2 check
    (:func:`~messagefoundry.parsing.sniff.archive_member_name_reason`) rather than a second private one,
    so a traversal, a backslash separator, a drive-relative prefix or a control character is refused
    here exactly as it is on the inbound-archive path. On a Windows host a colon anywhere in the name
    is refused as well, because NTFS would read it as an alternate data stream.

    The per-member cap is not enough on its own here — N members each just under it would still fill the
    disk — so the bundle also carries an AGGREGATE byte ceiling and a member-count ceiling.

    The restored bundle can carry secrets (``connections.toml``), so each file is locked to its owner.

    **A hard-link member is restored, never skipped (vault BACKLOG #5233).** ``tar.add`` stores the
    second name of a hard-linked file as a link member (``LNKTYPE``) naming the first, and this loop
    used to take regular members alone, so that name was silently missing from the restored bundle.
    It now lands as its own regular file, a copy of the bytes of the member it names, under every
    check a regular member gets: the name gate and the containment backstop on its OWN name, the size
    caps on the bytes it carries, and the exclusive create. The bytes are read only from a regular
    config member this call has ALREADY extracted, looked up by exact name, so the link cannot reach
    the store, the manifest, a later member, or anything outside the archive, and no OS link is made
    in the destination. A link member naming anything else is refused, naming both names. Any other
    member type (a directory, a symlink, a device) is still not extracted. A link carries no bytes of
    its own, so a few link headers can write a large member several times over: what bounds that is
    the bundle's aggregate byte and member-count caps below, which count every landed copy.

    An archive with no config member is a REFUSAL, not a quiet empty directory — see :func:`run_restore`.
    """
    from messagefoundry.parsing.sniff import archive_member_name_reason
    from messagefoundry.store.store import _secure_file

    config_dest.mkdir(parents=True, exist_ok=True)
    root = config_dest.resolve()
    landed = 0
    total = 0
    # Each config member extracted so far, by its exact name, mapped to the regular member whose
    # bytes it carries. A hard-link member reads its bytes from here and nowhere else.
    extracted: dict[str, tarfile.TarInfo] = {}
    with tarfile.open(tar_path, "r:") as tar:
        for member in tar.getmembers():
            if not _is_config_payload_member(member):
                continue
            if landed >= _MAX_CONFIG_MEMBERS:
                raise BackupError(
                    "restore",
                    f"config bundle exceeds the restore member-count cap ({_MAX_CONFIG_MEMBERS})",
                )
            rel = member.name[len(_CONFIG_PREFIX) :]
            reason = archive_member_name_reason(rel)
            # The shared gate refuses a colon only as a drive prefix (an ASCII letter, then a colon
            # at index 1), and NTFS reads any other as a data stream: `a.toml:evil` would land
            # hidden inside the restored `a.toml`. Only the colon, and only on this host: POSIX
            # opens a name the gate admits, such as `ab:c.toml`, as itself, and refusing the other
            # Windows name shapes here would fail a recovery of bundles that back up fine.
            if reason is None and sys.platform == "win32" and ":" in rel:
                reason = f"{member.name!r} contains a colon, which Windows reads as a data stream"
            if reason is not None:
                raise BackupError(
                    "restore", f"archive carries an unsafe config member name ({reason})"
                )
            out = (root / rel).resolve()
            if not out.is_relative_to(root):  # backstop: the name gate is the primary control
                raise BackupError(
                    "restore",
                    "archive carries a config member that resolves outside the destination; "
                    "refusing to extract it",
                )
            data = member
            if member.islnk():
                # Looked up by exact name among members already extracted, never through tarfile's
                # own link resolution, which normalizes the name and would hand back any earlier
                # member it matches, the store included.
                target = extracted.get(member.linkname)
                if target is None:
                    raise BackupError("restore", _dangling_link_refusal(member))
                data = target
            if data.size > _MAX_RESTORE_MEMBER_BYTES:
                raise BackupError(
                    "restore",
                    f"config member exceeds the restore extract cap ({_MAX_RESTORE_MEMBER_BYTES} bytes)",
                )
            src = tar.extractfile(data)
            if src is None:
                continue
            # The directories this member may need to CREATE, deepest first, read before any mkdir;
            # the loop below records only those it really made. The walk stops at the
            # destination root; the second guard is belt-and-braces
            # against a path whose parent is itself (a filesystem root), which the `is_relative_to`
            # check above already rules out.
            new_dirs: list[Path] = []
            probe = out.parent
            while probe != root and probe != probe.parent and not probe.exists():
                new_dirs.append(probe)
                probe = probe.parent
            # A forged archive can carry `config/a` as a regular file AND `config/a/b` under it. Both
            # pass the name gate, and the second one's mkdir then re-raises FileExistsError because the
            # existing path is not a directory -- uncaught all the way out to a CLI traceback.
            try:
                # The nearest existing ancestor first: a mkdir beneath a file reads as
                # FileNotFoundError on Windows, which is not the collision it is. A regular file
                # only: a device such as `nul` is no extracted member, so the OS reports that.
                if probe.is_file():
                    raise FileExistsError(probe)
                # One level at a time, each recorded as it is made, so a failure part way down the
                # chain (a component too long for the filesystem) leaves nothing unrecorded to trip
                # the non-empty refusal on the retry.
                for new_dir in reversed(new_dirs):
                    try:
                        new_dir.mkdir()
                    except FileExistsError:
                        if not new_dir.is_dir():
                            raise
                        continue  # another process made it, so it is not this restore's to remove
                    if written is not None:
                        written.append(new_dir)
            except (FileExistsError, NotADirectoryError) as exc:
                raise BackupError(
                    "restore",
                    f"archive carries a config member at {member.name} whose parent directory "
                    "collides with a member already extracted as a file",
                ) from exc
            # EXCLUSIVE create, so a member can never land on a file that is already there. The
            # overlapping-destination refusal is the control for the case that made this reachable
            # (BACKLOG #1717); this is the backstop, and it also covers a forged archive carrying the
            # same member name twice, where the second copy would otherwise silently replace the first.
            try:
                fh = open(out, "xb")  # noqa: SIM115 -- the `with` below owns it
            except FileExistsError as exc:
                raise BackupError(
                    "restore",
                    f"refusing to overwrite the existing file at {out} while restoring the config "
                    "bundle",
                ) from exc
            except OSError as exc:
                # `FileExistsError` alone does not cover the collision it looks like it covers. The
                # mirror image of the mkdir case above -- a forged archive carrying `config/a/b` and
                # then `config/a` -- asks to create a file where a DIRECTORY already sits, and the
                # exclusive open reports that as EACCES on Windows (measured: PermissionError), not
                # EEXIST. It escaped as a traceback from the one arm written to refuse it. Every other
                # OSError here (a full volume, a revoked ACL, a name the filesystem rejects) is a
                # refusal on the same terms rather than a traceback, so the arm is written wide and
                # carries the OS's own reason instead of asserting which cause it was.
                raise BackupError(
                    "restore",
                    f"could not create the config member at {out} while restoring the config bundle "
                    f"({safe_exc(exc)}); a directory may already sit at that path",
                ) from exc
            if written is not None:
                written.append(out)
            with fh:
                # Locked to its owner on the empty file, before the first byte: the bundle can carry
                # secrets (connections.toml), and securing it after the stream would leave the write
                # under the directory's inherited ACL on Windows for as long as the write takes.
                _secure_file(out)
                # The per-member cap, or what the bundle cap leaves, whichever is lower.
                streamed = _copy_capped(
                    src,
                    fh,
                    "config member",
                    min(_MAX_RESTORE_MEMBER_BYTES, _MAX_CONFIG_BYTES - total),
                    BackupError(
                        "restore",
                        "config bundle stream exceeds the restore extract cap "
                        f"(per member {_MAX_RESTORE_MEMBER_BYTES} bytes, bundle total "
                        f"{_MAX_CONFIG_BYTES} bytes)",
                    ),
                )
            total += streamed
            landed += 1
            extracted[member.name] = data
    if landed == 0:
        # "At least": the two settings are not the only causes (vault BACKLOG #5233). A backup whose
        # walk of the config dir adds no regular file also writes an archive with no config member.
        raise BackupError(
            "restore",
            "the archive carries no config bundle, so there is nothing for --config-to to restore. "
            "At least these leave an archive with none: the backup was taken with "
            "[backup].include_config=false, or with no config dir loaded, or its walk of the config "
            "dir added no regular file, such as a dir that is empty or holds only symbolic links",
        )
    return landed
