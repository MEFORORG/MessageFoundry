# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""Remote-file transport: SFTP / FTP / FTPS — directory destination + directory-polling source.

A single connector type (``REMOTEFILE``) with a ``protocol`` setting selecting the wire protocol:

- ``sftp`` — SSH file transfer (paramiko, the ``[sftp]`` extra — lazily imported, so installs that
  never use SFTP skip it). **Host-key verification is ON by default**; an unknown key is refused
  unless the explicit dev escape ``MEFOR_ALLOW_INSECURE_TLS`` is set on an instance at
  ``[security].enforcement = warn`` (and logged loudly when it is), mirroring the SQL Server
  backend's weakened-TLS posture. The escape never reaches a ``password`` login.
- ``ftp`` — plain FTP (stdlib ``ftplib``). Cleartext: credentials over plain ``ftp`` are **refused**
  (use ``ftps``/``sftp``).
- ``ftps`` — FTP over explicit TLS (``ftplib.FTP_TLS`` + ``PROT P``), credentials encrypted. **The
  server certificate and hostname are verified by default** (a verifying :class:`ssl.SSLContext`, not
  ftplib's no-verify stdlib fallback); ``tls_verify=false`` drops verification only when the explicit
  escape ``MEFOR_ALLOW_INSECURE_TLS`` is set on an instance at ``[security].enforcement = warn`` (and
  is logged loudly), mirroring the MLLP outbound posture, and only on an anonymous hop.

Each credential refusal above follows one rule, stated once in docs/SECURITY-LOOSENING.md, *No
escape sends a credential to an unverified peer*.

**Destination** uploads each payload to ``remote_dir``/``filename`` (``{HL7-path}`` placeholders
resolved via :func:`render_filename`). The write goes to a temp name then a **rename** to the final
name, so a poller on the far side never sees a partial file. A name collision is uniquified (never a
silent clobber), and with ``overwrite`` off the rename itself refuses a name taken since the
listing (:meth:`_RemoteClient.publish` and its overrides say how far that holds per protocol). A
transient failure (connect/timeout/transient FTP error) → :class:`DeliveryError` (retried); a
permanent server refusal (auth failure, no-such-dir, a 5xx-class permanent FTP error) →
:class:`NegativeAckError` (``permanent=True``), which dead-letters. With ``overwrite`` off, the
upload first lists the directory to find a free name; :meth:`RemoteFileDestination._unique` states
what a failed listing does.

**Source** polls ``remote_dir`` for ``pattern`` files, hands each to the pipeline handler, then — only
after the handler returns — moves the file to ``processed_subdir`` (or deletes it per ``after_read``).
A handler failure leaves the file in place to re-emit (at-least-once); an over-``max_file_bytes`` file
is moved to ``error_subdir`` before it's retrieved (a transport-level reject, like the File source).
A file is read only once it lists at the same size on two polls in a row (the settle gate, BACKLOG
#2071; :meth:`RemoteFileSource._settled`), so every file waits at least one poll.

**``max_file_bytes`` is charged TWICE, and the second charge is the one that binds** (BACKLOG #1191).
The pre-retrieve gate compares the size the server reported in its own directory listing, so it is
only as honest as the partner share. The retrieve itself then reads in ``RETRIEVE_CHUNK_BYTES``
chunks and refuses at the first byte past the same budget — counting **bytes actually read** — so a
share that lists a small file and then delivers an arbitrarily large body is cut off mid-transfer
rather than buffered whole. That matters here more than on any other intake: this transport consumes
the body *before* an ingress row exists, so no admission bound further down the pipeline can see it.
The refusal is a content refusal, not a transient one — the file is quarantined to ``error_subdir``
and logged, exactly as an over-listed-size or content-sniff reject is. ``max_file_bytes=0`` disables
both charges (unbounded), which is the operator's explicit choice, and the source logs a WARNING
saying so each time it is built (BACKLOG #2749).

**Idempotency.** Delivery is at-least-once (an upload may re-send) and a poll may re-emit a file that
was handled but not yet marked, so downstream consumers **must** tolerate duplicates.

The client is opened **per operation** (no shared mutable client held across an ``await``), mirroring
the MLLP destination's fresh-connection-per-delivery — simplest and safest under the staged pipeline's
concurrent workers. All blocking client I/O runs via :func:`asyncio.to_thread`.
"""

from __future__ import annotations

import abc
import asyncio
import contextlib
import errno
import fnmatch
import ftplib  # nosec B402 — plain FTP is gated: cleartext credentials are refused (see _validate_common); FTPS/SFTP are the encrypted defaults
import functools
import hashlib
import heapq
import io
import itertools
import logging
import os
import posixpath
import re
import socket
import ssl
import struct
import threading
import time
import uuid
from collections import OrderedDict
from collections.abc import Callable, Iterator, Mapping, Sequence
from operator import itemgetter
from pathlib import PurePath
from types import MappingProxyType
from typing import TYPE_CHECKING, Any, Literal, NamedTuple, TypeVar

from messagefoundry.config.models import (
    ConnectorType,
    ContentType,
    Destination,
    Source,
    bool_setting,
    flag_from_settings,
    hop_attestation_from_settings,
    remote_file_protocol,
)
from messagefoundry.config.settings import (
    INSECURE_TLS_ESCAPE_ENV,
    _checked_host_text,
    weakened_tls_escape_permitted_here,
)
from messagefoundry.config.tls_policy import (
    RevocationHopGuard,
    TrustAnchorPolicy,
    apply_connection_tls_ciphers,
    build_verifying_client_context,
    harden_cipher_suites,
    harden_kex_groups,
    harden_verify_flags,
    hop_name_prefix,
    relax_verify_expiry,
    resolve_trust_anchor,
    warn_hostname_check_off,
)
from messagefoundry.config.wiring import _is_text_codec
from messagefoundry.connection_names import inbound_record_name
from messagefoundry.controlchars import has_control_char, has_lone_surrogate
from messagefoundry.keywrap import load_connection_cert_chain, ssh_key_encrypted
from messagefoundry.parsing.split import split_batch_bytes
from messagefoundry.redaction import safe_exc, safe_name
from messagefoundry.transports.base import (
    DEFAULT_MAX_ITEMS_PER_POLL,
    POLL_STOP_GRACE_S,
    DeliveryError,
    DestinationConnector,
    DestinationStartupError,
    InboundHandler,
    NegativeAckError,
    PollStopGuard,
    SourceConnector,
    SourceStartupError,
    encode_wire_body,
    file_key_forms,
    intake_open,
    ledger_holds,
    poll_interval,
    port_setting,
    positive_cap,
    register_destination,
    register_source,
    request_timeout_seconds,
    resolve_poll_ceiling,
)
from messagefoundry.transports.file import (
    _FALLBACK_NAME,
    DEFAULT_MAX_FILE_BYTES,
    FILENAME_MAX_BYTES,
    LEAVE_SEEN_CACHE_MAX,
    SETTLE_SEEN_MAX,
    STUCK_RETRIES_PER_SCAN_MAX,
    STUCK_RETRY_SECONDS,
    STUCK_TRANSIENT_RETRY_SECONDS,
    ScanRejected,
    _check_template_fits,
    _content_matches_encoded,
    _prune_unlisted,
    _Step,
    render_filename,
    scan_inbound_file,
)
from messagefoundry.transports.framing import declared_encoding
from messagefoundry.transports.mllp import InsecureHopGuard

if TYPE_CHECKING:
    from cryptography.hazmat.primitives.asymmetric.types import PrivateKeyTypes

__all__ = ["RemoteFileDestination", "RemoteFileSource"]

logger = logging.getLogger(__name__)

_PROTOCOLS = ("sftp", "ftp", "ftps")

_T = TypeVar("_T")

#: Bytes pulled per chunk while retrieving a remote file. Only the granularity of the budget check —
#: it does not change how much of the file ends up in memory on a healthy retrieve, and a body is
#: refused at most this far past ``max_file_bytes``.
RETRIEVE_CHUNK_BYTES = 1024 * 1024  # 1 MiB

#: Wall-clock bound on a single read from an established SFTP channel (BACKLOG #1195, ASVS 15.4.4).
#:
#: paramiko's ``connect(timeout=...)`` bounds the TCP connect and the handshake only. Once the
#: transport is up the channel reverts to a blocking socket, so a peer that accepts the connection
#: and then stops sending would park the calling thread for as long as it stayed silent. Every
#: REMOTEFILE operation runs on a worker thread, so a first deployment polling a hung share would
#: lose one thread per stuck operation and, with enough of them, would delay unrelated work sharing
#: the same pool.
#:
#: This bounds each individual read, not the whole transfer. A slow but live transfer keeps resetting
#: it, so a large file over a thin link is unaffected; only a peer that goes silent for this long is
#: cut off. The refusal is transient -- the caller retries it.
#:
#: The same value bounds opening the SFTP session, before the first read (BACKLOG #1936; see
#: :func:`_open_sftp_within`).
SFTP_CHANNEL_READ_TIMEOUT_SECONDS = 120.0

#: Most names one upload tries to publish under, with ``overwrite`` off (BACKLOG #2553). Each try
#: that finds its name taken moves on to the next free name in the listing. A partner filling those
#: names as fast as the upload tries them could otherwise hold it in that loop for good, so past this
#: many the delivery fails transient, and its retry lists the directory again.
PUBLISH_NAME_ATTEMPTS = 8


def _is_contained_name(name: object) -> bool:
    """True if ``name`` is a single, safe path component — a listing entry we may join onto the
    configured remote directory (BACKLOG #1238, ASVS 5.3.2).

    The name comes from a **remote server's own directory listing**, so it is chosen by a party we do
    not control: a malicious or compromised partner could return ``../../etc/passwd.hl7``, and the
    default ``pattern`` of ``*.hl7`` matches it (``fnmatch``'s ``*`` spans ``/``, unlike ``glob``).

    **Reject, never rewrite.** ``posixpath.basename`` is the obvious fix and is actively harmful:
    it MUTATES rather than refuses, so ``../../etc/adt_20260812.hl7`` becomes ``adt_20260812.hl7``,
    which rejoins to a *real* file in the poll directory — handing a hostile server a retrieve /
    move / delete primitive against the partner's own drop directory. It is also a no-op on the
    Windows-separator form (``posixpath`` tokenizes only ``/``), and because its output can never
    contain ``/`` any containment check placed after it is unreachable and always passes. For a
    healthcare feed, refusing one file is strictly better than silently reading the wrong one, and
    mutation cannot give that property.

    Refused: a non-``str``; empty; ``.`` and ``..``; any ``/`` or ``\\``; a control character; and the
    drive-relative form (``C:x.hl7``), which carries no separator at all and so slips a
    separator-only check."""
    if not isinstance(name, str) or not name or name in (".", ".."):
        return False
    if "/" in name or "\\" in name:
        return False
    if has_control_char(name):
        return False
    # A drive-relative path ("C:x.hl7") resolves against the drive's CWD on Windows and contains no
    # separator, so the checks above cannot see it. Two chars, ASCII letter, then a colon.
    return not (len(name) >= 2 and name[0].isascii() and name[0].isalpha() and name[1] == ":")


#: Shortest gap, in seconds, between two WARNINGs that a poll refused entries listed in another form
#: (see :func:`_is_other_listing_form`). The condition is a server's fixed listing format, so it
#: holds on every poll; one line per poll would bury the rest of the log.
OTHER_FORM_WARNING_SECONDS = 900.0

#: Last parts of a listing entry that name no file, so ``pattern`` never matches them (BACKLOG #1130).
_NOT_A_FILE_NAME = frozenset({"", ".", ".."})


def _is_other_listing_form(name: str, remote_dir: str) -> bool:
    """True if ``name``, which has a ``/`` and so is refused by :func:`_is_contained_name`, reads as
    an entry of ``remote_dir`` in a listing form this connector does not accept, rather than as a
    traversal attempt (BACKLOG #1130).

    Two tests, both needed. The name has none of the traversal shapes: no ``..`` anywhere, no
    ``\\``, no ``:`` (a drive or a stream), no leading ``//`` (a network path, which names another
    host), and no control character. And its parent directory's
    last part is ``remote_dir``'s last part. So for ``remote_dir = "/in"``, a resolved absolute path
    (``/srv/ftp/in/a.hl7``) or one relative to the server's current directory (``in/a.hl7``)
    qualifies, and ``/etc/a.hl7``, ``//host/share/a.hl7`` and ``in/sub/a.hl7`` do not. It is refused
    all the same; only the log line differs. Doubt goes to the traversal side, so ``/in/a..b.hl7``
    logs as traversal: misreading an attack as a format mismatch is the worse error."""
    leaf = posixpath.basename(remote_dir.rstrip("/"))
    parent = posixpath.dirname(name).rstrip("/")
    return (
        bool(leaf)
        and "/" in name
        and parent.rpartition("/")[2] == leaf
        and not name.startswith("//")
        and ".." not in name
        and "\\" not in name
        and ":" not in name
        and not has_control_char(name)
    )


def _where(host: str, path: str) -> str:
    """``host:path`` for a log line or an error. Pass only configured values: the connection's
    ``host`` and ``remote_dir``. It redacts nothing, so a file name, from the message or the partner,
    goes through ``safe_name`` instead (vault BACKLOG #3044; this was ``_redact``)."""
    return f"{host}:{path}"


#: A fixed meaning for each FTP reply code an operation or a login commonly fails with (RFC 959, and
#: RFC 2228 for 534 and 536). A code not listed is reported by its number alone, 430 among them: no
#: RFC defines it, and a server that sends it may mean a refused login or a session limit, which
#: the engine tells apart by the reply text it does not show.
_FTP_REPLY_MEANINGS = {
    "421": "service not available",
    "425": "cannot open the data connection",
    "426": "connection closed, transfer aborted",
    "450": "file unavailable, such as busy",
    "451": "local error in processing",
    "452": "insufficient storage",
    "500": "command not recognised",
    "501": "syntax error in parameters",
    "502": "command not implemented",
    "503": "bad sequence of commands",
    "504": "command not implemented for that parameter",
    "530": "not logged in",
    "532": "need an account for storing files",
    "534": "request denied for policy reasons",
    "536": "protection level not supported",
    "550": "file unavailable, such as not found or no access",
    "551": "page type unknown",
    "552": "storage allocation exceeded",
    "553": "file name not allowed",
}

#: An FTP reply code where ``ftplib`` puts it, at the start of the reply. A digit run longer than
#: three is no reply code; any other character may follow, since a server that writes ``550:``
#: still sent a 550. ASCII digits only: ``\d`` would also take a server's non-ASCII digits into
#: the error text.
_FTP_REPLY_CODE = re.compile(r"[1-5][0-9][0-9](?![0-9])")

#: What an FTP session raises that a retry may clear: ``ftplib``'s own errors. A ``ValueError``
#: joins them only where :func:`_unreadable_reply` finds it came from reading a reply.
_FTP_TRANSIENT: tuple[type[BaseException], ...] = ftplib.all_errors


def _unreadable_reply(exc: ValueError) -> bool:
    """Whether ``exc`` came from reading a server's reply, which a retry may clear, rather than from
    this side's own input, which none can (BACKLOG #5026). A reply's ``ValueError`` quotes the
    reply, so it is mapped like ``ftplib``'s own errors rather than escaping as an internal error.

    - A ``UnicodeDecodeError``: a session decodes only what the server sent, so the reply is not
      UTF-8.
    - A plain ``ValueError`` raised in a frame of :data:`_REPLY_PARSERS`: a number in a reply,
      such as a ``SIZE`` or an ``EPSV`` port, that is no number or is too long to read.

    Anything else is not, and escapes as itself: at least ``ftplib``'s refusal of a CR or LF in a
    command, raised before the command is sent, an encode error for text the session cannot send,
    and the ``idna`` codec's refusal of the host name. Each would fail alike on every retry, so a
    transient class would retry it without end.

    Mapped is not always transient: :meth:`_FtpClient._connect` makes an unreadable reply to the
    login a credential fault, and one to ``AUTH TLS`` a configuration fault."""
    if isinstance(exc, UnicodeDecodeError):
        return True
    if type(exc) is not ValueError:
        return False
    tb = exc.__traceback__
    if tb is None:
        return False
    while tb.tb_next is not None:
        tb = tb.tb_next
    return tb.tb_frame.f_code in _REPLY_PARSERS


#: ``getaddrinfo``'s own codes, which a ``socket.gaierror`` carries as its errno and which
#: ``errno.errorcode`` does not name. Read from this platform's ``socket`` module.
_EAI_NAMES: dict[int, str] = {
    getattr(socket, attr): attr for attr in dir(socket) if attr.startswith("EAI_")
}


def _fault_detail(exc: BaseException) -> str:
    """What an error text may say about ``exc``: never its ``str()``, which for a server's reply is
    that reply's free text (BACKLOG #5026; :class:`_RemoteError` states the rule).

    - An ``ftplib`` reply error gives its reply code and the code's fixed meaning.
    - An ``ssl.SSLError`` gives its type and OpenSSL's reason, and a failed certificate check also
      gives OpenSSL's verify message, such as an expired or revoked certificate. Both are this
      engine's TLS library's fixed wording, never the server's; its errno is an OpenSSL code, not
      an errno, so it is not shown.
    - Any other ``OSError`` gives its type and errno, with the errno's symbolic name, or the
      ``getaddrinfo`` name for a ``socket.gaierror``. Not its ``strerror``: paramiko raises an
      SFTP status as an ``OSError`` whose ``strerror`` is the server's text.
    - Anything else gives its type, and an integer ``code`` attribute where it has one, such as the
      reason code of paramiko's ``ChannelException``."""
    name = type(exc).__name__
    if isinstance(exc, ftplib.Error):
        match = _FTP_REPLY_CODE.match(str(exc))
        if match is None:
            return f"{name}, a reply with no code"
        code = match.group(0)
        meaning = _FTP_REPLY_MEANINGS.get(code)
        return f"reply {code}" + (f" ({meaning})" if meaning else "")
    if isinstance(exc, ssl.SSLError):
        parts = [name]
        for attr in ("reason", "verify_message"):
            value = getattr(exc, attr, None)
            if isinstance(value, str) and value:
                parts.append(value)
        return ", ".join(parts)
    if isinstance(exc, OSError):
        if not isinstance(exc.errno, int):
            return name
        known = (
            _EAI_NAMES.get(exc.errno)
            if isinstance(exc, socket.gaierror)
            else errno.errorcode.get(exc.errno)
        )
        return f"{name}, errno {exc.errno}" + (f" ({known})" if known else "")
    status = getattr(exc, "code", None)
    if isinstance(status, int) and not isinstance(status, bool):
        return f"{name}, code {status}"
    return name


# --- client abstraction ------------------------------------------------------


class _RemoteError(Exception):
    """A remote-file operation failed. ``permanent`` distinguishes a server refusal that a retry can't
    fix (auth failure, no-such-dir, a permanent FTP 5xx) from a transient connect/IO/timeout failure.

    ``credential_fault`` (BACKLOG #109, ADR 0095) narrows a permanent failure to specifically a
    **bad credential / authentication rejection** (would lock out the partner account on a retry
    storm), as distinct from a content/path permanent failure (no-such-dir, no-perm on one operation).
    Only auth-refusal sites set it; it is threaded onto the :class:`NegativeAckError` so the delivery
    worker can STOP-and-retain rather than dead-letter the backlog.

    ``config_fault`` (BACKLOG #2083) marks a permanent refusal of the connection's configuration.
    At least these set it: a refusal while the FTP session opens (see :func:`_ftp_connect_refusal`),
    and the SFTP server host-key floor with its backstop (:func:`_refuse_weak_host_key`, BACKLOG
    #4648). It is threaded the same way, and the worker stops the lane on it too, because every
    queued row would meet the same refusal.

    The connector maps a transient error to :class:`DeliveryError` (retry) and a permanent one to
    :class:`NegativeAckError` (dead-letter, or a STOP on either marker), so the client layer stays
    transport-detail-only.

    **Its text never carries the server's reply text (BACKLOG #5026).** The text reaches at least
    ``last_error`` and the alert detail, and a reply can quote the path it refused, which on an
    upload ends in a name rendered from message fields. So an FTP reply is reported by its code and
    a fixed meaning, and an error raised in a session by its type and errno or status code, through
    :func:`_fault_detail`. A denylist over the reply cannot do this: a reply that cuts a name short
    or encodes it some other way keeps that form. Each client raises it outside the handler that
    caught the reply, so the reply is on neither ``__cause__`` nor ``__context__`` either. One
    carve-out: an SFTP connect refusal keeps paramiko's text and chain; :meth:`_SftpClient._connect`
    says why. ``tests/test_remotefile_error_reply_text.py`` scans this module for a raise that
    breaks the rule."""

    def __init__(
        self,
        message: str,
        *,
        permanent: bool,
        credential_fault: bool = False,
        config_fault: bool = False,
    ) -> None:
        super().__init__(message)
        self.permanent = permanent
        self.credential_fault = credential_fault
        self.config_fault = config_fault

    @property
    def connection_fault(self) -> bool:
        """True for a credential or a configuration fault: a fault of the connection, which every
        row meets alike, rather than of one message or one path."""
        return self.credential_fault or self.config_fault

    def as_delivery_error(self) -> DeliveryError:
        """The pipeline error for this failure: a transient one retries, a permanent one is a
        :class:`NegativeAckError` carrying both markers."""
        if not self.permanent:
            return DeliveryError(str(self))
        return NegativeAckError(
            str(self),
            code="remotefile",
            permanent=True,
            credential_fault=self.credential_fault,
            config_fault=self.config_fault,
        )


class _RemoteOversize(Exception):
    """A retrieve read more bytes than ``max_file_bytes`` allows, and was cut off mid-transfer.

    **Deliberately NOT a** :class:`_RemoteError`. A ``_RemoteError`` on the retrieve path means
    "transient, leave the file and try again next poll", which is the one disposition an oversize
    body must never get: the next poll would pull the same oversized body again, forever. This is a
    content refusal, so the source quarantines the file to its error dir exactly as the listing-size
    gate and the content-sniff gate do — logged with a disposition, never accepted-and-dropped."""

    def __init__(self, *, limit: int) -> None:
        super().__init__(f"remote file exceeds max_file_bytes ({limit}) as actually read")
        self.limit = limit


class _RemoteChanged(Exception):
    """The file's size moved while it was being retrieved (BACKLOG #116): a partner is still writing
    it in place, so the bytes read may be a cut-off message.

    **Deliberately NOT a** :class:`_RemoteError`, like :class:`_RemoteOversize`, so the source can say
    in its log what happened. The disposition is the transient one: the file is left where it is and
    the next poll reads it again. ``None`` is a size the server could not report."""

    def __init__(self, *, before: int | None, read: int, after: int | None) -> None:
        super().__init__(
            f"remote file changed during the retrieve ({before} bytes before, {read} read, "
            f"{after} after)"
        )
        self.before = before
        self.read = read
        self.after = after


def _differs(reported: int | None, actual: int) -> bool:
    """True when the server reported a size and it is not ``actual``. A size the server could not
    report is no evidence either way, so on its own it never holds a file back (#116)."""
    return reported is not None and reported != actual


def _raise_if_changed(before: int | None, read: int, after: int | None) -> None:
    """Raise :class:`_RemoteChanged` unless each size the server reported matches the bytes read."""
    if _differs(before, read) or _differs(after, read):
        raise _RemoteChanged(before=before, read=read, after=after)


def _sftp_size(attrs: Any) -> int | None:
    """``st_size`` from paramiko ``SFTPAttributes``, which leaves it ``None`` when the server omits it."""
    size = attrs.st_size
    return None if size is None else int(size)


def _sftp_exists(sftp: Any, path: str) -> bool:
    """True when ``lstat`` shows an entry of any type at ``path``; a symlink counts as itself,
    whatever it points at. Some servers answer a missing path with a failure other than "no such
    file", or refuse ``lstat`` to an account that may still write. Either reads as False: a check
    before a rename then leaves the decision to the ``RENAME``'s own refusal, and a check after
    one confirms nothing, so the refusal raises. A timeout raises, for ``_op`` to map."""
    try:
        sftp.lstat(path)
    except TimeoutError:
        raise
    except OSError:
        return False
    return True


def _sftp_refused(sftp: Any, exc: Exception, src: str) -> bool:
    """True when a failed SFTP ``RENAME`` was the server refusing and nothing moved (BACKLOG
    #2553). paramiko raises a refusal status as an ``OSError``; SFTP version 3 has no "already
    exists" code, so a refused existing target arrives as a plain failure with no errno. Not a
    refusal: a timeout, where the server may still have renamed; "no such file", which keeps its
    permanent class; or any failure after which the temp is gone."""
    if isinstance(exc, (TimeoutError, FileNotFoundError)):
        return False
    return _sftp_exists(sftp, src)


def _publish_first(
    candidates: Sequence[str],
    *,
    taken: Callable[[str, bool], bool],
    rename: Callable[[str], object],
    refusals: tuple[type[Exception], ...],
    refused: Callable[[Exception], bool],
) -> str | None:
    """The loop every client's :meth:`_RemoteClient.publish` runs on its one connection, so the
    collision rule lives in one place (BACKLOG #2553).

    For each candidate: skip it when ``taken(dst, False)`` says something holds it; else
    ``rename`` onto it. A rename failing with one of ``refusals`` is a collision only when
    ``refused(exc)`` says the server refused and moved nothing, and ``taken(dst, True)`` then
    finds the name held
    (``True`` asks for a fresh answer where a client caches one). Anything else re-raises
    unchanged for the client to classify, as it was before #2553. A rename the server may have
    carried out, such as one whose reply timed out, must never count as a refusal: the loop would
    skip a name holding this very message and fail on the next. Returns the name published, or
    ``None`` when every candidate was taken."""
    for dst in candidates:
        if taken(dst, False):
            continue
        try:
            rename(dst)
        except refusals as exc:
            if refused(exc) and taken(dst, True):
                continue
            raise
        return dst
    return None


def _ftp_size(ftp: ftplib.FTP, path: str) -> int | None:
    """The file's size from ``SIZE`` (RFC 3659), or ``None`` when the server will not say.

    A #116 caller sends ``TYPE I`` first on its session: several common servers refuse ``SIZE`` in
    ASCII mode, and the binary size is the one ``retrbinary`` reads. A transient reply still raises,
    for ``_op`` to map, and so does a reply that is not UTF-8: that is the session's text that cannot
    be read.

    A ``213`` whose value ``ftplib`` cannot read as a number, or reads as a negative one, is
    ``None``, an unknown size, as an unreadable ``MLSD`` size is (BACKLOG #7019): raised, one entry's
    reply failed the whole listing, and the retrieve of the file the listing let through. ``ftplib``
    reads the value with ``int()``, so unlike :func:`_mlsd_size` this still takes a sign, an
    underscore or another script's digits."""
    unreadable = False
    try:
        size = ftp.size(path)
    except (ftplib.error_perm, ftplib.error_proto):
        return None
    except ValueError as exc:
        if isinstance(exc, UnicodeDecodeError) or not _unreadable_reply(exc):
            raise
        unreadable = True
    if unreadable:
        return None
    return None if size is None or size < 0 else size


#: The one permanent ``NLST`` reply read as an empty directory rather than a failure (BACKLOG
#: #1130): code 550 with the text ``No files found``, which wu-ftpd and some other NLST-only servers
#: send for an empty one. Anything else stays a failure, including ``550 No such file or
#: directory``, since that also answers a directory that is not there.
_NLST_EMPTY_REPLY = re.compile(r"550[ -]\s*no files found\b", re.IGNORECASE)


def _ftp_nlst(ftp: ftplib.FTP, remote_dir: str) -> list[str]:
    """``NLST`` of ``remote_dir``, with the empty-directory refusal :data:`_NLST_EMPTY_REPLY`
    matches read as no entries. Every other permanent reply raises, for ``_op`` to map.

    Some servers send that reply for a missing directory too, and a mistyped ``remote_dir`` must
    not poll as empty for good. So the directory is confirmed with ``CWD`` first, then the session
    is returned to where ``PWD`` found it, since later commands may use relative paths. A refused
    or unreadable reply to any of the three raises the original ``NLST`` reply, as before this
    check; a transient one raises as itself. So does a ``PWD`` reply with no quoted path: ``pwd()``
    returns ``''`` for it, and ``cwd('')`` sends ``CWD .``, which would leave the session inside
    ``remote_dir``. The round trips are paid only on this reply.

    A directory the account may enter but not list still reads as empty, if the server answers
    it with this reply: ``CWD`` cannot tell that case apart.

    The check runs after the ``NLST`` handler ends, so neither the ``NLST`` reply nor a ``PWD`` or
    ``CWD`` reply rides on the other's ``__context__``. A caller that reaches this inside its own
    handler, as ``publish`` does after a refused ``RNTO``, still chains that handler's error, as
    any raise there does."""
    try:
        return ftp.nlst(remote_dir)
    except ftplib.error_perm as exc:
        if not _NLST_EMPTY_REPLY.match(str(exc)):
            raise
        refusal = exc
    try:
        if not _ftp_dir_confirmed(ftp, remote_dir):
            raise refusal
    finally:
        del refusal  # the frame would hold its own traceback in a cycle
    # The reply text past the match is the server's, and may name a path: not logged.
    logger.debug("The remote-file connector read NLST reply 550 No files found as empty")
    return []


def _ftp_dir_confirmed(ftp: ftplib.FTP, remote_dir: str) -> bool:
    """Whether ``CWD`` enters ``remote_dir`` and then puts the session back where ``PWD`` found it.

    A refused or unreadable reply confirms nothing; a transient one raises as itself."""
    try:
        home = ftp.pwd()
        if not home:  # '' cannot put the session back, so it confirms nothing
            return False
        ftp.cwd(remote_dir)
        ftp.cwd(home)
    except (ftplib.error_perm, ftplib.error_reply, ftplib.error_proto):
        return False
    return True


class _BoundedSink:
    """Accumulates retrieved chunks and refuses at the first byte past ``limit``.

    **The budget is charged against bytes ACTUALLY READ, and that asymmetry is the whole point.**
    The source's pre-retrieve gate compares the size the SERVER reported in its directory listing,
    which a hostile or malfunctioning partner share simply lies about; this one counts what arrives.
    ``limit=None`` (the operator set ``max_file_bytes=0``, explicitly disabling the cap) never
    refuses, so the disabled posture stays byte-identical to the unbounded read this replaced."""

    __slots__ = ("_buf", "_limit", "_total")

    def __init__(self, limit: int | None) -> None:
        self._buf = io.BytesIO()
        self._limit = limit
        self._total = 0

    def write(self, chunk: bytes) -> None:
        """Append ``chunk``, raising :class:`_RemoteOversize` the moment the budget is passed. Shaped
        as a ``write(bytes) -> None`` callback so ``ftplib.retrbinary`` can call it directly."""
        self._total += len(chunk)
        if self._limit is not None and self._total > self._limit:
            raise _RemoteOversize(limit=self._limit)
        self._buf.write(chunk)

    def value(self) -> bytes:
        return self._buf.getvalue()


class _Listed(NamedTuple):
    """One regular file in a remote listing. ``size`` is 0 where the server reports none. ``mtime``
    is the server's own modification-time text (SFTP ``st_mtime`` in seconds, FTP ``MLSD``
    ``modify``), or ``None`` where it reports none. It is compared for equality only, never parsed,
    so a server's own format and resolution carry through unchanged.

    ``other_form`` is set only by the FTP ``NLST`` fallback, on an entry the listing guard will
    refuse that :func:`_is_other_listing_form` reads as an unsupported listing form (BACKLOG #1130).
    Every other listing leaves it False, so a refused name from SFTP or ``MLSD`` always logs as
    traversal.

    ``size_known`` is False where the server gave no size for a file the poll can read, so a
    ``size`` of 0 there is no evidence of an empty file (BACKLOG #5750). The retrieve-time size
    check reads it. An entry the listing guard refuses is never retrieved, so it never matters."""

    name: str
    size: int
    mtime: str | None
    other_form: bool = False
    size_known: bool = True


class _StuckReject(NamedTuple):
    """What the source remembers of a reject it could not move (BACKLOG #5750): the size and
    modification time it listed at, and the monotonic time its retry falls due."""

    size: int
    mtime: str | None
    due: float


class _HeldRead(NamedTuple):
    """What the source remembers of a retrieve whose length was not the listed size (BACKLOG
    #5750): the size and modification time it listed at, the bytes that read returned, and the
    monotonic time before which a listing showing nothing new does not read it again."""

    size: int
    mtime: str | None
    read: int
    due: float = 0.0


def _same_listing(seen_size: int, seen_mtime: str | None, size: int, mtime: str | None) -> bool:
    """Whether two listings show one version of a file. The times are compared only when both carry
    one, so losing the time for a poll (an ``MLSD`` refusal that falls back to ``NLST``) is not by
    itself a change. A fallback that also loses the size does read as one."""
    return seen_size == size and (seen_mtime is None or mtime is None or seen_mtime == mtime)


class _RemoteClient(abc.ABC):
    """Connect-per-operation remote-file client. Implementations are **synchronous** (blocking I/O);
    the connector calls them via :func:`asyncio.to_thread`. Each method opens its own connection, does
    the operation, and closes — nothing is held across calls."""

    @property
    def tls_context(self) -> ssl.SSLContext | None:
        """The TLS context this client dials with, or ``None`` for a client that uses none (SFTP,
        plain FTP). The revocation guard of both directions, upload and poll, reads it (BACKLOG
        #2193), so a client that gains TLS must return its context here to be guarded: ``None``
        means no guard at all."""
        return None

    @abc.abstractmethod
    def list_dir(self, remote_dir: str) -> list[tuple[str, int]]:
        """``(name, size)`` for each regular file directly in ``remote_dir`` (no recursion)."""

    def list_entries(self, remote_dir: str) -> list[_Listed]:
        """:meth:`list_dir`, with each file's listed modification time where the server gives one
        (vault BACKLOG #2758). The poll reads this, so its leave-mode dedup key can tell a same-size
        replacement from the file already ingested. The SFTP and FTP clients override it; the
        default, for a client whose listing has no modification time, lists none. :meth:`list_dir`
        cannot say that a 0 is a real size, so here it counts as no size (``size_known``)."""
        return [
            _Listed(name, size, None, size_known=size > 0)
            for name, size in self.list_dir(remote_dir)
        ]

    def list_names(self, remote_dir: str) -> set[str]:
        """The name of EVERY entry directly in ``remote_dir``, whatever its type: a directory, a
        symlink or anything else a server lists, as well as a regular file (BACKLOG #2082).

        The upload's collision check reads this, not :meth:`list_dir`. A same-named symlink or
        directory is a collision too: the rename that publishes the upload would replace the link,
        or fail on the directory. The SFTP and FTP clients override this; the default, for a client
        that can list only regular files, is exactly as wide as :meth:`list_dir`."""
        return {name for name, _ in self.list_dir(remote_dir)}

    def ensure_dir_and_list_names(self, remote_dir: str) -> tuple[bool, set[str]]:
        """:meth:`ensure_dir`, then :meth:`list_names`, on ONE connection where the client can
        (BACKLOG #2082). The connection probe runs both, and two connect bounds in a row can outlast
        the API's own cap on the probe. The default makes two calls."""
        return self.ensure_dir(remote_dir), self.list_names(remote_dir)

    @abc.abstractmethod
    def retrieve(self, path: str, *, max_bytes: int | None = None) -> bytes:
        """The full bytes of the file at ``path``, read in bounded chunks.

        ``max_bytes`` bounds what is pulled into memory. An implementation reads incrementally and
        raises :class:`_RemoteOversize` as soon as the bytes it has actually read pass the budget,
        so it never buffers a whole hostile body first. ``None`` = unbounded (the operator set
        ``max_file_bytes=0``).

        It also reads the file's size on the same connection before and after the transfer, and
        raises :class:`_RemoteChanged` when either differs from the bytes read (BACKLOG #116)."""

    @abc.abstractmethod
    def store(self, path: str, data: bytes) -> None:
        """Write ``data`` to ``path`` (overwriting if it exists)."""

    @abc.abstractmethod
    def rename(self, src: str, dst: str) -> None:
        """Rename ``src`` to ``dst``, replacing anything there: the ``overwrite = true`` publish and
        the source's moves."""

    @abc.abstractmethod
    def publish(self, src: str, candidates: Sequence[str]) -> str | None:
        """Rename ``src`` to the first of ``candidates`` that nothing holds, never replacing an
        entry of any type (BACKLOG #2553). Every try shares one connection.

        Returns the candidate, exactly as given, that ``src`` was published under, or ``None``
        when every candidate was taken, leaving ``src`` in place. Any other failure raises, classified as for :meth:`rename`.
        Abstract so that each client states how far its refusal is atomic; a check-then-rename
        default would let a new client inherit the race silently."""

    @abc.abstractmethod
    def remove(self, path: str) -> None:
        """Delete the file at ``path``."""

    @abc.abstractmethod
    def dispose_unless_changed(self, path: str, expected_size: int, dest: str | None) -> int | None:
        """Rename ``path`` to ``dest``, or delete it when ``dest`` is ``None``, unless its size is no
        longer ``expected_size`` (BACKLOG #116).

        Returns ``None`` once the file is disposed of. Returns the size it has now when that differs,
        and leaves the file in place. A size the server cannot report does not block the disposal. The
        check and the rename or delete share one connection, so the gap between them stays small."""

    @abc.abstractmethod
    def ensure_dir(self, remote_dir: str) -> bool:
        """Best-effort create ``remote_dir`` (ignore "already exists"). Returns **True only when THIS
        call created it** (#114) — the destination logs that, so a delivery landing in a directory the
        engine just invented is distinguishable from a normal one. An FTP 5xx reply to the create (at
        least no permission, a racing creator) and any OS error from the SFTP ``mkdir``, a timeout
        included, return False: nothing was created here. At least a failed connection, an FTP 4xx
        reply to the create and a refused SFTP ``stat`` of the path raise instead."""


def _ftps_ssl_context(
    settings: dict[str, Any],
    *,
    trust_anchor_policy: TrustAnchorPolicy | None = None,
    name: str = "",
) -> ssl.SSLContext:
    """Build a verifying TLS context for an FTPS control+data channel, mirroring the MLLP outbound arm
    (mllp.py ``_mllp_ssl_context``). Without this, ``ftplib.FTP_TLS()`` falls back to a no-verify stdlib
    context (``check_hostname=False`` / ``CERT_NONE``) — any certificate, including an attacker's, is
    silently accepted, so the encrypted FTPS channel is MITM-able. We verify the server certificate and
    hostname by default and only drop verification behind the explicit, loudly-logged dev escape.

    Fail-fast (build time): ``tls_verify=false`` raises unless ``MEFOR_ALLOW_INSECURE_TLS`` is set on
    an instance at ``[security].enforcement = warn``, exactly like the MLLP path, so a
    misconfiguration is refused at construction rather than silently insecure.
    Optional mTLS via ``tls_cert_file``/``tls_key_file`` (passphrase ``tls_key_password``).

    ``trust_anchor_policy`` (#190, ADR 0093) supplies the instance ``[tls]`` internal-CA fallback when
    the connection names no ``tls_ca_file`` of its own (the verify path only; ``None`` = the historical
    ``create_default_context(cafile=…)`` trust store). It never disables verification, so
    the internal CA never bypasses the ``tls_verify=false`` refusal above.

    ``name`` is the connection's, for the ``tls_check_hostname=false`` warning (ASVS 12.3.2). ``Ftp()``
    does not take that key, so ``connections.toml`` cannot set it either, but a hand-built
    ``ConnectionSpec`` can, and this context honours it, so the warning lives here.

    ``tls_ciphers`` is the same kind of key: ``Ftp()`` does not take it, and a hand-built spec's
    value is applied through :func:`apply_connection_tls_ciphers`, as on MLLP and DICOM. A string
    the shared validator refuses raises :class:`ValueError` naming the connection. Unset, the
    context narrows to the approved AEAD default. The suite assertion runs after the client
    certificate load and the verify flags, and every refusal here is raised before any loosening
    WARNING is logged (BACKLOG #6102).

    A ``username`` or ``password`` with either check off is refused (vault BACKLOG #2636). The rule
    is stated once, in docs/SECURITY-LOOSENING.md, *No escape sends a credential to an unverified
    peer*."""
    verify = bool_setting(settings, "tls_verify", default=True)
    # Read strictly, before the branch, so a non-bool is refused on a verify-off hop too:
    # bool("false") is True (vault BACKLOG #3234 added step 8).
    allow_expired = flag_from_settings(settings, "tls_allow_expired")
    # Keyed on either half, as the plain-ftp credential guard is. Checked BEFORE the escape arm, so a
    # credentialed hop is never told to set an escape that cannot unlock it.
    has_credential = bool(settings.get("username") or settings.get("password"))
    if not verify and has_credential:
        # No chain and no name: an on-path peer presenting any certificate captures the login.
        raise ValueError(
            f"{hop_name_prefix(name)}REMOTEFILE ftps sends FTP login credentials over an unverified "
            "TLS session (tls_verify=false); refused -- credentials require a verified TLS session. "
            "Leave tls_verify on (the default) with a trusted CA (tls_ca_file), or use sftp."
        )
    check_hostname = bool_setting(settings, "tls_check_hostname", default=True)
    if not check_hostname and has_credential:
        # The chain IS verified (the arm above refused the rest), but with the name check off any
        # certificate chaining to the anchor is accepted whatever host it names -- on the system
        # trust store, any certificate any public CA issued to anyone. The credential-less hop keeps
        # the warning below.
        raise ValueError(
            f"{hop_name_prefix(name)}REMOTEFILE ftps sends FTP login credentials over a TLS session "
            "whose peer NAME is unverified (tls_check_hostname=false); refused -- credentials "
            "require a session bound to the host, not merely to the trust anchor. Leave "
            "tls_check_hostname on (the default) and have the partner's certificate name the host "
            "you dial, or use sftp."
        )
    # #200 (ADR 0092 decision 2): the escape is CLAMPED to non production-PHI, so tls_verify=false can no
    # longer be silenced by MEFOR_ALLOW_INSECURE_TLS on a prod-PHI instance (mirrors the MLLP verify-off
    # arm). Off the construction gate (posture unstamped) the escape is refused since vault BACKLOG
    # #2354; it used to be honoured there unclamped. Only an anonymous hop reaches here.
    if not verify and not weakened_tls_escape_permitted_here():
        raise ValueError(
            "REMOTEFILE ftps tls_verify=false disables server-certificate verification (MITM risk). "
            f"Use a trusted CA (tls_ca_file), or set {INSECURE_TLS_ESCAPE_ENV}=1 on an instance at "
            "[security].enforcement = warn to allow it on a trusted-network bind (the escape has no "
            "effect while enforcing, the default, or with no posture)."
        )
    ca = settings.get("tls_ca_file")
    # #190 (ADR 0093): the connection's own tls_ca_file wins verbatim, else the internal-CA anchor
    # for an internal hop. Only the VERIFY path uses the policy; the CERT_NONE branch, reached only
    # through the clamped escape above, takes the empty one. Every arm loads through the anchor for
    # the named refusal (vault BACKLOG #2370).
    anchor = resolve_trust_anchor(
        connection_ca_file=str(ca) if ca else None,
        host=str(settings.get("host", "")),
        policy=trust_anchor_policy
        if verify and trust_anchor_policy is not None
        else TrustAnchorPolicy(),
        connection=name or None,
    )
    ctx = build_verifying_client_context(anchor)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    if verify:
        ctx.check_hostname = check_hostname
    else:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    cert = settings.get("tls_cert_file")
    if cert:  # optional client identity for mTLS
        # The wrap is checked first (BACKLOG #1352, #1171), so a weak wrap or an encrypted key with NO
        # passphrase is refused rather than blocking on a TTY prompt (there is none under a service
        # account); the empty-bytes callback stays behind the check -- same as the MLLP path.
        load_connection_cert_chain(
            ctx, cert, settings.get("tls_key_file"), settings.get("tls_key_password")
        )
    if verify:  # nothing to strict-validate on the CERT_NONE path (ASVS 12.1.4)
        harden_verify_flags(ctx)
    # The label for the suite refusals below, naming the connection (BACKLOG #6102). The refusals
    # above carry their own wording.
    label = f"{hop_name_prefix(name)}remote-file (FTPS) connection"
    harden_kex_groups(ctx)  # pin approved key-exchange groups where supported (ASVS 11.6.2)
    # The connection's own tls_ciphers, else the approved AEAD default (BACKLOG #300), as the MLLP
    # and DICOM builders do (BACKLOG #6102). Then the assertion, after set_ciphers, as
    # tls_policy.apply_connection_tls_ciphers requires. It also runs after the client certificate
    # load and harden_verify_flags, though it reads only the suites and the security level, which
    # neither touches; relax_verify_expiry below changes the verify flags after it.
    apply_connection_tls_ciphers(ctx, settings, connector=label)
    harden_cipher_suites(ctx, connector=label)  # assert forward secrecy (ASVS 12.1.2)
    # Every refusal this function raises is above this line, so a loosening WARNING below is never
    # logged for a build that is then refused (BACKLOG #6102).
    if verify:
        if not check_hostname:  # ASVS 12.3.2: a recorded loosening, never a silent one
            warn_hostname_check_off(
                connector="remote-file (FTPS) connection",
                name=name,
                host=str(settings.get("host", "")),
            )
        # #129 (ADR 0094): opt-in granular expiry-only relaxation — accept an expired server cert while
        # STILL validating the chain's signatures and key usage, and the hostname unless
        # tls_check_hostname=false. At least the intermediates' and the trust anchor's validity periods,
        # and a CRL's own window, go unchecked too (vault BACKLOG #5089). Verify path only; default off
        # = byte-identical. It logs a WARNING too, so it sits below the assertion; it changes the
        # verify flags only, never the suites the assertion checked.
        if allow_expired:
            relax_verify_expiry(ctx, host=str(settings.get("host", "")))
    else:
        logger.warning(
            "REMOTEFILE ftps TLS certificate verification is DISABLED (tls_verify=false, permitted "
            "by %s at [security].enforcement = warn) — MITM-able; for a trusted-network dev/test "
            "bind only.",
            INSECURE_TLS_ESCAPE_ENV,
        )
    return ctx


#: The steps of opening an FTP session, named so a 5xx reply can be classified by the step it answers.
_FTP_GREETING = "the greeting"
_FTP_AUTH_TLS = "AUTH TLS"
_FTP_LOGIN = "the login"
_FTP_PROT_P = "PBSZ/PROT P"

#: A reply line that names a connection limit as a whole phrase: ProFTPD's "530 Sorry, the maximum
#: number of clients (5) for this user are already connected.", Serv-U's "530 Sorry, no more than 10
#: users allowed", "Too many connections" or "too many users" from several others, and "Connection
#: limit reached". A "maximum ... clients" must go on to say they are already connected, or that the
#: limit is reached or exceeded; the word "maximum" and a noun alone are not enough. A full stop
#: ends the phrase, except one inside a token ("192.0.2.10", "ftp.example.com") or after "max". The
#: nouns are clients, connections, users and sessions only. "Login" is left out on purpose: "530
#: Maximum login attempts exceeded" is a credential refusal, not a limit.
_FTP_CONNECTION_LIMIT = re.compile(
    r"\bmax(?:imum)?\b\.?(?:[^.\n]|\.(?=\w)){0,60}?\b(?:clients?|connections?|users?|sessions?)\b"
    r"(?:[^.\n]|\.(?=\w)){0,40}?\b(?:already\s+(?:connected|logged\s+in)|reached|exceeded)\b"
    r"|\btoo\s+many\s+(?:\w+\s+){0,2}?(?:clients?|connections?|users?|sessions?)\b"
    r"|\bno\s+more\s+than\s+\d+\s+(?:\w+\s+){0,2}?(?:clients?|connections?|users?|sessions?)\b"
    r"|\b(?:client|connection|user|session)s?\s+limit\s+(?:reached|exceeded)\b",
    re.IGNORECASE,
)

#: Words that mark a login reply as being about the credential or the account, even when it also
#: names a limit or a TLS demand. A login reply carrying one anywhere keeps the credential-fault
#: class. An underscore counts as a space (see :func:`_names_credential`), so "LOGIN_FAILED" and
#: "USER_NOT_FOUND" are read as words.
#:
#: Most stems match inside a word, so "blocked", "Unauthorized", "loginfailed" and "badpassword"
#: count (BACKLOG #2083, fix round 3). "tries" and "retries" are anchored at both ends, so "entries"
#: is not "tries".
#:
#: Two busy-server words are left out on purpose: "retry" ("please retry later") and "permitted"
#: ("no more than 10 users permitted"); "not permitted" is in. Others a busy server also says stay
#: in: "denied", "rejected", "refused", "not allowed", and a banner's "Unauthorized access". Such a
#: reply stops the lane, the cheaper of the two errors; see :func:`_names_connection_limit`.
_FTP_CREDENTIAL_WORDS = re.compile(
    r"lock|auth|passw|fail|invalid|incorrect|wrong|mismatch|unknown|unsuccess|cred|revo[kc]"
    r"|deactivat|forbid|reject|refus|disabl|disallow|prohibit|inactiv|expir|suspend|terminat"
    r"|blacklist|\bbad|\bpwd\b|\battempt|\btries\b|\bretries\b|\bden(?:y|ies|ied|ying|ial)"
    r"|\bbann?ed\b|\bfrozen\b|\bon\s+hold\b|\bclosed\b"
    r"|\bnot\s+(?:allowed|permitted|found|accepted|recogni[sz]ed|logged\s+in)\b"
    r"|\bno\s+such\s+user\b|\bdoes\s+not\s+exist\b",
    re.IGNORECASE,
)

#: TLS vocabulary taken out before the credential words are looked for, in a TLS demand only: the
#: ``AUTH TLS`` command ("must use AUTH TLS first"), and "authenticate" ("You must authenticate over
#: TLS"). There neither is about the credential. "Authentication failed" still counts, by "failed".
#: Beside a connection limit they stay credential words: "530 Not authenticated; too many
#: connections" is a refused login, and retrying it would move a partner lockout counter.
_FTP_TLS_VOCABULARY = re.compile(r"\bAUTH\s+(?:TLS|SSL)\b|\bauthenticat\w*", re.IGNORECASE)

#: A TLS name as a whole token: "SSL", "TLS", "TLSv1.2", "FTPS", or a word starting "encrypt". Not
#: "SSL-VPN", "ftps-users", "sslhome", "the SSL VPN", "/srv/tls" or "encrypted_users", which name an
#: account's group or path: a name joined to "-", "_" or "/" is part of a longer token.
_TLS_NAME_PATTERN = (
    # "/" joins a path, except between two TLS names, as in ProFTPD's "SSL/TLS required".
    r"(?:(?<!_)(?:(?<!/)|(?<=ssl/)|(?<=tls/))\b(?:ssl|tls|ftps)(?:v?[\d.]*\d)?\b"
    r"(?![-_])(?!/(?!(?:ssl|tls)\b))(?!\W{1,3}vpn\b)"
    r"|(?<![/_])\bencrypt[a-z]*\b(?![-_/]))"
)

#: A reply line that demands TLS as one phrase: a TLS name then "required" or "mandatory" within
#: three words, or "must", "have to" or "requires" then a TLS name within four. vsftpd's "530
#: Non-anonymous sessions must use encryption.", ProFTPD's "550 SSL/TLS required on the control
#: channel", FileZilla's "You have to use FTP over TLS" and IIS's "534 Policy requires SSL." all
#: match. "only" is left out: "530 Login for SSL-VPN users only" refuses an account.
_FTP_TLS_DEMAND = re.compile(
    rf"{_TLS_NAME_PATTERN}\W+(?:\w+\W+){{0,3}}?(?:requir\w*|mandatory)\b"
    rf"|\b(?:must|have\s+to|requir\w*)\W+(?:\w+\W+){{0,4}}?{_TLS_NAME_PATTERN}",
    re.IGNORECASE,
)


def _last_reply_line(reply: str) -> str:
    """The last non-blank line of a reply, the one that carries the final code."""
    lines = [line for line in reply.strip().splitlines() if line.strip()]
    return lines[-1] if lines else ""


def _names_credential(reply: str, *, in_tls_demand: bool = False) -> bool:
    """True when a reply carries a credential or account word anywhere (``_FTP_CREDENTIAL_WORDS``).
    An underscore is read as a space. With ``in_tls_demand``, TLS vocabulary
    (``_FTP_TLS_VOCABULARY``) is taken out first."""
    text = reply.replace("_", " ")
    if in_tls_demand:
        text = _FTP_TLS_VOCABULARY.sub(" ", text)
    return bool(_FTP_CREDENTIAL_WORDS.search(text))


def _names_connection_limit(reply: str, *, at_login: bool) -> bool:
    """True when an FTP reply names a connection limit, and, at the login, says nothing about the
    credential.

    **An unclear login refusal is a credential fault (BACKLOG #2083).** RFC 959 gives 530 for "not
    logged in", whatever the reason. So only the text can tell a busy server from a wrong password,
    and servers word it freely. This function is the narrow test that lets a 5xx login refusal be
    read as a busy server. :func:`_demands_tls` is another, and there may be more: a 4xx is
    classified in :meth:`_FtpClient._connect`. A 5xx login refusal that passes neither is a
    credential fault, which stops the lane under the default policy (ADR 0095).

    The two errors do not cost the same. Reading a busy server as a bad password stops one lane on
    this engine, with every message kept, until an operator resumes it. Reading a bad password as a
    busy server retries the login on every delivery. A partner that locks an account after a few
    failures would lock it, on its own system, where no operator here can undo it.

    So the test is narrow on purpose. The limit phrase must be on the reply's last line, which
    carries the final code; earlier lines are often a banner. At the login, no credential word may
    appear anywhere in the reply. Before the login no credential has been sent, so the words are
    not looked for there."""
    if not _FTP_CONNECTION_LIMIT.search(_last_reply_line(reply)):
        return False
    return not (at_login and _names_credential(reply))


def _demands_tls(reply: str) -> bool:
    """True when a login refusal demands TLS as one phrase, and says nothing about the credential.

    Such a server refuses a plain session's login whatever the credential, so the fault is the
    connection's TLS setting (BACKLOG #2083, fix round 3). The caller asks only for a plain session;
    an FTPS control channel is already TLS. The demand must be one phrase on the last line
    (``_FTP_TLS_DEMAND``), and a credential word anywhere keeps the credential-fault class."""
    return bool(_FTP_TLS_DEMAND.search(_last_reply_line(reply))) and not _names_credential(
        reply, in_tls_demand=True
    )


def _ftp_connect_refusal(step: str, exc: ftplib.error_perm, *, tls: bool) -> _RemoteError:
    """Classify a 5xx reply received while opening an FTP session (BACKLOG #2083).

    - A reply naming a connection limit is **transient**: the server is busy, and a later attempt
      gets in. See :func:`_names_connection_limit` for how an ambiguous login reply falls.
    - A refusal of ``AUTH TLS`` or ``PBSZ``/``PROT P`` is a **configuration** fault: permanent, and
      not a credential fault. The server does not offer the TLS this connection asks for, so no
      retry helps and no credential was at fault.
    - On a plain session, a login refusal that says the server requires TLS is the same
      configuration fault; see :func:`_demands_tls`.
    - A refusal of the greeting, before any credential is sent, is permanent and not a credential
      fault either.
    - Any other refusal at the login is a **credential** fault (#109, ADR 0095), so the delivery
      worker stops the lane rather than retrying into an account lockout.

    These are the 5xx rules. A 4xx is transient, except a 4xx at the login that names the credential
    ("430 Invalid username or password"): :meth:`_FtpClient._connect` makes that a credential fault.

    The configuration faults carry ``config_fault`` (fix round 4). Every queued row would meet the
    same refusal, so on the delivery path the worker stops the lane and keeps the queue, as it does
    for a credential fault, rather than dead-letter each row in turn. Both follow
    ``credential_fault_policy``; ``"dead_letter"`` dead-letters instead. :meth:`_list_or_retry`
    passes both markers through unchanged.

    The reply text decides the class, here and in :meth:`_FtpClient._connect`'s 4xx arm, and is
    never put in the error, which carries the reply code (BACKLOG #5026, :func:`_fault_detail`).
    """
    reply = str(exc)
    detail = _fault_detail(exc)
    if _names_connection_limit(reply, at_login=step == _FTP_LOGIN):
        return _RemoteError(
            f"FTP server refused {step} at its connection limit (retried): {detail}",
            permanent=False,
        )
    if step in (_FTP_AUTH_TLS, _FTP_PROT_P):
        return _RemoteError(
            f"FTPS server refused {step}, a TLS configuration fault, not a credential fault: "
            f"{detail}",
            permanent=True,
            config_fault=True,
        )
    if step == _FTP_LOGIN and not tls and _demands_tls(reply):
        return _RemoteError(
            f"FTP server requires TLS at {step}, a TLS configuration fault, not a credential "
            f"fault: {detail}",
            permanent=True,
            config_fault=True,
        )
    if step == _FTP_GREETING:
        return _RemoteError(
            f"FTP server refused the connection, a configuration fault: {detail}",
            permanent=True,
            config_fault=True,
        )
    return _RemoteError(f"FTP login refused: {detail}", permanent=True, credential_fault=True)


class _SessionReusingFtpTls(ftplib.FTP_TLS):
    """``ftplib.FTP_TLS`` whose ``PROT P`` data connections resume the control channel's TLS session.

    The stdlib wraps each data socket with a fresh handshake. A server that requires the data channel
    to reuse the control session, at least vsftpd at its default ``require_ssl_reuse=YES`` and
    FileZilla Server with its session-resumption requirement on, would refuse every transfer (BACKLOG
    #5530). Such a server uses reuse to bind the data connection to the session that carried the
    login. This client only offers the session; it does not check that the server resumed it.

    Under TLS 1.3 the control session can be absent, or not yet resumable, until the server's ticket
    has been read. It is passed as it is: ``session=None``, or a ticket the server will not resume,
    falls back to a full handshake, so reuse is best-effort there. Every data connection in one FTP
    session offers the same control ticket, so a server whose TLS 1.3 tickets are single-use would
    decline the second. The protocol is never forced down to TLS 1.2 to make reuse work.

    A failed data handshake does not leak the socket. ``ssl.SSLSocket._create`` (CPython 3.14)
    detaches the raw socket before the handshake and closes the descriptor if the handshake raises,
    so nothing here closes it a second time. ``_FtpClient._connect`` resolves this name at call
    time, which is the seam the tests patch."""

    #: Set by ``FTP_TLS.__init__`` and by ``prot_p``/``prot_c``; typeshed does not declare it.
    _prot_p: bool

    def ntransfercmd(
        self, cmd: str, rest: int | str | None = None
    ) -> tuple[socket.socket, int | None]:
        conn, size = ftplib.FTP.ntransfercmd(self, cmd, rest)
        if self._prot_p:
            # Read after the PASV and transfer replies, so a TLS 1.3 ticket they carried counts. The
            # getter does not raise, so nothing can strand the raw socket before the wrap takes it.
            # A control channel that is not TLS yields None, a full handshake.
            session = self.sock.session if isinstance(self.sock, ssl.SSLSocket) else None
            conn = self.context.wrap_socket(conn, server_hostname=self.host, session=session)
        return conn, size


def _mlsd_size(facts: Mapping[str, str]) -> int | None:
    """The size an ``MLSD`` entry's ``size`` fact states, or ``None`` where it states none this
    client reads (BACKLOG #7019).

    The fact is the server's, so it is untrusted input. RFC 3659 section 7.5.1 defines it as
    ``1*DIGIT``, so ASCII digits and nothing else: ``int()`` alone would also take a sign, a space,
    an underscore and other scripts' digits. A fact that is empty (``size=;``), not such digits, or
    a digit run longer than Python's integer-string limit reads as unknown, as an entry with no
    ``size`` fact does: the entry lists, unsized, and the poll goes on. Raising instead failed the
    whole listing, so one bad entry would have stopped every other file in the directory on every
    poll."""
    value = facts.get("size")
    if value is None or not (value.isascii() and value.isdigit()):
        return None
    try:
        return int(value)
    except ValueError:  # longer than the integer-string limit
        return None


class _FtpClient(_RemoteClient):
    """FTP / FTPS client over the stdlib ``ftplib``. ``tls`` selects ``FTP_TLS`` (explicit TLS, with
    ``PROT P`` so the data channel is encrypted too, offering the control channel's TLS session for
    reuse; see :class:`_SessionReusingFtpTls`) over plain ``FTP``. For FTPS a verifying
    :class:`ssl.SSLContext` is built at construction (fail-fast) so the server certificate and hostname
    are validated — ftplib's default no-verify stdlib context is never used."""

    def __init__(
        self,
        settings: dict[str, Any],
        *,
        tls: bool,
        trust_anchor_policy: TrustAnchorPolicy | None = None,
        name: str = "",
    ) -> None:
        self._host = str(settings["host"])
        self._port = port_setting(settings.get("port", 21), transport="REMOTEFILE ftp")
        self._user = settings.get("username")
        self._password = settings.get("password")
        self._tls = tls
        # Above zero and within a socket's bound, refused at build (BACKLOG #7018): ftplib hands it
        # to the socket, where zero makes the dial non-blocking and a negative raises ValueError.
        self._timeout = request_timeout_seconds(
            settings.get("connect_timeout", 30.0),
            knob="connect_timeout",
            transport="REMOTEFILE ftp",
        )
        # Build the verifying TLS context once, fail-fast (build_check) — mirrors the SFTP host-key
        # posture: a verify-disabled ftps without the escape is refused here, not silently insecure.
        # #190 (ADR 0093): thread the instance [tls] internal-CA trust-anchor policy (verify path only).
        self._context: ssl.SSLContext | None = (
            _ftps_ssl_context(settings, trust_anchor_policy=trust_anchor_policy, name=name)
            if tls
            else None
        )

    @property
    def tls_context(self) -> ssl.SSLContext | None:
        return self._context

    def _connect(self) -> ftplib.FTP:
        """Connect, secure the control channel (FTPS), log in and secure the data channel (FTPS), or
        raise a classified :class:`_RemoteError`. Each step is named, because the step a 5xx reply
        answers decides its class (BACKLOG #2083); see :func:`_ftp_connect_refusal`. The connection
        is closed on every failure."""
        # B321: plain FTP only when explicitly selected, and only anonymously: credentials over it
        # are refused outright (see _validate_common). FTPS/SFTP are the encrypted defaults.
        ftps: ftplib.FTP_TLS | None = None
        if self._tls:
            ftps = _SessionReusingFtpTls(context=self._context, timeout=self._timeout)
            ftp: ftplib.FTP = ftps
        else:
            ftp = ftplib.FTP(timeout=self._timeout)  # nosec B321
        step = _FTP_GREETING
        try:
            ftp.connect(self._host, self._port)
            if ftps is not None:
                # Explicit here rather than left to login(), so a refusal is known to answer AUTH TLS
                # and not the credential. login() skips its own AUTH once the socket is TLS.
                step = _FTP_AUTH_TLS
                ftps.auth()
            step = _FTP_LOGIN
            ftp.login(user=str(self._user or ""), passwd=str(self._password or ""))
            if ftps is not None:
                step = _FTP_PROT_P
                ftps.prot_p()  # encrypt the data channel, not just the control channel
            return ftp
        except ftplib.error_perm as exc:
            fault = _ftp_connect_refusal(step, exc, tls=self._tls)
        except ftplib.error_temp as exc:
            if step == _FTP_LOGIN and _names_credential(str(exc)):
                # A 4xx that names the credential ("430 Invalid username or password") is a refused
                # login too: retried, it would lock the partner account (BACKLOG #2083, fix round 3).
                # A credential word wins over a limit phrase here as it does at a 5xx, so "421 Too
                # many connections; account locked" stops the lane. The word list is broad, so some
                # busy or closing 4xx replies ("blocked", "terminated") stop it too: the cheaper
                # error, as :func:`_names_connection_limit` explains (fix round 4 review 2).
                fault = _RemoteError(
                    f"FTP login refused: {_fault_detail(exc)}",
                    permanent=True,
                    credential_fault=True,
                )
            else:
                fault = _RemoteError(f"FTP connect failed: {_fault_detail(exc)}", permanent=False)
        except _FTP_TRANSIENT as exc:  # connect/timeout/4xx/protocol/OSError
            fault = _RemoteError(f"FTP connect failed: {_fault_detail(exc)}", permanent=False)
        except ValueError as exc:
            if not _unreadable_reply(exc):
                ftp.close()
                raise
            detail = _fault_detail(exc)
            if step == _FTP_LOGIN:
                # A login reply nobody can read may be a refusal: retried, it would lock the
                # partner account (#109, ADR 0095), so it takes a refused login's class.
                fault = _RemoteError(
                    f"FTP login reply could not be read, taken as a refused login: {detail}",
                    permanent=True,
                    credential_fault=True,
                )
            elif step == _FTP_AUTH_TLS:
                # Before any credential, as a refused AUTH TLS is: every retry meets the same reply.
                fault = _RemoteError(
                    f"FTPS server's reply to {step} could not be read, a TLS configuration fault, "
                    f"not a credential fault: {detail}",
                    permanent=True,
                    config_fault=True,
                )
            else:
                fault = _RemoteError(f"FTP connect failed: {detail}", permanent=False)
        except BaseException:
            ftp.close()
            raise
        ftp.close()
        # Raised outside the handlers, so the reply is on neither __cause__ nor __context__ (#5026).
        raise fault

    def list_dir(self, remote_dir: str) -> list[tuple[str, int]]:
        return [(entry.name, entry.size) for entry in self.list_entries(remote_dir)]

    def list_entries(self, remote_dir: str) -> list[_Listed]:
        return self._op(lambda ftp: self._list(ftp, remote_dir))

    @staticmethod
    def _list(ftp: ftplib.FTP, remote_dir: str) -> list[_Listed]:
        out: list[_Listed] = []
        # MLSD gives a reliable type + size, and a `modify` fact on most servers; fall back to NLST
        # + SIZE where the server lacks it. That fallback lists no modification time: a per-file
        # MDTM would add a round trip per file per poll, and the leave-mode dedup logs what it
        # cannot tell apart instead (vault BACKLOG #2758).
        try:
            for name, facts in ftp.mlsd(remote_dir):
                # RFC 3659 fact values are case-insensitive; _names lowercases them too.
                if name in (".", "..") or facts.get("type", "").lower() != "file":
                    continue
                size = _mlsd_size(facts)
                out.append(
                    _Listed(
                        name,
                        size or 0,
                        facts.get("modify") or None,
                        size_known=size is not None,
                    )
                )
            return out
        except (ftplib.error_perm, ftplib.error_proto):
            pass
        # NLST answers with at least bare names or names prefixed by the directory asked for, as the
        # client spelled it or with its trailing slashes collapsed. Only one of those exact prefixes
        # is removed; any other shape (a resolved absolute path, a relative one) reaches the guard
        # as sent and is refused, an interop cost taken on purpose. Reject, never rewrite (ASVS
        # 5.3.2): a basename fold would read ../x/a.hl7 as a.hl7.
        spellings = {remote_dir + "/", remote_dir.rstrip("/") + "/"} if remote_dir else set()
        prefixes = sorted(spellings, key=len, reverse=True)  # longest first: "/in//" before "/in/"
        names = _ftp_nlst(ftp, remote_dir)
        if names:
            ftp.voidcmd("TYPE I")  # NLST left the session in ASCII mode; see _ftp_size
        for name in names:
            base = next((name[len(p) :] for p in prefixes if name.startswith(p)), name)
            if base in (".", ".."):
                continue
            # A name the listing guard refuses gets no remote operation here: SIZE would act on a
            # server-chosen name the guard has not judged. It still lists, unsized, so the poll
            # loop's own _is_contained_name refusal counts and logs it.
            if not _is_contained_name(base):
                out.append(_Listed(base, 0, None, _is_other_listing_form(base, remote_dir)))
                continue
            # A directory or an un-sizable entry lists as 0 (the oversize check skips it).
            size = _ftp_size(ftp, posixpath.join(remote_dir, base))
            out.append(_Listed(base, size or 0, None, size_known=size is not None))
        return out

    def list_names(self, remote_dir: str) -> set[str]:
        return self._op(lambda ftp: self._names(ftp, remote_dir))

    def ensure_dir_and_list_names(self, remote_dir: str) -> tuple[bool, set[str]]:
        return self._op(lambda ftp: (self._mkd(ftp, remote_dir), self._names(ftp, remote_dir)))

    @staticmethod
    def _names(ftp: ftplib.FTP, remote_dir: str) -> set[str]:
        """Every entry's name, of any type (see :meth:`_RemoteClient.list_names`). ``MLSD`` names
        the directory itself and its parent as ``cdir`` and ``pdir``; those are left out, and so
        are ``.`` and ``..``. ``NLST`` already names every entry."""
        try:
            return {
                name
                for name, facts in ftp.mlsd(remote_dir)
                if name not in (".", "..") and facts.get("type", "").lower() not in ("cdir", "pdir")
            }
        except (ftplib.error_perm, ftplib.error_proto):
            pass
        # The basename fold is kept here on purpose, unlike in _list: these names are only compared,
        # to keep a publish from taking a name already present, so folding can only make a name
        # look taken. No path is built from them.
        names = {posixpath.basename(name) for name in _ftp_nlst(ftp, remote_dir)}
        return names - {".", ".."}

    def retrieve(self, path: str, *, max_bytes: int | None = None) -> bytes:
        def run(ftp: ftplib.FTP) -> bytes:
            # retrbinary already streams; the sink is what makes the stream BOUNDED — it raises out
            # of the callback the moment the bytes read pass the budget, which aborts the transfer
            # instead of buffering the rest of a hostile body. _op's finally still closes the
            # connection (its quit() is bounded by the socket timeout set at connect).
            sink = _BoundedSink(max_bytes)
            ftp.voidcmd("TYPE I")  # before SIZE: see _ftp_size
            before = _ftp_size(ftp, path)
            ftp.retrbinary(f"RETR {path}", sink.write, blocksize=RETRIEVE_CHUNK_BYTES)
            body = sink.value()
            _raise_if_changed(before, len(body), _ftp_size(ftp, path))
            return body

        return self._op(run)

    def store(self, path: str, data: bytes) -> None:
        self._op(lambda ftp: ftp.storbinary(f"STOR {path}", io.BytesIO(data)))

    def rename(self, src: str, dst: str) -> None:
        self._op(lambda ftp: ftp.rename(src, dst))

    def publish(self, src: str, candidates: Sequence[str]) -> str | None:
        """See :meth:`_RemoteClient.publish`. **Not atomic on FTP.** RFC 959 does not say what
        ``RNTO`` does to an existing name: some servers refuse it and some replace it. So this lists
        the directory, then sends ``RNFR`` and ``RNTO``, all on one connection. On a server that
        replaces, a partner file written after the listing and before ``RNTO`` is still replaced:
        a gap of a few round trips, where it used to span the whole upload.

        The candidates share one directory, as :meth:`RemoteFileDestination._unique` builds them.
        Its listing is reused for each and taken again only after ``RNTO`` is refused. Only a
        refused ``RNTO`` can count as a collision: a refused ``RNFR`` means the temp is gone. That
        fresh listing compares case-blind, since a case-insensitive server refuses a case variant
        too; if it fails, it confirms nothing and the refusal raises as it was. The first listing
        failing is transient, as every send-path listing is (the #1936 rule in
        :meth:`RemoteFileDestination._unique`)."""

        def run(ftp: ftplib.FTP) -> str | None:
            listing: set[str] | None = None
            rnto_sent = False

            def taken(dst: str, fresh: bool) -> bool:
                nonlocal listing
                directory, name = posixpath.split(dst)
                if fresh:
                    try:
                        listing = self._names(ftp, directory)
                    except ftplib.error_perm as exc:
                        logger.warning(
                            "REMOTEFILE could not list the upload directory to confirm a refused "
                            "RNTO, so the refusal stands: %s",
                            _fault_detail(exc),
                        )
                        return False
                    return name.casefold() in {n.casefold() for n in listing}
                if listing is None:
                    try:
                        listing = self._names(ftp, directory)
                    except ftplib.error_perm as exc:
                        refusal = _fault_detail(exc)
                    else:
                        return name in listing
                    # Outside the handler, so the reply is not chained (#5026).
                    raise _RemoteError(
                        f"FTP could not list the upload directory to check a name: {refusal}",
                        permanent=False,
                    )
                return name in listing

            def rename(dst: str) -> None:
                # ftplib.FTP.rename's two commands, split so a refusal is known to answer RNTO.
                nonlocal rnto_sent
                rnto_sent = False
                reply = ftp.sendcmd(f"RNFR {src}")
                if not reply.startswith("3"):
                    raise ftplib.error_reply(reply)
                rnto_sent = True
                ftp.voidcmd(f"RNTO {dst}")

            return _publish_first(
                candidates,
                taken=taken,
                rename=rename,
                refusals=(ftplib.error_perm, ftplib.error_temp),
                refused=lambda exc: rnto_sent,
            )

        return self._op(run)

    def remove(self, path: str) -> None:
        self._op(lambda ftp: ftp.delete(path))

    def dispose_unless_changed(self, path: str, expected_size: int, dest: str | None) -> int | None:
        def run(ftp: ftplib.FTP) -> int | None:
            ftp.voidcmd("TYPE I")  # before SIZE: see _ftp_size
            current = _ftp_size(ftp, path)
            if _differs(current, expected_size):
                return current
            if dest is None:
                ftp.delete(path)
            else:
                ftp.rename(path, dest)
            return None

        return self._op(run)

    def ensure_dir(self, remote_dir: str) -> bool:
        return self._op(lambda ftp: self._mkd(ftp, remote_dir))

    @staticmethod
    def _mkd(ftp: ftplib.FTP, remote_dir: str) -> bool:
        try:
            ftp.mkd(remote_dir)
        except ftplib.error_perm:
            # already exists (or no permission) — best-effort, like File's mkdir(exist_ok); either
            # way THIS call did not create it, so the caller must not report a creation.
            return False
        return True

    def _op(self, fn: Callable[[ftplib.FTP], _T]) -> _T:
        """Connect, run ``fn(ftp)``, always close. A connect fault arrives already classified from
        :meth:`_connect`. An operation fault is mapped here: a permanent reply (``error_perm`` --
        no-such-file, no-perm) is permanent; a connect/IO/timeout/protocol error
        (:data:`_FTP_TRANSIENT`), or a reply it cannot read (:func:`_unreadable_reply`), is
        transient. The error carries the reply code, never the reply (BACKLOG #5026)."""
        ftp = self._connect()
        try:
            return fn(ftp)
        except ftplib.error_perm as exc:
            fault = _RemoteError(
                f"FTP rejected the operation: {_fault_detail(exc)}", permanent=True
            )
        except _FTP_TRANSIENT as exc:
            fault = _RemoteError(f"FTP operation failed: {_fault_detail(exc)}", permanent=False)
        except ValueError as exc:
            if not _unreadable_reply(exc):
                raise
            fault = _RemoteError(f"FTP operation failed: {_fault_detail(exc)}", permanent=False)
        finally:
            try:
                ftp.quit()
            except ftplib.all_errors:
                ftp.close()
        # Raised outside the handlers, so the reply, which can quote the path, is on neither
        # __cause__ nor __context__.
        raise fault


#: The frames whose own ``ValueError`` is a reply value that is no number, or a number longer than
#: Python's integer-string limit, for :func:`_unreadable_reply`: each ``ftplib`` frame that reads a
#: number from a reply (``SIZE``, the ``150`` byte count, and the ``PASV`` and ``EPSV`` ports).
#: Matched as the innermost frame, so a ``ValueError`` from a call they make, such as ``ftplib``'s
#: refusal of a CR or LF in the ``SIZE`` command, is not one of theirs. An ``MLSD`` size raises
#: none: :func:`_mlsd_size` reads one it cannot use as unknown (BACKLOG #7019).
_REPLY_PARSERS = frozenset(
    {
        ftplib.FTP.size.__code__,
        ftplib.parse150.__code__,
        ftplib.parse227.__code__,
        ftplib.parse229.__code__,
    }
)


#: SSH MAC algorithms this connector will PROPOSE (BACKLOG #1171, ASVS 11.4.1). Appendix C of the
#: ASVS V11 chapter marks HMAC-MD5 **D** (disallowed) and SHA-1 **L** (restricted: "not suitable for
#: HMAC"), and paramiko's own preferred list carries `hmac-md5`, `hmac-sha1` and their -96 truncations.
#: With no restriction the shipped connector OFFERS them, and a server that selects one gets it -- on
#: a use case this requirement names by name, in a clause with no default-off escape.
#:
#: STATED AS AN ALLOW-LIST, DELIBERATELY. paramiko's API takes a DENY list (``disabled_algorithms``),
#: so :func:`_disabled_sftp_macs` derives that deny list by subtracting this set from whatever the
#: installed paramiko offers. A deny list would have to be edited every time the library adds an
#: algorithm, and the failure mode of forgetting is that the new algorithm is PROPOSED. Here the
#: failure mode of forgetting is that it is excluded -- wrong in the safe direction, by construction.
#:
#: ENCRYPT-THEN-MAC ONLY. Encrypt-then-MAC is the composition order ASVS 11.3.5 asks about, and the
#: plain ``hmac-sha2-256`` / ``hmac-sha2-512`` names are SSH's original Encrypt-and-MAC: the tag is
#: computed over the PLAINTEXT, so a receiver has to decrypt attacker-chosen ciphertext before it can
#: authenticate it. The ``-etm@openssh.com`` names authenticate the ciphertext instead, so a forgery
#: is rejected without ever being decrypted. The hash is the same SHA-2 either way; the ORDER is the
#: control, which is why the two Encrypt-and-MAC names are not approved despite a sound hash.
_APPROVED_SFTP_MACS = frozenset(
    {
        "hmac-sha2-256-etm@openssh.com",
        "hmac-sha2-512-etm@openssh.com",
    }
)

#: SSH ciphers this connector will PROPOSE. Same shape and same reasoning as :data:`_APPROVED_SFTP_MACS`
#: above: an allow-list, subtracted by :func:`_disabled_sftp_ciphers` from whatever the installed
#: paramiko offers, so forgetting to add a newly-shipped algorithm EXCLUDES it rather than proposing it.
#:
#: MEASURED against paramiko 5.0.0 (the version ``constraints.lock`` pins), whose ``_preferred_ciphers``
#: offers nine names. ONE is approved here: ``aes256-gcm@openssh.com``, an AEAD cipher -- it
#: authenticates its own ciphertext. paramiko 5.0.0 still negotiates a MAC beside it, though, so a
#: server must ALSO offer a name from the MAC allow-list above or the handshake fails on "no
#: acceptable macs". The eight left out, and why each:
#:   - ``aes128-cbc``, ``aes192-cbc``, ``aes256-cbc`` -- CBC. SSH's CBC mode is what the
#:     chosen-ciphertext plaintext-recovery attack of CVE-2008-5161 targets, and CBC is also the half
#:     of the composition that makes a plaintext MAC (above) dangerous.
#:   - ``3des-cbc`` -- CBC as above, and under the 128-bit floor twice over: a 64-bit block (the
#:     Sweet32 birthday attack, CVE-2016-2183) and roughly 112 bits of effective key strength.
#:   - ``aes128-ctr``, ``aes192-ctr``, ``aes256-ctr`` -- CTR. ASVS Appendix C gives CTR status D
#:     (disallowed), whatever the key size (BACKLOG #2041).
#:   - ``aes128-gcm@openssh.com`` -- a 128-bit AES key. Owner ruling R4 of 2026-09-26 (BACKLOG #2042)
#:     withdrew AES-128 here and on Vault Transit; this row is BACKLOG #2044.
#: So a server that offers none of the approved names fails the handshake. OpenSSH added
#: ``aes256-gcm@openssh.com`` in 6.2 (2013); a server or appliance that speaks only CTR fails.
#:
#: EXCLUDING AN ALGORITHM THE LIBRARY DOES NOT OFFER IS HARMLESS. The subtraction only ever names
#: something paramiko actually proposed, so an algorithm a future release drops simply stops
#: appearing in the deny list, and one it adds -- ``chacha20-poly1305@openssh.com``, say -- stays out
#: until someone approves it here. That second case costs a good cipher, never proposes a weak one.
_APPROVED_SFTP_CIPHERS = frozenset(
    {
        "aes256-gcm@openssh.com",
    }
)


def _not_approved(paramiko: Any, attribute: str, approved: frozenset[str]) -> list[str]:
    """Every algorithm the installed paramiko offers under ``attribute`` that is NOT in ``approved``.

    Reads the library's own preferred list rather than a hardcoded one, so the subtraction stays
    correct across paramiko versions. If that attribute ever disappears the result is an EMPTY deny
    list, which would silently restore the weak proposals -- so the negotiation tests in
    ``tests/test_remotefile_transport.py`` assert the derived deny list is NON-EMPTY for the MAC and
    cipher arms, rather than trusting this to have found something. The host-key arm's list is empty
    against paramiko 5.1.0, which offers only approved names, so ``tests/test_sftp_host_key_floor.py``
    checks it against a list with names to deny instead (BACKLOG #4648).

    One body serves every arm (MAC, cipher, host key) deliberately: a second copy would drift, and the copy
    that drifted would be the one asserting safety.
    """
    offered = getattr(paramiko.Transport, attribute, None)
    return [name for name in (offered or ()) if name not in approved]


def _disabled_sftp_macs(paramiko: Any) -> list[str]:
    """Every MAC the installed paramiko would offer that is NOT in :data:`_APPROVED_SFTP_MACS`."""
    return _not_approved(paramiko, "_preferred_macs", _APPROVED_SFTP_MACS)


def _disabled_sftp_ciphers(paramiko: Any) -> list[str]:
    """Every cipher the installed paramiko would offer that is NOT in :data:`_APPROVED_SFTP_CIPHERS`."""
    return _not_approved(paramiko, "_preferred_ciphers", _APPROVED_SFTP_CIPHERS)


def _import_paramiko() -> Any:
    """Import the optional ``paramiko`` SSH library, raising a clear install hint if the ``[sftp]``
    extra isn't present — so installs that never use SFTP never touch it (mirrors ``_import_aioodbc``)."""
    try:
        import paramiko
    except ImportError as exc:  # pragma: no cover - exercised only without the extra
        raise RuntimeError(
            "REMOTEFILE sftp protocol requires the 'sftp' extra: pip install 'messagefoundry[sftp]'"
        ) from exc
    return paramiko


def _bound_sftp_channel_reads(sftp: Any) -> None:
    """Put :data:`SFTP_CHANNEL_READ_TIMEOUT_SECONDS` on the SFTP channel's socket.

    Every read the client makes on this channel then raises :class:`TimeoutError` once the server has
    sent nothing for that long, instead of blocking the worker thread forever (BACKLOG #1195).

    ``get_channel`` is documented to return ``None`` for a client not backed by a channel, and the
    test doubles this module is exercised with do not always provide one, so an absent channel is a
    no-op rather than an error: the caller's work is still correct without the bound, and refusing a
    transfer over a missing test-double attribute would be a worse failure than the one being fixed.
    """
    channel = getattr(sftp, "get_channel", None)
    if channel is None:
        return
    sock = channel()
    if sock is None:
        return
    sock.settimeout(SFTP_CHANNEL_READ_TIMEOUT_SECONDS)


def _start_helper(target: Callable[[], None], name: str) -> None:
    """Start ``target`` on a daemon thread, or raise a transient :class:`_RemoteError`.

    ``Thread.start`` raises :class:`RuntimeError` when the process cannot make another thread. That
    is this engine short of a resource, not a fault in the server or the message, so it is transient
    and the operation is retried (BACKLOG #2082). Left unclassified it escaped ``_op`` raw."""
    try:
        threading.Thread(target=target, name=name, daemon=True).start()
    except RuntimeError as exc:
        raise _RemoteError(
            f"SFTP could not start its {name} helper thread: {exc}", permanent=False
        ) from exc


#: Wall-clock bound on an SFTP upload that makes no progress (BACKLOG #2082, ASVS 15.4.4). The same
#: value as :data:`SFTP_CHANNEL_READ_TIMEOUT_SECONDS`, and like it, it bounds each step, not the
#: whole transfer. See :class:`_WriteWatchdog`.
SFTP_WRITE_STALL_SECONDS = 120.0

#: Bytes per step of an SFTP upload: paramiko 5.0.0's ``SFTPFile.MAX_REQUEST_SIZE``, the size of the
#: write requests it sends anyway, so writing in these steps changes nothing on the wire.
SFTP_WRITE_CHUNK_BYTES = 32768


class _WriteWatchdog:
    """Closes the SSH transport when an upload stops making progress (BACKLOG #2082, ASVS 15.4.4).

    THIS DOCSTRING IS THE ONE PLACE THE PARAMIKO FACT BELOW IS STATED. Read against paramiko 5.0.0.

    ``Packetizer.write_all`` retries a socket send that timed out, without limit, and gives up only
    once the packetizer is closed. The channel timeout :func:`_bound_sftp_channel_reads` sets bounds
    a wait for window space and a wait for the server's reply, but not that loop. So a server that
    stops reading, and keeps its TCP window shut, would park the worker thread for good.

    The upload writes in :data:`SFTP_WRITE_CHUNK_BYTES` steps and calls :meth:`progress` after each.
    A helper thread closes the transport once :data:`SFTP_WRITE_STALL_SECONDS` pass with no progress.
    ``Transport.close`` closes the packetizer, so ``write_all`` raises ``EOFError`` on its next turn,
    and ``_op`` reports the upload as stalled, which is transient. A slow upload that keeps moving
    resets the bound at every step, so only a stall is cut off."""

    def __init__(self, seconds: float) -> None:
        self.seconds = seconds
        self._last = time.monotonic()
        self._done = threading.Event()
        self.fired = False

    def progress(self) -> None:
        self._last = time.monotonic()

    @contextlib.contextmanager
    def watching(self, client: Any) -> Iterator[None]:
        """Watch ``client`` for the length of the ``with`` block."""
        self._last = time.monotonic()
        _start_helper(lambda: self._watch(client), "mefor-sftp-write-watch")
        try:
            yield
        finally:
            self._done.set()

    def _watch(self, client: Any) -> None:
        while True:
            remaining = self._last + self.seconds - time.monotonic()
            if remaining <= 0:
                break
            if self._done.wait(remaining):
                return
        if self._done.is_set():
            return
        self.fired = True
        # The transport, not the client: ``SSHClient.close`` reads and then clears its transport
        # with no lock, and ``_session`` closes the client in its own ``finally``, so two threads
        # closing it could race. ``Transport.close`` is safe to call twice.
        transport = client.get_transport()
        if transport is not None:
            transport.close()


def _open_sftp_within(client: Any, seconds: float) -> Any:
    """``client.open_sftp()``, refused as a transient :class:`_RemoteError` if it takes longer than
    ``seconds`` (BACKLOG #1936, ASVS 15.4.4).

    THIS DOCSTRING IS THE ONE PLACE THE PARAMIKO FACTS BELOW ARE STATED; the tests and
    ``docs/CONNECTIONS.md`` point here rather than restating them. Read against paramiko 5.0.0.

    Opening the session waits on the server at least three times after authentication.
    ``Transport.open_channel`` waits for the channel open for ``channel_timeout``, an hour by
    default. ``Channel.invoke_subsystem`` then waits on a bare ``threading.Event.wait()`` for the
    reply to the ``sftp`` subsystem request. Last, ``SFTPClient.__init__`` reads the server's VERSION
    packet from a channel with no socket timeout yet, because :func:`_bound_sftp_channel_reads` can
    only run once this call returns. Without this bound, a peer that authenticates and then goes
    silent would park the calling worker thread on first deployment, for good at either of the last
    two waits.

    Those waits take no timeout, so the open runs on a helper thread and the caller waits for it
    with one. Past ``seconds`` the caller closes the whole client and raises. ``Transport.close``
    marks the transport inactive and closes every channel. That sets the event the subsystem wait is
    parked on and closes the buffer the VERSION read is parked on, so the helper normally returns
    promptly with an error nobody reads. ``_op`` closes the client in its own ``finally`` anyway, so
    closing it early loses nothing.

    **The caller returns once the bound passes and the close completes; the helper almost always
    does too.** One narrow race
    is paramiko's: ``invoke_subsystem`` checks the channel is open and only then clears its event, so
    a close landing between those two steps is erased and nothing wakes the wait after it. A helper
    caught in that window of a few bytecodes stays parked on a closed transport. It is a daemon
    thread outside the shared pool, which is why the open runs on one rather than on the caller.
    """
    done = threading.Event()
    outcome: list[Any] = []
    failure: list[BaseException] = []

    def _open() -> None:
        try:
            outcome.append(client.open_sftp())
        except BaseException as exc:  # handed to the caller below, never lost
            failure.append(exc)
        finally:
            done.set()

    _start_helper(_open, "mefor-sftp-open")
    if not done.wait(seconds):
        client.close()
        raise _RemoteError(
            f"SFTP session open timed out after {seconds:g}s: the server authenticated and then did "
            "not finish the channel open, the sftp subsystem request or the SFTP version exchange",
            permanent=False,
        )
    if failure:
        raise failure[0]
    return outcome[0]


_PARAMIKO_AUTH_TIMEOUT = "Authentication timeout."
_PARAMIKO_NO_SESSION = "No existing session"
_PARAMIKO_BANNER_ERROR = "Error reading SSH protocol banner"
_KEX_TIMED_OUT = "the banner and key exchange timed out"


def _transport_io_fault(exc: BaseException | None) -> BaseException | None:
    """The socket or EOF fault the transport thread hit before the key exchange, or ``None``.

    That is ``exc`` itself when the thread raised a bare one, or the cause of paramiko's banner-read
    wrapper. ``__context__`` is trusted ONLY on that wrapper: on any other exception it may be
    whatever the calling thread happened to be handling, which says nothing about the peer."""
    if isinstance(exc, (OSError, EOFError)):
        return exc
    if exc is not None and str(exc).startswith(_PARAMIKO_BANNER_ERROR):
        cause = exc.__context__
        if isinstance(cause, (OSError, EOFError)):
            return cause
    return None


def _sftp_slow_peer(
    paramiko: Any, exc: BaseException, client: Any, *, waited_full_bound: bool
) -> tuple[str | None, BaseException | None]:
    """Decide whether a failed ``SSHClient.connect`` came from a slow or dropped peer rather than a
    refusal (BACKLOG #1999). Returns the reason to report, or ``None`` for a refusal, and the
    exception the transport thread left behind, if this read one, so the caller can report it.
    ``waited_full_bound`` says whether the connect ran for at least the connect timeout.

    THIS DOCSTRING IS THE ONE PLACE THE PARAMIKO FACTS BELOW ARE STATED. Read against paramiko 5.0.0.

    **Authentication.** ``AuthHandler.wait_for_response`` raises
    ``AuthenticationException("Authentication timeout.")`` once ``auth_timeout`` passes with no reply.
    A refusal is the same class, ``"Authentication failed."``, with no subclass, attribute or chained
    cause between them, so the message is the only discriminator. Matching it exactly fails safe: if
    paramiko rewords it, the timeout goes back to being a credential fault, which stops the lane
    rather than retrying into a lockout. A transport that dies mid-authentication raises
    ``"Authentication failed: transport shut down or saw EOF"``; that is left a credential fault,
    because a server that refuses and then disconnects produces it too.

    **Banner and key exchange.** ``SSHClient.connect`` passes one ``timeout`` to both the TCP connect
    and ``Transport.start_client``, and this connector sets ``banner_timeout`` to the same value.
    ``start_client`` does not raise when its own wait runs out; it returns, and the next call,
    ``get_remote_server_key``, raises ``SSHException("No existing session")`` with nothing chained.
    That is what a silent peer produces here, measured on every run against a peer that accepts the
    connection and never sends a banner. The transport is then still active. That is the
    discriminator: every call that raises "No existing session" does so only on an inactive
    transport or one whose first key exchange is not done, and the transport thread can finish that
    exchange between the raise and this read, so an active transport is enough on its own.

    The transport thread's own banner read wraps any failure as ``SSHException("Error reading SSH
    protocol banner")``, implicitly chained from what it caught: ``TimeoutError`` for a silent peer,
    ``EOFError`` or a reset for one that dropped the connection. That exception reaches the caller
    when the thread dies before ``start_client`` returns, or it is left on the transport, read here
    by ``get_exception``, when the thread dies in between. A dropped connection is transient for the
    same reason a dropped TCP connect is. A key-exchange mismatch dies with no socket fault chained,
    so it stays permanent, and so does everything after the exchange, host-key rejection included.

    **A banner-read timeout counts only after the full bound.** The read waits ``banner_timeout``
    for the first line but only 2 s for each line after it. So a non-SSH service on the port, one
    that sends a line of its own and then waits, fails the same way about 2 s in. That is a
    misconfiguration, not a slow peer, and it stays permanent.

    paramiko also waits at most ``Transport.handshake_timeout``, 15 s, for the server's first
    key-exchange message. ``SSHClient.connect`` has no keyword for it; only a custom
    ``transport_factory`` could change it. This connector passes one since BACKLOG #4648, for the
    host-key floor, and it leaves ``handshake_timeout`` at paramiko's default. Past it the thread
    raises a bare ``EOFError``, which is transient as a dropped connection.
    """
    if isinstance(exc, paramiko.AuthenticationException):
        return ("authentication timed out" if str(exc) == _PARAMIKO_AUTH_TIMEOUT else None), None
    transport = client.get_transport()
    if transport is None:
        return None, None
    # Read with a default so that a paramiko which renamed the attribute falls back to the
    # pre-#1999 permanent classification rather than raising out of the connector.
    kex_done = getattr(transport, "initial_kex_done", True)
    if transport.is_active() and (not kex_done or str(exc) == _PARAMIKO_NO_SESSION):
        return _KEX_TIMED_OUT, None
    if kex_done:
        return None, None
    late = transport.get_exception()
    fault = _transport_io_fault(exc) or _transport_io_fault(late)
    if isinstance(fault, TimeoutError):
        return (_KEX_TIMED_OUT if waited_full_bound else None), late
    if fault is not None:
        return "the server dropped the connection during the banner and key exchange", late
    return None, late


#: Smallest RSA modulus the SFTP connector authenticates with (BACKLOG #1352). 2048, matching owner
#: rulings R2 and R6 for keys that face a counterparty; not the 3072 the JWS signer uses.
_SFTP_MIN_RSA_BITS = 2048

#: Server host-key algorithms this connector will ACCEPT (BACKLOG #4648). Same shape as
#: :data:`_APPROVED_SFTP_MACS`: an allow-list, subtracted by :func:`_disabled_sftp_host_keys` from
#: whatever the installed paramiko offers, so a name a future release adds stays out until it is
#: approved here. Measured against paramiko 5.1.0, whose ``_preferred_keys`` offers exactly these
#: six, the derived deny list is empty today. It is passed on every connect all the same, so a
#: release that offers ``ssh-rsa`` (an RSA signature over SHA-1) or ``ssh-dss`` again has it refused
#: rather than proposed. paramiko also proposes the ``-cert-v01@openssh.com`` form of each name
#: that survives this list, which the list cannot name. The size of the key the server then
#: presents, in either form, is checked apart, against :data:`_SFTP_HOST_KEY_MIN_BITS`, because an
#: algorithm name does not bound a key's size; a type that table does not name is refused.
_APPROVED_SFTP_HOST_KEYS = frozenset(
    {
        "ssh-ed25519",
        "ecdsa-sha2-nistp256",
        "ecdsa-sha2-nistp384",
        "ecdsa-sha2-nistp521",
        "rsa-sha2-512",
        "rsa-sha2-256",
    }
)

#: The smallest server host key accepted, in bits, by the key type paramiko reports for it
#: (BACKLOG #4648). An RSA host key is reported as ``ssh-rsa`` whichever ``rsa-sha2-*`` signature
#: it made, and is held to the floor the connector's own RSA key meets. An ECDSA key's size is its
#: curve's, and Ed25519 has one size, so those entries only state what the allow-list admits. A key
#: type with no entry here is refused: nothing can pass the floor by being unknown to it.
_SFTP_HOST_KEY_MIN_BITS: Mapping[str, int] = MappingProxyType(
    {
        "ssh-rsa": _SFTP_MIN_RSA_BITS,
        "ssh-ed25519": 256,
        "ecdsa-sha2-nistp256": 256,
        "ecdsa-sha2-nistp384": 384,
        "ecdsa-sha2-nistp521": 521,
    }
)


def _disabled_sftp_host_keys(paramiko: Any) -> list[str]:
    """Every host-key algorithm the installed paramiko would offer that is NOT in
    :data:`_APPROVED_SFTP_HOST_KEYS`."""
    return _not_approved(paramiko, "_preferred_keys", _APPROVED_SFTP_HOST_KEYS)


#: Marks an attribute that is absent, where ``None`` would be a value (see
#: :meth:`_SftpClient._known_keys`).
_NO_ATTRIBUTE = object()


def _sftp_refused_after_login(*, password: bool, private_key: bool) -> str:
    """What an SFTP refusal raised after login says about what the login sent, so the operator
    rotates a password that reached the server, and is not told to rotate a secret that never left
    (BACKLOG #4648). One copy, for both refusals that can say it.

    ``SSHClient.connect`` is called with ``allow_agent=False`` and ``look_for_keys=False``, so it
    offers only the configured key and the configured password. paramiko tries the key first and
    sends the password only when the key login fails or the server asks for a second factor, so
    with both configured whether it was sent is not known here. A key login sends the public key
    and a signature over this session's identifier, never the private key."""
    if not password:
        key = (
            "; the key login sent the server only the public key and a signature bound to this "
            "session, never the private key"
            if private_key
            else ""
        )
        return f"refused only after login; no password is configured, so none was sent{key}"
    if private_key:
        return (
            "refused only after login, so the password MAY have been sent to this server: paramiko "
            "offers it when the key login fails or the server asks for a second factor; rotate it"
        )
    return "refused only after login, so the password WAS sent to this server; rotate it"


def _refuse_weak_host_key(
    key: Any,
    *,
    connection: str,
    after_login: bool = False,
    known: bool = True,
    sent: str | None = None,
) -> None:
    """Raise a permanent :class:`_RemoteError` if the server's host ``key`` is under
    :data:`_SFTP_HOST_KEY_MIN_BITS` for its type, or of a type that table does not name
    (BACKLOG #4648). The text names the cause and the fix, and no host or path. ``after_login``
    is the backstop's case in :meth:`_SftpClient._dial`: the login has happened by then, and
    ``sent`` is :func:`_sftp_refused_after_login`'s text for what it sent, so the operator knows
    whether a password needs rotating; with none given, the text says a password may have been
    sent. ``known`` is False for a key no
    known_hosts holds (the escape's case), where there is no line to delete, so the text names
    only the server's key."""
    kind = str(key.get_name())
    bits = int(key.get_bits())
    floor = _SFTP_HOST_KEY_MIN_BITS.get(kind)
    if floor is not None and bits >= floor:
        return
    shown = f"RSA-{bits}" if kind == "ssh-rsa" else f"{kind} ({bits}-bit)"
    why = (
        f"below the {floor}-bit floor for a server host key"
        if floor is not None
        else "a type the connector does not accept"
    )
    when = (
        (sent or _sftp_refused_after_login(password=True, private_key=True))
        if after_login
        else "refused after the key exchange and before login, so no credential was sent"
    )
    stronger = (
        f"an Ed25519 or ECDSA host key, or an RSA host key of at least {_SFTP_MIN_RSA_BITS} bits"
    )
    fix = (
        "Where the known_hosts file this connection names, or the system known_hosts, holds a "
        "weak line for this server, delete or replace that line: paramiko asks the server for the "
        "key type of the first line it finds for the host, even where a stronger line follows. Or "
        f"have the server present a stronger key: {stronger}."
        if known
        else f"No known_hosts holds this key. Have the server present a stronger key: {stronger}."
    )
    raise _RemoteError(
        f"{hop_name_prefix(connection)}SFTP server presented an {shown} host key, {why}; {when} "
        f"(BACKLOG #4648). {fix}",
        permanent=True,
        # Every queued row would meet the same server key, so the lane stops on it rather than
        # dead-lettering the backlog one row at a time (BACKLOG #2083).
        config_fault=True,
    )


def _refuse_sftp_key_wrap(
    private_key: object, key_password: object, *, name: str = ""
) -> str | None:
    """Refuse a passphrase, or an encrypted key, for the SFTP client key (BACKLOG #1352, #1171).

    paramiko opens an encrypted key only through MD5 (legacy PEM) or bcrypt_pbkdf (OpenSSH format),
    and neither is an approved key derivation (ASVS 11.4.4, the 11.4.4 cell's SFTP clause). So the
    SFTP key must be unencrypted, protected by where its ``env()`` value is kept. An RSA key under
    the 2048-bit floor is refused here too, and so is a key of a type no login can use (BACKLOG
    #7020). Refused at construction, so ``check`` reports it. The message names the setting, never
    the key. Returns the paramiko key class name for a key ``cryptography`` reads, else ``None``."""
    if key_password:
        raise ValueError(
            "REMOTEFILE sftp key_password is refused: paramiko can open an encrypted key only "
            "through MD5 or bcrypt_pbkdf, neither an approved key derivation (ASVS 11.4.4). Supply "
            "private_key unencrypted through env(), for example: ssh-keygen -p -N '' -f <key>"
        )
    if private_key and ssh_key_encrypted(str(private_key).encode("utf-8", "replace")):
        raise ValueError(
            "REMOTEFILE sftp private_key is encrypted, which is refused: paramiko can open it only "
            "through MD5 or bcrypt_pbkdf (ASVS 11.4.4). Supply it unencrypted through env(), for "
            "example: ssh-keygen -p -N '' -f <key>"
        )
    key = _sftp_readable_key(private_key) if private_key else None
    if key is None:
        return None
    kind = _sftp_key_kind(key)
    bits = getattr(key, "key_size", None) if kind == "RSAKey" else None
    if bits is not None and bits < _SFTP_MIN_RSA_BITS:
        raise ValueError(
            f"{hop_name_prefix(name)}REMOTEFILE sftp private_key is RSA-{bits}, below the "
            f"{_SFTP_MIN_RSA_BITS}-bit floor; generate a key of at least {_SFTP_MIN_RSA_BITS} bits "
            "(BACKLOG #1352)"
        )
    if kind is None:
        # paramiko signs a login only with an RSA, ECDSA or Ed25519 key, so any other type would
        # build and then fail every connect (BACKLOG #7020). The type and curve are named, never
        # the key.
        curve = getattr(getattr(key, "curve", None), "name", None)
        shown = type(key).__name__ + (f" on {curve}" if curve else "")
        raise ValueError(
            f"{hop_name_prefix(name)}REMOTEFILE sftp private_key is a {shown}, a type the SFTP "
            f"connector cannot log in with (BACKLOG #7020); {_SFTP_KEY_TYPES_TEXT}"
        )
    return kind


#: What an SFTP client key may be, said once for both refusals (BACKLOG #7020).
_SFTP_KEY_TYPES_TEXT = (
    "use an Ed25519 key, an ECDSA key on NIST P-256, P-384 or P-521, or an RSA key of at least "
    f"{_SFTP_MIN_RSA_BITS} bits, unencrypted"
)

#: The ECDSA curves paramiko's ``ECDSAKey`` signs a login with, by ``cryptography``'s curve name.
#: paramiko loads a key on another curve, such as secp256k1, and SSH has no name to sign it under.
_SFTP_EC_CURVES = frozenset({"secp256r1", "secp384r1", "secp521r1"})

#: What paramiko's key readers raise, beside ``SSHException``, on key bytes they cannot use, so
#: :meth:`_SftpClient._load_key` refuses such a key as a configuration fault rather than letting
#: it escape unclassified. At least: a ``ValueError`` or ``TypeError`` from a parser, an
#: ``IndexError`` or ``struct.error`` from a short field, an ``AssertionError`` from a check, and
#: a ``ZeroDivisionError`` from an RSA key whose primes are nonsense.
_KEY_LOAD_FAULTS: tuple[type[Exception], ...] = (
    ValueError,
    TypeError,
    ArithmeticError,
    IndexError,
    AssertionError,
    struct.error,
)


def _sftp_readable_key(private_key: object) -> PrivateKeyTypes | None:
    """The unencrypted SFTP key as ``cryptography`` reads it, or ``None`` when it cannot read it.
    ``None`` defers to :meth:`_SftpClient._load_key`, which tries paramiko's own readers and
    refuses a key none of them reads, so a shape this misses is still refused at connect; it never
    passes a key."""
    from cryptography.exceptions import UnsupportedAlgorithm
    from cryptography.hazmat.primitives.serialization import (
        load_pem_private_key,
        load_ssh_private_key,
    )

    data = str(private_key).encode("utf-8", "replace")
    try:
        if b"BEGIN OPENSSH PRIVATE" in data:
            return load_ssh_private_key(data, password=None)
        return load_pem_private_key(data, password=None)
    # cryptography raises NotImplementedError on at least an ECDSA key whose point is compressed.
    except (UnsupportedAlgorithm, NotImplementedError) + _KEY_LOAD_FAULTS:
        return None


def _openssh_key_text(private_key: str) -> str:
    """``private_key`` re-encoded, unencrypted and in memory, in the OpenSSH format every paramiko
    key class reads (BACKLOG #7020), or as it is where ``cryptography`` cannot read it."""
    from cryptography.hazmat.primitives import serialization

    key = _sftp_readable_key(private_key)
    if key is None:
        return private_key
    return key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.OpenSSH,
        serialization.NoEncryption(),
    ).decode("ascii")


def _sftp_key_kind(key: PrivateKeyTypes) -> str | None:
    """The paramiko key class name that signs a login with ``key``, a ``cryptography`` private key,
    or ``None`` for a type or curve it cannot (BACKLOG #7020)."""
    from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa

    if isinstance(key, rsa.RSAPrivateKey):
        return "RSAKey"
    if isinstance(key, ed25519.Ed25519PrivateKey):
        return "Ed25519Key"
    if isinstance(key, ec.EllipticCurvePrivateKey) and key.curve.name in _SFTP_EC_CURVES:
        return "ECDSAKey"
    return None


class _KnownHostsLineFault(Exception):
    """A known_hosts line no reader can use, named by its number and cause, never by its text."""

    def __init__(self, lineno: int, cause: str) -> None:
        super().__init__(lineno, cause)
        self.lineno = lineno
        self.cause = cause


#: The two markers the OpenSSH known_hosts format defines (sshd(8), SSH_KNOWN_HOSTS FILE FORMAT).
_KNOWN_HOSTS_MARKERS = frozenset({"@cert-authority", "@revoked"})


@functools.cache
def _known_hosts_type(paramiko: Any) -> type:
    """A paramiko ``HostKeys`` that reads known_hosts as paramiko's own ``load`` does, except for
    the lines it could not read (the review of BACKLOG #7020).

    paramiko splits a marker line's fields one place off, so a VALID ``@cert-authority`` or
    ``@revoked`` line raised ``InvalidHostKey`` and ended the load. Here:

    - an ``@cert-authority`` line is skipped. paramiko verifies no host certificate, so the line
      trusts nothing for it, and skipping it trusts nothing either;
    - an ``@revoked`` line's key goes into ``revoked``, and :func:`_refuse_revoked_host_key` refuses
      a server presenting it before login, whatever host the line names and even where another
      line trusts the key. A revoked key whose type paramiko cannot read is not recorded: paramiko
      cannot negotiate such a host key either;
    - another marker, a key field that is not base64, a key paramiko cannot read, and a hashed host
      name whose salt ``hash_host`` would refuse, at this load or at a later lookup, raise
      :class:`_KnownHostsLineFault`.

    Everything else is paramiko's: the codec ``open`` picks, the comment and short-line skips, the
    ``SSHException`` skip, and the first key listed for a host and type winning."""
    hostkeys = paramiko.hostkeys

    class _KnownHosts(paramiko.HostKeys):  # type: ignore[misc]  # paramiko is untyped
        def __init__(self) -> None:
            super().__init__()
            self.revoked: set[bytes] = set()

        def load(self, filename: str) -> None:
            with open(filename) as lines:  # the locale's codec, as paramiko's own load opens it
                for lineno, raw in enumerate(lines, 1):
                    cause = self._read(raw.strip(), lineno)
                    if cause is not None:
                        raise _KnownHostsLineFault(lineno, cause)

        def _read(self, line: str, lineno: int) -> str | None:
            """Read one stripped line; the cause where it is refused, else ``None``."""
            if not line or line[0] == "#":
                return None
            marker: str | None = None
            if line[0] == "@":
                # Split as paramiko splits fields, on a space or a tab.
                marker, *rest = re.split("[ \t]", line, maxsplit=1)
                line = rest[0].lstrip(" \t") if rest else ""
                if marker not in _KNOWN_HOSTS_MARKERS:
                    return "a marker other than @cert-authority or @revoked"
            try:
                entry = hostkeys.HostKeyEntry.from_line(line, lineno)
            except paramiko.SSHException:
                return None  # as paramiko's own load
            except hostkeys.InvalidHostKey:
                return "a key field that is not base64"
            except _KEY_LOAD_FAULTS:
                return "a key paramiko cannot read"
            if entry is None:  # too few fields, or a key type paramiko does not know
                return None
            if marker == "@revoked":
                self.revoked.add(entry.key.asbytes())
                return None
            if marker is not None:
                return None  # @cert-authority
            if any(self._salt_refused(name) for name in entry.hostnames):
                return "a hashed host name whose salt is not 20 bytes of base64"
            entry.hostnames = [name for name in entry.hostnames if not self.check(name, entry.key)]
            if entry.hostnames:
                self._entries.append(entry)
            return None

        def _salt_refused(self, name: str) -> bool:
            """Whether ``hash_host``, which every lookup runs on a hashed name, refuses its salt."""
            if not name.startswith("|1|"):
                return False
            try:
                self.hash_host("", name)
            except (ValueError, AssertionError):
                return True
            return False

    return _KnownHosts


def _use_known_hosts_stores(paramiko: Any, client: Any) -> None:
    """Give ``client`` a :func:`_known_hosts_type` store for the system file and for its own, before
    either is loaded. A client whose stores are not paramiko's own ``HostKeys`` keeps them, and
    paramiko's ``InvalidHostKey`` from one is still refused as a configuration fault."""
    plain = getattr(paramiko, "HostKeys", None)
    if not isinstance(plain, type):
        return
    for attr in ("_system_host_keys", "_host_keys"):
        if type(getattr(client, attr, None)) is plain:
            setattr(client, attr, _known_hosts_type(paramiko)())


def _refuse_revoked_host_key(
    key: Any, revoked: frozenset[bytes], *, connection: str, sent: str | None = None
) -> None:
    """Refuse a server host key a known_hosts ``@revoked`` line names. Permanent, as a key that
    differs from the one known_hosts names is, and not a configuration fault: the file is right. A
    ``sent`` text says the login already happened, as for :func:`_refuse_weak_host_key`."""
    if not revoked or key.asbytes() not in revoked:
        return
    when = sent or "refused before login, so no credential was sent"
    raise _RemoteError(
        f"{hop_name_prefix(connection)}SFTP server presented a host key that a known_hosts line "
        f"marks @revoked; {when}",
        permanent=True,
    )


class _RefuseUnknownHostKey:
    """The missing-host-key policy for an SFTP login that sends a ``password`` (vault BACKLOG #3230).

    It refuses, as paramiko's ``RejectPolicy`` does, but names the connection and the fix. paramiko
    reads a policy by its ``missing_host_key`` method alone, so this need not subclass its
    ``MissingHostKeyPolicy``, and paramiko stays a lazy import. The refusal runs before
    authentication, so the password is never sent to the unknown server."""

    def __init__(self, paramiko: Any, *, name: str) -> None:
        self._error: type[Exception] = paramiko.SSHException
        self._name = name

    def missing_host_key(self, client: object, hostname: str, key: object) -> None:
        raise self._error(
            f"{hop_name_prefix(self._name)}REMOTEFILE sftp would send its password to {hostname!r}, "
            "whose host key is not in known_hosts; refused, with no escape. Add the server's host "
            "key to the file the known_hosts setting names, or to the system known_hosts."
        )


class _PinEscapeHostKey:
    """The missing-host-key policy for a key-only SFTP login under the escape (vault BACKLOG #3533
    item 8).

    It accepts an unknown key, as ``AutoAddPolicy`` does, but never saves it to a file. A saved key
    would be trusted by a password login naming the same ``known_hosts``, which never takes the
    escape. paramiko calls it only for a key no loaded file knows, before authentication, with the
    host name it looks keys up by. It hands that name and key to ``pin``."""

    def __init__(self, pin: Callable[[str, Any], None]) -> None:
        self._pin = pin

    def missing_host_key(self, client: object, hostname: str, key: object) -> None:
        self._pin(hostname, key)


class _FloorBeforeAccept:
    """Wraps a missing-host-key policy that ACCEPTS an unknown key, so the key meets the host-key
    floor before the inner policy accepts or pins it (BACKLOG #4648).

    paramiko calls a policy only for a server whose name no loaded known_hosts holds, after the key
    exchange and before authentication. The transport factory cannot tell, when its key exchange
    returns, whether the policy would accept such a key, so it leaves that key to this wrapper (see
    :meth:`_SftpClient._floored_transport`). A weak key is refused here and never reaches ``inner``,
    so the escape never pins it. Each key this wrapper passes is recorded in ``floored``, so the
    backstop in :meth:`_SftpClient._dial` does not run again for it.

    Only an accepting policy is wrapped. A refusing one (``RejectPolicy``, :class:`_RefuseUnknownHostKey`)
    is left alone, so its unknown-host refusal is the one an operator sees; should one ever return
    instead, the backstop judges the key after login."""

    def __init__(self, inner: Any, *, connection: str, floored: list[bool]) -> None:
        self._inner = inner
        self._connection = connection
        self._floored = floored

    def missing_host_key(self, client: object, hostname: str, key: object) -> None:
        _refuse_weak_host_key(key, connection=self._connection, known=False)
        self._floored.append(True)
        self._inner.missing_host_key(client, hostname, key)


class _SftpClient(_RemoteClient):
    """SFTP client over paramiko. Host-key verification is ON by default (system known_hosts + an
    optional ``known_hosts`` file, paramiko ``RejectPolicy``); an unknown key is refused unless the
    dev escape ``MEFOR_ALLOW_INSECURE_TLS`` is set on an instance at
    ``[security].enforcement = warn`` and the posture is known, in which case an unknown key is
    accepted, unless it is under the host-key floor (:class:`_FloorBeforeAccept`), and a warning is
    logged. A login that sends a ``password`` never takes the escape (vault
    BACKLOG #3230): its unknown host key is refused by :class:`_RefuseUnknownHostKey`, whatever the
    posture.

    Unlike its siblings, it holds one piece of state across calls: the host key the escape accepted,
    pinned for this object's later logins (:class:`_PinEscapeHostKey`). It is never written to a
    file, and a ``known_hosts`` entry for the same host wins over it."""

    def __init__(self, settings: dict[str, Any], *, name: str = "") -> None:
        self._name = name
        self._host = str(settings["host"])
        self._port = port_setting(settings.get("port", 22), transport="REMOTEFILE sftp")
        self._user = settings.get("username")
        self._password = settings.get("password")
        self._private_key = settings.get("private_key")
        # Read only to refuse it: a key_password never reaches paramiko (BACKLOG #2423).
        # The paramiko class name for a key cryptography read at build: a type, never key material.
        self._key_kind = _refuse_sftp_key_wrap(
            self._private_key, settings.get("key_password"), name=name
        )
        self._known_hosts = settings.get("known_hosts")
        # The (host name, key) the escape accepted first, pinned for later logins; see _dial.
        self._escape_key: tuple[str, Any] | None = None
        # As the FTP client reads it (BACKLOG #7018): paramiko hands it to the socket as well.
        self._timeout = request_timeout_seconds(
            settings.get("connect_timeout", 30.0),
            knob="connect_timeout",
            transport="REMOTEFILE sftp",
        )
        # Fail fast at construction (build_check time): an unknown-host-key posture without the escape
        # must never silently weaken to auto-accept. #329: read the escape through the ADR-0092 clamp
        # (weakened_tls_escape_permitted_here consults the active construction posture, exactly like the
        # FTPS tls_verify=false sibling at :176 that this class is built alongside), so under an
        # enforcing-PHI posture the escape is INERT — the accept-unknown policy then stays RejectPolicy
        # and an unknown host key is refused at connect (:392-394), as today. Off the construction gate
        # (posture unstamped) the escape is refused since vault BACKLOG #2354 (it used to be unclamped).
        # A password login is outside the escape altogether (vault BACKLOG #3230): AutoAddPolicy would
        # hand the password to whichever server answered. A key-only login keeps the escape.
        escape = weakened_tls_escape_permitted_here()
        self._accept_unknown = escape and not self._password
        if escape and self._password and not self._known_hosts:
            # Said at build, so the operator learns it before a delivery is refused at connect.
            # Only with no known_hosts file named: that is where the escape would have been
            # relied on. A named file is taken to hold the key; the connect still checks it.
            logger.warning(
                "%sREMOTEFILE sftp %s logs in with a password and names no known_hosts file. "
                "%s, though set on an instance at [security].enforcement = warn, does not let a "
                "password login accept an unknown host key, so a key missing from the system "
                "known_hosts is refused at connect. Add the server's host key to known_hosts.",
                hop_name_prefix(self._name),
                self._host,
                INSECURE_TLS_ESCAPE_ENV,
            )
        if self._accept_unknown:
            logger.warning(
                "REMOTEFILE sftp %s accepts UNKNOWN host keys (AutoAddPolicy) because %s is set "
                "on an instance at [security].enforcement = warn — MITM-able; for a trusted-network "
                "dev/test bind only",
                self._host,
                INSECURE_TLS_ESCAPE_ENV,
            )

    def _connect(self) -> Any:
        """Connect and authenticate, or raise. The connect arms live here, so ``_op`` has none.

        At least these are mapped to a :class:`_RemoteError`: a host-key rejection is permanent (the
        operator must add the key; a retry cannot fix it), an authentication refusal is a permanent
        credential fault, and a TCP/IO failure is transient, as is a banner, key-exchange or
        authentication timeout (BACKLOG #1999). Whatever else is raised propagates unmapped. The
        client is closed on every failure.

        **These errors keep paramiko's text and chain its exception**, the one carve-out from the
        rule :class:`_RemoteError` states (BACKLOG #5026). They come before any path is sent on this
        connection, so the server has no upload name of this session to quote. An earlier
        connection of the same upload may have sent the temp path, so the carve-out rests on a
        server not quoting an earlier session's path in a connect refusal. The text carries this
        engine's own refusals, such as the host-key fix :class:`_RefuseUnknownHostKey` names. At
        least one part of it is the server's: paramiko quotes a banner it cannot read."""
        paramiko = _import_paramiko()
        client = paramiko.SSHClient()
        started = time.monotonic()
        try:
            self._dial(paramiko, client)
        except paramiko.SSHException as exc:
            # Classify before closing: the close ends the transport state that is read. The close
            # matters most on the timeout path, where the transport thread is still waiting on the
            # peer and would otherwise hold the socket past this call.
            try:
                reason, late = _sftp_slow_peer(
                    paramiko,
                    exc,
                    client,
                    waited_full_bound=time.monotonic() - started >= self._timeout,
                )
            finally:
                client.close()
            detail = str(exc) if late is None else f"{exc} (the transport saw {late!r})"
            if reason is not None:
                # A slow peer, not a refusing one: transient, so the caller retries. As a permanent
                # error it would dead-letter on first deployment, and an authentication timeout
                # would stop the lane as a credential fault (ADR 0095) that no credential caused.
                raise _RemoteError(
                    f"SFTP connect failed, {reason} (connect_timeout {self._timeout:g}s): {detail}",
                    permanent=False,
                ) from exc
            if isinstance(exc, paramiko.AuthenticationException):
                # #109 (ADR 0095): auth rejection is a CREDENTIAL fault (account-lockout risk), so
                # the delivery worker STOP-and-retains instead of dead-lettering and re-authing the
                # backlog.
                raise _RemoteError(
                    f"SFTP authentication failed: {detail}", permanent=True, credential_fault=True
                ) from exc
            # SSHException covers an unknown/rejected host key (RejectPolicy): a security stop the
            # operator must resolve, so it's permanent, not a retry.
            raise _RemoteError(f"SFTP connection rejected: {detail}", permanent=True) from exc
        except (OSError, EOFError) as exc:
            client.close()
            # A bare EOFError has no text, which would leave the operator a message ending in ": ".
            raise _RemoteError(
                f"SFTP connect failed: {str(exc) or type(exc).__name__}", permanent=False
            ) from exc
        except BaseException:
            client.close()
            raise
        return client

    def _dial(self, paramiko: Any, client: Any) -> None:
        """Load host keys, pick the host-key policy, and ``connect`` ``client``. Unclassified, except
        the host-key floor's refusals (BACKLOG #4648), which are raised here, or inside ``connect``
        by the transport factory and :class:`_FloorBeforeAccept`, as a classified
        :class:`_RemoteError` that :meth:`_connect` passes through unchanged. Every other
        exception is :meth:`_connect`'s to map."""
        # A file's CONTENT that no reader can use is a configuration fault (BACKLOG #7020): text
        # the locale's codec cannot decode, or a line _known_hosts_type refuses, or paramiko's
        # InvalidHostKey, no SSHException, from a store that is not one. Every queued row would
        # meet the same file, so it is raised classified rather than escaping _connect unmapped. A
        # valid @cert-authority or @revoked line is read, not refused (_known_hosts_type). An
        # OSError opening the file stays _connect's transient fault, as before: on Windows a share
        # that is down for a moment reads as a missing file, and that clears by itself.
        _use_known_hosts_stores(paramiko, client)
        invalid_line = getattr(getattr(paramiko, "hostkeys", None), "InvalidHostKey", None)
        unusable: tuple[type[BaseException], ...] = (
            ValueError,
            *((invalid_line,) if isinstance(invalid_line, type) else ()),
        )

        def unreadable(which: str, load: Callable[[], object]) -> str | None:
            try:
                load()
            except _KnownHostsLineFault as exc:
                return f"line {exc.lineno} of {which}, which holds {exc.cause}"
            except unusable as exc:
                return f"{which} ({_fault_detail(exc)})"
            return None

        host_keys = client.get_host_keys()
        fault = unreadable("the system known_hosts file", client.load_system_host_keys)
        if self._known_hosts and fault is None:
            # Read the file without making it a save target, as load_host_keys would: the engine
            # never writes known_hosts (vault BACKLOG #3533 item 8).
            path = str(self._known_hosts)
            fault = unreadable(
                "the known_hosts file this connection names", lambda: host_keys.load(path)
            )
        if fault is not None:
            # Before login, so no credential was sent; the text names the line's number and the
            # cause, never the file's path or the line. Deleting a line would re-trust the key of
            # an @revoked one, so the text says to correct it.
            raise _RemoteError(
                f"{hop_name_prefix(self._name)}SFTP cannot read {fault}; refused before login, so "
                "no credential was sent. Correct the file in place rather than deleting a line: "
                "an @revoked line is what keeps its key refused",
                permanent=True,
                config_fault=True,
            )
        # The keys an @revoked line names, in either file, refused before login whatever trusts them.
        revoked = frozenset(
            key
            for store in (getattr(client, "_system_host_keys", None), host_keys)
            for key in getattr(store, "revoked", ())
        )
        if self._escape_key is not None:
            name, key = self._escape_key
            # Pinned only where the file names no key for the host, so an operator's edit wins.
            # A changed key on a host the file does not name is then refused, not re-accepted.
            if host_keys.lookup(name) is None:
                host_keys.add(name, key.get_name(), key)
        # RejectPolicy (default-secure): an unknown host key raises rather than being trusted. Only
        # fall back to AutoAddPolicy behind the explicit insecure escape (set in __init__, logged).
        client.set_missing_host_key_policy(
            paramiko.AutoAddPolicy() if self._accept_unknown else paramiko.RejectPolicy()
        )
        # Each host-key floor check that passed appends here: the factory's, for a key known_hosts
        # holds, and _FloorBeforeAccept's, for one the escape accepts. None means the backstop runs.
        floored: list[bool] = []
        if self._password:
            # __init__ never sets _accept_unknown for a password login, so the policy above is
            # RejectPolicy. This one refuses the same keys, with text that names the connection
            # and the fix (vault BACKLOG #3230). Kept apart from the call above so that call reads
            # as it did before, which CodeQL's dismissed alert 13 is matched against.
            client.set_missing_host_key_policy(_RefuseUnknownHostKey(paramiko, name=self._name))
        if self._accept_unknown and not self._password:
            # Replaces the AutoAddPolicy above, which saves an accepted key into any save target.
            # This one pins it in memory only (vault BACKLOG #3533 item 8). Never for a password
            # login, whatever the flags say, so the refusal above stays the policy in effect.
            # Wrapped so an unknown key meets the host-key floor before it is accepted or pinned
            # (BACKLOG #4648). The refusing policies above are not wrapped, so their unknown-host
            # refusal comes first.
            client.set_missing_host_key_policy(
                _FloorBeforeAccept(
                    _PinEscapeHostKey(self._pin_escape_key),
                    connection=self._name,
                    floored=floored,
                )
            )
        pkey = self._load_key(paramiko)
        # Constrain the MAC proposal to the approved set (BACKLOG #1171), and the cipher proposal to
        # its own approved set. Both are passed on every connect, not behind a setting: a control an
        # operator has to switch on is not a control.
        # THE KEYS ARE PLURAL AND THAT IS THE WHOLE CONTROL. paramiko's
        # ``Transport._filter_algorithm`` does ``self.disabled_algorithms.get(type_, [])`` and is
        # called with "ciphers", "macs", "keys", "pubkeys", "kex" and "compression". A SINGULAR key
        # matches nothing, ``.get`` returns the empty default, and every weak algorithm stays on the
        # wire -- silently, because paramiko neither validates the keys nor warns about an unknown
        # one. This shipped as ``{"mac": ...}`` and was therefore INERT from the day it landed: a
        # real handshake against a server pinned to 3des-cbc and hmac-md5 COMPLETED through it.
        # Do not "tidy" these to the singular names that read more naturally beside the helpers.
        # "keys" is the server host-key allow-list (BACKLOG #4648); the factory below, or the
        # escape's policy for a key known_hosts does not hold, checks the size of the key the
        # server then presents, before any credential is sent.
        disabled = {
            "macs": _disabled_sftp_macs(paramiko),
            "ciphers": _disabled_sftp_ciphers(paramiko),
            "keys": _disabled_sftp_host_keys(paramiko),
        }
        client.connect(
            disabled_algorithms=disabled,
            transport_factory=self._floored_transport(
                paramiko, floored, lambda: self._known_keys(client), revoked=revoked
            ),
            hostname=self._host,
            port=self._port,
            username=str(self._user) if self._user else None,
            password=str(self._password) if self._password else None,
            pkey=pkey,
            timeout=self._timeout,
            # ``timeout`` covers the TCP connect. It does NOT cover the banner exchange or the
            # authentication round trips: paramiko bounds those with their own keywords, so a peer
            # that completes the TCP handshake and then stalls would hold the worker thread well
            # past ``timeout``. Pinned here rather than left to paramiko's defaults so all three
            # bounds are readable at the one call that makes the socket (BACKLOG #1195).
            banner_timeout=self._timeout,
            auth_timeout=self._timeout,
            allow_agent=False,
            look_for_keys=False,
        )
        live = client.get_transport() if revoked else None
        if live is not None:
            # A backstop, as for the floor below: the factory refused a revoked key before login,
            # unless a paramiko started the key exchange some other way.
            _refuse_revoked_host_key(
                live.get_remote_server_key(),
                revoked,
                connection=self._name,
                sent=_sftp_refused_after_login(
                    password=bool(self._password), private_key=pkey is not None
                ),
            )
        if not floored:
            # A backstop, so the floor cannot fail open: a paramiko that started the key exchange
            # some other way never ran the check in the factory's start_client, and a refusing
            # policy that returned instead of raising never reached a check. The login has
            # happened by now, so the refusal says what the login sent: a password where one is
            # configured, and never the private key. A client with no transport to read is
            # refused too, rather than passed unchecked.
            sent = _sftp_refused_after_login(
                password=bool(self._password), private_key=pkey is not None
            )
            transport = client.get_transport()
            if transport is None:
                raise _RemoteError(
                    f"{hop_name_prefix(self._name)}SFTP connected with no transport whose host key "
                    f"could be checked against the floor (BACKLOG #4648); {sent}",
                    permanent=True,
                    # Every queued row would meet the same session, so the lane stops on it, as on
                    # the floor's own refusal (BACKLOG #2083).
                    config_fault=True,
                )
            _refuse_weak_host_key(
                transport.get_remote_server_key(),
                connection=self._name,
                after_login=True,
                sent=sent,
            )

    def _known_keys(self, client: Any) -> Any:
        """The host keys known for this server, read the way ``SSHClient.connect`` reads them:
        the system file first, then the client's own (the ``known_hosts`` file and the escape's
        pin). ``None`` when neither names the server. ``_system_host_keys`` is paramiko's private
        attribute, read only to mirror ``connect``'s own lookup. A paramiko without it is refused
        here, as a configuration fault before login, rather than leaving the system file unread
        and the floor to the after-login backstop."""
        name = self._host if self._port == 22 else f"[{self._host}]:{self._port}"
        # A sentinel, not a try block, so the refusal is raised outside any handler (BACKLOG #5026).
        system: Any = getattr(client, "_system_host_keys", _NO_ATTRIBUTE)
        if system is _NO_ATTRIBUTE:
            # Classified, so the lane stops as on any configuration fault, and still before login.
            raise _RemoteError(
                f"{hop_name_prefix(self._name)}SFTP cannot check the server host key against the "
                "floor: this paramiko has no SSHClient._system_host_keys to read the system "
                "known_hosts from (BACKLOG #4648); refused before login. Install a paramiko this "
                "connector supports.",
                permanent=True,
                config_fault=True,
            )
        for keys in (system, client.get_host_keys()):
            found = keys.get(name) if keys is not None else None
            if found is not None:
                return found
        return None

    def _floored_transport(
        self,
        paramiko: Any,
        floored: list[bool],
        known_keys: Callable[[], Any],
        *,
        revoked: frozenset[bytes] = frozenset(),
    ) -> Callable[..., Any]:
        """A ``transport_factory`` for ``SSHClient.connect`` whose transport refuses a weak server
        host key (BACKLOG #4648).

        ``connect`` runs the key exchange in ``start_client``, then checks the host key against
        known_hosts or the missing-key policy, then authenticates. Neither check sees the key's
        size, and a key known_hosts names passes no policy at all. So the floor is checked here,
        when ``start_client`` returns, for a key known_hosts holds: after the server has proved it
        holds the key, and before any credential is sent.

        A key known_hosts does not hold for the server is not judged here, because this transport
        cannot know whether the missing-key policy would accept it. Under a refusing policy the
        unknown-host refusal must come first, or an impersonator's weak key would read as a
        configuration fault that sends the operator to edit known_hosts. Under the escape,
        :class:`_FloorBeforeAccept` judges it before the policy pins it. The refusal propagates out of ``connect`` unmapped, and
        :meth:`_connect` closes the client, which closes this transport. A check that ran appends
        to ``floored``, so :meth:`_dial` can run its backstop when none did.

        With an ``event``, ``start_client`` returns before the key exchange has run, so there is
        no key to read yet; that call is left to the backstop. ``connect`` passes none.

        Nor is a key that differs from the one ``known_hosts`` names for the server: ``connect``
        refuses it next, before login, as a mismatch, which is what it may be, an impersonation.
        Judging its size first would report it as a weak key and send the operator to edit
        ``known_hosts``.

        Before either, a key in ``revoked``, the keys a known_hosts ``@revoked`` line names, is
        refused (:func:`_refuse_revoked_host_key`), known or not, under any policy."""
        connection = self._name

        def factory(sock: Any, **kwargs: Any) -> Any:
            transport = paramiko.Transport(sock, **kwargs)
            start_client = transport.start_client

            def start_client_with_floor(event: Any = None, timeout: Any = None) -> None:
                start_client(event=event, timeout=timeout)
                if event is None:
                    key = transport.get_remote_server_key()
                    # First: a key an @revoked line names is refused whatever else trusts it.
                    _refuse_revoked_host_key(key, revoked, connection=connection)
                    known = known_keys()
                    # Only a key known_hosts holds. An unknown key is the missing-key policy's,
                    # and a mismatch is connect's to refuse next, before login.
                    if known is not None and known.get(key.get_name()) == key:
                        _refuse_weak_host_key(key, connection=connection)
                        floored.append(True)

            transport.start_client = start_client_with_floor
            return transport

        return factory

    def _pin_escape_key(self, hostname: str, key: Any) -> None:
        """Keep the first key the escape accepts. Two first logins racing in worker threads may
        keep either key; the escape accepted both alike."""
        if self._escape_key is None:
            self._escape_key = (hostname, key)

    def _load_key(self, paramiko: Any) -> Any:
        """The client key as a paramiko key of its own type: RSA, ECDSA or Ed25519 (BACKLOG #7020).

        Construction already refused a passphrase, an encrypted key, and a key ``cryptography``
        reads that is under the RSA floor or of a type paramiko cannot log in with
        (:func:`_refuse_sftp_key_wrap`), so this loads an unencrypted key and never derives one from
        a password. A key whose type the build read is tried with that type's class as written, and
        then, re-encoded by ``cryptography`` in the OpenSSH format, which each class reads whatever
        format the key was written in (paramiko's RSA class does not read PKCS #8). The re-encoding
        runs only where paramiko cannot read the key as written, so a key it reads is parsed once
        per connect, as before. A key the build could not read is tried with each class in turn.

        A key none of them loads into a key it can name and size, or an RSA key under the floor, is
        refused as a permanent configuration fault, so the lane stops with the cause named rather
        than every queued row dead-lettering on the same key. Neither text quotes the key; the
        refusal names the type of the last reader's error.

        Loaded on each connect and kept by no attribute here, as before, so the client holds the
        key's setting text and no parsed key object."""
        if not self._private_key:
            return None
        text = str(self._private_key)
        kinds = [self._key_kind] if self._key_kind else ["RSAKey", "ECDSAKey", "Ed25519Key"]
        attempts: list[tuple[str, Callable[[], str]]] = [(kind, lambda: text) for kind in kinds]
        if self._key_kind:
            attempts.append((self._key_kind, lambda: _openssh_key_text(text)))
        key: Any = None
        failed: str | None = None
        name, bits = "", 0
        for kind, material in attempts:
            try:
                loaded = getattr(paramiko, kind).from_private_key(
                    io.StringIO(material()), password=None
                )
                # Read here, so a key paramiko loads and cannot use is one more failed reader:
                # its ECDSAKey loads a key on a curve it has no SSH name for, such as secp256k1,
                # and both reads then raise AttributeError.
                name, bits = loaded.get_name(), int(loaded.get_bits())
            # paramiko raises SSHException for a key of another type; its parsers raise at least
            # these on bytes they cannot read, a key whose numbers are nonsense among them.
            except _KEY_LOAD_FAULTS + (paramiko.SSHException, AttributeError) as exc:
                failed = type(exc).__name__
                continue
            key = loaded
            break
        if key is None:
            raise _RemoteError(
                f"{hop_name_prefix(self._name)}SFTP private_key could not be loaded as an RSA, "
                f"ECDSA or Ed25519 key ({failed}; BACKLOG #7020); {_SFTP_KEY_TYPES_TEXT}. Refused "
                "before login, so no credential was sent",
                permanent=True,
                config_fault=True,
            )
        if name == "ssh-rsa" and bits < _SFTP_MIN_RSA_BITS:
            raise _RemoteError(
                f"{hop_name_prefix(self._name)}SFTP private_key is RSA-{bits}, below the "
                f"{_SFTP_MIN_RSA_BITS}-bit floor; generate a key of at least {_SFTP_MIN_RSA_BITS} "
                "bits (BACKLOG #1352)",
                permanent=True,
                # Every queued row would meet the same key (BACKLOG #7020).
                config_fault=True,
            )
        return key

    def list_dir(self, remote_dir: str) -> list[tuple[str, int]]:
        return [(entry.name, entry.size) for entry in self.list_entries(remote_dir)]

    def list_entries(self, remote_dir: str) -> list[_Listed]:
        import stat as _stat

        def run(sftp: Any) -> list[_Listed]:
            out: list[_Listed] = []
            for entry in sftp.listdir_attr(remote_dir):
                mode = getattr(entry, "st_mode", 0) or 0
                if _stat.S_ISREG(mode):
                    # paramiko leaves st_mtime None when the server omits the times (BACKLOG #2758).
                    mtime = getattr(entry, "st_mtime", None)
                    size = _sftp_size(entry)
                    out.append(
                        _Listed(
                            entry.filename,
                            size or 0,
                            None if mtime is None else str(int(mtime)),
                            size_known=size is not None,
                        )
                    )
            return out

        return self._op(run)

    def retrieve(self, path: str, *, max_bytes: int | None = None) -> bytes:
        def run(sftp: Any) -> bytes:
            sink = _BoundedSink(max_bytes)
            with sftp.open(path, "rb") as fh:
                before = _sftp_size(fh.stat())
                while True:
                    chunk: bytes = fh.read(RETRIEVE_CHUNK_BYTES)
                    if not chunk:
                        break
                    sink.write(chunk)  # raises _RemoteOversize past the budget, closing the handle
                after = _sftp_size(fh.stat())
            body = sink.value()
            _raise_if_changed(before, len(body), after)
            return body

        return self._op(run)

    def list_names(self, remote_dir: str) -> set[str]:
        return self._op(lambda sftp: set(sftp.listdir(remote_dir)))

    def ensure_dir_and_list_names(self, remote_dir: str) -> tuple[bool, set[str]]:
        return self._op(
            lambda sftp: (self._ensure(sftp, remote_dir), set(sftp.listdir(remote_dir)))
        )

    def store(self, path: str, data: bytes) -> None:
        watchdog = _WriteWatchdog(SFTP_WRITE_STALL_SECONDS)

        def run(sftp: Any) -> None:
            with sftp.open(path, "wb") as fh:
                for start in range(0, len(data), SFTP_WRITE_CHUNK_BYTES):
                    fh.write(data[start : start + SFTP_WRITE_CHUNK_BYTES])
                    watchdog.progress()

        self._op(run, watchdog=watchdog)

    def rename(self, src: str, dst: str) -> None:
        self._op(lambda sftp: sftp.posix_rename(src, dst))

    def publish(self, src: str, candidates: Sequence[str]) -> str | None:
        """See :meth:`_RemoteClient.publish`. Publishes with the plain SFTP ``RENAME``
        (``sftp.rename``), never ``posix_rename``.

        The SFTP version 3 draft says ``RENAME`` fails when the target exists, and paramiko's own
        docstring for ``SFTPClient.rename`` says the new name "must not exist already". OpenSSH's
        sftp-server meets that with ``link`` then ``unlink``, which refuses an existing name
        atomically. On a filesystem without hard links it falls back to a ``stat`` then a
        ``rename``, which is not atomic. ``posix_rename`` is a plain ``rename(2)`` there, which
        replaces. A server that implements ``RENAME`` as a replace gets no refusal from it.

        So this also checks with ``lstat`` first, on the same connection, which narrows the gap on
        such a server to one round trip. What counts as a refused ``RENAME`` is
        :func:`_sftp_refused`'s to say.

        Two costs of the plain ``RENAME``, against the ``posix_rename`` it replaced. On OpenSSH the
        final name appears by a hard link, not a move, so a far-side watcher waiting for a move
        event (inotify ``IN_MOVED_TO``) does not see it. And a server that refuses ``RENAME``
        outright fails every delivery, transient until the retry cap; nothing falls back to
        ``posix_rename``, since that would bring back the replace. Either site sets ``overwrite =
        true`` with a per-message filename."""

        def run(sftp: Any) -> str | None:
            return _publish_first(
                candidates,
                taken=lambda dst, fresh: _sftp_exists(sftp, dst),
                rename=lambda dst: sftp.rename(src, dst),
                refusals=(OSError,),
                refused=lambda exc: _sftp_refused(sftp, exc, src),
            )

        return self._op(run)

    def remove(self, path: str) -> None:
        self._op(lambda sftp: sftp.remove(path))

    def dispose_unless_changed(self, path: str, expected_size: int, dest: str | None) -> int | None:
        def run(sftp: Any) -> int | None:
            current = _sftp_size(sftp.stat(path))
            if _differs(current, expected_size):
                return current
            if dest is None:
                sftp.remove(path)
            else:
                sftp.posix_rename(path, dest)
            return None

        return self._op(run)

    def ensure_dir(self, remote_dir: str) -> bool:
        return self._op(lambda sftp: self._ensure(sftp, remote_dir))

    @staticmethod
    def _ensure(sftp: Any, remote_dir: str) -> bool:
        try:
            sftp.stat(remote_dir)
        except FileNotFoundError:
            try:
                sftp.mkdir(remote_dir)
            except OSError:
                return False  # racing creator / no permission — best-effort
            return True
        return False  # already there — nothing created

    def _op(self, fn: Callable[[Any], _T], *, watchdog: _WriteWatchdog | None = None) -> _T:
        """Connect, open an SFTP channel, run ``fn(sftp)``, always close. ``watchdog``, when given,
        watches the work for a stall (:class:`_WriteWatchdog`); a failure after it fired is
        reported as a stalled upload, transient, whatever paramiko raised once the transport
        closed."""
        try:
            return self._session(fn, watchdog)
        except _RemoteError as exc:
            if watchdog is None or not watchdog.fired:
                raise
            raise _RemoteError(
                f"SFTP upload stalled: the server accepted no data for {watchdog.seconds:g}s, "
                f"so the connection was closed ({exc})",
                permanent=False,
            ) from exc

    def _session(self, fn: Callable[[Any], _T], watchdog: _WriteWatchdog | None) -> _T:
        """:meth:`_op`'s body. A connect fault arrives already classified from :meth:`_connect`.
        Everything raised after it is mapped below, at least these (BACKLOG #2082 for the last
        three rows):

        - a missing path is permanent;
        - an SSH, socket or timeout fault is transient, as a dropped connection is;
        - ``EOFError`` is transient: the server or the transport closed the channel;
        - ``paramiko.SFTPError`` is permanent. paramiko raises it when the server's SFTP replies
          make no sense to it: an unsupported protocol version at the open ("Incompatible sftp
          protocol"), bytes that are not SFTP ("Garbage packet received", as a login script that
          prints text produces), or a reply of the wrong type. The same server gives the same
          answer on a retry;
        - a helper thread that cannot start is transient (:func:`_start_helper`).

        Each error carries the exception's type and errno or code, never its text, which for an
        SFTP status is the server's (BACKLOG #5026). paramiko keeps only three statuses apart: no
        such file and permission denied as an errno, end of file as ``EOFError``; any other status
        is an ``OSError`` with its text alone, so it reads here as a bare ``OSError``."""
        paramiko = _import_paramiko()
        client = self._connect()
        try:
            sftp = _open_sftp_within(client, SFTP_CHANNEL_READ_TIMEOUT_SECONDS)
            _bound_sftp_channel_reads(sftp)
            with watchdog.watching(client) if watchdog is not None else contextlib.nullcontext():
                try:
                    return fn(sftp)
                finally:
                    sftp.close()
        except (_RemoteError, _RemoteOversize, _RemoteChanged):
            raise  # already classified, or a content refusal the source handles itself
        except FileNotFoundError as exc:
            fault = _RemoteError(f"SFTP path not found: {_fault_detail(exc)}", permanent=True)
        except paramiko.SFTPError as exc:
            fault = _RemoteError(f"SFTP protocol error: {_fault_detail(exc)}", permanent=True)
        except EOFError as exc:
            fault = _RemoteError(f"SFTP connection closed: {_fault_detail(exc)}", permanent=False)
        except paramiko.SSHException as exc:
            fault = _RemoteError(f"SFTP operation failed: {_fault_detail(exc)}", permanent=False)
        except TimeoutError as exc:
            # A silent peer, not a broken one: the channel bound fired (BACKLOG #1195). Transient, so
            # the caller retries. Named before the OSError arm below only to say so in the message --
            # TimeoutError is an OSError subclass and would otherwise be classified identically.
            fault = _RemoteError(
                f"SFTP read timed out after {SFTP_CHANNEL_READ_TIMEOUT_SECONDS:g}s "
                f"with no data from the server: {_fault_detail(exc)}",
                permanent=False,
            )
        except OSError as exc:
            fault = _RemoteError(f"SFTP operation failed: {_fault_detail(exc)}", permanent=False)
        finally:
            client.close()
        # Raised outside the handlers, so the server's text is on neither __cause__ nor
        # __context__.
        raise fault


def _make_client(
    settings: dict[str, Any],
    *,
    trust_anchor_policy: TrustAnchorPolicy | None = None,
    name: str = "",
) -> _RemoteClient:
    """Build the protocol-appropriate client. Tests monkeypatch this (or the client classes) so no
    real server/SSH is needed; both connectors call it per operation-batch. ``trust_anchor_policy``
    (#190, ADR 0093) is the FTPS verify-path internal-CA fallback. Both connectors pass their
    config's policy (the source since vault BACKLOG #2370); SFTP/plain-FTP ignore it (no server-cert
    verify)."""
    protocol = remote_file_protocol(settings)
    if protocol == "sftp":
        return _SftpClient(settings, name=name)
    if protocol == "ftp":
        return _FtpClient(settings, tls=False)
    if protocol == "ftps":
        return _FtpClient(settings, tls=True, trust_anchor_policy=trust_anchor_policy, name=name)
    raise ValueError(f"REMOTEFILE protocol must be one of {_PROTOCOLS}, got {protocol!r}")


def _guard_ftps_revocation(
    context: ssl.SSLContext | None,
    s: dict[str, Any],
    *,
    direction: Literal["destination", "source"],
    attested: bool,
    attested_reason: str | None,
    connection: str | None,
) -> None:
    """Run the ADR 0173 revocation-hop guard on a verifying FTPS hop, either direction (BACKLOG
    #2193): stdlib ssl checks no OCSP or CRL, so a revoked server certificate would otherwise be
    accepted on a hop that carries message files and the FTP login.

    Called AFTER ``client`` is built, and handed the context that client will really dial with, so
    a ``[tls].crl_file`` that reached this hop relaxes the refusal and a hop it never reached keeps
    it (vault BACKLOG #2188). Keyed on the context, as MLLP's is: sftp and plain ftp build none,
    and a ``tls_verify=false`` context verifies nothing, so the refusals that own those hops stay
    the only gate on them. A CRL that is configured but cannot be loaded never gets here: the
    context build refuses it first (``harden_crl_check``).

    A ``tls_allow_expired`` hop passes ``expiry_relaxed=True``, which drops the CRL credit, so a
    CRL cannot relax its refusal and only an attestation crosses it (ADR 0173 §13).
    ``relax_verify_expiry`` sets ``X509_V_FLAG_NO_CHECK_TIME``, which OpenSSL applies to a CRL's
    validity window as well as the certificate's, so a CRL past ``nextUpdate`` would still be
    accepted. The REST family reads the same setting for the same
    reason (``refuse_unrevoked_verified_hop``, vault BACKLOG #2188). It is read strictly, as
    ``_ftps_ssl_context`` reads it, so the two agree (vault BACKLOG #3234)."""
    if context is None or context.verify_mode is ssl.CERT_NONE:
        return
    expiry_relaxed = flag_from_settings(s, "tls_allow_expired")
    RevocationHopGuard.capture(
        host=str(s["host"]),
        cell=f"REMOTEFILE ftps {direction}",
        # The relaxed record says itself what the hop lacks; see the MLLP destination.
        description=(
            f"verified FTPS {'upload' if direction == 'destination' else 'poll'}"
            + ("" if expiry_relaxed else " (no revocation check)")
        ),
        attested=attested,
        attested_reason=attested_reason,
        connection=connection,
        context=context,
        expiry_relaxed=expiry_relaxed,
    ).enforce_construction()


def _anon_ftp_guard(
    s: dict[str, Any],
    *,
    cleartext_accepted: bool = False,
    cleartext_reason: str | None = None,
    connection: str | None,
) -> InsecureHopGuard | None:
    """An :class:`~messagefoundry.transports.mllp.InsecureHopGuard` for an ANONYMOUS plain-``ftp`` hop
    (protocol ``ftp`` with no credentials), or ``None`` for any other protocol / a credentialed ftp.

    Credentialed plain-ftp is refused outright by :func:`_validate_common` (it puts the credential
    itself on the wire in the clear; vault BACKLOG #2636). Every non-test caller reaches this helper
    only after that refusal has run (``_validate_common`` calls it below the refusal, and
    ``RemoteFileDestination`` after calling ``_validate_common``), so the credentialed ``None`` arm
    below is unreachable from them. The arm stays so the helper never labels a credentialed hop
    "anonymous" and hands it a body-PHI guard; ``test_anon_guard_none_for_credentialed_ftp`` calls it
    directly and pins the ``username`` half. ``None`` is not a refusal, so the arm does not fail
    closed on its own: a new caller must have the ``_validate_common`` refusal run first.
    ``ftps``/``sftp`` are encrypted. The remaining gap #200 closes is an
    ANONYMOUS plain-ftp hop — no credential, but the message BODY is still PHI over a cleartext channel.
    Keyed on the shared gradient off-loopback: loopback / per-connection-attested ALLOW, an ADR 0153
    ``cleartext_accepted`` declaration WARNs (loudly, audited), everything else REFUSES under ENFORCE.

    The acceptance pair arrives as arguments rather than out of ``s``: it is a top-level OUTBOUND key,
    not a transport setting, and it is **Destination-only** (ADR 0153 decision 2), so the inbound
    ``RemoteFileSource`` path leaves it at its default."""
    if remote_file_protocol(s) != "ftp":
        return None
    if s.get("username") or s.get("password"):
        return None  # credentialed ftp: _validate_common refused it outright before any caller
    try:
        # The whole pair, held to the flag, reason and control-character rules, on both sides: the
        # inbound RemoteFileSource has no Destination validator in front of it to have run them.
        attested = hop_attestation_from_settings(s)
    except ValueError as exc:
        # Vault BACKLOG #3139: name the connection, as every other refusal in this module does.
        raise ValueError(f"{hop_name_prefix(connection)}{exc}") from exc
    reason = s.get("tls_hop_attested_reason")
    return InsecureHopGuard.capture(
        host=str(s["host"]),
        port=port_setting(s.get("port", 21), transport="REMOTEFILE ftp"),
        cell="REMOTEFILE ftp",
        description="cleartext anonymous FTP egress",
        attested=attested,
        attested_reason=None if reason is None else str(reason),
        cleartext_accepted=cleartext_accepted,
        cleartext_reason=cleartext_reason,
        connection=connection,
    )


#: At least the text settings a dial hands the socket layer, the OS or the server as written
#: (BACKLOG #7017, and #7020 for ``known_hosts``, a path the SFTP dial opens). The source's
#: ``processed_subdir`` and ``error_subdir`` are sent too, and are not held to this rule here.
_DIALLED_TEXT = ("host", "remote_dir", "username", "password", "known_hosts")


def _refuse_unusable_text(s: Mapping[str, Any], *, connection: str | None) -> None:
    """Refuse, at build, a :data:`_DIALLED_TEXT` setting that no dial could use, naming the setting
    and withholding its value (BACKLOG #7017).

    Each passed the build before and failed only at dial time, on every retry alike: at least
    ``ftplib``'s refusal of a CR or LF in a command escaped the delivery contract as a bare
    ``ValueError``, and a host with whitespace failed name resolution as a dropped connection would.
    Refused here:

    - any of the five holding a CR, LF or NUL, or a lone surrogate (an undecodable byte): FTP
      ends a command at a line break, a NUL ends a path at the OS call, and no session can encode
      a lone surrogate. Another control character, such as a TAB in an SFTP password, may be
      valid there, so it is left to the server;
    - a ``host`` holding any control character or whitespace, which no host name or address does,
      so a whitespace-only one too, or text the socket layer's IDNA encoding refuses
      (:func:`_checked_host_text`);
    - a whitespace-only ``remote_dir``.

    An unset or empty ``username`` or ``password`` is not refused: it means no credential."""
    prefix = hop_name_prefix(connection)
    for key in _DIALLED_TEXT:
        value = s.get(key)
        if value is None:
            continue
        text = str(value)
        why: str | None = None
        if any(ch in text for ch in "\r\n\x00") or has_lone_surrogate(text):
            why = "holds a line break, a NUL or an undecodable byte"
        elif key == "host" and any(ch.isspace() for ch in text):
            why = "holds whitespace, which no host name or address does"
        elif key == "remote_dir" and not text.strip():
            why = "is whitespace only"
        if why is not None:
            raise ValueError(
                f"{prefix}REMOTEFILE {key} {why} (value withheld); correct the setting"
            )
    _checked_host_text(str(s["host"]), f"{prefix}REMOTEFILE host")


def _validate_common(
    s: dict[str, Any],
    *,
    cleartext_accepted: bool = False,
    cleartext_reason: str | None = None,
    connection: str | None,
) -> str:
    """Shared construction-time validation: required ``host``/``remote_dir``, text settings a dial
    could use (:func:`_refuse_unusable_text`), a known ``protocol``, and the cleartext-FTP credential
    guard. Returns the normalized protocol.

    The ADR 0153 acceptance pair is threaded through to the anonymous-ftp hop guard below — it must
    reach the ENFORCED gate that runs here, not just the destination's send-time backstop, or a declared
    acceptance would be refused at construction and never take effect. Defaults off, so the inbound
    ``RemoteFileSource`` path (which has no such field — Destination-only) is byte-identical."""
    for req in ("host", "remote_dir"):
        if not s.get(req):
            raise ValueError(f"REMOTEFILE connector requires a {req!r} setting")
    _refuse_unusable_text(s, connection=connection)
    protocol = remote_file_protocol(s)
    if protocol not in _PROTOCOLS:
        raise ValueError(f"REMOTEFILE protocol must be one of {_PROTOCOLS}, got {protocol!r}")
    # Read here too, by the rule the clients read it with, so a bound they refuse (BACKLOG #7018)
    # is refused before the anonymous-ftp hop guard below can log a crossing for this build.
    request_timeout_seconds(
        s.get("connect_timeout", 30.0), knob="connect_timeout", transport=f"REMOTEFILE {protocol}"
    )
    if protocol == "ftp" and (s.get("username") or s.get("password")):
        # Plain FTP puts the credential itself on the wire in the clear (vault BACKLOG #2636; the rule
        # is in docs/SECURITY-LOOSENING.md). Keyed on either half. The anonymous plain-ftp hop is
        # governed by the hop guard below.
        raise ValueError(
            f"{hop_name_prefix(connection)}REMOTEFILE plain ftp transmits credentials in CLEARTEXT; "
            "refused -- credentials require an encrypted, verified session. Use ftps (tls=True) or "
            "sftp."
        )
    # #200 (ADR 0092): an ANONYMOUS plain-ftp hop carries no credential but still ships the PHI body over
    # cleartext. Refuse a production-PHI hop off-loopback at the ENFORCED construction gate (the
    # credentialed case above is the orthogonal credential-on-the-wire guard, and has already
    # raised, so only an anonymous ftp hop gets here with protocol ftp). No-op for ftps/sftp. Off the
    # enforced gate (posture unstamped) the hop is judged as enforcing (BACKLOG #4527).
    guard = _anon_ftp_guard(
        s,
        cleartext_accepted=cleartext_accepted,
        cleartext_reason=cleartext_reason,
        connection=connection,
    )
    if guard is not None:
        guard.enforce_construction()
    return protocol


def _usable_encoding(
    s: Mapping[str, Any], *, direction: Literal["inbound", "outbound"], connection: str | None
) -> str:
    """The codec name the ``encoding`` setting declares, refused if it is unusable (BACKLOG #6400).

    The backstop for a spec built past config load (``Registry.encoding_problems``). Unchecked, the
    outbound raised on every send and the inbound recorded each file as an ERROR row and consumed
    it. The rule: a value is refused when its real type is neither ``str``, a ``str`` subclass nor
    ``None``, or when its plain string value names no usable text codec, the probe load runs.
    ``None`` and empty read as ``utf-8`` here, in either direction, as they did before (vault
    BACKLOG #3044), where load refuses both on an outbound and an empty name on an inbound, so this
    rule and load's are not the same rule.

    The real type is read, never ``isinstance``, so an object that only claims ``str`` through
    ``__class__`` is refused like any non-``str``. Falsy non-``str`` values are refused too, as
    load refuses them: their ``str()`` names a codec only by accident (``1252`` reads as
    ``cp1252``).

    What this returns is what each side reads. The outbound encodes with the plain string value,
    so a ``(str, Enum)`` member builds and encodes with its value. The inbound keeps
    :func:`declared_encoding`'s reading, the ``str()``, which the ingress decode also reads and
    which for such a member is its class-qualified member name (``'Charset.UTF8'``). Whether that
    name is used depends on the content type, which the runner injects after the build, so
    :meth:`RemoteFileSource.validate_startup` refuses it on a text type and a binary type starts.
    The value is withheld, as the load-time refusal withholds it. Called before anything that can
    log a hop crossing, so a build refused here has logged none."""
    declared = s.get("encoding")
    label = f"{hop_name_prefix(connection)}REMOTEFILE {direction} connection's 'encoding'"
    kind = type(declared)
    if declared is not None and not issubclass(kind, str):
        raise ValueError(
            f"{label} has type {kind.__name__}, not a codec name string; write the name "
            "quoted, such as 'utf-8', 'latin-1' or 'cp1252'"
        )
    plain = declared_encoding(None if declared is None else str.__str__(declared))
    if not _is_text_codec(plain):
        raise ValueError(
            f"{label} names no usable text codec (value withheld); use a plain codec "
            "name string such as 'utf-8', 'latin-1' or 'cp1252'"
        )
    return plain if direction == "outbound" else declared_encoding(declared)


class RemoteFileDestination(DestinationConnector):
    """Upload each payload to ``remote_dir``/``filename`` over SFTP/FTP/FTPS (temp-then-rename)."""

    def __init__(self, config: Destination) -> None:
        s = config.settings
        # Read strictly, and before the hop guard below can log a crossing for a build this refuses
        # (vault BACKLOG #3234): bool("false") is True.
        overwrite = flag_from_settings(s, "overwrite")
        # Before the hop guard below; _usable_encoding says why (BACKLOG #6400, #3044).
        self._encoding: str = _usable_encoding(s, direction="outbound", connection=config.name)
        _validate_common(
            s,
            cleartext_accepted=config.cleartext_accepted,
            cleartext_reason=config.cleartext_reason,
            connection=config.name,
        )
        # #200 send-time backstop for an anonymous plain-ftp hop (the enforced refusal already fired in
        # _validate_common at the construction gate). None for ftps/sftp; a credentialed ftp hop
        # never gets here, because _validate_common above refused it outright (vault BACKLOG #2636).
        self._hop_guard = _anon_ftp_guard(
            s,
            cleartext_accepted=config.cleartext_accepted,
            cleartext_reason=config.cleartext_reason,
            connection=config.name,
        )
        # Constructing the SFTP client validates the host-key escape posture fail-fast (build_check).
        # #190 (ADR 0093): pass the instance [tls] internal-CA trust-anchor policy so an FTPS hop that
        # names no tls_ca_file of its own verifies against the org internal CA.
        self._client = _make_client(
            s, trust_anchor_policy=config.trust_anchor_policy, name=config.name
        )
        self._settings = s
        self._host = str(s["host"])
        self._remote_dir = str(s["remote_dir"])
        self._filename_template = str(s.get("filename", "{MSH-10}.hl7"))
        # ADR 0204: a template whose fixed text alone is over the cap would name every upload by
        # the fallback, so it is refused here.
        _check_template_fits(self._filename_template, "", FILENAME_MAX_BYTES)
        self._overwrite = overwrite
        # Opt-in at-start directory validation (#114, ADR 0031 amendment). Default off = the historical
        # run-time deferral (ensure_dir creates the upload dir on the first send). When on, remote_dir
        # must be listable at start AND _upload never creates it.
        self._validate_directory: bool = bool(s.get("validate_directory", False))
        # BACKLOG #2193 (ADR 0173): last of the checks, so an upload this constructor refuses for
        # another reason (an over-long filename template, say) has logged no crossing or WARN.
        _guard_ftps_revocation(
            self._client.tls_context,
            s,
            direction="destination",
            attested=config.tls_revocation_attested,
            attested_reason=config.tls_revocation_attested_reason,
            connection=config.name,
        )

    async def send(
        self, payload: str, *, metadata: Mapping[str, str] | None = None
    ) -> None:  # metadata (#68): unused — no per-message header knob here
        if self._hop_guard is not None:
            # Zero-I/O byte-crossing backstop (#200) before the upload (defense in depth against a reload
            # routing PHI around the construction gate). Raised classified, as the lane-stopping
            # configuration fault, not a bare ValueError the worker would file as an internal
            # error (BACKLOG #8214 item 22).
            self._hop_guard.assert_delivery(connector="REMOTEFILE")
        try:
            await asyncio.to_thread(self._upload, payload)
        except _RemoteError as exc:
            raise exc.as_delivery_error() from exc

    def check_send(self, payload: str, *, metadata: Mapping[str, str] | None = None) -> None:
        """The payload refusal :meth:`send` makes before it connects: a body its ``encoding``
        cannot carry (vault BACKLOG #2829). The label is :meth:`_upload`'s."""
        encode_wire_body(payload, self._encoding, transport="REMOTEFILE upload")

    async def validate_startup(self) -> None:
        """Opt-in at-start directory validation (#114) — the outbound mirror of
        :meth:`RemoteFileSource.validate_startup`. No-op unless ``validate_directory`` is set; then
        ``remote_dir`` must be reachable and listable now. A listing is the only **no-create** probe
        this client contract has (``ensure_dir`` creates, which is exactly what must not happen here),
        so a no-such-dir / connect / auth failure raises :class:`DestinationStartupError` and the runner
        isolates the lane as ADR-0031 ``failed``. Listing proves reachability and existence, not
        writability — a share that lists but refuses a write still fails at the first delivery, where it
        is retried and never dropped."""
        if not self._validate_directory:
            return
        try:
            await asyncio.to_thread(self._client.list_dir, self._remote_dir)
        except _RemoteError as exc:
            raise DestinationStartupError(
                f"REMOTEFILE destination directory {_where(self._host, self._remote_dir)} failed "
                f"startup validation: {exc}"
            ) from exc

    def _prepare_remote_dir(self) -> None:
        """Make ``remote_dir`` usable for this upload — and make a CREATION observable (#114).

        Default (``validate_directory`` off): the unchanged ``ensure_dir`` create-if-missing, except
        that a directory this call actually created now logs a WARNING. That silence is the defect: a
        typo'd ``remote_dir`` would otherwise be created on the partner's server and every message
        counted and logged as delivered — because it was — into a path nobody is watching.

        ``validate_directory`` on: never create. The directory was validated at start, so a LIST is the
        pre-flight check and its failure is re-raised as **transient**, which ``send`` maps to a
        retryable :class:`DeliveryError`. The reclassification is the point: an SFTP/FTP no-such-dir is
        a **permanent** error, so letting the upload fail on its own would dead-letter live traffic over
        a share that is merely unmounted. It costs one extra round trip per delivery, on the opt-in
        path only. A credential or configuration fault is not reclassified; see
        :meth:`_list_or_retry`."""
        if self._validate_directory:
            self._list_or_retry(
                self._client.list_dir,
                "is not available, and validate_directory is on so it is never created on send",
            )
            return
        if self._client.ensure_dir(self._remote_dir):
            logger.warning(
                "REMOTEFILE destination CREATED missing directory %s — this delivery is landing in a "
                "directory the engine just made; verify the configured remote_dir is the intended one",
                _where(self._host, self._remote_dir),
            )

    def _list_or_retry(self, lister: Callable[[str], _T], why: str) -> _T:
        """List ``remote_dir`` with ``lister`` on the send path, re-raising a failure as **transient**
        so the row retries under its retry policy rather than dead-lettering on a no-such-dir or a 550.

        A connection fault is the exception and is re-raised unchanged, keeping its marker, so the
        delivery worker STOPs and retains. A credential fault would otherwise retry into an account
        lockout (ADR 0095). A configuration fault, such as a refused ``AUTH TLS``, would otherwise
        reconnect into the same refusal on every row until each row's retry cap dead-lettered it
        (BACKLOG #2083, fix round 4). This retry is for a directory that is merely not there yet,
        which neither fault is. An FTP server at its connection limit carries neither marker
        (:func:`_ftp_connect_refusal`), so it is retried here and never stops the lane."""
        try:
            return lister(self._remote_dir)
        except _RemoteError as exc:
            if exc.connection_fault:
                raise
            raise _RemoteError(
                f"REMOTEFILE upload directory {_where(self._host, self._remote_dir)} {why}: {exc}",
                permanent=False,
            ) from exc

    def _upload(self, payload: str) -> None:
        # The default byte cap applies (ADR 0204): a long field falls back rather than reaching the
        # server. The remote path limit is the partner's and is not known here, so there is no
        # directory budget; a server refusal is classified by its own reply.
        # The shared helper, not a bare .encode(): a UnicodeEncodeError names a character of the
        # message and holds the WHOLE payload on `.object` (#1920). It runs first, before any I/O.
        # Not a _RemoteError, so send() lets it through and the row dead-letters under either
        # internal_error policy. The label is fixed: the stored error is cut short, and a label
        # carrying host:remote_dir as one long token was dropped whole (vault BACKLOG #3044).
        data = encode_wire_body(payload, self._encoding, transport="REMOTEFILE upload")
        name = render_filename(self._filename_template, payload, fallback=_FALLBACK_NAME)
        self._prepare_remote_dir()
        # With overwrite off, list for free names BEFORE anything is written (the #1936 rule).
        candidates = [] if self._overwrite else self._unique(name)
        # Write to a unique temp name then rename, so a poller on the far side never sees a partial
        # file. The temp suffix is unguessable so two concurrent uploads never collide on it.
        tmp = posixpath.join(self._remote_dir, f".{name}.{uuid.uuid4().hex}.part")
        # Every cleanup and raise below runs outside the handlers (BACKLOG #5026), so a cleanup
        # that raises something other than a _RemoteError does not carry the caught error on
        # __context__. The failure is raised as the client raised it: neither its text nor its
        # chain carries the server's reply (_RemoteError states the rule), except an SFTP connect
        # refusal, which keeps paramiko's text and chain (_SftpClient._connect says why).
        failed: _RemoteError | None = None
        try:
            self._client.store(tmp, data)
        except _RemoteError as exc:
            failed = exc
        if failed is not None:
            # A store cut off part-way, by the stall bound (#2082) or a dropped connection, can leave
            # a partial temp behind, one more on every retry. Not after a credential fault: another
            # login would be one more refused attempt against the partner account. Nor after a
            # configuration fault: it refuses the session open, so no temp was written and another
            # connect would meet the same refusal (#2083). A store that failed before it connected
            # for any other reason left no temp, so this costs one more connect and a warning there;
            # _prepare_remote_dir connected just before, so that case is rare.
            if not failed.connection_fault:
                self._remove_temp(tmp, name, "store")
            raise failed
        try:
            if self._overwrite:  # replacing is what it asks for
                self._client.rename(tmp, posixpath.join(self._remote_dir, name))
            else:
                self._publish_new(tmp, name, candidates)
        except _RemoteError as exc:
            failed = exc
        if failed is not None:
            # Publish failed — don't leave the temp behind. Best-effort cleanup, then re-raise so
            # the delivery is classified (retry/dead-letter) by send(). Unlike the store branch,
            # this tries even after a connection fault: the store succeeded, so a whole message
            # sits in the temp, and the lane stops right after, so it costs one more login at most.
            self._remove_temp(tmp, name, "rename")
            raise failed

    def _publish_new(self, tmp: str, name: str, candidates: list[str]) -> None:
        """Publish ``tmp`` under the first of ``candidates`` still free when the client tries it,
        never replacing an entry (BACKLOG #2553). The listing ran before the store, so a partner can
        take a name in between; the client's :meth:`_RemoteClient.publish` refuses that name and
        moves on to the next. When all are taken it raises transient, and the retry lists again.
        ``name`` is logged only through ``safe_name``, and the names taken never are."""
        published = self._client.publish(tmp, candidates)
        if published is None:
            raise _RemoteError(
                f"REMOTEFILE upload to {_where(self._host, self._remote_dir)} found all "
                f"{len(candidates)} names it tried taken after the listing, and overwrite is off, "
                "so it published nothing; the retry lists again",
                permanent=False,
            )
        if published != candidates[0]:
            logger.warning(
                "REMOTEFILE upload for %s: %d chosen name(s) were taken after the listing, "
                "so it published under the next free one",
                safe_name(name),
                candidates.index(published),
            )

    def _remove_temp(self, tmp: str, name: str, after: str) -> None:
        """Best-effort removal of an upload's temp file after a failed ``after`` step. The temp name
        carries the rendered filename, which can hold an identifier, so it is logged only through
        ``safe_name`` (BACKLOG #2082; this line logged it raw before)."""
        try:
            self._client.remove(tmp)
        except _RemoteError:
            logger.warning(
                "REMOTEFILE could not remove the temp for %s after a failed %s",
                safe_name(name),
                after,
            )

    def _unique(self, name: str) -> list[str]:
        """List ``remote_dir``, and return the first :data:`PUBLISH_NAME_ATTEMPTS` paths the
        listing shows free, in order: ``name`` itself, then ``name-1.ext``, ``name-2.ext``, …
        skipping each one listed. Never clobbers an existing entry silently. Unlike the File
        destination, which splits at the last dot, the suffix goes before the first. The listing is
        only a first guess: :meth:`_publish_new` lets the publish refuse a name taken since
        (BACKLOG #2553).

        **THIS IS THE ONE STATEMENT OF THE RULE (BACKLOG #1936); everything else points here.** With
        ``overwrite`` off, a listing that fails is never read as "nothing to collide with": it is
        raised through :meth:`_list_or_retry`, which makes it transient unless it is a credential or
        configuration fault, and nothing is written first. Returning the unsuffixed name there would
        let the store and rename replace a partner file.

        Every entry counts, not only a regular file (BACKLOG #2082): the rename would replace a
        same-named symlink, or fail on a same-named directory. So this reads
        :meth:`_RemoteClient.list_names`.

        A missing directory earns no exception. ``_upload`` runs :meth:`_prepare_remote_dir` first,
        which lists it or tries to create it. ``ensure_dir`` is best-effort, so the directory can
        still be missing here, but then the store into it would fail too, so the upload never
        delivered that message. What changes is the disposition: the row now retries at this
        listing instead of dead-lettering at the store."""
        existing = self._list_or_retry(
            self._client.list_names,
            "could not be listed to check the upload name for a collision, and overwrite is "
            "off, so nothing was written",
        )
        stem, dot, ext = name.partition(".")
        names = (name if n == 0 else f"{stem}-{n}{dot}{ext}" for n in itertools.count())
        free = (posixpath.join(self._remote_dir, n) for n in names if n not in existing)
        return list(itertools.islice(free, PUBLISH_NAME_ATTEMPTS))

    async def test_connection(self) -> None:
        # Connect + authenticate + ensure the upload dir (the destination's normal first step) — no
        # message data written. A failure is mapped like send()'s. Under validate_directory the probe
        # LISTS instead of ensuring: "never invent this path" has to hold for the on-demand probe too,
        # or POST /connections/{name}/test would silently repair the typo the toggle exists to catch.
        # With overwrite off it also lists, as every such delivery does (see _unique), and on the
        # same connection as the ensure, so one connect bound fits the API's cap on the probe (#2082).
        try:
            if self._validate_directory:
                await asyncio.to_thread(self._client.list_dir, self._remote_dir)
            elif self._overwrite:
                await asyncio.to_thread(self._client.ensure_dir, self._remote_dir)
            else:
                await asyncio.to_thread(self._client.ensure_dir_and_list_names, self._remote_dir)
        except _RemoteError as exc:
            raise exc.as_delivery_error() from exc

    async def aclose(self) -> None:
        return None  # connect-per-operation — nothing held open


def _remote_processed_dir(remote_dir: str, value: object) -> str:
    """The ``processed_subdir`` directory ``value`` names under ``remote_dir``, or ValueError for one
    that names the poll directory itself or a directory above it, as the File source refuses
    (``file._archive_subdir``). A file "moved" to the poll directory itself stays where the next
    poll lists it, so it would be handed over again on every poll: at least ``""``, ``"."`` and
    ``"a/.."``. A directory above it (``".."``) is refused too, to keep the rule the same as the
    local source's, where an ancestor hides every drop. Purely lexical on POSIX paths, with no server call. An absolute value under a
    relative ``remote_dir`` cannot be placed against it without the server, so it is let through.
    An ``os.PathLike`` value is read as a POSIX path (``as_posix`` for a ``pathlib`` path, so a
    Windows ``Path`` keeps its separators, else ``os.fspath``) and checked the same way. The value is
    withheld from the error, as the other setting refusals here do."""
    if isinstance(value, PurePath):
        value = value.as_posix()
    elif isinstance(value, os.PathLike):
        value = os.fspath(value)
    if not isinstance(value, str) or not value.strip():
        raise ValueError("REMOTEFILE processed_subdir must name a directory (value withheld)")
    target = posixpath.normpath(posixpath.join(remote_dir, value))
    base = posixpath.normpath(remote_dir)
    if posixpath.isabs(target) == posixpath.isabs(base):
        t_parts = [p for p in target.split("/") if p not in ("", ".")]
        b_parts = [p for p in base.split("/") if p not in ("", ".")]
        t_up = t_parts.count("..")  # normpath leaves ".." only at the front
        b_up = b_parts.count("..")
        if t_up > b_up or (len(t_parts) <= len(b_parts) and b_parts[: len(t_parts)] == t_parts):
            raise ValueError(
                "REMOTEFILE processed_subdir must not be the poll directory or a directory above "
                "it (value withheld)"
            )
    return posixpath.join(remote_dir, value)


class RemoteFileSource(SourceConnector):
    """Poll ``remote_dir`` for ``pattern`` files and feed each to the pipeline handler."""

    polls_shared_resource = True  # a remote dir is a shared external resource — leader-gate it

    def __init__(self, config: Source) -> None:
        s = config.settings
        # The connection's record name (inbound:<name>), or "" for an unnamed source. BACKLOG #1130
        # also names it in the other-listing-form WARNING (see _log_other_form).
        self._connection = "" if config.name is None else inbound_record_name(config.name)
        # The declared charset, by the rule ingress_guards.ingress_encoding reads (BACKLOG #2431):
        # the batch split decodes with it to find the MSH boundaries (ADR 0206 rule 5). Read before
        # the hop guard below; _usable_encoding says why (BACKLOG #6400).
        self._encoding: str = _usable_encoding(
            s, direction="inbound", connection=self._connection or None
        )
        # Named in validate_startup's refusal of a str subclass whose str() names no codec.
        self._encoding_type = type(s.get("encoding")).__name__
        _validate_common(s, connection=self._connection or None)
        # Vault BACKLOG #2370: the poller verifies its FTPS server under [tls], as the outbound does,
        # and its warnings and refusals spell it inbound:<name>, as _validate_common above does.
        self._client = _make_client(
            s, trust_anchor_policy=config.trust_anchor_policy, name=self._connection
        )
        self._host = str(s["host"])
        self._remote_dir = str(s["remote_dir"])
        self._pattern: str = s.get("pattern", "*.hl7")
        self._poll_seconds: float = poll_interval(s, default=5.0, transport="REMOTEFILE source")
        self._after_read: str = s.get("after_read", "move")  # "move" | "delete" | "leave" (#142)
        if self._after_read not in ("move", "delete", "leave"):
            raise ValueError(
                f"REMOTEFILE after_read must be 'move', 'delete', or 'leave', got {self._after_read!r}"
            )
        # #142 leave-in-place: HASHED file_keys this connection ingested — a BOUNDED LRU fast-path (cap
        # LEAVE_SEEN_CACHE_MAX) in front of the authoritative durable ledger, so it can't outgrow the
        # ledger's own count cap. A miss falls through to ledger.is_processed(); eviction never causes a
        # false re-ingest. Never a cleartext filename; never logged at INFO+.
        self._processed_seen: OrderedDict[str, None] = OrderedDict()
        # BACKLOG #2758: hashed keys of left files already reported as skipped on a key that cannot
        # see a same-size replacement, so each is reported at INFO once. See _log_undetectable_skip.
        self._undetectable_logged: OrderedDict[str, None] = OrderedDict()
        # BACKLOG #2071 settle gate: the listed (size, mtime) each not-yet-admitted file showed at the
        # poll that last saw it, and how many polls in a row have since failed to list it, keyed by
        # name. In memory only and never logged. See _settled.
        self._settle_seen: dict[str, tuple[tuple[int, str | None], int]] = {}
        # BACKLOG #5750: rejects whose move to error_subdir failed, by name, each with how many polls
        # in a row have not listed it. In memory only and never logged. See _remember_stuck.
        self._stuck: dict[str, tuple[_StuckReject, int]] = {}
        self._stuck_full_logged = False  # the memory filled: logged once until it drains to half
        # BACKLOG #5750: retrieves whose length was not the listed size, by name, each with how many
        # polls in a row have not listed it. In memory only and never logged. See _held_for_size.
        self._size_held: dict[str, tuple[_HeldRead, int]] = {}
        self._error_dir_asked = False  # this poll already asked for error_subdir (leave mode)
        # Retrieves begun, ever. _retry_stuck lists again only when this count has moved since its
        # listing, so a retry slot can be judged on a listing that aged with elapsed time alone
        # (the _retry_stuck docstring names the cases). CORRECTED 2026-11-23 (BACKLOG #8349 item 1):
        # the clause after "since its listing" read "so a listing that aged with elapsed time alone
        # (...) is NOT taken again", which can read as that listing not being used.
        self._retrieves = 0
        # Opt-in at-start directory validation (#114, ADR 0031 amendment). Default off = the historical
        # run-time deferral (an unreachable remote dir is logged-and-retried each poll, never fails start).
        self._validate_directory: bool = bool(s.get("validate_directory", False))
        self._max_file_bytes: int | None = positive_cap(
            s.get("max_file_bytes", DEFAULT_MAX_FILE_BYTES),
            int,
            knob="max_file_bytes",
            transport="REMOTEFILE source",
        )
        # Per-tick intake ceiling, SHIPPED ON (DEFAULT_MAX_ITEMS_PER_POLL — the number and the reason a
        # poll source may default this on are stated once, in transports/base.py). Caps how many files
        # ONE poll disposes of; the rest stay on the remote share and the next poll takes them.
        # None/0 (in any spelling) disables the cap, matching max_file_bytes above.
        self._poll_max_files: int | None = resolve_poll_ceiling(
            s.get("poll_max_files", DEFAULT_MAX_ITEMS_PER_POLL),
            knob="poll_max_files",
            transport="REMOTEFILE source",
        )
        self._processed_dir = _remote_processed_dir(
            self._remote_dir, s.get("processed_subdir", ".processed")
        )
        self._error_dir = posixpath.join(self._remote_dir, s.get("error_subdir", ".error"))
        self._handler: InboundHandler | None = None
        # Leader-gate (Track B Step 4b): when set, the remote dir (a shared external resource) is
        # listed/downloaded/moved only while the gate returns True, so in a cluster exactly one node
        # ingests its files. None = always poll (single-node / direct callers / tests) — identical.
        self._leader_gate: Callable[[], bool] | None = None
        self._skipping = False  # whether the last tick was gated out (for a single transition log)
        # BACKLOG #1130: when the other-listing-form WARNING last fired (None = not since the
        # condition last cleared).
        self._other_form_warned_at: float | None = None
        self._stop = asyncio.Event()
        self._task: asyncio.Task[None] | None = None
        # The poll task inside a store call, which an ordinary stop() never cuts (BACKLOG #4685).
        self._stop_guard = PollStopGuard()
        # BACKLOG #2193 slice (a): the poll sends the same FTP login and reads message files, so it
        # takes the upload's guard. Its [tls].crl_file arrives through the policy (#2370), and its
        # attestation is the inbound's typed tls_revocation_attested pair. Last of the checks, so a
        # poll this constructor refuses for another reason has not logged a crossing or a WARN.
        _guard_ftps_revocation(
            self._client.tls_context,
            s,
            direction="source",
            attested=config.tls_revocation_attested,
            attested_reason=config.tls_revocation_attested_reason,
            connection=self._connection or None,
        )
        if self._max_file_bytes is None:
            # Turning the cap off is documented, so it is allowed, but never silent (BACKLOG #2749,
            # as FileSource does for its caps). Logged after every check in this constructor, so a
            # source it refuses has not logged it. The line names the setting, never its value.
            logger.warning(
                "REMOTEFILE source %s: max_file_bytes is off, so a retrieve is read whole with no "
                "byte ceiling; set a positive value to bound it",
                self._connection or _where(self._host, self._remote_dir),
            )

    async def start(
        self, handler: InboundHandler, *, leader_gate: Callable[[], bool] | None = None
    ) -> None:
        self._handler = handler
        self._leader_gate = leader_gate
        self._stop.clear()
        self._task = asyncio.create_task(self._run())

    async def stop(self) -> None:
        """Stop polling, bounded even when a remote call is blocked (BACKLOG #4685).

        The poll task sees the stop signal between files and between a batch file's hand-offs, so
        it usually returns at once. It cannot leave a remote call early: at least every connect,
        listing, retrieve, move and scan runs on a thread, bounded only by its own timeouts. So
        after :data:`POLL_STOP_GRACE_S` the task is cancelled and the abandonment is logged, as
        ``FileSource.stop()`` does. The thread finishes on its own. A file is moved only after every
        one of its messages is handed off, so an interrupted file is read again whole on the next
        start (at-least-once).

        **This bound never cancels a store call**, that is, any await wrapped in
        ``_stop_guard.store_call()``: at least a pipeline hand-off and a leave-mode ledger read or
        write. :class:`PollStopGuard` says how long stop() then waits. A cancel of stop() itself
        still cancels the task at once, wherever it is, as the ``gather`` join before this bound
        did (ADR 0157 Amendment B; BACKLOG #4686 holds that case)."""
        self._stop.set()
        task = self._task
        if task is None:
            return
        try:
            finished = await self._stop_guard.join(task, POLL_STOP_GRACE_S)
        except asyncio.CancelledError:
            task.cancel()
            # Joined, as the gather join was, so the task has unwound before stop() raises.
            await asyncio.gather(task, return_exceptions=True)
            raise
        if not finished:
            task.cancel()
            logger.warning(
                "REMOTEFILE source %s: the poll task did not stop within %.1fs, most likely a "
                "remote call blocked on an unreachable server; cancelled it. The blocked call "
                "finishes on its own thread. A file it was working on is read again on the next "
                "start unless that call moves or deletes it, so one whose messages were all "
                "handed off can re-emit them as duplicates.",
                self._connection or _where(self._host, self._remote_dir),
                POLL_STOP_GRACE_S,
            )
        # return_exceptions: a faulted poll task must not re-raise here — stop() runs during reload
        # quiesce, outside its rollback (mirrors the File / DATABASE sources). It also collects the
        # cancellation from the arm above.
        await asyncio.gather(task, return_exceptions=True)
        if self._task is task:
            self._task = None

    async def test_connection(self) -> None:
        # Connect + authenticate + list the poll dir (read-only — what the source actually does), no
        # files moved or deleted. A failure is mapped like the delivery path's.
        try:
            await asyncio.to_thread(self._client.list_dir, self._remote_dir)
        except _RemoteError as exc:
            raise exc.as_delivery_error() from exc

    async def validate_startup(self) -> None:
        """At-start checks: the encoding check below, always, then the opt-in directory validation
        (#114). The directory check is a no-op unless ``validate_directory`` is set; then
        the remote poll dir must be reachable and listable now — a listing failure (no-such-dir,
        connect/auth) raises :class:`SourceStartupError` so the runner isolates the connection as
        ADR-0031 ``failed`` rather than logging-and-retrying every poll. Listing is the read-only probe
        the source does anyway; it never creates the directory.

        Not opt-in, and first: an ``encoding`` the ingress decode cannot use is refused here on a
        text content type (BACKLOG #6400). The constructor admits a ``str`` subclass whose plain
        value names a codec, such as a ``(str, Enum)`` member, but the decode reads its ``str()``,
        the class-qualified member name, so every file would fail. The content type is injected
        after the build, and a binary one is never text-decoded, so only here can the two be told
        apart; ``None`` reads as ``hl7v2``, as the poll reads it. The value is withheld."""
        text = self.content_type is None or not self.content_type.is_binary
        if text and not _is_text_codec(self._encoding):
            where = hop_name_prefix(self._connection or None)
            raise SourceStartupError(
                f"{where}REMOTEFILE inbound connection's 'encoding' names no usable text codec "
                f"(a {self._encoding_type}, read by its str()) (value withheld); use a plain codec "
                "name string such as 'utf-8', 'latin-1' or 'cp1252'"
            )
        if not self._validate_directory:
            return
        try:
            await asyncio.to_thread(self._client.list_dir, self._remote_dir)
        except _RemoteError as exc:
            raise SourceStartupError(
                f"REMOTEFILE source directory {_where(self._host, self._remote_dir)} failed startup "
                f"validation: {exc}"
            ) from exc

    async def _run(self) -> None:
        while not self._stop.is_set():
            try:
                # BACKLOG #290 slice 2: a paused engine skips the whole tick, so no remote file is
                # listed, retrieved, moved or deleted; it stays on the share for the next open tick.
                if intake_open(self.intake_gate) and self._may_poll():
                    await self._poll_once()
            except asyncio.CancelledError:
                raise
            except Exception:
                # A poll error (connection drop, a bad pattern, a retrieve/move failure) must NOT kill
                # the poller — it would silently stop the connection from receiving while it still
                # reports running. Log and retry next interval (mirrors the File / DATABASE sources).
                logger.exception(
                    "REMOTEFILE source poll failed for %s; retrying next interval",
                    _where(self._host, self._remote_dir),
                )
            try:  # noqa: SIM105
                await asyncio.wait_for(self._stop.wait(), self._poll_seconds)
            except TimeoutError:
                pass  # poll interval elapsed; poll again

    def _may_poll(self) -> bool:
        """Whether this tick may list/retrieve/move the remote dir. False on a follower (leader-
        gated, Step 4b): a non-leader must NOT list, download, or move/delete remote files, since
        the dir is shared and two nodes ingesting it would duplicate intake. The loop still ticks,
        so a node that becomes leader polls on its next tick (reactive-by-polling, no restart). When
        the gate is None or True, behaves exactly as before. Logged once on each transition (never
        per skipped tick — that would spam a follower's log every poll interval)."""
        if self._leader_gate is None or self._leader_gate():
            if self._skipping:
                self._skipping = False
                logger.debug(
                    "REMOTEFILE source resuming polling of %s (now leader)",
                    _where(self._host, self._remote_dir),
                )
            return True
        if not self._skipping:
            self._skipping = True
            logger.debug(
                "REMOTEFILE source skipping polling of %s (not leader; another node ingests it)",
                _where(self._host, self._remote_dir),
            )
        return False

    async def _poll_once(self) -> None:
        assert self._handler is not None
        # BACKLOG #5750: leave mode, meant for a read-only share, asks for no directory up front,
        # because a refused look at the path would abort the poll before it listed anything.
        if self._after_read != "leave":
            await asyncio.to_thread(self._client.ensure_dir, self._processed_dir)
            await asyncio.to_thread(self._client.ensure_dir, self._error_dir)
        self._error_dir_asked = False
        entries = await asyncio.to_thread(self._client.list_entries, self._remote_dir)
        listed_at = self._retrieves
        newly_recorded = 0  # #142: files marked processed THIS poll — gates one end-of-poll prune
        # Keyed so two entries that list one name never compare a None mtime with a str.
        listing = sorted(entries, key=lambda entry: (entry.name, entry.size))
        self._prune_memories(listing)
        # Counted over the whole listing, not in the loop below, which can stop early. Only an entry
        # the pattern would have read counts. So a narrow pattern such as *.hl7 skips a subdirectory
        # or a stray file, but a broad one such as * counts them, since NLST cannot tell a directory
        # from a file. An entry whose last part is empty, "." or ".." names no file and never counts.
        self._log_other_form(sum(1 for e in listing if e.other_form and self._reads(e.name)))
        disposed = 0  # files this poll finished with — the per-tick ceiling's budget (_at_ceiling)
        # BACKLOG #5750: remembered rejects due a retry, by name, for the retry pass below.
        due: dict[str, tuple[float, _Listed]] = {}
        reached = len(listing)
        for position, entry in enumerate(listing):
            if self._stop.is_set():
                break  # shutting down — leave the rest for the next start (at-least-once)
            if self._at_ceiling(disposed, len(listing) - position):
                reached = position
                break
            step = await self._examine(entry)
            if step is _Step.STOP:
                break
            if step is _Step.DUE:
                due.setdefault(entry.name, (self._stuck[entry.name][0].due, entry))
            elif step is not _Step.FREE:
                disposed += 1
                newly_recorded += step is _Step.RECORDED
        newly_recorded += await self._retry_stuck(listing, reached, due, listed_at)
        if newly_recorded and self.processed_ledger is not None:
            # Bound growth (age + count), only when something new. A store call, so the stop bound
            # waits for it rather than cutting it (#4685).
            with self._stop_guard.store_call():
                await self.processed_ledger.prune()

    async def _retry_stuck(
        self,
        listing: list[_Listed],
        reached: int,
        due: dict[str, tuple[float, _Listed]],
        listed_at: int,
    ) -> int:
        """Examine the remembered rejects due a retry, earliest due first, up to
        :meth:`_stuck_retry_allowance`, and return how many files that recorded in the ledger
        (BACKLOG #5750). The pass mirrors the one in
        :meth:`~messagefoundry.transports.file.FileSource._scan_once`.

        ``due`` holds those the poll's pass met. ``listing`` is the poll's listing, and the part of
        it from ``reached`` on is past the ceiling's break, whose due rejects join them, or a
        sustained backlog would keep them waiting. A due reject with no slot stays due for a later
        poll. A stop takes every slot away. Every remembered reject without a slot drops any settle
        sighting, which must come from consecutive polls.

        Before each slot, the directory is listed again if a retrieve has begun since the last
        listing (``listed_at`` is the retrieve count the poll's listing was taken at), on the main
        pass or in an earlier slot, whether or not it disposed of a file, because a hand-off that
        failed takes time too. A poll with no retrieve since its listing does not list again, and a
        listing that has aged with elapsed time alone (a slow ledger read, a quarantine move, a store
        call) is not covered. The
        size check (:meth:`_held_for_size`) cannot see a rewrite on a listing with no size, or one
        that keeps the length, and a moved time can show either. A slot that listing cannot judge,
        because it failed or no longer names the file, stays due and drops its sighting; so does
        every slot after a listing that failed."""
        now = time.monotonic()
        for entry in listing[reached:] if self._stuck else ():
            stuck = self._stuck_reject(entry.name, entry.size, entry.mtime)
            if stuck is not None and stuck.due <= now:
                due.setdefault(entry.name, (stuck.due, entry))
        allowance = 0 if self._stop.is_set() else self._stuck_retry_allowance()
        slots = heapq.nsmallest(allowance, due.values(), key=itemgetter(0))
        for name in (self._stuck.keys() & self._settle_seen.keys()) - {e.name for _, e in slots}:
            del self._settle_seen[name]
        if not slots:
            return 0
        latest = {entry.name: entry for entry in listing}
        recorded = 0
        for index, (_, slot) in enumerate(slots):
            if self._stop.is_set():
                break
            if self._retrieves != listed_at:
                try:
                    current = await asyncio.to_thread(self._client.list_entries, self._remote_dir)
                except _RemoteError as exc:
                    logger.warning(
                        "REMOTEFILE %s: could not list the directory again before retrying "
                        "rejected files; they stay due: %s",
                        _where(self._host, self._remote_dir),
                        safe_exc(exc),
                    )
                    for _, rest in slots[index:]:
                        self._settle_seen.pop(rest.name, None)
                    return recorded
                listed_at = self._retrieves
                latest = {entry.name: entry for entry in current}
                if self._stop.is_set():
                    break  # a stop landed during the listing: start no further download
            now_listed = latest.get(slot.name)
            if now_listed is None:
                self._settle_seen.pop(slot.name, None)  # _prune_memories forgets the rest
                continue
            step = await self._examine(now_listed, retry=True)
            if step is _Step.STOP:
                break
            recorded += step is _Step.RECORDED
        return recorded

    async def _examine(self, entry: _Listed, *, retry: bool = False) -> _Step:
        """Take one listing entry as far as it goes this poll, and say what that cost (:class:`_Step`).
        ``retry`` is a remembered reject due a retry (BACKLOG #5750), which :meth:`_retry_stuck` runs
        after every other entry. It takes the ledger and settle gates, and once past them is read and
        judged afresh, so a retry that now passes is ingested. Nothing it does charges the budget."""
        name, size, mtime = entry.name, entry.size, entry.mtime
        if not _is_contained_name(name):
            # #1238 (ASVS 5.3.2): the server chose this name. Refuse it HERE — at the source,
            # before the pattern filter — because the raw name reaches at least four consumers
            # (the retrieve path, the error/oversize move, the after_read disposition, and the
            # leave-mode dedup key), and a per-consumer check would keep missing one: the
            # consumer set grew at every measurement pass and never shrank.
            # NOT quarantined: moving it would join the hostile name onto a directory, which is
            # the very operation being refused. Left in place, and logged on every poll rather
            # than once, except for the other-form entry described below. No name is logged:
            # this arm has refused the name as an unsafe path component, so it is the one place
            # that must not hand it to `safe_name` either. The host:dir and the fact of a
            # refusal are the signal.
            #
            # This comment used to justify that by asserting "names are not logged at INFO+
            # elsewhere in this source". Nine WARNING sites below falsified it (BACKLOG #1748),
            # which made a real control rest on a false premise (CLAUDE.md §11, SDS-3.7). Those
            # sites now route through `safe_name`, so the claim would be true today — it is gone
            # anyway, because this arm's reason never depended on what the others do.
            #
            # An FTP NLST entry in another listing form, with no traversal shape, gets no line
            # here (BACKLOG #1130). It was counted above instead, and logged at most every
            # OTHER_FORM_WARNING_SECONDS, so an operator can tell a server's listing format from
            # an attack. One the pattern would not read is refused with no line at all: like a
            # bare name the pattern skips, it is not a file this poller would ever read.
            #
            # No connection event either (BACKLOG #1621 records only the quarantine arms below).
            # The entry stays and is refused again every poll, so an event here would write one
            # store row per poll interval for as long as the partner leaves it, which is why the
            # quarantine arms record only a move that completed.
            if not entry.other_form:
                logger.warning(
                    "REMOTEFILE %s: a listing entry was refused as an unsafe path component "
                    "(not a single safe name); left in place, not retrieved",
                    _where(self._host, self._remote_dir),
                )
            return _Step.FREE
        if not self._reads(name):
            return _Step.FREE
        # BACKLOG #5750: a reject that could not be moved, unchanged since, is skipped unread and
        # uncharged until its retry falls due, and then waits for the retry pass. Before the ledger
        # read, so a skip costs no store call, and a slot bounds the store calls of the retries too.
        stuck = self._stuck_reject(name, size, mtime)
        if retry and stuck is None:
            return _Step.FREE  # its listing moved on, so a later poll examines it as new
        if stuck is not None and not retry:
            return _Step.DUE if time.monotonic() >= stuck.due else _Step.FREE
        if not retry and self._waiting_on_size(entry):
            return _Step.FREE
        path = posixpath.join(self._remote_dir, name)
        # #142 leave-in-place dedup: skip a file this connection already ingested (in-process set,
        # then the durable ledger). Keyed on a HASHED id (path + size + the listed mtime where the
        # server gives one, BACKLOG #2758) — never a cleartext filename. A retry whose listing lost
        # the time keys on the time remembered for it (#5750), or the listing that next carries the
        # time would read as a new version of a file already ingested.
        key_mtime = mtime if stuck is None else stuck.mtime
        forms = self._file_key_forms(name, size, key_mtime) if self._after_read == "leave" else None
        file_key = None if forms is None else forms[0]
        if forms is not None and await self._leave_already_ingested(forms):
            if key_mtime is None:
                self._log_undetectable_skip(name, size, forms[0])
            # A retry the ledger holds is finished with, so it must stop taking a retry slot.
            self._stuck.pop(name, None)
            self._size_held.pop(name, None)
            return _Step.FREE
        if forms is not None and self._stop.is_set():
            # A stop met during the ledger read: retrieve nothing the bound must then cut.
            return _Step.STOP
        if not self._settled(name, size, mtime):
            # BACKLOG #2071: first sighting, or the listed size or mtime changed since the last poll.
            # Nothing is read, moved or charged against the per-tick budget. A due retry settles
            # too: a file being rewritten in place can pass through the size it was remembered at.
            if retry and name not in self._settle_seen:
                # The settle memory is full and refused it, so it would stay due and, being the
                # earliest, hold a retry slot on every poll. It waits instead.
                self._delay_retry(name, STUCK_RETRY_SECONDS)
            return _Step.FREE
        if retry:
            # Its wait restarts before the read, so an arm below that leaves it in place leaves it
            # waiting rather than due on every poll.
            self._delay_retry(name, STUCK_RETRY_SECONDS)
        if self._max_file_bytes is not None and size > self._max_file_bytes:
            # Transport-level reject *before* any bytes are read — parallels the File source's
            # oversize guard. It never became a "received message", so there's no store
            # disposition; move it to the error dir and log it (never a silent drop).
            # THIS GATE TRUSTS THE SERVER. `size` came out of the remote directory listing, so a
            # hostile or malfunctioning share passes it by under-reporting; the same budget is
            # therefore charged again below against the bytes actually read.
            logger.warning(
                "REMOTEFILE file %s (listed at %s bytes) exceeds max_file_bytes (%s); routing "
                "to error dir",
                safe_name(name),
                size,
                self._max_file_bytes,
            )
            if await self._quarantine(path, name, size, mtime):
                await self._emit_event(
                    "file_oversize",
                    reason=f"listed at {size} bytes, exceeds max_file_bytes {self._max_file_bytes}",
                )
            return _Step.CHARGED
        self._retrieves += 1  # counted when begun: a failed read can take time too
        try:
            raw = await asyncio.to_thread(
                self._client.retrieve, path, max_bytes=self._max_file_bytes
            )
        except _RemoteOversize:
            # The share DELIVERED more than it listed. Same disposition as the listing-size gate
            # above — quarantine + log, never a silent drop — and deliberately NOT the transient
            # arm below: leaving it in place would re-pull the same oversized body every poll.
            # The body is already discarded; nothing partial reaches the pipeline.
            logger.warning(
                "REMOTEFILE file %s delivered more than max_file_bytes (%s) despite a smaller "
                "listed size; routing to error dir",
                safe_name(name),
                self._max_file_bytes,
            )
            if await self._quarantine(path, name, size, mtime):
                await self._emit_event(
                    "file_oversize",
                    reason=f"delivered more than max_file_bytes {self._max_file_bytes} "
                    f"despite listing {size} bytes",
                )
            return _Step.CHARGED
        except _RemoteChanged as exc:
            # BACKLOG #116: a partner is still writing this file in place, so what was read may be
            # a cut-off message. Leave it for a later poll; not charged, since it did not move.
            logger.warning(
                "REMOTEFILE %s: %s changed while it was retrieved (%s bytes before, %d read, %s "
                "after); not emitted, left in place for a later poll",
                _where(self._host, self._remote_dir),
                safe_name(name),
                exc.before,
                exc.read,
                exc.after,
            )
            # Still moving, so it must settle again from its latest size (#2071).
            self._remember_size(name, exc.read if exc.after is None else exc.after, mtime)
            return _Step.FREE
        except _RemoteError as exc:
            # Transient (locked / vanished mid-poll): leave it in place to retry on a later poll
            # rather than quarantine a healthy file. Logged, never silently swallowed.
            logger.warning(
                "REMOTEFILE could not retrieve %s (will retry on a later poll): %s",
                safe_name(name),
                safe_exc(exc, file_name=name),
            )
            return _Step.FREE
        # Before the sniff, because a body cut off mid-write can fail it, and being written is not
        # a reason to quarantine. On the raw bytes, before any decode or split.
        if self._held_for_size(entry, len(raw)):
            return _Step.CHARGED
        # Content-vs-type magic-byte check (ASVS 5.2.2), the local File source's own helper: the raw
        # bytes, then for a text type on a non-ASCII encoding the head decoded with `encoding`, so a
        # UTF-16 or UTF-32 drop is not quarantined for its BOM (BACKLOG #5684). The dispatch is
        # _content_matches_declared's (hl7v2→MSH/FHS/BHS, x12→ISA, dicom→preamble+DICM,
        # json/fhir→{/[, xml→<; binary/text unchecked). The remote dir is a less-trusted source, so a
        # drop whose leading bytes contradict its declared content_type is quarantined before its bytes
        # reach the pipeline. The former None-skips-sniff carve-out was REMOVED (ASVS 5.2.2): the check
        # now ALWAYS runs, converging onto the local source's semantics — the helper's None arm already
        # means hl7v2, so a content_type=None drop is sniffed as HL7 (a binary drop is quarantined to
        # .error, not delivered raw).
        if not _content_matches_encoded(self.content_type, raw, self._encoding):
            # Like the oversize / scan-reject cases it never became a "received message", so there
            # is no store disposition; preserve it in .error and log it (never a silent drop).
            declared = (self.content_type or ContentType.HL7V2).value
            logger.warning(
                "REMOTEFILE file %s does not match its declared content type %r "
                "(no matching magic bytes); routing to error dir",
                safe_name(name),
                declared,
            )
            if await self._quarantine(path, name, size, mtime):
                await self._emit_event(
                    "file_content_mismatch",
                    reason=f"does not match declared content type {declared}",
                )
            return _Step.CHARGED
        try:
            await asyncio.to_thread(scan_inbound_file, raw, name)
        except ScanRejected as exc:
            # A configured pre-ingest scanner (AV/ICAP/plugin) rejected the content before it
            # entered the pipeline (ASVS 5.4.3) — the control that matters most for a remote /
            # less-trusted drop source. Quarantine + log; like the oversize reject above it never
            # became a "received message", so there's no store disposition.
            scrubbed = safe_exc(exc, file_name=name)
            logger.warning(
                "REMOTEFILE file %s rejected by the pre-ingest scan hook (%s); routing to error dir",
                safe_name(name),
                scrubbed,
            )
            if await self._quarantine(path, name, size, mtime):
                await self._emit_event("file_scan_rejected", reason=scrubbed)
            return _Step.CHARGED
        except Exception as exc:  # noqa: BLE001 - operator scan hook: any failure fails closed
            # The scan hook MALFUNCTIONED (AV/ICAP unreachable, a plugin bug) — NOT a content
            # rejection. Fail closed (ASVS 5.4.3): never emit unscanned content from a less-trusted
            # remote source. Unlike a ScanRejected we don't quarantine a possibly-healthy file on a
            # scanner outage — leave it in place so a later poll re-runs the scan once the scanner
            # recovers (at-least-once, mirroring the transient-retrieve path). Logged, never a silent
            # pass-through, and scoped to THIS file so a hiccup can't abort the poll's remaining files.
            logger.warning(
                "REMOTEFILE file %s: pre-ingest scan hook errored (%s); leaving in place, will retry",
                safe_name(name),
                safe_exc(exc, file_name=name),
            )
            return _Step.FREE
        try:
            stopped = await self._hand_off(raw)
        except Exception as exc:
            # The handler records every message-level outcome itself and returns, so an exception
            # escaping here is an infrastructure failure (the durable store write failed). Leave the
            # file in place so a later poll retries (at-least-once) — moving it would drop a
            # received-but-unrecorded message (mirrors the File source's M-15).
            logger.warning(
                "REMOTEFILE handler failed for %s (will retry on a later poll): %s",
                safe_name(name),
                safe_exc(exc, file_name=name),
            )
            if retry:
                # A retry that passed every gate keeps its memory through a store outage, on
                # the short wait, so the outage does not re-read it outside the retry slots.
                self._delay_retry(name, STUCK_TRANSIENT_RETRY_SECONDS)
            return _Step.FREE
        self._stuck.pop(name, None)  # it passed every gate, so it is no longer a reject
        self._size_held.pop(name, None)
        if stopped:
            # A stop arrived before the file's last message: the whole file stays, and the next
            # start hands it over again (at-least-once, as the File source does). The poll ends
            # here, and its prune still bounds what it recorded.
            return _Step.STOP
        await self._after_processing(path, name, len(raw))
        # Record AFTER emit success (the FILE — not each split message — is the dedup unit).
        # Only a durable write counts, so a broken ledger does not draw a prune.
        if file_key is None:
            return _Step.CHARGED
        wrote = await self._leave_record(file_key)
        if key_mtime != mtime:
            # A retry on a listing without the time (#5750): the time-less key too, so a listing
            # that stays without it does not read this file as new either.
            wrote = await self._leave_record(self._file_key(name, size, mtime)) or wrote
        return _Step.RECORDED if wrote else _Step.CHARGED

    def _held_for_size(self, entry: _Listed, read: int) -> bool:
        """True when a retrieve of ``read`` raw bytes must not be handed off this poll, because the
        listing gave another size (BACKLOG #5750). The file may have been written after the
        listing, and the transfer's own before-and-after check (#116) cannot see a write that ended
        before the transfer began. So it stays in place, unrecorded, and settles again from the
        length read.

        **A steady disagreement is not held for good, except as the exception below says.** RFC 3659 calls the
        ``MLSD`` size approximate, so a server can list a size no read ever matches. When a later
        read returns the same length while the listing has not changed, the file is not moving, so
        it is logged and goes on. That costs such a server a second download of each file. The
        record stays until the file is finished with, so a later gate that leaves it in place does
        not cost another. Two cases are not told apart from a wrong listing: a writer paused across
        both reads, as the settle gate cannot tell one either, and a transfer that ends early at
        the same byte twice on a server that also refuses ``SIZE`` or ``stat`` during the retrieve.

        **The exception.** A server whose ``SIZE`` or ``stat`` repeats the wrong listed size during
        the retrieve makes the transfer's own check (#116) raise ``_RemoteChanged`` on every read,
        before this check runs. That file is never released: it is read again on every poll, not
        charged to the budget, and logged each time.

        **The budget.** A held read on the poll's main pass was a full download, so it charges the
        per-tick budget, so a server that lists every file at a wrong size does not pull its whole
        backlog in one poll. A hold on a retry pass charges nothing, since no retry does. A
        second held read at another length on one listing starts a wait of
        ``STUCK_TRANSIENT_RETRY_SECONDS`` (:meth:`_waiting_on_size`), so a file that keeps
        disagreeing cannot spend the budget on every poll. A changed listing ends the wait.

        **What it cannot see.** A listing with no size (``size_known`` False: FTP ``NLST`` where
        ``SIZE`` is refused, ``MLSD`` without a ``size`` fact, an SFTP server that omits it) keeps
        the behaviour from before this check. So does a rewrite that leaves the length as listed.

        The memory is bounded at ``SETTLE_SEEN_MAX``. A file it cannot hold is held again on its
        next read, and takes a place once one frees, so it waits rather than displacing another
        file's first read. Lines carry the safe name and byte counts, never content. The first hold
        of a version logs at INFO, since an approximate server does this for every file."""
        name, size, mtime = entry.name, entry.size, entry.mtime
        if not _differs(size if entry.size_known else None, read):
            self._size_held.pop(name, None)
            return False
        held = self._size_held.get(name)
        same = held is not None and _same_listing(held[0].size, held[0].mtime, size, mtime)
        if same and held is not None and held[0].read == read:
            logger.warning(
                "REMOTEFILE %s: %s is listed at %d bytes but read at %d on two reads with its "
                "listing unchanged; the listed size looks unreliable, so handing it on",
                _where(self._host, self._remote_dir),
                safe_name(name),
                size,
                read,
            )
            return False
        if held is not None or len(self._size_held) < SETTLE_SEEN_MAX:
            due = time.monotonic() + STUCK_TRANSIENT_RETRY_SECONDS if same else 0.0
            self._size_held[name] = (_HeldRead(size, mtime, read, due), 0)
        logger.log(
            logging.WARNING if same else logging.INFO,
            "REMOTEFILE %s: %s is listed at %d bytes but %d were read, so it may still be being "
            "written; not handed off, left in place for a later poll",
            _where(self._host, self._remote_dir),
            safe_name(name),
            size,
            read,
        )
        self._remember_size(name, read, mtime)  # still moving: it settles again from this length
        return True

    def _waiting_on_size(self, entry: _Listed) -> bool:
        """True while a file held twice at different lengths waits out its delay on a listing that
        shows nothing new (:meth:`_held_for_size`). It drops any settle sighting, which must come
        from consecutive polls."""
        held = self._size_held.get(entry.name)
        if (
            held is None
            or held[0].due <= time.monotonic()
            or not _same_listing(held[0].size, held[0].mtime, entry.size, entry.mtime)
        ):
            return False
        self._settle_seen.pop(entry.name, None)
        return True

    async def _hand_off(self, raw: bytes) -> bool:
        """Hand one retrieved file to the pipeline, one message at a time; return True when a stop
        arrived before every message was handed over.

        An ``hl7v2`` file is split on ``MSH`` boundaries first, as the File source splits one (ADR
        0206 rule 5): a batch file, with or without an ``FHS``/``BHS`` envelope, becomes one hand-off
        and one disposition per message, in file order. The listener refuses a body holding a second
        ``MSH``, so a whole batch handed over unsplit would be one ``ERROR``. An undecodable file is
        handed over as its original bytes, and a single-message file as :func:`split_batch_bytes`
        says. Any other content type is handed over verbatim, never decoded.

        The split runs in a worker thread, so a cancellation at that await hands nothing over and
        leaves the file for the next poll. The stop is checked before every hand-off, the first
        included: a stop set while the file was retrieved or scanned hands nothing over, so the next
        start does not ingest a message twice."""
        assert self._handler is not None
        if self.content_type is not None and self.content_type is not ContentType.HL7V2:
            messages = [raw]
        else:
            # Off the event loop, as every other blocking step of a poll is: a large batch file is a
            # decode, a regex split and a re-encode per message.
            messages = await asyncio.to_thread(split_batch_bytes, raw, self._encoding)
        for message in messages:
            if self._stop.is_set():
                return True
            with self._stop_guard.store_call():  # an ordinary stop() never cuts it (#4685)
                await self._handler(message)
        return False

    def _at_ceiling(self, disposed: int, remaining: int) -> bool:
        """True when this poll has spent its per-tick budget (``poll_max_files``) and must stop, leaving
        ``remaining`` listing entries for the next poll.

        **Nothing is dropped.** A file this poll does not reach is still on the share, so the next poll
        takes it — the same at-least-once deferral a transient retrieve failure already produces. No
        message was received, so there is no disposition to record.

        **What charges the budget.** Only a file this poll FINISHED with: one handed to the pipeline, or
        one rejected (over the listed size, over the retrieved size, a content-vs-type mismatch, a
        scanner rejection), plus a read held because its length is not the listed size
        (:meth:`_held_for_size`, #5750), which is a full download and waits before a repeat. The arms
        that leave a file **in place** for a later retry — a refused unsafe listing name, a file not
        yet settled (#2071), a transient retrieve failure, a malfunctioning scan hook, a handler
        failure — do
        NOT charge, because a stuck file that sorts early would otherwise eat the whole budget every
        poll and starve the healthy files behind it. This mirrors
        :meth:`~messagefoundry.transports.file.FileSource._at_ceiling`, which states the rule in full.

        A reject charges even when its move to ``error_subdir`` fails, so one poll reads at most
        ``poll_max_files`` files for the first time that end in a reject. Such a file is then
        remembered and skipped unread and uncharged until it changes or its retry falls due
        (:meth:`_remember_stuck`, BACKLOG #5750). A due retry charges nothing and is bounded by
        :meth:`_stuck_retry_allowance`, so a poll can read past this ceiling by at most that many. A
        full memory or a restart leaves a reject read and charged again.

        PHI-safe: the log names the redacted host/dir and two counts, never a filename."""
        if self._poll_max_files is None or disposed < self._poll_max_files:
            return False
        logger.info(
            "REMOTEFILE source %s reached poll_max_files (%s) this poll; %d listing entr(ies) left for "
            "the next poll (deferred, not dropped)",
            _where(self._host, self._remote_dir),
            self._poll_max_files,
            remaining,
        )
        return True

    def _settled(self, name: str, size: int, mtime: str | None) -> bool:
        """True when ``name`` lists at the same size and listed modification time as at the last
        poll that looked at it, which admits it for reading (BACKLOG #2071). Otherwise remember them
        and return False, so the file waits for a later poll.

        This is the local File source's settle gate (#1811) ported here, and
        :meth:`~messagefoundry.transports.file.FileSource._settled` states the rule in full: why it
        exists beside #116, why it is always on with no setting, and why ``poll_seconds`` is its
        window. It shares that source's memory bounds, ``SETTLE_SEEN_MAX`` and ``SETTLE_MISS_LIMIT``.

        **Where it differs.** The modification time is the server's listed one, SFTP ``st_mtime``
        or FTP ``MLSD`` ``modify`` (vault BACKLOG #2758). It joined the signal when the leave-mode
        :meth:`_file_key` began folding it in: a same-size rewrite then gets a new key, so this gate
        must not admit one whose mtime is still moving. The mtimes are compared only when both
        sightings carry one, so a listing that loses its mtime for a poll (an ``MLSD`` refusal that
        falls back to ``NLST``) does not hold a file back. A server that lists no mtime (FTP without
        ``MLSD``, an ``MLSD`` server without ``modify``, an SFTP server that omits the times) leaves
        the listed size alone as the signal. So besides what the local gate cannot see, on such a
        server this one also misses a same-size rewrite, and a server that lists every
        file at the same size, or at 0, as an FTP server without ``MLSD`` or ``SIZE`` does. On such
        a server every file waits one poll and nothing more. The key is the name, since every
        listed file sits in the one ``remote_dir``."""
        seen = self._settle_seen.get(name)
        if seen is not None:
            seen_size, seen_mtime = seen[0]
            if _same_listing(seen_size, seen_mtime, size, mtime):
                del self._settle_seen[name]
                return True
        recorded = self._remember_size(name, size, mtime)
        # safe_name hashes the name, so skip it when nobody reads the line.
        if logger.isEnabledFor(logging.DEBUG):
            logger.debug(
                "REMOTEFILE %s: %s not yet settled (listed at %d bytes); %s",
                _where(self._host, self._remote_dir),
                safe_name(name),
                size,
                "waiting for the next poll to agree"
                if recorded
                else f"settle memory is full ({SETTLE_SEEN_MAX}), so it waits for room",
            )
        return False

    def _remember_size(self, name: str, size: int, mtime: str | None) -> bool:
        """Record ``size`` and ``mtime`` as this poll's sighting of ``name`` and return True. At
        ``SETTLE_SEEN_MAX`` a name not already recorded is left out and this returns False, so it
        waits for room; the local source's constant says why that is not eviction."""
        if name in self._settle_seen or len(self._settle_seen) < SETTLE_SEEN_MAX:
            self._settle_seen[name] = ((size, mtime), 0)
            return True
        return False

    def _prune_memories(self, listing: list[_Listed]) -> None:
        """Forget a file in the settle, stuck-reject or size-hold memory once ``SETTLE_MISS_LIMIT``
        polls in a row have not listed it (moved, deleted, renamed away), so each is bounded by the
        poll directory. A file listed again has its count reset. A failed listing raises before this
        runs, so it never counts as a miss."""
        if self._settle_seen or self._stuck or self._size_held:
            listed = {entry.name for entry in listing}
            _prune_unlisted(self._settle_seen, listed)
            _prune_unlisted(self._stuck, listed)
            _prune_unlisted(self._size_held, listed)
        if self._stuck_full_logged and len(self._stuck) <= SETTLE_SEEN_MAX // 2:
            self._stuck_full_logged = False  # drained: a memory that fills again is logged again

    def _stuck_retry_allowance(self) -> int:
        """How many remembered rejects one poll may examine again (BACKLOG #5750). One over it stays
        due for a later poll; :meth:`_retry_stuck` takes the earliest due first."""
        cap = self._poll_max_files
        if cap is None:
            return STUCK_RETRIES_PER_SCAN_MAX
        return min(STUCK_RETRIES_PER_SCAN_MAX, max(1, cap // 10))

    def _delay_retry(self, name: str, wait: float) -> None:
        """Make the remembered reject at ``name`` due its retry ``wait`` seconds from now."""
        seen = self._stuck[name][0]
        self._stuck[name] = (seen._replace(due=time.monotonic() + wait), 0)

    def _stuck_reject(self, name: str, size: int, mtime: str | None) -> _StuckReject | None:
        """The remembered reject at ``name`` if it still lists as it did, else None. A file whose
        listed size or modification time changed is forgotten here, so it is examined as a new
        file."""
        held = self._stuck.get(name)
        if held is None:
            return None
        seen = held[0]
        if not _same_listing(seen.size, seen.mtime, size, mtime):
            del self._stuck[name]
            return None
        if seen.mtime is None and mtime is not None:
            # Keep the first time a listing supplies, so a later change of it is seen.
            seen = seen._replace(mtime=mtime)
            self._stuck[name] = (seen, held[1])
        return seen

    def _remember_stuck(self, name: str, size: int, mtime: str | None) -> None:
        """Remember a reject that stays in the poll directory because its move failed (BACKLOG
        #5750), until its listing changes or its retry falls due. The first wait is
        ``STUCK_TRANSIENT_RETRY_SECONDS``, because a failed move does not say reliably whether it
        will clear (SFTP reports a refused rename as transient), and a reject that fails again waits
        ``STUCK_RETRY_SECONDS``. The retry judges it afresh, so a cause fixed outside the file needs
        no restart and the file goes on being logged. **Nothing is dropped:** the file stays where
        it is. A replacement that lists the same size and time is seen only by that retry. At
        ``SETTLE_SEEN_MAX`` a new reject is not remembered, so it is read and charged again.
        :meth:`_at_ceiling` states what this does to the budget."""
        if name in self._stuck:
            # Only its wait changes: the record keeps a time this poll's listing may have lost, so
            # a later change of the time still shows.
            self._delay_retry(name, STUCK_RETRY_SECONDS)
            return
        if len(self._stuck) >= SETTLE_SEEN_MAX:
            if not self._stuck_full_logged:
                self._stuck_full_logged = True
                logger.warning(
                    "REMOTEFILE %s: the memory of rejects that cannot be moved is full (%d); "
                    "further such rejects are read and charged on later polls",
                    _where(self._host, self._remote_dir),
                    SETTLE_SEEN_MAX,
                )
            return
        due = time.monotonic() + STUCK_TRANSIENT_RETRY_SECONDS
        self._stuck[name] = (_StuckReject(size, mtime, due), 0)
        logger.warning(
            "REMOTEFILE %s: rejected file %s was not moved; while it stays it is tried again once "
            "it changes or %.0f seconds pass, then less often",
            _where(self._host, self._remote_dir),
            safe_name(name),
            STUCK_TRANSIENT_RETRY_SECONDS,
        )

    def _file_key(self, name: str, size: int, mtime: str | None) -> str:
        """The key this release writes for ``name``: the first of :meth:`_file_key_forms`."""
        return self._file_key_forms(name, size, mtime)[0]

    def _file_key_forms(self, name: str, size: int, mtime: str | None) -> tuple[str, ...]:
        """A stable, HASHED identity for a remote source file, for the leave-in-place dedup ledger
        (#142). SHA-256 over the file's FULL REMOTE PATH (``remote_dir``/``name``) + size + the listed
        modification time where the server gives one — folding the full path, not just the basename,
        keeps two same-named files that live under different bases (or a re-pointed ``remote_dir``)
        DISTINCT so both are ingested (never one silently deduped away — the count-and-log invariant).

        **The modification time is folded in because a size alone misses a replacement (vault
        BACKLOG #2758).** This used to say a remote listing carries no reliable mtime, and keyed on
        size alone. It was wrong: SFTP lists ``st_mtime`` and FTP ``MLSD`` lists a ``modify`` fact,
        and the shipped key could not tell a same-length rewrite of one fixed name (a fixed-width
        extract, a daily ``ADT.txt``) from the file already read, so on first deployment such a new
        version would not have been read. Now a same-path file
        whose size OR listed mtime changes is re-ingested, as the local File source's key already does.
        Where the server lists no mtime (FTP without ``MLSD``, an ``MLSD`` server without
        ``modify``, an SFTP server that omits the times)
        the key is path + size exactly as before, a same-size replacement is still not told apart,
        and :meth:`_log_undetectable_skip` says so rather than skipping silently.

        **What it still misses, and what it re-reads.** A same-size replacement inside the server's
        mtime resolution (whole seconds for SFTP and many ``MLSD`` servers) keeps its key and is not
        read, and that skip is not logged, since nothing in the listing shows it. In the other
        direction, a file whose mtime moves with its bytes unchanged (a re-upload of the same
        content, a timestamp refresh), or a poll whose listing loses the mtime (an ``MLSD`` refusal
        that falls back to ``NLST``), gets a new key and is read again: a duplicate, which
        at-least-once already allows, never a loss.

        The path — which, like a filename, can embed an MRN — is never stored or logged in the clear
        (the ledger holds this derived id only; never log the path).

        Returns every form the ledger may hold the key under, today's scheme-tagged one first
        (:func:`~messagefoundry.transports.base.file_key_forms`, BACKLOG #3424)."""
        full = posixpath.join(self._remote_dir, name)
        identity = f"{full}\x00{size}" if mtime is None else f"{full}\x00{size}\x00{mtime}"
        return file_key_forms(hashlib.sha256(identity.encode("utf-8", "surrogatepass")).hexdigest())

    def _reads(self, name: str) -> bool:
        """Whether ``pattern``, a file-name glob, matches ``name``: the one test the poll loop
        and the other-form count share, so the two cannot drift. A name with a ``/`` is judged by
        its last part, since an NLST entry in another listing form (BACKLOG #1130) names the file
        as a path. A bare name is its own last part. A last part that is empty (an entry ending in
        ``/``), ``.`` or ``..`` names no file, so it never matches, even under ``*``."""
        leaf = posixpath.basename(name)
        return leaf not in _NOT_A_FILE_NAME and fnmatch.fnmatch(leaf, self._pattern)

    def _log_other_form(self, count: int) -> None:
        """WARN that ``count`` FTP ``NLST`` entries this poll, each one the pattern would have read,
        were refused for naming a path in another listing form (BACKLOG #1130; see
        :func:`_is_other_listing_form`). At most one WARNING per
        :data:`OTHER_FORM_WARNING_SECONDS`, DEBUG on the polls between, and a poll with none clears
        the clock so a recurrence warns at once. No name is logged, for the reason the unsafe-name
        arm in :meth:`_examine` gives: the guard has refused these names."""
        if not count:
            self._other_form_warned_at = None
            return
        now = time.monotonic()
        last = self._other_form_warned_at
        warn = last is None or now - last >= OTHER_FORM_WARNING_SECONDS
        if warn:
            self._other_form_warned_at = now
        logger.log(
            logging.WARNING if warn else logging.DEBUG,
            "REMOTEFILE %s%s: %d NLST listing entr%s named a path, not a bare name or one under "
            "remote_dir/, so the server's listing form looks unsupported; refused and left in "
            "place, not retrieved. Logged at WARNING at most every %d s while it persists",
            f"{self._connection} " if self._connection else "",
            _where(self._host, self._remote_dir),
            count,
            "y" if count == 1 else "ies",
            int(OTHER_FORM_WARNING_SECONDS),
        )

    def _log_undetectable_skip(self, name: str, size: int, file_key: str) -> None:
        """Say, once per file version per process, that a leave-mode file was skipped as already
        ingested on a key that cannot see a same-size replacement (vault BACKLOG #2758): the server
        listed no modification time, and a size of 0 may mean it lists no size either. INFO the
        first time, so the skip is never silent; DEBUG on every later poll, since a left file is
        skipped on every poll by design and an INFO line each time would bury it. On such a server
        that is one INFO line per left file after each start; the ledger row asked for the skip to
        be logged with the file's safe label, so it is per file rather than once per connection.
        The name goes through ``safe_name``; the memory holds only the hashed key, bounded at
        ``LEAVE_SEEN_CACHE_MAX``."""
        first = file_key not in self._undetectable_logged
        if first:
            self._undetectable_logged[file_key] = None
            while len(self._undetectable_logged) > LEAVE_SEEN_CACHE_MAX:
                self._undetectable_logged.popitem(last=False)
        level = logging.INFO if first else logging.DEBUG
        if not logger.isEnabledFor(level):
            return
        logger.log(
            level,
            "REMOTEFILE %s: %s skipped as already ingested (leave mode); the server listed no "
            "modification time%s for it, so a new version under the same name%s is not told apart "
            "from the one already read",
            _where(self._host, self._remote_dir),
            safe_name(name),
            " and a size of 0" if size == 0 else "",
            "" if size == 0 else " and size",
        )

    def _seen_touch(self, file_key: str) -> bool:
        """True if ``file_key`` is in the bounded in-memory fast-path (and refresh its LRU recency)."""
        if file_key in self._processed_seen:
            self._processed_seen.move_to_end(file_key)
            return True
        return False

    def _seen_add(self, file_key: str) -> None:
        """Add ``file_key`` to the bounded LRU, evicting the oldest on overflow. Eviction is safe: a
        later miss falls through to the authoritative durable ``ledger.is_processed()`` read."""
        self._processed_seen[file_key] = None
        self._processed_seen.move_to_end(file_key)
        while len(self._processed_seen) > LEAVE_SEEN_CACHE_MAX:
            self._processed_seen.popitem(last=False)

    async def _leave_already_ingested(self, forms: tuple[str, ...]) -> bool:
        """True if this leave-in-place file was already ingested — the bounded in-process cache first (no
        I/O), then, on a miss, the AUTHORITATIVE durable ledger (covers a restart / a fresh process / a
        cache eviction). A durable hit is re-cached, so eviction never causes a false re-ingest.
        ``forms`` is :meth:`_file_key_forms`, so a row written under an older scheme still counts."""
        if self._seen_touch(forms[0]):
            return True
        with self._stop_guard.store_call():
            held = await ledger_holds(self.processed_ledger, forms)
        if held:
            self._seen_add(forms[0])
            return True
        return False

    async def _leave_record(self, file_key: str) -> bool:
        """Mark a leave-in-place file ingested: the durable ledger (a HASHED key), then the bounded
        cache. Returns whether the durable row was written. The ledger goes first, so a write that
        is cancelled leaves nothing cached (BACKLOG #5685). A ledger write that fails is logged,
        without the key or the file name, and the key is still cached, so a cached key does not
        always have a durable row behind it: the file is then handed over at most once in this
        process, and the rest of the poll goes on, rather than the file being handed over again on
        every poll while the ledger stays broken. With no durable row, a restart or a cache eviction
        hands it over once more, which at-least-once allows. A key the ledger refuses
        (``FileKeyError``) is handled the same way, so the file is not handed over again on every
        poll, as it was not when the cache went first."""
        if self.processed_ledger is None:
            self._seen_add(file_key)
            return False
        try:
            with self._stop_guard.store_call():
                await self.processed_ledger.mark_processed(file_key)
        except Exception as exc:  # noqa: BLE001 -- any store fault; the poll must go on
            logger.warning(
                "REMOTEFILE %s: processed-ledger write failed (%s); the file is remembered for "
                "this process only",
                self._connection or _where(self._host, self._remote_dir),
                _fault_detail(exc),
            )
            self._seen_add(file_key)
            return False
        self._seen_add(file_key)
        return True

    async def _after_processing(self, path: str, name: str, read_size: int) -> None:
        if self._after_read == "leave":
            # #142 process-in-place: never move/delete — the durable dedup ledger (recorded by
            # _examine AFTER this returns) is what stops it being re-ingested next poll.
            # No #116 size check here: it would cost a connection per file, and the dedup key folds
            # the listed size, so a file that grew after this read gets a new key and is re-read.
            return
        dest = None if self._after_read == "delete" else posixpath.join(self._processed_dir, name)
        try:
            # #116: the size check and the rename or delete share one connection, so a file that
            # changed after it was read is left in place rather than archived with its unread tail.
            now = await asyncio.to_thread(
                self._client.dispose_unless_changed, path, read_size, dest
            )
        except _RemoteError as exc:
            # A processed file we can't move or delete will be re-read (a duplicate); surface it.
            logger.warning(
                "REMOTEFILE could not %s %s%s: %s",
                "delete processed file" if dest is None else "move",
                safe_name(name),
                "" if dest is None else f" to {self._processed_dir}",
                safe_exc(exc, file_name=name),
            )
            return
        if now is not None:
            logger.warning(
                "REMOTEFILE %s: %s changed after it was read (%d bytes read, %d now); the message "
                "emitted from it may be incomplete, so the file is left in place for the next poll to "
                "read whole",
                _where(self._host, self._remote_dir),
                safe_name(name),
                read_size,
                now,
            )

    async def _quarantine(self, path: str, name: str, size: int, mtime: str | None) -> bool:
        """Move a rejected file to ``error_subdir``, returning whether it left the poll directory,
        and remember it when it stayed (BACKLOG #5750). Under ``leave`` the poll asks for no directory
        up front, so the directory is asked for here, best-effort and at most once per poll, since
        each ask is a connection: a share that refuses leaves the move below to fail and log."""
        if self._after_read == "leave" and not self._error_dir_asked:
            self._error_dir_asked = True
            try:
                await asyncio.to_thread(self._client.ensure_dir, self._error_dir)
            except _RemoteError as exc:
                logger.debug(
                    "REMOTEFILE %s: could not ensure the error directory: %s",
                    _where(self._host, self._remote_dir),
                    safe_exc(exc, file_name=name),
                )
        moved = await self._move(path, self._error_dir, name)
        if moved:
            self._stuck.pop(name, None)
            self._size_held.pop(name, None)
        else:
            self._remember_stuck(name, size, mtime)
        return moved

    async def _move(self, path: str, dest_dir: str, name: str) -> bool:
        """Rename ``path`` into ``dest_dir``; return whether it moved. A failure is logged here, so a
        caller records a quarantine only for a file that left the poll directory (#1621)."""
        dst = posixpath.join(dest_dir, name)
        if posixpath.normpath(dst) == posixpath.normpath(path):
            # An error_subdir of "" or "." names the poll directory itself: the rename would be a
            # no-op that reports success, and the file would be quarantined (and recorded) again
            # every time it settled. It has not left, so say so.
            logger.warning(
                "REMOTEFILE could not move %s: %s is the poll directory itself",
                safe_name(name),
                dest_dir,
            )
            return False
        try:
            await asyncio.to_thread(self._client.rename, path, dst)
        except _RemoteError as exc:
            # A stuck file (locked / dest unwritable) stays, and _quarantine remembers it; log it.
            logger.warning(
                "REMOTEFILE could not move %s to %s: %s",
                safe_name(name),
                dest_dir,
                safe_exc(exc, file_name=name),
            )
            return False
        return True

    async def _emit_event(self, kind: str, *, reason: str | None = None) -> None:
        """Record a quarantine in the connection-event log (BACKLOG #1621), **fail-soft**.

        The same kinds and rules as
        :meth:`~messagefoundry.transports.file.FileSource._emit_event`, which states them,
        including what a reason may carry."""
        sink = self.on_connection_event
        if sink is None:
            return
        try:
            await sink(kind, None, reason)
        except Exception as exc:  # noqa: BLE001 - observer only; a capture bug can't stop ingest
            logger.warning("REMOTEFILE source connection-event emit failed: %s", safe_exc(exc))


register_destination(ConnectorType.REMOTEFILE, RemoteFileDestination)
register_source(ConnectorType.REMOTEFILE, RemoteFileSource)
