# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""Can another principal replace a trust anchor through its path? (ASVS 6.7.1, BACKLOG #1142).

The file arm in :mod:`messagefoundry.auth.trust_anchors` reads the anchor's own DACL. That misses the
cheaper attack: delete the anchor through a right on its DIRECTORY, then plant a new file at the same
name. Measured on Windows 11: a user with delete-child on the directory deleted an anchor whose own
DACL gave it no DELETE, planted a substitute, and the file arm then read the substitute owner-only.

This module checks the **resolution chain**: every object the kernel passes through to reach the
anchor, from the volume root down, with each link spliced in and each link object checked too.

On a directory it counts only the rights that remove or rename an entry. Adding files is not one of
them. That distinction is what lets ``C:\\`` and ``C:\\ProgramData`` pass as Windows ships them,
while a directory granting delete-child to an untrusted principal refuses. On POSIX at least one
case refuses on a write bit that may let another account add a name: the missing-entry rule
:func:`posix_path_verdict` states, which is the one statement of that rule (vault BACKLOG #6063).

The verdict is tri-state, like the file arm's:

* ``True`` -- every object in the chain was read, and only trusted principals can replace anything.
* ``False`` -- some object lets an untrusted principal remove, rename or rewrite part of the chain,
  or the walk found a condition it refuses without confirming that: at least, on POSIX, the
  missing-entry rule, and a file the path continues past that is not a regular file or carries a
  group or other write bit. Such a finding is marked ``unconfirmed`` (:class:`ChainFinding`). An
  owner finding on a file the path continues past stays confirmed.
* ``None`` -- nothing was found insecure, but something could not be read or described.

A definite ``False`` anywhere beats ``None``: the walk evaluates every object it reached, even
after a failure.

The policies are pure functions over recorded data, so the Linux CI leg runs the logic of both
arms. Only :func:`anchor_path_verdict` touches the file system, and only its Windows half uses
ctypes.
"""

from __future__ import annotations

import functools
import logging
import ntpath
import os
import posixpath
import stat
import sys
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from typing import Any, cast

# The DACL walk is shared with config/wiring.py's and restricted_file.py's readers, so it sits in
# the leaf, which config/ reaches without loading the auth package (BACKLOG #5622).
from messagefoundry.win32_sid import ACCESS_ALLOWED_ACE_TYPE as ACCESS_ALLOWED_ACE_TYPE
from messagefoundry.win32_sid import GRANTING_ACE_TYPES
from messagefoundry.win32_sid import DaclWalk as DaclWalk
from messagefoundry.win32_sid import dacl_aces as dacl_aces
from messagefoundry.win32_sid import dacl_entries as dacl_entries
from messagefoundry.win32_sid import dacl_entry_fields as dacl_entry_fields

#: The leaf's set under the name this module's readers import it by.
_GRANTING_ACE_TYPES = GRANTING_ACE_TYPES

log = logging.getLogger(__name__)

#: The kernel's own limit is 40 on Linux (``MAXSYMLINKS``); Windows allows 63 reparse hops. The walk
#: stops at 40 on both and answers indeterminate, which also ends a link cycle.
MAX_LINK_HOPS = 40

# Object kinds in a chain.
DIRECTORY = "directory"
FILE = "file"
LINK = "link"
PATH = "path"  # a finding about the path as a whole, not one object in it


@dataclass(frozen=True)
class ChainFinding:
    """One object in the chain that is insecure, or that could not be judged.

    ``insecure`` is ``True`` for a definite finding and ``False`` for an indeterminate one. ``sids``
    names the Windows principals the finding is about, so the fix text can remove them. ``owner``
    marks a finding about who owns the object rather than about a grant. ``writable`` marks a POSIX
    finding about group or other write bits, so its fix is the chmod alone and never a chown.
    ``mount`` marks a POSIX finding that a mount's type is outside :data:`POSIX_TRUSTED_FS`, or
    could not be read, so the fix text can say that no location below it passes. A type that could
    not be read names the first object the walk reached, ``/`` on a host with no mount table, where
    no path's type can be read. ``fstype`` is the mount's type, empty where it could not be read.
    ``unconfirmed`` marks a definite finding the check refuses without confirming that anyone can
    replace the anchor through it (vault BACKLOG #6063): the missing-entry rule
    :func:`posix_path_verdict` states, and the type and write-bit findings on a file the path
    continues past, which the open does not reach as the anchor. The owner finding on such a file
    is not marked. A message shows a marked finding apart from the replaceable ones."""

    path: str
    kind: str
    insecure: bool
    reason: str
    sids: tuple[str, ...] = ()
    owner: bool = False
    writable: bool = False
    mount: bool = False
    fstype: str = ""
    unconfirmed: bool = False


@dataclass(frozen=True)
class PathVerdict:
    """The result of checking an anchor's resolution chain. ``platform`` picks the fix text.

    ``engine`` names the account the check trusted as the engine's own, for the message: the
    verdict depends on it, so a check run by another account can answer differently.

    ``regular_file`` is the physical path of the regular file the POSIX path names, with links
    and ``..`` resolved as the kernel resolves them, or ``None`` where it names none. That
    includes a path that continues past a regular file, a trailing ``/`` or ``/.`` included: the
    walk reached that file, but the open does not, so this is ``None`` there."""

    ok: bool | None
    findings: tuple[ChainFinding, ...] = ()
    platform: str = "posix"
    engine: str | None = field(default=None, compare=False)
    regular_file: str | None = field(default=None, compare=False)


def _combine(findings: Iterable[ChainFinding]) -> bool | None:
    """False if any finding is definite, None if any is indeterminate, else True."""
    found = list(findings)
    if any(f.insecure for f in found):
        return False
    return None if found else True


def _dedupe(findings: Iterable[ChainFinding], *, fold_case: bool) -> tuple[ChainFinding, ...]:
    """Drop repeats, keeping the first, so a directory reached twice is reported once. Paths are
    compared without case only on Windows: on POSIX, ``Certs`` and ``certs`` are two folders."""
    seen: set[tuple[str, str, bool, str]] = set()
    out: list[ChainFinding] = []
    for f in findings:
        key = (f.path.lower() if fold_case else f.path, f.kind, f.insecure, f.reason)
        if key not in seen:
            seen.add(key)
            out.append(f)
    return tuple(out)


# =================================================================================================
# Windows: the policy for one object (pure)
# =================================================================================================

#: ACE flag: the entry is a template for children and grants nothing on the object that holds it.
INHERIT_ONLY_ACE = 0x08

#: Rights that let a principal rewrite or replace a FILE or a link object. Equal to
#: ``_WIN_WRITE_MASK`` in ``messagefoundry/config/wiring.py``; a test pins the two together.
WIN_FILE_MASK = (
    0x00000002  # FILE_WRITE_DATA
    | 0x00000004  # FILE_APPEND_DATA
    | 0x00000010  # FILE_WRITE_EA
    | 0x00000100  # FILE_WRITE_ATTRIBUTES
    | 0x00010000  # DELETE
    | 0x00040000  # WRITE_DAC
    | 0x00080000  # WRITE_OWNER
    | 0x10000000  # GENERIC_ALL
    | 0x40000000  # GENERIC_WRITE
)

#: Rights on a DIRECTORY that let a principal remove or rename an entry, or rename the directory, or
#: grant itself either. Add-file (0x2) and add-subdirectory (0x4) are deliberately absent: they add
#: new names and can never reuse an existing one. GENERIC_WRITE maps to exactly those add rights plus
#: write EA and write attributes, so it is absent too.
WIN_DIR_MASK = (
    0x00000040  # FILE_DELETE_CHILD
    | 0x00010000  # DELETE
    | 0x00040000  # WRITE_DAC
    | 0x00080000  # WRITE_OWNER
    | 0x10000000  # GENERIC_ALL
)


SYSTEM_SID = "S-1-5-18"
ADMINISTRATORS_SID = "S-1-5-32-544"
TRUSTED_INSTALLER_SID = "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464"

#: Trusted as owner and as grantee: they can change any file anyway, and TrustedInstaller owns
#: ``C:\\`` and ``C:\\Program Files`` as Windows ships them.
_ALWAYS_TRUSTED = frozenset({SYSTEM_SID, ADMINISTRATORS_SID, TRUSTED_INSTALLER_SID})

#: Trusted as a grantee on an entry that is not inherit-only. CREATOR OWNER grants nobody; OWNER
#: RIGHTS grants the owner, who is checked in its own right.
_OWNER_PLACEHOLDERS = frozenset({"S-1-3-0", "S-1-3-4"})

#: LocalService and NetworkService run many services, so the engine running as one of them does not
#: make that SID the engine's alone. Self-trust skips them.
_SHARED_SERVICE_SIDS = frozenset({"S-1-5-19", "S-1-5-20"})

#: Broad groups, never trusted, whatever the Administrators membership read says. The config guard
#: refuses the same kind of SID outright (``_WIN_REJECTED_SIDS`` in ``config/wiring.py``). Skipping
#: the lookup for them also means an unfinished membership read cannot soften a grant to Everyone
#: into "could not tell". None of them is ever a process token's user, so a grant to one still
#: refuses when the engine's own SID cannot be read.
_BROAD_SIDS = frozenset(
    {
        "S-1-1-0",  # Everyone
        "S-1-5-2",  # NETWORK
        "S-1-5-3",  # BATCH
        "S-1-5-4",  # INTERACTIVE
        "S-1-5-6",  # SERVICE
        "S-1-5-7",  # ANONYMOUS LOGON
        "S-1-5-11",  # Authenticated Users
        "S-1-5-113",  # Local account
        "S-1-5-32-545",  # BUILTIN\Users
        "S-1-5-32-546",  # BUILTIN\Guests
    }
)

#: Names for the reader of a refusal. The verdict never depends on these.
#:
#: Windows matches account names case-insensitively, so these are spelled with no two capitalised
#: words side by side. As Windows prints them (``NT AUTHORITY\Authenticated Users``), the log's PHI
#: name-run redaction scrubs them as a possible patient name and the refusal loses who holds the
#: access. ``tests/test_engine_text_survives_the_name_run.py`` pins every entry.
_WELL_KNOWN_NAMES = {
    "S-1-1-0": "Everyone",
    "S-1-3-0": "Creator owner",
    "S-1-3-4": "Owner rights",
    "S-1-5-2": "NT authority\\NETWORK",
    "S-1-5-3": "NT authority\\BATCH",
    "S-1-5-4": "NT authority\\INTERACTIVE",
    "S-1-5-6": "NT authority\\SERVICE",
    "S-1-5-7": "NT authority\\Anonymous logon",
    "S-1-5-11": "NT authority\\Authenticated users",
    "S-1-5-18": "NT authority\\SYSTEM",
    "S-1-5-19": "NT authority\\Local service",
    "S-1-5-20": "NT authority\\Network service",
    "S-1-5-113": "NT authority\\Local account",
    "S-1-5-32-544": "BUILTIN\\Administrators",
    "S-1-5-32-545": "BUILTIN\\Users",
    "S-1-5-32-546": "BUILTIN\\Guests",
}


#: The SID shapes a process token's user can take: a machine or domain account, a service's
#: virtual account, an IIS app pool, or an Entra ID account. When the engine's own SID cannot be
#: read, only a SID of one of these shapes might be the engine. LocalService and NetworkService are
#: left out on purpose, as self-trust never applies to them.
_ACCOUNT_SID_PREFIXES = ("S-1-5-21-", "S-1-5-80-", "S-1-5-82-", "S-1-12-1-")


def describe_sid(sid: str) -> str:
    """``NAME (SID)`` for a well-known SID, else the SID alone. No lookup, so nothing can block."""
    name = _WELL_KNOWN_NAMES.get(sid)
    return f"{name} ({sid})" if name else sid


@dataclass(frozen=True)
class WinSecurity:
    """One object's owner and DACL, as the reader recorded them.

    ``aces`` holds ``(type, flags, mask, sid)`` per entry, with ``sid`` empty for an entry type the
    reader does not parse, and ``mask`` 0 for a type outside ``_GRANTING_ACE_TYPES``
    (:func:`dacl_entry_fields`). ``aces is None`` is a NULL DACL. ``error`` is set when the read
    failed. ``aces`` then holds every entry the reader could read from that entry's own bytes, and
    leaves out the rest; ``error`` gives the first reason. ``malformed`` holds the index of each
    granting entry left out because its own bytes are too short for its rights or SID, so it may
    grant rights to someone the reader cannot name. ``damaged`` is set when the DACL itself was read
    but its contents could not be, as opposed to a read that was refused (:func:`dacl_entries` and
    :func:`dacl_aces`)."""

    owner: str | None
    aces: tuple[tuple[int, int, int, str], ...] | None
    error: str | None = None
    malformed: tuple[int, ...] = ()
    damaged: bool = False


@dataclass(frozen=True)
class WinTrust:
    """Who the Windows rule trusts.

    ``admin_member`` answers whether a SID is a direct member of local Administrators: ``True``,
    ``False``, or ``None`` when the enumeration could not finish."""

    engine_sid: str | None
    admin_member: Callable[[str], bool | None]

    def _engine(self, sid: str) -> bool:
        return (
            self.engine_sid is not None
            and sid == self.engine_sid
            and (sid not in _SHARED_SERVICE_SIDS)
        )

    def _rest(self, sid: str) -> bool | None:
        if sid in _BROAD_SIDS:
            return False
        member = self.admin_member(sid)
        if member is True:
            return True
        if self.engine_sid is None and sid.startswith(_ACCOUNT_SID_PREFIXES):
            return None  # it might be the engine's own account, which could not be read
        return member

    def grantee(self, sid: str) -> bool | None:
        """Whether an allow entry for ``sid`` is harmless on this object."""
        if sid in _ALWAYS_TRUSTED or sid in _OWNER_PLACEHOLDERS or self._engine(sid):
            return True
        return self._rest(sid)

    def owner(self, sid: str) -> bool | None:
        """Whether ``sid`` may own an object in the chain. An owner holds WRITE_DAC implicitly.

        A well-known admin RID in any domain is trusted here, and only here. That is
        ``_is_well_known_admin_sid`` in ``config/wiring.py``, whose limit ADR 0036 Amendment A
        accepted for owners. For a grantee the membership lookup decides."""
        if sid in _ALWAYS_TRUSTED or self._engine(sid) or _is_well_known_admin_sid(sid):
            return True
        return self._rest(sid)


def _is_well_known_admin_sid(sid: str) -> bool:
    # Imported at call time: config.wiring is a large module, and the auth package must not pay for it
    # at import. By the time an anchor is checked, the engine has loaded its config through it.
    from messagefoundry.config.wiring import _is_well_known_admin_sid as _impl

    return _impl(sid)


def _rights_in_words(bits: int, kind: str) -> str:
    """The masked rights of one entry, in words, for the refusal message."""
    if bits & 0x10000000:
        return "has full control of it"
    words: list[str] = []
    if kind == DIRECTORY:
        if bits & 0x40:
            words.append("can delete or rename entries in it")
        if bits & 0x10000:
            words.append("can rename or delete it")
    else:
        if bits & (0x2 | 0x4 | 0x10 | 0x100 | 0x40000000):
            words.append("can write to it")
        if bits & 0x10000:
            words.append("can delete or rename it")
    if bits & 0x40000:
        words.append("can change its permissions")
    if bits & 0x80000:
        words.append("can take ownership of it")
    return ", ".join(words)


def evaluate_windows_object(
    path: str, kind: str, sec: WinSecurity, trust: WinTrust
) -> list[ChainFinding]:
    """Every finding for one object in the chain. An empty list means the object is sound.

    A failed read comes first, then the definite findings, then the indeterminate ones. Every entry
    is scanned, past any entry the reader cannot judge and past a failed read, so a definite
    insecure entry or owner is never left out. A malformed granting entry is a definite finding:
    whom it grants rights to cannot be read. Deny entries are ignored: that can only make the rule
    refuse more, never less."""
    if sec.aces is None and sec.error is None:
        return [ChainFinding(path, kind, True, "it has a null DACL, so everyone has full control")]
    mask = WIN_DIR_MASK if kind == DIRECTORY else WIN_FILE_MASK
    failed = (
        [ChainFinding(path, kind, False, f"its permissions could not be read: {sec.error}")]
        if sec.error is not None
        else []
    )
    insecure = [
        ChainFinding(
            path,
            kind,
            True,
            f"entry {index} of its access list is malformed and may grant rights, and whom it "
            "grants them to cannot be read",
        )
        for index in sec.malformed
    ]
    unsure: list[ChainFinding] = []
    for ace_type, flags, access, sid in sec.aces or ():
        if ace_type not in _GRANTING_ACE_TYPES or flags & INHERIT_ONLY_ACE:
            continue
        bits = access & mask
        if not bits:
            continue
        rights = _rights_in_words(bits, kind)
        if ace_type != ACCESS_ALLOWED_ACE_TYPE:
            unsure.append(
                ChainFinding(
                    path,
                    kind,
                    False,
                    f"a conditional or object access entry (type 0x{ace_type:02x}) {rights}, "
                    "and this check cannot tell whom it applies to",
                )
            )
            continue
        verdict = trust.grantee(sid)
        if verdict is True:
            continue
        if verdict is False:
            insecure.append(ChainFinding(path, kind, True, f"{describe_sid(sid)} {rights}", (sid,)))
        else:
            unsure.append(
                ChainFinding(
                    path,
                    kind,
                    False,
                    f"{describe_sid(sid)} {rights}, and whether it is an administrator could not "
                    "be settled",
                    (sid,),
                )
            )
    if sec.owner is None:
        unsure.append(ChainFinding(path, kind, False, "its owner could not be read"))
    else:
        owned = trust.owner(sec.owner)
        if owned is False:
            insecure.append(
                ChainFinding(
                    path,
                    kind,
                    True,
                    f"it is owned by {describe_sid(sec.owner)}, which can change its permissions",
                    (sec.owner,),
                    owner=True,
                )
            )
        elif owned is None:
            unsure.append(
                ChainFinding(
                    path,
                    kind,
                    False,
                    f"it is owned by {describe_sid(sec.owner)}, and whether that is an "
                    "administrator could not be settled",
                    (sec.owner,),
                    owner=True,
                )
            )
    return failed + insecure + unsure


# =================================================================================================
# Windows: the chain (pure over an injected probe)
# =================================================================================================


def _verbatim_rest_is_plain(rest: str) -> bool:
    """Whether the text after a verbatim prefix passes the verbatim rule in :func:`windows_chain`'s
    vault BACKLOG #5515 list."""
    names = rest.removesuffix("\\").split("\\")
    return "/" not in rest and all(name not in ("", ".", "..") for name in names)


def _climbs_out_of_device(rest: str) -> bool:
    """Whether the text after a normalized device prefix trips the climb rule in
    :func:`windows_chain`'s vault BACKLOG #5515 list."""
    depth = 0
    names = rest.replace("/", "\\").split("\\")
    for name in names:
        if name == "..":
            depth -= 1
            if depth < 1:
                return True
        elif name not in ("", "."):
            depth += 1
    return names[-1] in (".", "..") and depth <= 1


def _strip_win_prefix(path: str) -> str | None:
    """A path with any ``\\\\?\\`` or ``\\\\.\\`` prefix turned into the form the walk reads.

    ``\\\\?\\C:\\x`` becomes ``C:\\x`` and ``\\\\?\\UNC\\s\\x`` becomes ``\\\\s\\x``. A volume GUID
    path keeps its prefix, since it has no other spelling. Any other device path answers ``None``.

    The shapes refused for vault BACKLOG #5515 are listed once, in :func:`windows_chain`."""
    stripped = _strip_win_prefix_keeping_reserved(path)
    # Stripped, a reserved name after the drive, share or volume (``NUL``, ``ca.pem.``) would be
    # read by Win32's rules, and by abspath's, not as the name the open reads.
    if stripped is not None and path.startswith(_WIN_PREFIXES) and ntpath.isreserved(stripped):
        return None
    return stripped


_WIN_PREFIXES = ("\\\\?\\", "\\\\.\\", "\\??\\")


def _reserved_after_prefix(path: str) -> str | None:
    """The stripped form of a device-prefixed ``path`` that :func:`_strip_win_prefix` refuses only
    because a name after its drive, share or volume is one ``ntpath.isreserved`` reports, or
    ``None``. :func:`windows_chain` walks it up to that name, so the folders the open passes
    through first are still judged, and then refuses it definitely (vault BACKLOG #5197)."""
    stripped = _strip_win_prefix_keeping_reserved(path)
    if stripped is not None and path.startswith(_WIN_PREFIXES) and ntpath.isreserved(stripped):
        return stripped
    return None


def _strip_win_prefix_keeping_reserved(path: str) -> str | None:
    """:func:`_strip_win_prefix` without its reserved-name refusal."""
    # A normalized device prefix: ``\\.\`` or ``\\?\`` in any mix of slashes, but not the verbatim
    # all-backslash ``\\?\``.
    head = path[:4]
    if (
        head.replace("/", "\\") in ("\\\\.\\", "\\\\?\\")
        and head != "\\\\?\\"
        and _climbs_out_of_device(path[4:])
    ):
        return None
    for prefix in _WIN_PREFIXES:
        if path.startswith(prefix):
            rest = path[len(prefix) :]
            if prefix != "\\\\.\\" and not _verbatim_rest_is_plain(rest):
                return None
            if rest[:4].upper() == "UNC\\":
                return "\\\\" + rest[4:]
            if len(rest) >= 2 and rest[1] == ":" and rest[0].isascii() and rest[0].isalpha():
                return rest
            if rest[:7].lower() == "volume{":
                return "\\\\?\\" + rest
            return None
    return path


def _prefixed_cwd_refuses(base: str, relative: str, cwd_rest: str) -> bool:
    """Whether :func:`windows_chain` refuses ``relative`` under a device-prefixed working directory
    (``cwd_rest`` after its prefix, ``base`` as stripped), by its vault BACKLOG #5515 list."""
    if relative[:1] in ("\\", "/"):
        return True
    norm = ntpath.normpath(base)
    if _drive_relative(norm) or (norm.startswith("\\\\?\\") and not ntpath.splitdrive(norm)[1]):
        return True
    return _climbs_out_of_device(cwd_rest + "\\" + relative)


def _strip_nt_target(target: str) -> str | None:
    """A link or ``subst`` target, an NT path, in the form the walk reads, or ``None`` for one
    :func:`windows_chain`'s vault BACKLOG #5515 list refuses."""
    head = target[:4].replace("/", "\\")
    if head in _WIN_PREFIXES and not (
        target[:4] in ("\\\\?\\", "\\??\\") and _verbatim_rest_is_plain(target[4:])
    ):
        return None
    return _strip_win_prefix(target)


def _reserved_nt_target(target: str) -> str | None:
    """A link or ``subst`` target :func:`_strip_nt_target` refuses only for a reserved name
    after its prefix, stripped, or ``None``. The kernel reads such a target as written, so the
    walk reads the folders before that name and then refuses definitely (:func:`_walk_chain`),
    as for a path of that kind. A bare drive after the prefix (``\\??\\C:NUL``) is not one: it
    keeps the cause :func:`_strip_nt_target`'s ``None`` gives."""
    if target[:4] not in ("\\\\?\\", "\\??\\") or not _verbatim_rest_is_plain(target[4:]):
        return None
    held = _reserved_after_prefix(target)
    return None if held is None or _drive_relative(held) else held


#: The DOS device names, as ``ntpath.isreserved`` reads them. Win32 opens one as the device where
#: it is the last name of the text it is given: every one of them, with or without an extension,
#: on releases before Windows 11, and at least ``NUL`` on Windows 11 (measured on 10.0.26300). The
#: walk probes each folder by its own text, so a folder of that name is probed as the device too.
#: ``tests/test_anchor_path.py`` pins this to CPython's own list, so the two cannot drift.
_DOS_DEVICE_NAMES = frozenset(
    {"CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$"}
    | {f"{port}{n}" for port in ("COM", "LPT") for n in "123456789¹²³"}
)


def _is_dos_device_name(name: str) -> bool:
    """Whether ``name`` is a DOS device name: its part before the first dot, trailing spaces
    dropped, in any case (``NUL``, ``com1.pem``, ``Aux .txt``)."""
    return name.partition(".")[0].rstrip(" ").upper() in _DOS_DEVICE_NAMES


_DEVICE_NAME = "a name in the path is a DOS device name, which Windows may open as the device"
_TRAILING = "a name in the path ends in a space or a dot"
_RESERVED = (
    "the text after a device prefix holds a name that is a DOS device name, ends in a space or a "
    "dot, or holds a character Windows reserves, such as a colon, which the walk cannot read as "
    "the object the open reads"
)


def _is_reserved_name(name: str) -> bool:
    """Whether the one ``name`` is one ``ntpath.isreserved`` reports. Rooted first, so a name
    holding a colon is read as a name, not as a drive."""
    return ntpath.isreserved("\\" + name)


def walk_name_cause(name: str, child: str, *, device: bool) -> WalkCause | None:
    """Why :func:`windows_chain` stops at the one ``name`` it reached as ``child``, before probing
    it, or ``None``: a stream name, a name ending in a space or a dot, and, where ``device`` is set,
    a DOS device name (:data:`_DOS_DEVICE_NAMES`). The walk's own copy of its name rules, so a
    caller that clears a name with one probe instead of the walk reads the same rules.
    ``config/wiring.py``'s config walk keeps a separate copy, without the device-name rule."""
    if ":" in name:
        return WalkCause.plain(_STREAM)
    if name.endswith((" ", ".")) and name not in (".", ".."):
        return WalkCause(f"{child!r} ends in a space or a dot", _TRAILING)
    if device and _is_dos_device_name(name):
        return WalkCause(f"{child!r}: {_DEVICE_NAME}", _DEVICE_NAME)
    return None


#: A probe answers ``(kind, link target or None)`` for one path, without following a final link.
WinProbe = Callable[[str], tuple[str, str | None]]


class WalkCause(str):
    """A cause :func:`windows_chain` answers. The text can name a path from the operator's config,
    so it belongs at DEBUG; ``kind`` never names one, so a line above DEBUG may carry it
    (``docs/PHI.md``, vault BACKLOG #5197 item 22). ``kind`` is required, with no fallback to the
    text: a cause written without one would otherwise carry its path above DEBUG unnoticed."""

    kind: str

    def __new__(cls, text: str, kind: str) -> WalkCause:
        cause = super().__new__(cls, text)
        cause.kind = kind
        return cause

    def __getnewargs__(self) -> tuple[str, str]:  # type: ignore[override]
        # copy, deepcopy, pickle and dataclasses.asdict rebuild a str subclass from these; str's
        # own answer omits the required kind, and a ChainFinding's reason holds one of these.
        return str(self), self.kind

    @classmethod
    def plain(cls, text: str) -> WalkCause:
        """A cause whose ``text`` is a fixed sentence that names no path, so it is its own kind."""
        return cls(text, text)


def subst_target(answer: str) -> str | None:
    """What a ``QueryDosDeviceW`` ``answer`` for a drive letter says a ``subst`` drive stands for,
    whole (``\\??\\C:\\certs`` or ``\\??\\UNC\\host\\share``), or ``None`` for a real volume or a
    network redirector (``\\Device\\...``). Kept whole so :func:`windows_chain` reads it through
    :func:`_strip_nt_target`, the stricter reader for an NT path, which maps a share to
    ``\\\\host\\share``: stripping four characters by hand left ``UNC\\host\\share``, which the walk
    read as a path with no drive (vault BACKLOG #5197 item 14)."""
    return answer if answer.startswith("\\??\\") else None


#: ``QueryDosDeviceW``'s error for a drive letter with no device behind it.
_ERROR_FILE_NOT_FOUND = 2


@functools.cache
def _query_dos_device() -> Callable[[str, Any, int], int]:
    """``QueryDosDeviceW`` from a private ``kernel32`` handle, typed once, since a walk asks it for
    every drive it meets and an ``sslcapath`` folder can walk many entries. Private, so the
    argument types set here never reach another module's ``ctypes.windll``. Windows only."""
    if sys.platform != "win32":  # pragma: no cover - guard for the type checker on POSIX
        raise OSError("QueryDosDeviceW exists only on Windows")
    import ctypes
    from ctypes import wintypes

    query = ctypes.WinDLL("kernel32", use_last_error=True).QueryDosDeviceW
    query.restype = wintypes.DWORD
    query.argtypes = [wintypes.LPCWSTR, wintypes.LPWSTR, wintypes.DWORD]
    return cast("Callable[[str, Any, int], int]", query)


def query_drive_target(drive: str) -> str | None:
    """What ``QueryDosDeviceW`` says the ``drive`` letter stands for, whole (:func:`subst_target`),
    or ``None`` for a real volume, a network redirector or no device at all. The one reader both
    walks use, :func:`windows_host_readers` and the generic ODBC path walk, so the two cannot answer
    one letter differently (vault BACKLOG #5197).

    Any other failed query raises ``OSError``: read as a real volume, a ``subst`` drive it could
    not read would hide the folders above its target from the walk. Its ``strerror`` names the
    Win32 error and its code, and no path, so a cause's path-free kind can carry it. Raises
    ``OSError`` off Windows."""
    if sys.platform != "win32":  # pragma: no cover - guard for the type checker on POSIX
        raise OSError("the drive target is read only on Windows")
    import ctypes

    buf = ctypes.create_unicode_buffer(1024)
    if not _query_dos_device()(drive, buf, len(buf)):
        error = ctypes.get_last_error()
        if error == _ERROR_FILE_NOT_FOUND:
            return None
        raise ctypes.WinError(error, f"Win32 error {error} ({ctypes.FormatError(error).strip()})")
    return subst_target(buf.value)


def _drive_relative(path: str) -> bool:
    """Whether ``path`` names a drive letter with no separator after it (``C:ca.pem``, ``C:``).
    Windows reads such a path from that drive's own working directory, which a service does not
    share with the process's, so the walk cannot know where it leads (vault BACKLOG #5197 item 12).
    """
    drive, rest = ntpath.splitdrive(path)
    return len(drive) == 2 and drive[1] == ":" and rest[:1] not in ("\\", "/")


_TOO_MANY_HOPS = f"the path passes through more than {MAX_LINK_HOPS} links"
_DEVICE_PATH = "the path is a device path this check does not read"
_STREAM = "the path names an alternate data stream"
_DRIVE_RELATIVE = (
    "the path names a drive with no separator after it, so Windows reads it from that drive's own "
    "working directory"
)
#: The cause :func:`windows_chain` answers, as text and as ``kind``, when the path it reached is on
#: a share. A caller that judges where a path leads, not who can write it, may read this ``kind``
#: as "leads off the host".
SHARE_CAUSE = "the path is on a network share, whose permissions this host cannot read"
#: The ``kind`` of the cause for a link whose target is rooted with no drive (``\RPC Control\x``,
#: ``/Device/Mup/...``). Such a target may name the NT object namespace, where an unprivileged
#: account can add links onto a share, and a list of object roots always trails that namespace,
#: so the walk does not read it as a folder on the link's drive (vault BACKLOG #5197 item 9).
_ROOTED_LINK = "a link points at a rooted path with no drive"
_LINK_UNREAD = "a link points at a path this check does not read"
_SUBST_UNREAD = "a drive stands for a path this check does not read"
#: The cause kinds :func:`windows_path_verdict` reads as a definite finding, not an indeterminate
#: one, so a matching pin cannot load the anchor past them at ``enforce`` (vault BACKLOG #5197).
#: Each comes from the spelling of the path, of the working directory a relative path is joined
#: to, or of a link or ``subst`` target on it, which the walk does not read as the object the open
#: reaches, so no read the host could make would settle it. At least a share, a name the probe
#: could not read, a volume or drive the walk cannot judge, a folder that is not a directory,
#: and too many links stay indeterminate: those are about what the host could not read, not about
#: the spelling. Every cause not in this set is indeterminate. This over-refuses at least a
#: spelling Win32 would open as the same object, such as a folder ``x.`` it trims to ``x``, and a
#: link into a namespace the walk does not read, which may have no other spelling.
DEFINITE_CAUSE_KINDS = frozenset(
    {
        _DEVICE_NAME,
        _RESERVED,
        _TRAILING,
        _STREAM,
        _DEVICE_PATH,
        _DRIVE_RELATIVE,
        _ROOTED_LINK,
        _LINK_UNREAD,
        _SUBST_UNREAD,
    }
)


def _no_volume_cause(_root: str) -> str | None:
    return None


def _no_drive_target(_drive: str) -> str | None:
    return None


def windows_chain(
    path: str,
    cwd: str | Callable[[], str],
    probe: WinProbe,
    *,
    volume_cause: Callable[[str], str | None] = _no_volume_cause,
    drive_target: Callable[[str], str | None] = _no_drive_target,
    last_is_folder: bool = False,
    walk_reserved: bool = True,
) -> tuple[list[tuple[str, str]], WalkCause | None]:
    """The chain of ``(object path, kind)`` from the volume root to the anchor, and a cause when the
    walk could not finish. The cause is a :class:`WalkCause`, whose ``kind`` names no path.

    ``walk_reserved=False`` turns off the walk into a device-prefixed path, link or ``subst``
    target that holds a reserved name: such a text ends the walk at once with
    :data:`_DEVICE_PATH`, :data:`_LINK_UNREAD` or :data:`_SUBST_UNREAD`, as before vault BACKLOG
    #5197. A caller that reads a walk that ends at a missing folder as a clear, as the ODBC
    file-keyword check does, passes it, so such a text is never cleared.

    ``last_is_folder`` says the open passes through the path's last name as a folder, as a caller
    that walks the folder holding a file, or a folder whose entries a driver opens, does. A DOS
    device name there is then refused too (:func:`walk_name_cause`).

    Win32 collapses ``.`` and ``..`` in the text before any link is followed, so each pass
    normalizes first. A link's target is spliced in: a relative one against the directory holding
    the link, an absolute one from its own root. Every pass then restarts from the root of the new
    path, which re-reads a shared prefix but keeps the walk simple. The hop limit ends a cycle.

    ``drive_target`` answers the folder a ``subst`` drive letter stands for (:func:`subst_target`),
    read through :func:`_strip_nt_target`, or ``None`` for a real volume, and raises ``OSError``
    when it cannot tell, which ends the walk with a cause. Such a letter is spliced in like a link, because its ``X:\\`` is not a volume root: the folders above
    the substituted one can still be renamed. ``volume_cause`` answers why a volume cannot be
    judged, and is asked before anything on that volume is read. So a mapped network drive costs no
    round trip per folder, and a FAT volume's missing DACL is never read as everyone-full-control.
    ``cwd`` is called only for a relative path with no drive.

    At least these end the walk with a cause, since Windows would open another object than the text
    names (vault BACKLOG #5197): a drive-relative spelling (:func:`_drive_relative`), in the path, a
    link target or a ``subst`` target joined to the rest of the path, or in the path joined to the
    working directory (vault BACKLOG #5337); a name ending in a space or a
    dot; and a link target rooted with no drive (:data:`_ROOTED_LINK`); a
    device prefix written with forward slashes (``//?/S:/x``); and a stream name after a link.

    Vault BACKLOG #5515 adds at least these, where the walk's normpath would read another object
    than Windows opens. This is the one list of them; the helpers point here.

    - A verbatim path (``\\\\?\\`` or ``\\??\\``) holding a ``/``, a ``.`` or ``..`` name, or an
      empty name other than one trailing separator.
    - A normalized device path (``\\\\.\\``, or ``\\\\?\\`` written with any forward slash) where
      a ``..`` removes its first name, or whose last name is ``.`` or ``..`` and leaves nothing
      after its first name.
    - A path or a link target that is a drive letter straight after a device prefix, with no
      separator after the letter (``\\\\?\\C:``). A ``subst`` target of that form is joined to
      the rest of the path instead.
    - A path that, once a link or ``subst`` target is spliced in, is a volume GUID with nothing
      after the GUID.
    - A link or ``subst`` target with a device prefix other than an all-backslash ``\\\\?\\`` or
      ``\\??\\``, or a verbatim one the first rule refuses.
    - A device-prefixed path, link target or ``subst`` target holding, after its drive, share or
      volume, a name ``ntpath.isreserved`` reports: at least a DOS device name, a name ending in
      a space or a dot, and one holding a ``:`` or a wildcard. A verbatim prefix skips Win32's
      rules for those names, and a ``\\\\.\\`` prefix its device-name rule, so the open reads a
      file named ``NUL`` where the stripped text reads the device. The walk still reads the
      folders before the first such name, by the stripped text, and stops there with the
      definite :data:`_RESERVED` cause (vault BACKLOG #5197). It answers that cause too where
      the walk finishes without reaching the name, and from a link or ``subst`` target of this
      kind on, for every name after it. A walk that stops earlier keeps its own cause, so a
      share or a folder the host could not read before the name stays indeterminate. A path or target that an earlier rule in this list refuses, or
      that is a bare drive after its prefix, gets that rule's cause instead, with nothing read.
    - Of these causes, the ones in :data:`DEFINITE_CAUSE_KINDS` are definite findings in
      :func:`windows_path_verdict`, and every other cause is indeterminate.
    - Any path, prefixed or not, that reaches a DOS device name (:data:`_DOS_DEVICE_NAMES`) as a
      folder, or as its last name once a link or ``subst`` target is spliced in. The walk probes
      and reads each object by its own Win32 text, which opens the device, where the open passes
      through a folder of that name, and reads a file of it after a link. The caller's own last
      name is walked, since the open reads the device there too, unless the caller walks a
      folder the open passes through and says so (``last_is_folder``).
    - A relative path under a working directory whose first four characters are a device prefix,
      in any slashes: a rooted one (``\\x``); one under a working directory that strips to a bare
      drive, or keeps a ``\\\\?\\`` prefix with nothing after its drive or volume part; and one
      whose ``..`` or last name, read after the working directory's text, trips the second rule.
      Which object Win32 resolves there is not emulated, and any other such path is walked as
      normpath reads it.

    These over-refuse: at least a device name a ``..`` after it removes under ``\\\\.\\``, a
    last name the open reads as the device too once a link or ``subst`` drive is passed, and, on
    Windows 11, the names it no longer reserves. Each is refused definitely, so a matching pin
    does not load past it either.

    A path that reaches a share ends with :data:`SHARE_CAUSE`."""
    full = _strip_win_prefix(path)
    held = _reserved_after_prefix(path) if full is None and walk_reserved else None
    if held is not None and not _drive_relative(held):
        # The open reads every name after the prefix as written, so the walk reads the folders
        # before the first reserved one, which Win32 opens as the same objects, and then refuses
        # definitely: a reserved name it cannot open by its own text, under a folder anyone can
        # write, must not pass on a pin (vault BACKLOG #5197).
        return _walk_chain(
            held,
            probe,
            volume_cause,
            drive_target,
            last_is_folder=last_is_folder,
            verbatim=True,
        )
    # A prefixed drive with no separator after it (``\\?\C:``, ``\\.\C:``) is the volume device,
    # not a drive-relative path.
    if full is None or (full != path and _drive_relative(full)):
        return [], WalkCause.plain(_DEVICE_PATH)
    if _drive_relative(full):
        return [], WalkCause.plain(_DRIVE_RELATIVE)
    if not ntpath.isabs(full) and not full.startswith("\\\\"):
        # A working directory may itself carry a \\?\ prefix, which the loop below would refuse.
        # It is stripped before the join, not after: Win32 normalizes a relative name joined to
        # it, so the joined text is not verbatim, and the verbatim check must not read it as such.
        cwd_text = cwd() if callable(cwd) else cwd
        base = _strip_win_prefix(cwd_text)
        if base is None or (
            cwd_text[:4].replace("/", "\\") in _WIN_PREFIXES
            and _prefixed_cwd_refuses(base, full, cwd_text[4:])
        ):
            return [], WalkCause.plain(_DEVICE_PATH)
        full = ntpath.join(base, full)
    return _walk_chain(
        full,
        probe,
        volume_cause,
        drive_target,
        last_is_folder=last_is_folder,
        verbatim=False,
        walk_reserved=walk_reserved,
    )


def _walk_chain(
    full: str,
    probe: WinProbe,
    volume_cause: Callable[[str], str | None],
    drive_target: Callable[[str], str | None],
    *,
    last_is_folder: bool,
    verbatim: bool,
    walk_reserved: bool = True,
) -> tuple[list[tuple[str, str]], WalkCause | None]:
    """:func:`windows_chain`'s walk of ``full``, a rooted path with no prefix left to strip but a
    volume GUID's. ``verbatim`` says the open reads every name as written, as after a device
    prefix holding a reserved name; a link or ``subst`` target of that kind sets it from its
    splice on. Once set, a name ``ntpath.isreserved`` reports ends the walk before it is probed,
    with the definite :data:`_RESERVED` cause (vault BACKLOG #5197). A walk that finishes
    without reaching one, as where a ``..`` after it removes it, ends with that cause too, since
    the text still held it. A walk that stops earlier keeps its own cause, as the same path with
    no reserved name would: a share, a volume or a name the host could not read stays
    indeterminate, and a spelling cause is definite already."""
    mode = [verbatim]
    chain, cause = _walk_names(
        full,
        probe,
        volume_cause,
        drive_target,
        last_is_folder=last_is_folder,
        verbatim=mode,
        walk_reserved=walk_reserved,
    )
    if mode[0] and cause is None:
        return chain, WalkCause.plain(_RESERVED)
    return chain, cause


def _walk_names(
    full: str,
    probe: WinProbe,
    volume_cause: Callable[[str], str | None],
    drive_target: Callable[[str], str | None],
    *,
    last_is_folder: bool,
    verbatim: list[bool],
    walk_reserved: bool,
) -> tuple[list[tuple[str, str]], WalkCause | None]:
    """:func:`_walk_chain`'s loop. ``verbatim`` is its one-item flag, which a reserved link or
    ``subst`` target sets."""
    chain: list[tuple[str, str]] = []
    seen: set[str] = set()

    def add(obj: str, kind: str) -> None:
        if obj.lower() not in seen:
            seen.add(obj.lower())
            chain.append((obj, kind))

    hops = 0
    pending = full
    while True:
        norm = ntpath.normpath(pending)
        if norm.startswith("\\\\.\\") or (
            norm.startswith("\\\\?\\") and norm[4:11].lower() != "volume{"
        ):
            # A device prefix written with forward slashes (``//?/S:/x``, ``//./C:/x``), which
            # normpath turns into backslashes after _strip_win_prefix has looked. Read as a share
            # or a drive, it skipped the subst lookup or answered "share" for a local device path,
            # so it is a cause instead, a ``//./Volume{`` spelling too (vault BACKLOG #5197 review).
            return chain, WalkCause.plain(_DEVICE_PATH)
        if norm.startswith("\\\\") and not norm.startswith("\\\\?\\"):
            return chain, WalkCause.plain(SHARE_CAUSE)
        drive, rest = ntpath.splitdrive(norm)
        if not drive:
            return chain, WalkCause.plain("the path has no drive or volume")
        if len(drive) != 2 and not rest:
            # A volume GUID with no separator after it (``//?/Volume{x}``) opens the volume device.
            return chain, WalkCause.plain(_DEVICE_PATH)
        if _drive_relative(norm):
            # Checked on every pass, not only on the text the caller gave: a drive-relative working
            # directory (``C:``) joined to ``ca.pem`` reads ``C:ca.pem``, which the loop below
            # would walk from the drive root, and which a subst splice would join to its target
            # with no separator (vault BACKLOG #5337). So ``rest`` below is rooted or empty.
            return chain, WalkCause.plain(_DRIVE_RELATIVE)
        try:
            substituted = drive_target(drive) if len(drive) == 2 else None
        except OSError as exc:
            # A subst drive that could not be read would hide the folders above its target.
            return chain, WalkCause(
                f"the drive {drive} could not be read: {exc.strerror or exc}",
                f"a drive could not be read: {exc.strerror or type(exc).__name__}",
            )
        if substituted is not None:
            hops += 1
            if hops > MAX_LINK_HOPS:
                return chain, WalkCause.plain(_TOO_MANY_HOPS)
            target = _strip_nt_target(substituted)
            if not target:
                target = _reserved_nt_target(substituted) if walk_reserved else None
                if not target:
                    return chain, WalkCause(
                        f"the drive {drive} stands for a path this check does not read",
                        _SUBST_UNREAD,
                    )
                verbatim[0] = True
            # The target with the rest of the path, not the target alone: a letter defined onto a
            # bare drive (``\??\C:``) makes ``S:\ca.pem`` read as ``C:\ca.pem``, which is rooted.
            # A drive-relative result (``\??\C:certs``) is refused at the top of the next pass.
            pending = target + rest
            continue
        root = drive + "\\"
        why = volume_cause(root)
        if why is not None:
            return chain, WalkCause(f"{root!r}: {why}", f"a volume cannot be judged: {why}")
        add(root, DIRECTORY)
        parts = [c for c in rest.split("\\") if c]
        cur = root
        spliced = False
        for i, name in enumerate(parts):
            child = ntpath.join(cur, name)
            if verbatim[0] and _is_reserved_name(name):
                return chain, WalkCause(f"{child!r}: {_RESERVED}", _RESERVED)
            # A device name is refused where the open passes through it as a folder, or reads a
            # file of that name after a link or a subst splice. The caller's own last name is the
            # device for the open too, so it is walked unless the caller says the open passes
            # through it (``last_is_folder``).
            name_cause = walk_name_cause(
                name, child, device=bool(hops) or i != len(parts) - 1 or last_is_folder
            )
            if name_cause is not None:
                return chain, name_cause
            try:
                kind, target = probe(child)
            except OSError as exc:
                # strerror, never str(exc): an OSError's own text carries its filename.
                reason = exc.strerror or type(exc).__name__
                return chain, WalkCause(
                    f"{child!r} could not be read: {exc.strerror or exc}",
                    f"a name in the path could not be read: {reason}",
                )
            if kind == LINK:
                add(child, LINK)
                hops += 1
                if hops > MAX_LINK_HOPS:
                    return chain, WalkCause.plain(_TOO_MANY_HOPS)
                spliced_target = _strip_nt_target(target or "")
                if not spliced_target:
                    spliced_target = _reserved_nt_target(target or "") if walk_reserved else None
                    if not spliced_target:
                        return chain, WalkCause(
                            f"the link {child!r} points at a path this check does not read",
                            _LINK_UNREAD,
                        )
                    verbatim[0] = True
                if _drive_relative(spliced_target):
                    return chain, WalkCause.plain(_DRIVE_RELATIVE)
                if spliced_target[:1] in ("\\", "/") and spliced_target[1:2] not in ("\\", "/"):
                    return chain, WalkCause(f"the link {child!r}: {_ROOTED_LINK}", _ROOTED_LINK)
                if not (ntpath.isabs(spliced_target) or spliced_target.startswith("\\\\")):
                    spliced_target = ntpath.join(cur, spliced_target)
                remaining = parts[i + 1 :]
                if any(":" in rest_name for rest_name in remaining):
                    # ntpath.join would restart at a remaining ``D:ca.pem`` and drop the folders
                    # before it, where Windows opens a stream of the name before the colon.
                    return chain, WalkCause.plain(_STREAM)
                pending = ntpath.join(spliced_target, *remaining) if remaining else spliced_target
                spliced = True
                break
            add(child, kind)
            if kind != DIRECTORY and i != len(parts) - 1:
                return chain, WalkCause(
                    f"{child!r} is not a directory", "a folder in the path is not a directory"
                )
            cur = child
        if not spliced:
            return chain, None


def windows_path_verdict(
    path: str,
    *,
    cwd: str | Callable[[], str],
    probe: WinProbe,
    read_security: Callable[[str, str], WinSecurity],
    volume_cause: Callable[[str], str | None],
    trust: WinTrust,
    drive_target: Callable[[str], str | None] = _no_drive_target,
) -> PathVerdict:
    """Evaluate the whole Windows chain. Pure: every input that touches the host is injected.
    :func:`windows_chain` says what ``volume_cause`` and ``drive_target`` answer. Every object the
    walk reached is evaluated, even when the walk stopped early. A cause is an indeterminate
    finding, which a matching pin may load past at ``enforce``, except one of
    :data:`DEFINITE_CAUSE_KINDS`, which is definite."""
    chain, cause = windows_chain(
        path, cwd, probe, volume_cause=volume_cause, drive_target=drive_target
    )
    findings: list[ChainFinding] = []
    if cause is not None:
        findings.append(ChainFinding(path, PATH, cause.kind in DEFINITE_CAUSE_KINDS, cause))
    for obj, kind in chain:
        findings.extend(evaluate_windows_object(obj, kind, read_security(obj, kind), trust))
    found = _dedupe(findings, fold_case=True)
    return PathVerdict(_combine(found), found, "windows", trust.engine_sid)


# =================================================================================================
# POSIX (pure over injected lstat / readlink / fstype)
# =================================================================================================


@dataclass(frozen=True)
class PosixStat:
    """The two ``lstat`` fields the POSIX rule reads."""

    uid: int
    mode: int


#: File systems whose owner and mode bits are real. CIFS, NFS, FUSE and 9p can show a clean ``755``
#: chain while the server lets others replace the file, so they answer indeterminate. So does
#: ``overlay`` (vault BACKLOG #8390 item 31): this check reads only a mount's type, not the lower
#: layers an overlay's mount options list, and a lower layer on NFS or CIFS keeps that server's
#: owners and modes. A trusted mount attached directly to an overlay can still settle an anchor on
#: it (:func:`_overlays_cleared`); docker/README.md says what that means for a container whose root
#: is overlay.
POSIX_TRUSTED_FS = frozenset({"ext2", "ext3", "ext4", "xfs", "btrfs", "tmpfs"})


def _posix_owner_finding(
    obj: str, st: PosixStat, kind: str, owner_uids: frozenset[int]
) -> ChainFinding | None:
    """The chain rule's owner finding for one object: it must be owned by root or the engine."""
    # Not named "trusted": CodeQL's clear-text-logging query read that word as a secret and
    # followed it into a refusal's log line (alert 265; ADR 0034's 2026-10-03 amendment, rule 1).
    if st.uid in owner_uids:
        return None
    return ChainFinding(
        obj, kind, True, f"it is owned by uid {st.uid}, not root or the engine", owner=True
    )


def _posix_folder_write_finding(obj: str, st: PosixStat) -> ChainFinding | None:
    """The chain rule's write finding for one folder: no group or other write bit, unless it is
    sticky. In a sticky folder only an entry's owner can replace it, so the rule then judges the
    entry below by its own owner instead, and a missing entry below by the missing-entry rule
    :func:`posix_path_verdict` states."""
    if st.mode & 0o022 and not st.mode & stat.S_ISVTX:
        return ChainFinding(obj, DIRECTORY, True, "group or others can write to it", writable=True)
    return None


def posix_folder_findings(path: str, st: PosixStat, *, euid: int) -> list[ChainFinding]:
    """The chain rule's findings for ``path`` judged as one folder in a chain, from its own
    ``lstat`` result ``st``: it must be a directory, not a link, owned by root or the engine (only
    root when the engine runs as root), and carry no group or other write bit unless it is sticky.
    The rule's other parts are left to the caller, at least the file system type check, the owner
    of the entry below a sticky folder, which the caller vets as an object in its own right, and
    the missing-entry rule :func:`posix_path_verdict` states (vault BACKLOG #6063). An empty list
    means the folder passes. :func:`posix_path_verdict` applies the same owner and write tests."""
    if not stat.S_ISDIR(st.mode):
        return [ChainFinding(path, DIRECTORY, True, "it is not a directory")]
    owner_uids = frozenset({0} if euid == 0 else {0, euid})
    found = (
        _posix_owner_finding(path, st, DIRECTORY, owner_uids),
        _posix_folder_write_finding(path, st),
    )
    return [finding for finding in found if finding is not None]


#: The reason a POSIX finding gives where a path continues past a file. Every such reason starts
#: with it, so a message can find each one (vault BACKLOG #6063).
PAST_A_FILE = "the path continues past a file"
#: The reason where only ``.`` names follow the file, which a trailing ``/`` or ``/.`` gives, in
#: the path or in a link target on it. The walk cannot tell which of those it was.
TRAILING_AFTER_A_FILE = f"{PAST_A_FILE}: a '/' or '/.' follows it"
#: The reason of the missing-entry rule's finding (:func:`posix_path_verdict`). It says what the
#: check saw, and that it did not confirm anyone can add the name.
MISSING_ENTRY = (
    "it does not exist, and the folder that would hold it is sticky and carries a group or other "
    "write bit, so another account may be able to create it there; the check did not confirm that "
    "any can"
)


def _posix_names(text: str) -> list[str]:
    """The names in a POSIX path or link target, with a trailing ``/`` read as a trailing ``.``:
    the kernel opens no file through ``file/``, as through ``file/.``, so the walk must not drop
    it (vault BACKLOG #6063)."""
    names = [c for c in text.split("/") if c]
    return [*names, "."] if names and text.endswith("/") else names


def posix_path_verdict(
    path: str,
    *,
    cwd: str | Callable[[], str],
    euid: int,
    lstat_fn: Callable[[str], PosixStat],
    readlink_fn: Callable[[str], str],
    fstype_fn: Callable[[str], tuple[str, str] | None],
    attached_fn: Callable[[str], MountLink | None] | None = None,
) -> PathVerdict:
    """Evaluate the POSIX chain. Pure: every input that touches the host is injected.

    ``fstype_fn`` answers ``(mount point, type)`` for a link-free path, or ``None`` when the type
    cannot be read. ``attached_fn`` answers, for a link-free path, the mount the table shows a
    path walk reaching there and the mount it is directly attached to (:class:`MountLink`), or
    ``None`` where the table does not settle that. Without it, no overlay finding is cleared
    (:func:`_overlays_cleared` states when one is).

    Each object must be owned by root or by the engine; when the engine runs as root, only root.
    A directory must carry no group or other write bit, unless it is sticky and the entry below it
    in the chain is owned by a trusted uid. The anchor must be a regular file with no group or other
    write bit. A link's own mode means nothing, and its owner counts only through the sticky rule.

    **The missing-entry rule** (vault BACKLOG #6063). This is its one statement; other text links
    here. A named entry is a definite finding when all of these hold: the folder that would hold it
    is sticky and carries a group or other write bit, this walk's own ``lstat`` of that entry
    raised ``FileNotFoundError`` (``ENOENT``), and a name other than ``.`` follows it in the path,
    or none does. Where only ``.`` names follow it (``name/`` or ``name/.``), nothing created there
    opens as a file, so it stays indeterminate: the ``.`` exception. Every other read that fails,
    at least a failed re-read of the parent after ``..``, and an entry missing from a folder the
    rule does not name, stays indeterminate. The rule covers only what this walk's read saw: an
    entry removed after the walk read it is not refused by it. The finding is ``unconfirmed``: the
    write bit stands in for the right to add a name, which also needs search, and at least a mode
    such as ``1722`` or a read-only mount can leave no account able to add one. Its unread finding
    follows it too, for a caller that keeps only that.

    A path that continues past a file is indeterminate (:data:`PAST_A_FILE`), a trailing ``/`` or
    ``/.`` included (:data:`TRAILING_AFTER_A_FILE`), and the file's own findings are still made.
    Those made after the file, that it is not a regular file or has a write bit, are
    ``unconfirmed``, since the open does not reach that file as the anchor. The owner finding, made
    when the file is visited, stays confirmed.

    ``..`` is the parent of the directory already reached, which holds no link, as the kernel does.
    POSIX ACLs need no extra read: with an ACL present, the group bits show the ACL mask. ``cwd``
    is called only for a relative path."""
    trusted = frozenset({0} if euid == 0 else {0, euid})
    engine = f"uid {euid}"
    if not path.startswith("/"):
        path = posixpath.join(cwd() if callable(cwd) else cwd, path)
    findings: list[ChainFinding] = []
    fs_seen: set[str] = set()
    # Every object the walk reached, with its kind and mode, for the overlay rule.
    placed: list[tuple[str, str, int]] = []

    def visit(obj: str, st: PosixStat, kind: str) -> None:
        placed.append((obj, kind, st.mode))
        owned = _posix_owner_finding(obj, st, kind, trusted)
        if owned is not None:
            findings.append(owned)
        mounted = fstype_fn(obj)
        if mounted is None:
            if "?" not in fs_seen:
                fs_seen.add("?")
                findings.append(
                    ChainFinding(
                        obj,
                        kind,
                        False,
                        "the type of the file system under it is unknown",
                        mount=True,
                    )
                )
        elif mounted[1] not in POSIX_TRUSTED_FS and mounted[0] not in fs_seen:
            fs_seen.add(mounted[0])
            findings.append(
                ChainFinding(
                    mounted[0],
                    DIRECTORY,
                    False,
                    f"it is a {shown_fstype(mounted[1])} mount, whose owners and mode bits "
                    "this check cannot vouch for",
                    mount=True,
                    fstype=mounted[1],
                )
            )

    todo = _posix_names(path)
    cur = "/"
    hops = 0
    regular: str | None = None
    try:
        cur_st = lstat_fn(cur)
    except OSError as exc:
        unread = ChainFinding("/", DIRECTORY, False, f"it could not be read: {exc}")
        return PathVerdict(None, (unread,), "posix", engine)
    visit(cur, cur_st, DIRECTORY)
    while todo:
        name = todo.pop(0)
        if name == ".":
            continue
        if name == "..":
            cur = posixpath.dirname(cur)
            try:
                cur_st = lstat_fn(cur)
            except OSError as exc:
                findings.append(ChainFinding(cur, PATH, False, f"it could not be read: {exc}"))
                break
            continue
        child = posixpath.join(cur, name)
        child_st: PosixStat | None = None
        missing: OSError | None = None
        try:
            child_st = lstat_fn(child)
        except OSError as exc:
            missing = exc
        writable = _posix_folder_write_finding(cur, cur_st)
        if writable is not None:
            findings.append(writable)
        elif cur_st.mode & 0o022:
            # A sticky folder others can write. The entry's owner decides who can replace it, so
            # each finding names the entry, never the shared folder: the fix belongs on the entry.
            if isinstance(missing, FileNotFoundError) and (not todo or any(c != "." for c in todo)):
                # The missing-entry rule this function's docstring states.
                findings.append(
                    ChainFinding(
                        child, DIRECTORY if todo else FILE, True, MISSING_ENTRY, unconfirmed=True
                    )
                )
            elif (
                child_st is not None and child_st.uid not in trusted and stat.S_ISLNK(child_st.mode)
            ):
                # A folder or file entry gets the same finding from its own owner test when it is
                # visited.
                findings.append(
                    ChainFinding(
                        child,
                        LINK,
                        True,
                        f"it is owned by uid {child_st.uid}, not root or the engine, and sits in "
                        f"{cur!r}, which others can write to",
                        owner=True,
                    )
                )
        if child_st is None:
            # Checked after the directory, so a writable directory is still reported.
            findings.append(ChainFinding(child, PATH, False, f"it could not be read: {missing}"))
            break
        if stat.S_ISLNK(child_st.mode):
            placed.append((child, LINK, child_st.mode))
            hops += 1
            if hops > MAX_LINK_HOPS:
                findings.append(
                    ChainFinding(
                        child, LINK, False, f"more than {MAX_LINK_HOPS} links were followed"
                    )
                )
                break
            try:
                target = readlink_fn(child)
                if target.startswith("/"):
                    cur, cur_st = "/", lstat_fn("/")
            except OSError as exc:
                findings.append(
                    ChainFinding(child, LINK, False, f"the link could not be read: {exc}")
                )
                break
            todo = _posix_names(target) + todo
            continue
        if stat.S_ISDIR(child_st.mode):
            visit(child, child_st, DIRECTORY)
            cur, cur_st = child, child_st
            continue
        visit(child, child_st, FILE)
        # Independent tests, so an indeterminate finding never hides a definite one. Any name
        # left, ``.`` included, continues past the file: the kernel opens no file through
        # ``file/.``. A finding made here on such a path is unconfirmed (the docstring says why).
        past = bool(todo)
        if past:
            trailing = all(c == "." for c in todo)
            reason = TRAILING_AFTER_A_FILE if trailing else PAST_A_FILE
            findings.append(ChainFinding(child, FILE, False, reason))
        if not stat.S_ISREG(child_st.mode):
            findings.append(
                ChainFinding(child, FILE, True, "it is not a regular file", unconfirmed=past)
            )
        else:
            if child_st.mode & 0o022:
                findings.append(
                    ChainFinding(
                        child,
                        FILE,
                        True,
                        "group or others can write to it",
                        writable=True,
                        unconfirmed=past,
                    )
                )
            if not past:
                regular = child
        break
    else:
        # The components ran out on a directory: the anchor is not a file.
        findings.append(
            ChainFinding(cur, DIRECTORY, True, "the path names a directory, not a file")
        )
    if attached_fn is not None:
        cleared = _overlays_cleared(placed, regular, fstype_fn, attached_fn)
        findings = [
            f
            for f in findings
            if not (f.mount and not f.insecure and f.fstype == OVERLAY and f.path in cleared)
        ]
    found = _dedupe(findings, fold_case=False)
    return PathVerdict(_combine(found), found, "posix", engine, regular)


@dataclass(frozen=True)
class MountLink:
    """What the mount table says a path walk reaches at a mount point: ``mount``, the topmost
    mount there, and ``parent``, the mount it is directly attached to, each as ``(mount point,
    type)``."""

    mount: tuple[str, str]
    parent: tuple[str, str]


#: The one mount type whose finding the overlay rule may clear (:func:`_overlays_cleared`).
OVERLAY = "overlay"


def _overlays_cleared(
    placed: list[tuple[str, str, int]],
    regular: str | None,
    fstype_fn: Callable[[str], tuple[str, str] | None],
    attached_fn: Callable[[str], MountLink | None],
) -> set[str]:
    """The mount points of the overlay mounts whose finding the walk need not keep (follow-up
    to vault BACKLOG #8390 item 31).

    An overlay mount's own owners, modes and contents cannot be vouched for, since a lower layer
    may be on a network file system. An anchor on a mount below it, such as a container's bind
    mount or volume, is not read through the overlay: the overlay holds only the folders above
    the mount point and the name the mount sits on. The kernel refuses to rename, unlink or
    remove a mount point in the mount namespace that holds the mount (``EBUSY``: ``vfs_rename``,
    ``vfs_unlink`` and ``vfs_rmdir`` test ``is_local_mountpoint`` in ``fs/namei.c``). A change a
    network layer makes beneath the overlay does not drop the mount either: the overlay answers
    ``-ESTALE`` from ``ovl_revalidate_real`` (``fs/overlayfs/super.c``), so the lookup fails and
    the overlay dentry the mount sits on is not invalidated, which would have detached it
    (``d_invalidate`` in ``fs/dcache.c``). That fails closed: the anchor cannot be read, not
    replaced. The mount holds the dentry it sits on, and with it every folder above it, so those
    stay in the cache and are not looked up in the layers again. What is left is a process in
    another mount namespace that reaches this overlay and may write the folder holding the mount
    point: at least the container runtime's own host view, which the account running the runtime
    can reach (root, or under rootless Docker or Podman the user that runs it).

    So an overlay finding is cleared only when all of these hold:

    * the walk reached a regular file, and it is not on that overlay;
    * every object the walk reached on the overlay is a directory with no group or other write
      bit, sticky or not, so no link and no file on the overlay is read, and the folder holding
      each mount point can be changed by its owner alone, which the owner test already limits to
      root or the engine;
    * every object the walk reached whose folder is on the overlay, and that is not on the
      overlay itself, is a mount point, and the table shows the walk reaching that mount there,
      directly attached to the overlay mount the walk judged the folder by: not one hidden by a
      later mount, and not one stacked on another mount at the same point;
    * every folder the walk reached on the overlay lies above one of those mount points, so a
      detour through other overlay folders, left again with ``..``, keeps the finding.

    The caller must give ``fstype_fn`` and ``attached_fn`` from one reading of the mount table,
    and should read it again after the walk (:func:`_posix_host_verdict` does). Every other
    finding stands, the owner and write findings on the overlay's folders and the lower mount's
    own findings among them. Any doubt keeps the finding."""
    if regular is None:
        return set()
    home = fstype_fn(regular)
    if home is None:
        return set()
    overlays = {m for obj, _, _ in placed if (m := fstype_fn(obj)) is not None and m[1] == OVERLAY}
    return {
        o[0] for o in overlays if o != home and _crossings_hold(o, placed, fstype_fn, attached_fn)
    }


def _crossings_hold(
    overlay: tuple[str, str],
    placed: list[tuple[str, str, int]],
    fstype_fn: Callable[[str], tuple[str, str] | None],
    attached_fn: Callable[[str], MountLink | None],
) -> bool:
    """The last three conditions of :func:`_overlays_cleared`, for one overlay mount."""
    on_overlay: list[str] = []
    crossings: list[str] = []
    for obj, kind, mode in placed:
        here = fstype_fn(obj)
        if here == overlay:
            if kind != DIRECTORY or mode & 0o022:
                return False
            on_overlay.append(obj)
            continue
        if obj == "/" or fstype_fn(posixpath.dirname(obj)) != overlay:
            continue
        if here is None or here[0] != obj:
            return False
        if attached_fn(obj) != MountLink(here, overlay):
            return False
        crossings.append(obj)
    # Only a folder above a mount point is held by it. A folder the walk passed and left with
    # ``..`` is not, so a network layer could turn it into a link once it leaves the cache.
    return all(
        any(point.startswith(folder.rstrip("/") + "/") for point in crossings)
        for folder in on_overlay
    )


# =================================================================================================
# The host readers
# =================================================================================================


def _mountinfo_lines(text: str) -> list[str]:
    """The lines of a ``/proc/self/mountinfo`` text. The kernel escapes only space, tab, newline
    and backslash in a field, so a line ends at ``\\n`` and nowhere else. ``str.splitlines`` also
    breaks at ``\\r``, ``\\x0b``, ``\\x0c``, ``\\x1c`` to ``\\x1e``, ``\\x85``, U+2028 and U+2029,
    each of which a mount point may hold as it is."""
    return text.split("\n")


def _parse_mountinfo(text: str) -> list[tuple[str, str]]:
    """``(mount point, type)`` per line of ``/proc/self/mountinfo``, octal escapes decoded."""
    return [
        (entry.point, entry.fstype)
        for line in _mountinfo_lines(text)
        if (entry := _mountinfo_line(line, ids=False)) is not None
    ]


def mount_of(path: str, mounts: list[tuple[str, str]]) -> tuple[str, str] | None:
    """The mount holding a link-free absolute path: the longest mount point that prefixes it. The
    last mount listed at a point wins. That is how mounts are usually stacked, but not always: a
    mount tucked under another by propagation is listed after the one that hides it, so this can
    name a mount a path walk does not reach. :func:`visible_mount` reads the table as the kernel
    resolves it."""
    best: tuple[str, str] | None = None
    for point, fstype in mounts:
        inside = point == "/" or path == point or path.startswith(point.rstrip("/") + "/")
        if inside and (best is None or len(point) >= len(best[0])):
            best = (point, fstype)
    return best


@dataclass(frozen=True)
class MountEntry:
    """One line of ``/proc/self/mountinfo``: the mount's id, its parent's id, its mount point and
    its type."""

    mount_id: int
    parent_id: int
    point: str
    fstype: str


def shown_fstype(fstype: str) -> str:
    """``fstype`` as refusal text quotes it: every character outside printable ASCII, and a
    backslash, escaped, so a FUSE subtype the mounter chose cannot carry a control sequence or a
    line break into a start error or the log."""
    return fstype.encode("unicode_escape").decode("ascii")


def _decode_point(point: str) -> str:
    for code in ("\\040", "\\011", "\\012", "\\134"):
        point = point.replace(code, chr(int(code[1:], 8)))
    return point


def _mountinfo_line(line: str, *, ids: bool) -> MountEntry | None:
    """One ``/proc/self/mountinfo`` line, or ``None`` where it cannot be read. With ``ids`` off the
    two ids are not read and are -1, for :func:`_parse_mountinfo`, which reads only points and
    types.

    Fields are split at a literal space only, the one byte the kernel puts between them, so a
    field keeps every other byte, Unicode whitespace such as a no-break space included. At least
    these lines cannot be read: an empty field before the separator, which the kernel never
    writes; an empty type; and, with ``ids`` on, an id that is not ASCII digits. A type of any
    other characters is read as it is, since a FUSE subtype is the mounter's choice: dropping
    such a line would let a FUSE mount pass unjudged, and refusing the table would leave every
    type unknown. So a type is not safe to print as it is: the anchor check's text escapes it
    with :func:`shown_fstype`, and ``restricted_file`` names such a type only as network or FUSE.
    An empty field after the type is read, as the kernel writes one for an empty source."""
    head, sep, tail = line.partition(" - ")
    fields = head.split(" ")
    fstype = tail.split(" ")[0]
    if not sep or len(fields) < 5 or "" in fields or not fstype:
        return None
    mount_id = parent_id = -1
    if ids:
        if not all(f.isascii() and f.isdigit() for f in fields[:2]):
            return None
        mount_id, parent_id = int(fields[0]), int(fields[1])
    return MountEntry(mount_id, parent_id, _decode_point(fields[4]), fstype)


def parse_mount_tree(text: str) -> list[MountEntry] | None:
    """Every line of a ``/proc/self/mountinfo`` text as a :class:`MountEntry`, or ``None`` if any
    line cannot be read: a line left out could be the mount that hides another."""
    tree: list[MountEntry] = []
    for line in _mountinfo_lines(text):
        if not line:  # the piece after the last newline; a line of other whitespace is unreadable
            continue
        entry = _mountinfo_line(line, ids=True)
        if entry is None:
            return None
        tree.append(entry)
    return tree or None


def _top_of_stack(mount: MountEntry, tree: list[MountEntry]) -> MountEntry | None:
    """The mount a walk reaches at ``mount``'s point: the last one stacked on it there, or
    ``None`` where two mounts claim the same place, or where the stack never ends, which only a
    table with repeated mount ids can give."""
    for _ in range(len(tree) + 1):
        # A self-parented root mount, which visible_mount admits, is not stacked on itself.
        above = [
            m
            for m in tree
            if m.parent_id == mount.mount_id
            and m.mount_id != mount.mount_id
            and m.point == mount.point
        ]
        if not above:
            return mount
        if len(above) > 1:
            return None
        mount = above[0]
    return None


def visible_mount(path: str, tree: list[MountEntry]) -> MountEntry | None:
    """The mount a path walk reaches for the link-free absolute ``path``, found as the kernel
    finds it: from the root mount down, each mount attached to the one reached so far at the
    next folder on the path, and the top of each stack. ``None`` where the table does not settle
    it: no single root mount, or two mounts that claim the same place."""
    ids = {m.mount_id for m in tree}
    roots = [
        m for m in tree if m.point == "/" and (m.parent_id not in ids or m.parent_id == m.mount_id)
    ]
    if len(roots) != 1:
        return None
    cur = _top_of_stack(roots[0], tree)
    prefix = ""
    for name in (c for c in path.split("/") if c):
        if cur is None:
            return None
        prefix = f"{prefix}/{name}"
        below = [m for m in tree if m.parent_id == cur.mount_id and m.point == prefix]
        if len(below) > 1:
            return None
        if below:
            cur = _top_of_stack(below[0], tree)
    return cur


def mount_link(path: str, tree: list[MountEntry]) -> MountLink | None:
    """The :class:`MountLink` at ``path``, where the table shows a path walk reaching a mount
    whose point is ``path`` and that is directly attached to the mount the walk reaches at the
    folder holding it; ``None`` otherwise, a mount stacked on another at that point included."""
    if path == "/":
        return None
    mount = visible_mount(path, tree)
    parent = visible_mount(posixpath.dirname(path), tree)
    if mount is None or parent is None or mount.point != path:
        return None
    if mount.parent_id != parent.mount_id:
        return None
    return MountLink((mount.point, mount.fstype), (parent.point, parent.fstype))


def _read_mountinfo() -> str | None:
    """The table's text, decoded as the walk's own paths are (``os.fsdecode``), so a mount point
    that is not valid UTF-8 still matches the path ``lstat`` and ``readlink`` give."""
    try:
        with open("/proc/self/mountinfo", "rb") as fh:
            return os.fsdecode(fh.read())
    except OSError:
        return None


def read_mounts() -> list[tuple[str, str]] | None:
    """This process's mounts as ``(mount point, type)``, from ``/proc/self/mountinfo``, or ``None``
    where that table cannot be read: not Linux, or no ``/proc``."""
    text = _read_mountinfo()
    return None if text is None else _parse_mountinfo(text)


def _table_readers(
    text: str | None,
) -> tuple[Callable[[str], tuple[str, str] | None], Callable[[str], MountLink | None] | None]:
    """The type and attachment readers over one reading of the table. A path's type is that of
    the mount a walk reaches (:func:`visible_mount`), or unknown where the table does not settle
    it, so a mount tucked under another or listed out of order is not typed by the longest
    prefix. A table with a line that cannot be read, or no table, leaves every type unknown, so
    every object answers indeterminate for its type: a line left out could be any mount."""
    tree = None if text is None else parse_mount_tree(text)
    if tree is None:
        return (lambda p: None), None
    found = tree

    def typed(p: str) -> tuple[str, str] | None:
        mount = visible_mount(p, found)
        return None if mount is None else (mount.point, mount.fstype)

    return typed, lambda p: mount_link(p, found)


def _posix_host_verdict(path: str) -> PathVerdict:
    text = _read_mountinfo()

    def lstat_fn(p: str) -> PosixStat:
        st = os.lstat(p)
        return PosixStat(st.st_uid, st.st_mode)

    geteuid = getattr(os, "geteuid", None)
    euid = geteuid() if geteuid is not None else -1

    def walk(table: str | None, *, clear: bool) -> PathVerdict:
        fstype_fn, attached_fn = _table_readers(table)
        return posix_path_verdict(
            path,
            cwd=os.getcwd,
            euid=euid,
            lstat_fn=lstat_fn,
            readlink_fn=os.readlink,
            fstype_fn=fstype_fn,
            attached_fn=attached_fn if clear else None,
        )

    verdict = walk(text, clear=False)
    if verdict.ok is not None or not any(f.fstype == OVERLAY for f in verdict.findings):
        return verdict
    cleared = walk(text, clear=True)
    if cleared.ok is not True:
        return cleared
    # The overlay rule settled the anchor. If a mount came or went while the walk ran, the walk
    # may have read objects the table placed elsewhere, such as the overlay under a mount just
    # removed, so walk again against the new reading without the rule.
    again = _read_mountinfo()
    return cleared if again == text else walk(again, clear=False)


_IO_REPARSE_TAG_MOUNT_POINT = 0xA0000003  # a junction or a volume mount point
_IO_REPARSE_TAG_SYMLINK = 0xA000000C
_NAME_SURROGATE_BIT = 0x20000000  # IsReparseTagNameSurrogate: the tag stands for another name


def _win_probe(path: str) -> tuple[str, str | None]:
    """Kind of one path, without following it.

    Python's ``lstat`` does not follow a name-surrogate reparse point, and follows every other kind,
    as the file system does. Junctions and symbolic links are read and spliced in. Any other name
    surrogate, such as a container layer link, raises, and the walk answers indeterminate: it stands
    for another path this check cannot read, so the folders around that path would go unchecked."""
    st = os.lstat(path)
    tag = getattr(st, "st_reparse_tag", 0)
    if tag in (_IO_REPARSE_TAG_MOUNT_POINT, _IO_REPARSE_TAG_SYMLINK):
        return LINK, os.readlink(path)
    if tag & _NAME_SURROGATE_BIT:
        raise OSError(f"it is a reparse point (tag 0x{tag:08x}) this check does not follow")
    return (DIRECTORY if stat.S_ISDIR(st.st_mode) else FILE), None


@dataclass(frozen=True)
class WinHost:
    """The Windows readers for this host, as :func:`windows_path_verdict` takes them."""

    read_security: Callable[[str, str], WinSecurity]
    volume_cause: Callable[[str], str | None]
    engine_sid: str | None
    admin_member: Callable[[str], bool | None]
    drive_target: Callable[[str], str | None]


def windows_host_readers() -> WinHost:
    """Build the in-process Windows readers. Every object, links included, is opened with
    ``FILE_FLAG_OPEN_REPARSE_POINT`` and read with ``GetSecurityInfo``, so a link's own owner and
    DACL are what get read, not its target's. The handle asks for READ_CONTROL and nothing else.

    ctypes stays behind the platform guard so mypy and lint pass on the Linux CI leg, as
    ``_assert_safe_config_source_windows`` in ``config/wiring.py`` does."""
    if sys.platform != "win32":  # pragma: no cover - guard for the type checker on POSIX
        raise OSError("the Windows reader runs only on Windows")
    import ctypes
    from ctypes import wintypes

    from messagefoundry import win32_sid

    # The SID, account and token prototypes this reader uses are shared with config/wiring.py's.
    advapi32, kernel32 = win32_sid.sid_libraries()
    pvoid_p = ctypes.POINTER(ctypes.c_void_p)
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
    kernel32.GetDriveTypeW.restype = wintypes.UINT
    kernel32.GetDriveTypeW.argtypes = [wintypes.LPCWSTR]
    kernel32.GetVolumeInformationW.restype = wintypes.BOOL
    kernel32.GetVolumeInformationW.argtypes = [
        wintypes.LPCWSTR,
        wintypes.LPWSTR,
        wintypes.DWORD,
        ctypes.POINTER(wintypes.DWORD),
        ctypes.POINTER(wintypes.DWORD),
        ctypes.POINTER(wintypes.DWORD),
        wintypes.LPWSTR,
        wintypes.DWORD,
    ]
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
    invalid_handle = wintypes.HANDLE(-1).value

    def sid_text(sid_ptr: int | None) -> str | None:
        return win32_sid.sid_text(advapi32, kernel32, sid_ptr)

    def win_error(code: int) -> str:
        return f"Win32 error {code} ({ctypes.FormatError(code).strip()})"

    def read_security(obj: str, _kind: str) -> WinSecurity:
        handle = kernel32.CreateFileW(
            obj,
            0x00020000,  # READ_CONTROL
            0x00000007,  # FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE
            None,
            3,  # OPEN_EXISTING
            0x02000000 | 0x00200000,  # FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT
            None,
        )
        if handle is None or handle == invalid_handle:
            return WinSecurity(None, (), win_error(ctypes.get_last_error()))
        owner_ptr = ctypes.c_void_p()
        dacl_ptr = ctypes.c_void_p()
        sd_ptr = ctypes.c_void_p()
        try:
            rc = advapi32.GetSecurityInfo(
                handle,
                1,  # SE_FILE_OBJECT
                0x00000001 | 0x00000004,  # OWNER | DACL
                ctypes.byref(owner_ptr),
                None,
                ctypes.byref(dacl_ptr),
                None,
                ctypes.byref(sd_ptr),
            )
        finally:
            kernel32.CloseHandle(handle)
        if rc != 0:
            return WinSecurity(None, (), win_error(rc))
        try:
            owner = sid_text(owner_ptr.value)
            if not dacl_ptr.value:
                return WinSecurity(owner, None)
            # Copy exactly the DACL's own AclSize bytes, from offset 2, and walk the copy, so no
            # entry's size can carry a read past the DACL.
            acl_size = ctypes.cast(dacl_ptr.value + 2, ctypes.POINTER(wintypes.WORD))[0]
            acl = ctypes.create_string_buffer(ctypes.string_at(dacl_ptr.value, acl_size), acl_size)
            walk = dacl_entries(acl.raw)
            # Every entry the reader can read goes back with the first reason, so a definite grant
            # among them is still judged (evaluate_windows_object).
            aces, reason = dacl_aces(walk, lambda offset: sid_text(ctypes.addressof(acl) + offset))
            return WinSecurity(owner, aces, reason, walk.malformed, reason is not None)
        finally:
            if sd_ptr.value:
                kernel32.LocalFree(sd_ptr)

    def volume_cause(root: str) -> str | None:
        drive_type = kernel32.GetDriveTypeW(root)
        if drive_type == 4:  # DRIVE_REMOTE
            return "it is a network drive, whose permissions this host cannot read"
        if drive_type in (0, 1):  # DRIVE_UNKNOWN, DRIVE_NO_ROOT_DIR
            return f"the type of this volume could not be read (drive type {drive_type})"
        fs_name = ctypes.create_unicode_buffer(64)
        if not kernel32.GetVolumeInformationW(root, None, 0, None, None, None, fs_name, 64):
            return f"its file system could not be read: {win_error(ctypes.get_last_error())}"
        if fs_name.value.upper() not in ("NTFS", "REFS"):
            return f"it is a {fs_name.value} volume, whose permissions this check does not read"
        return None

    def administrators_name() -> str | None:
        # NetLocalGroupGetMembers takes a NAME, and the group's name is localized.
        sid_ptr = ctypes.c_void_p()
        if not advapi32.ConvertStringSidToSidW(ADMINISTRATORS_SID, ctypes.byref(sid_ptr)):
            return None
        try:
            name_len = wintypes.DWORD(0)
            domain_len = wintypes.DWORD(0)
            use = ctypes.c_int(0)
            advapi32.LookupAccountSidW(
                None,
                sid_ptr,
                None,
                ctypes.byref(name_len),
                None,
                ctypes.byref(domain_len),
                ctypes.byref(use),
            )
            if name_len.value == 0:
                return None
            name = ctypes.create_unicode_buffer(name_len.value)
            domain = ctypes.create_unicode_buffer(max(domain_len.value, 1))
            if not advapi32.LookupAccountSidW(
                None,
                sid_ptr,
                name,
                ctypes.byref(name_len),
                domain,
                ctypes.byref(domain_len),
                ctypes.byref(use),
            ):
                return None
            return name.value
        finally:
            if sid_ptr:
                kernel32.LocalFree(sid_ptr)

    def unresolved(members: set[str], why: str) -> tuple[frozenset[str], bool]:
        # Every early exit comes through here, so the operator sees WHY a grantee or owner came
        # out "could not be settled". The SIDs already read still answer yes: membership is
        # monotone, so only a no is withheld.
        log.warning(
            "the trust-anchor path check could not read the local Administrators members (%s); a "
            "principal it cannot place is reported as indeterminate",
            why,
        )
        return frozenset(members), False

    def administrators_members() -> tuple[frozenset[str], bool]:
        """Direct member SIDs of local Administrators, and whether the read was complete. Level 0
        returns SIDs only, so the lookup stays on the local SAM and never waits on a domain
        controller. A nested domain group is therefore not seen, as in the config guard."""
        try:
            netapi32 = ctypes.WinDLL("netapi32", use_last_error=True)
        except OSError as exc:
            return unresolved(set(), f"netapi32 could not be loaded: {exc}")
        netapi32.NetLocalGroupGetMembers.restype = wintypes.DWORD
        netapi32.NetLocalGroupGetMembers.argtypes = [
            wintypes.LPCWSTR,
            wintypes.LPCWSTR,
            wintypes.DWORD,
            pvoid_p,
            wintypes.DWORD,
            ctypes.POINTER(wintypes.DWORD),
            ctypes.POINTER(wintypes.DWORD),
            pvoid_p,
        ]
        netapi32.NetApiBufferFree.restype = wintypes.DWORD
        netapi32.NetApiBufferFree.argtypes = [ctypes.c_void_p]
        group = administrators_name()
        if group is None:
            return unresolved(set(), "BUILTIN\\Administrators could not be resolved to its name")
        members: set[str] = set()
        resume = ctypes.c_void_p(0)
        for _page in range(64):  # a termination guard, not a size limit
            buf = ctypes.c_void_p()
            read = wintypes.DWORD(0)
            total = wintypes.DWORD(0)
            rc = netapi32.NetLocalGroupGetMembers(
                None,
                group,
                0,
                ctypes.byref(buf),
                0xFFFFFFFF,  # MAX_PREFERRED_LENGTH
                ctypes.byref(read),
                ctypes.byref(total),
                ctypes.byref(resume),
            )
            if rc not in (0, 234):  # NERR_Success, ERROR_MORE_DATA
                return unresolved(members, f"NetLocalGroupGetMembers returned status {rc}")
            try:
                entries = ctypes.cast(buf, pvoid_p)
                for i in range(read.value):
                    member = sid_text(entries[i])
                    if member is None:
                        return unresolved(members, "a member SID could not be read")
                    members.add(member)
            finally:
                if buf:
                    netapi32.NetApiBufferFree(buf)
            if rc == 234:
                if read.value == 0:
                    return unresolved(members, "NetLocalGroupGetMembers made no progress")
                continue
            return frozenset(members), read.value >= total.value
        return unresolved(members, "the enumeration did not finish in 64 pages")

    cache: list[tuple[frozenset[str], bool]] = []

    def admin_member(sid: str) -> bool | None:
        if not cache:
            cache.append(administrators_members())
        members, complete = cache[0]
        if sid in members:
            return True  # a SID found in a partial read is still a member
        return False if complete else None

    engine_sid = win32_sid.process_user_sid(advapi32, kernel32)
    return WinHost(read_security, volume_cause, engine_sid, admin_member, query_drive_target)


def _windows_host_verdict(path: str) -> PathVerdict:
    host = windows_host_readers()
    return windows_path_verdict(
        path,
        cwd=os.getcwd,
        probe=_win_probe,
        read_security=host.read_security,
        volume_cause=host.volume_cause,
        trust=WinTrust(host.engine_sid, host.admin_member),
        drive_target=host.drive_target,
    )


def anchor_path_verdict(path: str | os.PathLike[str]) -> PathVerdict:
    """Check the resolution chain of the anchor at ``path`` on this host. READ-ONLY: it opens each
    object for READ_CONTROL on Windows and calls ``lstat`` on POSIX, and changes nothing."""
    text = os.fspath(path)
    try:
        if sys.platform == "win32":
            return _windows_host_verdict(text)
        return _posix_host_verdict(text)
    except OSError as exc:
        # Per-object read failures are findings already. What reaches here stopped the check as a
        # whole: a working directory that was deleted, for a relative anchor, or a system DLL that
        # would not load. That is "could not tell", which warns and audits; it must not crash a
        # startup or a reload the file arm would have let through.
        platform = "windows" if sys.platform == "win32" else "posix"
        unrun = ChainFinding(text, PATH, False, f"the path check could not run: {exc}")
        return PathVerdict(None, (unrun,), platform)
