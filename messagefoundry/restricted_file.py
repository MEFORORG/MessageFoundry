# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""Files that hold key material: restricted in the call that creates them, and checked before use.

Two entry points, and both fail closed (vault BACKLOG #2601):

* :func:`write_restricted_file` creates a file that is restricted from its first moment and refuses
  to replace one that exists. Its access list is read back before a single byte is written. A file
  that could not be created that way is never left behind, and there is no fallback to writing the
  file first and tightening it afterwards.
* :func:`broad_access_problem` answers, before a key file is used, whether a known broad group or
  an application package (Windows), or a group or other mode bit (POSIX), lets an account read it
  or change it, whether it is a link, whether a link above it is one an account the check does
  not trust can change, and whether the directory holding it lets
  such a group or package (Windows) or a group or other account (POSIX) replace it. On POSIX it
  also asks whether an account other than the engine's own or root owns the file, and on Windows
  whether a broad group does. Its own docstring is the record of the rest.

:func:`key_file_handle_problem` is the stricter Windows read check the key custody reads use: the
owner and the exact list, read through the open handle.

Beside them, :func:`unlink_generated` removes a key or certificate file the engine wrote, riding out
the brief Windows hold another process puts on such a file (:func:`ride_out_a_held_file`). It sits
here so the `cert` commands, which write through this module, need not import the API TLS module.
:func:`replace_generated` is its twin for a replace. The config editors use both on files that hold
no key, because a hold looks the same there.

``store._secure_file`` is the other mechanism, and it is for files that hold no key: it tightens a
file that already exists and only logs when it cannot. A file that holds a key must never have that
as its only protection.

**Windows.** The access list is attached in the ``CreateFileW`` call itself, as a protected list
(no inheritance from the directory) naming SYSTEM, Administrators, the creating account unless the
caller turns that off, and each account granted read. That is the set ``scripts/service/install-service.ps1`` leaves on the data
directory. SYSTEM and Administrators already reach every file on the host, so naming them adds no
one. ``CREATE_NEW`` with ``FILE_FLAG_OPEN_REPARSE_POINT`` refuses a name that is already taken,
whether by a file or by a link.

**POSIX.** ``O_CREAT | O_EXCL`` with mode ``0o600``, which also refuses an existing name or link.
On Linux, a POSIX access control list the new file inherits from a default list on its directory is
removed before a byte is written, and its absence read back, so the file's mode is its whole access
(:func:`posix_access_acl`).

All ``ctypes`` work sits behind ``sys.platform`` guards, so the module imports on every platform and
type-checks on the Linux CI leg (mirrors :mod:`messagefoundry.secrets_dpapi`).
"""

from __future__ import annotations

import errno
import functools
import ipaddress
import ntpath
import os
import re
import stat
import sys
import time
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, replace
from pathlib import Path
from types import MappingProxyType
from typing import TYPE_CHECKING, Any, Final

from messagefoundry.auth.anchor_path import (
    _DEVICE_PATH,
    _GRANTING_ACE_TYPES,
    _SHARED_SERVICE_SIDS,
    ACCESS_ALLOWED_ACE_TYPE,
    ADMINISTRATORS_SID,
    DIRECTORY,
    LINK,
    PATH,
    SHARE_CAUSE,
    SYSTEM_SID,
    ChainFinding,
    PathVerdict,
    PosixStat,
    WalkCause,
    WinHost,
    WinSecurity,
    WinTrust,
    _drive_relative,
    _strip_win_prefix,
    _win_probe,
    describe_sid,
    evaluate_windows_object,
    mount_of,
    posix_path_verdict,
    read_mounts,
    windows_chain,
    windows_host_readers,
)
from messagefoundry.win32_sid import copy_dacl, dacl_aces, dacl_entries

if TYPE_CHECKING:
    from messagefoundry.config.wiring import _WinPathSecurity

__all__ = [
    "DELETE_ACCESS",
    "LINUX_CREDENTIAL_FILE_SYSTEMS",
    "LINUX_HOST_FILE_SYSTEMS",
    "MOUNT_TABLE_INCOMPLETE",
    "MOUNT_TABLE_UNREAD",
    "MOUNT_TABLE_UNSETTLED",
    "WINERROR_ACCESS_DENIED",
    "WINERROR_SHARING_VIOLATION",
    "OwnerRefused",
    "RestrictedFileError",
    "UncheckedProblem",
    "administrators_enabled",
    "broad_access_problem",
    "can_add_a_file",
    "custody_account_problem",
    "custody_engine_problem",
    "custody_non_local_account_problem",
    "delete_through_handle",
    "handle_access_problem",
    "handoff_grantee_problem",
    "key_directory_volume_problem",
    "key_file_handle_problem",
    "linux_file_system_problem",
    "linux_file_system_refusal",
    "linux_file_system_type",
    "local_account_domain_sid",
    "lookup_account_name",
    "lookup_sid_kind",
    "names_another_path",
    "open_unfollowed_for_read",
    "posix_access_acl",
    "replace_generated",
    "resolve_sid",
    "ride_out_a_held_file",
    "unlink_generated",
    "windows_reparse_problem",
    "write_restricted_file",
]


class RestrictedFileError(OSError):
    """A file could not be created restricted, or what was created did not read back as asked.

    An ``OSError`` so a caller that already treats a failed write as fatal treats this the same way.
    The message never carries the bytes that were to be written."""


# --- the access list a new file carries (Windows) -------------------------------------------------

#: FILE_ALL_ACCESS and FILE_GENERIC_READ, as the SDDL rights ``FA`` and ``FR`` store them in an ACE,
#: and FILE_GENERIC_READ with DELETE (``FRSD``): the handoff's grant, so the service that reads it
#: can delete it through the handle it read it with (the key custody draft, rule 3 step 2).
_FULL_ACCESS = 0x001F01FF
_READ_ACCESS = 0x00120089
DELETE_ACCESS = 0x00010000
_READ_DELETE_ACCESS = _READ_ACCESS | DELETE_ACCESS
_SDDL_RIGHT: Mapping[int, str] = {
    _FULL_ACCESS: "FA",
    _READ_ACCESS: "FR",
    _READ_DELETE_ACCESS: "FRSD",
}


def _expected_access(
    creator_sid: str,
    read_sids: Sequence[str],
    *,
    creator_access: bool = True,
    read_delete: bool = False,
) -> dict[str, int]:
    """The whole access list of a new file, as SID to access mask, in the order it is written.

    Full control for SYSTEM, Administrators and the creating account (not the creating account when
    ``creator_access`` is off); read for each account in ``read_sids``, and with ``read_delete``
    read and delete. An account already holding full control keeps it and gets no second entry."""
    access = {SYSTEM_SID: _FULL_ACCESS, ADMINISTRATORS_SID: _FULL_ACCESS}
    if creator_access:
        access.setdefault(creator_sid, _FULL_ACCESS)
    for sid in read_sids:
        access.setdefault(sid, _READ_DELETE_ACCESS if read_delete else _READ_ACCESS)
    return access


def _protected_sddl(access: Mapping[str, int]) -> str:
    """The access list as SDDL: protected (``P``), one explicit allow entry per account."""
    return "D:P" + "".join(f"(A;;{_SDDL_RIGHT[mask]};;;{sid})" for sid, mask in access.items())


#: Accounts a key custody file is never kept for: SYSTEM, LOCAL SERVICE and NETWORK SERVICE. Every
#: service that runs as LOCAL SERVICE or NETWORK SERVICE holds that account, and SYSTEM is the
#: operating system's own, so a key bound to one is open to all of them. SYSTEM also already holds
#: full control in every custody list, so a grant to it would collapse into that entry and the
#: list would name no engine account at all. Refused unconditionally: as the handoff's grantee and
#: as the account the engine runs as, for the handoff and the host file alike.
_CUSTODY_REFUSED_SIDS = frozenset({SYSTEM_SID, *_SHARED_SERVICE_SIDS})


def custody_account_problem(sid: str | None) -> str | None:
    """Why a key custody file must not be kept for the account ``sid``, or ``None``.

    ``None`` for ``sid`` (an account that could not be read) is a problem too. Kept free of ctypes so
    the decision is testable on every platform."""
    if sid is None:
        return (
            "the account could not be read, so it cannot be shown to be one the engine alone "
            "runs as"
        )
    if sid in _CUSTODY_REFUSED_SIDS:
        return (
            f"{describe_sid(sid)} is an account many services share or the operating system's "
            "own, and a key custody file is kept for an account the engine alone runs as, such "
            "as a virtual service account (S-1-5-80-...)"
        )
    return None


#: SID_NAME_USE SidTypeUser and SidTypeComputer: one account each (a group managed service
#: account, at least, may answer either).
_ONE_ACCOUNT_KINDS = frozenset({1, 9})
#: The SID_NAME_USE an account NAME may resolve to in a key-file read grant: a user (1), a
#: well-known account (5), which is how SYSTEM and a virtual service account resolve, or a computer
#: account (9), which is at least how a group managed service account may answer, so a plain
#: computer account passes too. A group, an alias or a bare domain is refused: a bare domain SID is
#: one no token carries, so the grant would reach nobody. Kept apart from the handoff's
#: ``_ONE_ACCOUNT_KINDS``: the two gates have different callers and may change apart.
_GRANT_NAME_KINDS = frozenset({1, 5, 9})
#: The SID_NAME_USE an owner NAME may resolve to: a user or a well-known account. An owner of a
#: kind in :data:`_OWNER_BY_SID_KINDS` is named by its SID.
_OWNER_NAME_KINDS = frozenset({1, 5})
#: SidTypeDeletedAccount, SidTypeInvalid and SidTypeUnknown: a name that resolves to no live account.
_NOT_A_LIVE_ACCOUNT_KINDS = frozenset({6, 7, 8})
#: SidTypeGroup, SidTypeAlias and SidTypeComputer: an owner of one of these kinds can hold a file,
#: so an owner NAME of that kind is refused with advice to name it by its SID. A domain (3), a
#: label (10) or a logon session (11) is no owner to name, so its refusal gives no such advice.
_OWNER_BY_SID_KINDS = frozenset({2, 4, 9})
_SID_TYPE_NAMES: Mapping[int, str] = MappingProxyType(
    {
        1: "a user account",
        2: "a group",
        3: "a domain",
        4: "an alias",
        5: "a well-known group",
        6: "a deleted account",
        7: "an invalid account",
        8: "an unknown account",
        9: "a computer account",
        10: "a label",
        11: "a logon session",
    }
)


def _sid_kind_text(kind: int) -> str:
    """What a SID_NAME_USE ``kind`` is, in words, for a refusal."""
    return _SID_TYPE_NAMES.get(kind, f"an account of kind {kind}")


def _name_kind_problem(principal: str, kind: int, *, as_owner: bool) -> str | None:
    """Why the account NAME ``principal``, which Windows resolved to SID_NAME_USE ``kind``, may not
    be a key file's read grant (or, with ``as_owner``, its owner), or ``None`` when it may. The
    admitted kinds are :data:`_GRANT_NAME_KINDS` and :data:`_OWNER_NAME_KINDS`. Kept free of ctypes
    so the decision is testable on every platform."""
    if kind in (_OWNER_NAME_KINDS if as_owner else _GRANT_NAME_KINDS):
        return None
    what = _sid_kind_text(kind)
    if kind in _NOT_A_LIVE_ACCOUNT_KINDS:
        # Its SID literal would be taken as given, so do not point the operator at one.
        return f"Windows resolves {principal!r} to {what}, not a live account; name one that exists"
    if as_owner:
        if kind in _OWNER_BY_SID_KINDS:
            return (
                f"Windows resolves {principal!r} to {what}, not a user or well-known account; name "
                "an owner that is a group, an alias or a computer account by its SID"
            )
        return (
            f"Windows resolves {principal!r} to {what}, not a user or well-known account; name a "
            "user or well-known account as the owner"
        )
    return (
        f"Windows resolves {principal!r} to {what}, and a key file is granted by name only to a "
        "user account, a computer account, or a name Windows reports as well-known, such as "
        "SYSTEM or a virtual service account, less at least the known broad groups. Name the "
        "one account the engine runs as, such as a virtual service account or a group managed "
        "service account"
    )


def handoff_grantee_problem(sid: str, kind_of: Callable[[str], int | None]) -> str | None:
    """Why the account ``sid`` must not be granted a handoff, or ``None`` when it may.
    ``kind_of`` answers a SID's SID_NAME_USE, ``None`` when Windows maps it to no account
    (:func:`lookup_sid_kind`); it is asked only once the checks that need no lookup have passed.

    The grantee must be ONE account. SYSTEM, LOCAL SERVICE and NETWORK SERVICE are refused first
    (:func:`custody_account_problem`), then an application package. One service's own SID
    (``store.store._SERVICE_SID``, S-1-5-80 and five sub-authorities) passes without a lookup:
    Windows reports it as a well-known group, or maps it to nothing before the service is
    installed. Anything else must be a user account or a computer account, as at least a group
    managed service account may answer; a group, an alias, a domain or any other kind is refused,
    and so is a SID Windows maps to nothing, since that may be a domain group whose controller did
    not answer. Kept free of ctypes so the decision is testable on every platform."""
    from messagefoundry.store.store import _SERVICE_SID

    shared = custody_account_problem(sid)
    if shared is not None:
        return shared
    if _is_package_sid(sid):
        return f"the application package {sid} is not the account the service runs as"
    if _SERVICE_SID.fullmatch(sid):
        return None
    kind = kind_of(sid)
    if kind in _ONE_ACCOUNT_KINDS:
        return None
    what = "no account" if kind is None else _sid_kind_text(kind)
    return (
        f"Windows maps {describe_sid(sid)} to {what}, not to one account, and a handoff is granted "
        "to the one account the service runs as, such as a user account or a virtual service "
        "account (S-1-5-80-...)"
    )


def lookup_sid_kind(sid: str) -> int | None:
    """The SID_NAME_USE ``LookupAccountSidW`` reports for ``sid``, or ``None`` when it maps the SID
    to no account (ERROR_NONE_MAPPED). Raises :class:`RestrictedFileError` for any other failure.
    Windows only."""
    if sys.platform != "win32":  # pragma: no cover - guard for the type checker on POSIX
        raise RestrictedFileError("an account's kind is read on Windows only")
    import ctypes
    from ctypes import wintypes

    advapi32, kernel32 = _sid_libraries()
    pointer = ctypes.c_void_p()
    if not advapi32.ConvertStringSidToSidW(sid, ctypes.byref(pointer)):
        raise RestrictedFileError(f"the account {sid} could not be read as a SID")
    try:
        name_size, domain_size = wintypes.DWORD(0), wintypes.DWORD(0)
        use = ctypes.c_int(0)
        # Sizing probe: fails by design and fills the two lengths, or says the SID maps to nothing.
        advapi32.LookupAccountSidW(
            None,
            pointer,
            None,
            ctypes.byref(name_size),
            None,
            ctypes.byref(domain_size),
            ctypes.byref(use),
        )
        name = ctypes.create_unicode_buffer(max(name_size.value, 1))
        domain = ctypes.create_unicode_buffer(max(domain_size.value, 1))
        if advapi32.LookupAccountSidW(
            None,
            pointer,
            name,
            ctypes.byref(name_size),
            domain,
            ctypes.byref(domain_size),
            ctypes.byref(use),
        ):
            return int(use.value)
        error = ctypes.get_last_error()
    finally:
        kernel32.LocalFree(pointer)
    if error == 1332:  # ERROR_NONE_MAPPED
        return None
    raise RestrictedFileError(f"the account {sid} could not be looked up (Win32 error {error})")


def custody_engine_problem(engine_sid: str | None) -> str | None:
    """Why the engine, running as ``engine_sid``, may keep no key custody file, or ``None``: the
    one refusal both the custody writers and :func:`key_file_handle_problem` give."""
    problem = custody_account_problem(engine_sid)
    return None if problem is None else f"the engine's own account is refused: {problem}"


#: The head every account of a Windows account domain shares.
_ACCOUNT_DOMAIN_HEAD = "S-1-5-21-"


def custody_non_local_account_problem(sid: str, local_domain_sid: str | None) -> str | None:
    """Why the account ``sid`` is not one local to this host, or ``None`` when it is: a virtual
    service account (S-1-5-80-...), or an account of this host's own account domain
    ``local_domain_sid`` (a local user).

    Everything else reads as not local, at least a domain user, a group managed service account
    and a computer account. The key custody design refuses those under ``enforce`` and names them as
    a loosening outside it until its slice S8; whether a gMSA tier is offered at all is the owner's
    open question 8, which this does not decide. ``local_domain_sid`` of ``None`` (it could not be
    read) reads every account-domain SID as not local, so an unreadable host fails closed. SYSTEM
    and the shared service accounts are :func:`custody_account_problem`'s, refused before this is
    asked. Kept free of ctypes so the decision is testable on every platform."""
    from messagefoundry.store.store import _SERVICE_SID

    upper = sid.upper()
    if _SERVICE_SID.fullmatch(upper):  # one service's own SID, never NT SERVICE\ALL SERVICES
        return None
    if local_domain_sid is not None and upper.startswith(_ACCOUNT_DOMAIN_HEAD):
        domain, _, rid = upper.rpartition("-")
        if rid.isdigit() and domain == local_domain_sid.upper():
            return None
    return (
        f"{describe_sid(sid)} is not an account of this host: it is not a virtual service account "
        "(S-1-5-80-...) and not a local user, so it may be a domain user, a group managed service "
        "account or a computer account, whose key every holder of that domain identity can open"
    )


@functools.cache
def local_account_domain_sid() -> str | None:
    """The SID of this host's own account domain, the head every local user's SID shares, or
    ``None`` when it cannot be read. Windows only: ``None`` elsewhere. Read once per process: the
    host's account domain does not change under a running engine."""
    if sys.platform != "win32":
        return None
    import ctypes
    from ctypes import wintypes

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.GetComputerNameW.argtypes = [wintypes.LPWSTR, ctypes.POINTER(wintypes.DWORD)]
    kernel32.GetComputerNameW.restype = wintypes.BOOL
    size = wintypes.DWORD(64)
    name = ctypes.create_unicode_buffer(size.value)
    if not kernel32.GetComputerNameW(name, ctypes.byref(size)):
        return None
    found = lookup_account_name(name.value)
    if found is None:
        return None
    sid, use = found
    # SidTypeDomain: the host's account domain itself. A domain controller answers its own computer
    # account instead, and has no local accounts: its account domain is the domain's, so None, and
    # every account reads as not local there.
    return sid if use == 3 else None


# --- the read check, before a key file is used ----------------------------------------------------

#: Rights that let their holder read the file, change it, or give itself the right to. Reading
#: discloses the key. Changing it matters as much: a machine-scope DPAPI blob can be built by any
#: account on the host, so an account that can replace the file can substitute a key it knows.
_REACH_MASK = (
    0x00000001  # FILE_READ_DATA
    | 0x00000002  # FILE_WRITE_DATA
    | 0x00000004  # FILE_APPEND_DATA
    | DELETE_ACCESS
    | 0x00040000  # WRITE_DAC
    | 0x00080000  # WRITE_OWNER
    | 0x10000000  # GENERIC_ALL
    | 0x40000000  # GENERIC_WRITE
    | 0x80000000  # GENERIC_READ
)

#: The same, for a DIRECTORY that holds key or secret files: also FILE_DELETE_CHILD, which lets its
#: holder delete any file in the directory whatever that file's own access list says. Deleting a
#: secret file can send its setting back to a less protected source (vault BACKLOG #2595).
_DIRECTORY_REACH_MASK = _REACH_MASK | 0x00000040  # FILE_DELETE_CHILD

#: Rights on the directory that HOLDS a key file that let their holder replace the file: delete it
#: whatever its own access list says (FILE_DELETE_CHILD), or give itself that right (WRITE_DAC,
#: WRITE_OWNER; GENERIC_ALL holds all three). Narrower than :data:`_DIRECTORY_REACH_MASK` on
#: purpose: listing, traversing and adding a file do not remove a file already there, and ordinary
#: folders grant Users those, ``C:\\ProgramData`` included (vault BACKLOG #5657). So a file a broad
#: group added before the engine first looked, or a holder it renamed away with DELETE, is not
#: caught here.
_HOLDER_REPLACE_MASK = (
    0x00000040  # FILE_DELETE_CHILD
    | 0x00040000  # WRITE_DAC
    | 0x00080000  # WRITE_OWNER
    | 0x10000000  # GENERIC_ALL
)

#: Groups and logon classes that many accounts hold, beyond the ones the trust-anchor check already
#: names (``auth.trust_anchors._is_broad_sid``: Everyone, Authenticated Users, Users, Guests, the
#: INTERACTIVE, NETWORK, BATCH and SERVICE logon classes, Domain Users and Domain Guests). **At
#: least these, and never a complete list**: this is a list of known broad groups, so a file that
#: passes has not been shown readable by the intended accounts alone.
_MORE_BROAD_GROUP_SIDS: frozenset[str] = frozenset(
    {
        "S-1-2-0",  # LOCAL
        "S-1-2-1",  # CONSOLE LOGON
        "S-1-5-1",  # DIALUP
        "S-1-5-12",  # RESTRICTED
        "S-1-5-13",  # TERMINAL SERVER USER
        "S-1-5-14",  # REMOTE INTERACTIVE LOGON
        "S-1-5-15",  # THIS ORGANIZATION
        "S-1-5-17",  # IUSR
        "S-1-5-64-10",  # NTLM Authentication
        "S-1-5-64-14",  # SChannel Authentication
        "S-1-5-64-21",  # Digest Authentication
        "S-1-5-32-568",  # BUILTIN\IIS_IUSRS
        "S-1-5-32-547",  # BUILTIN\Power Users
        "S-1-5-32-555",  # BUILTIN\Remote Desktop Users
        "S-1-5-80-0",  # NT SERVICE\ALL SERVICES
        "S-1-15-2-1",  # ALL APPLICATION PACKAGES
        "S-1-15-2-2",  # ALL RESTRICTED APPLICATION PACKAGES
        "S-1-18-1",  # Authentication authority asserted identity
        "S-1-18-2",  # Service asserted identity
        "S-1-18-3",  # Fresh public key identity
        "S-1-18-4",  # Key trust identity
        "S-1-18-5",  # Key property MFA
        "S-1-18-6",  # Key property attestation
        "S-1-5-1000",  # Other Organization
        "S-1-5-65-1",  # This Organization Certificate
        "S-1-5-90-0",  # Window Manager\Window Manager Group
        "S-1-5-9",  # Enterprise Domain Controllers
        "S-1-5-22",  # Legacy Enterprise Read-only Domain Controllers Beta
        "S-1-5-32-554",  # BUILTIN\Pre-Windows 2000 Compatible Access
        "S-1-5-64-36",  # Cloud Account Authentication
        "S-1-5-83-0",  # NT VIRTUAL MACHINE\Virtual Machines
        "S-1-5-84-0-0-0-0-0",  # USER MODE DRIVERS
    }
)
#: Relative ids of at least these groups of machine accounts (498 exists only in the forest root domain).
_DOMAIN_MACHINE_GROUP_RIDS = frozenset({"515", "516", "521", "498"})


def _is_broad_group(sid: str) -> bool:
    """Whether ``sid`` is a group or logon class that many accounts hold. At least the known ones.

    One predicate for both sides, so the create never writes a grant the check would report. LOCAL
    SERVICE and NETWORK SERVICE are accounts, not groups, and are not counted here: an engine may
    run as one, and an operator who grants one has named an account."""
    from messagefoundry.auth.trust_anchors import _is_broad_sid

    if _is_broad_sid(sid.lower()) or sid in _MORE_BROAD_GROUP_SIDS:
        return True
    return sid.startswith("S-1-5-21-") and sid.rsplit("-", 1)[-1] in _DOMAIN_MACHINE_GROUP_RIDS


#: APPLICATION PACKAGE AUTHORITY: every AppContainer package SID and capability SID starts here.
_PACKAGE_SID_PREFIX = "S-1-15-"


def _is_package_sid(sid: str) -> bool:
    """Whether ``sid`` names an AppContainer package or capability. A package runs under the
    account that starts it, so a read grant to one would let a confined worker read a key file
    (vault BACKLOG #3411; the key custody ADR draft, rule 3). Refused as a grant when a file is
    created, and reported by the check before a key file is used, like a broad group."""
    return sid.upper().startswith(_PACKAGE_SID_PREFIX)


def _screened_principal(sid: str) -> str | None:
    """What ``sid`` is, when a key file may name it neither as a read grant nor as its owner: an
    application package, or a broad group. ``None`` when it may be named. One screen for both on
    the create, so a later screen reaches grants and owners alike there. The check before a key file
    is used, :func:`_windows_access_problem`, calls the two predicates itself for the entries, and
    this screen for the owner."""
    if _is_package_sid(sid):
        return "an application package"
    if _is_broad_group(sid):
        return f"{describe_sid(sid)}, a group many accounts hold"
    return None


def _windows_access_problem(
    security: _WinPathSecurity, mask: int = _REACH_MASK, *, reach: str = "can read or change it"
) -> str | None:
    """Why a broad group or an application package can read or change the file this access list
    belongs to, or ``None``. ``reach`` says what an entry within ``mask`` lets its holder do.

    A list that could not be read is a problem too, and so is an entry of a kind this check cannot
    interpret: a check that did not finish has not shown the file restricted. So is an owner that
    could not be read, or one that is a broad group or an application package, because an owner may
    rewrite the list whatever it says (vault BACKLOG #5657). Any one account may own the file: an
    operator's own TLS key is often owned by the administrator who copied it in, so there is no list
    of allowed owners. Kept free of ctypes so the decision is testable on every platform."""
    if security.status != 0:
        detail = f": {security.status_text}" if security.status_text else ""
        return f"its access list could not be read (Win32 error {security.status}{detail})"
    if not security.dacl_present:
        return "it has no access list at all, so every account on the host can read or change it"
    owner = security.owner_sid
    if owner is None:
        return "its owner could not be read"
    if (what := _screened_principal(owner)) is not None:
        return f"its owner is {what}, and an owner can change its access list"
    if security.aces is None:
        return "its access list could not be read in full"
    for ace_type, ace_mask, sid in security.aces:
        if ace_type not in _GRANTING_ACE_TYPES:
            continue  # a deny or audit entry grants nothing
        if ace_type != ACCESS_ALLOWED_ACE_TYPE:
            # A conditional or object allow entry. The reader records neither its rights nor its
            # account, so who it lets in is unknown.
            return "its access list holds a conditional entry this check cannot interpret"
        if ace_mask & mask and _is_broad_group(sid):
            return f"{describe_sid(sid)} {reach}"
        if ace_mask & mask and _is_package_sid(sid):
            return f"the application package {sid} {reach}"
    return None


def _holder_read_problem(holder: WinSecurity) -> str | None:
    """Why the access list of the directory that holds a key file could not be judged, with the fix
    that fits, or ``None`` when it was read. A list that was read but is malformed needs replacing;
    granting the right to read it would change nothing. Kept free of ctypes so every platform tests
    it."""
    if holder.error is None:
        return None
    if holder.damaged:
        return (
            f"the access list of the directory that holds it is malformed ({holder.error}); "
            "replace that folder's access list with one that grants only the engine's account, "
            "SYSTEM and Administrators"
        )
    return (
        f"the permissions of the directory that holds it could not be read ({holder.error}); "
        "give the account the engine runs as the right to read that folder's permissions"
    )


def _windows_holder_problem(security: WinSecurity) -> str | None:
    """Why the directory this owner and access list belong to lets a broad group or an application
    package replace a key file in it (:data:`_HOLDER_REPLACE_MASK`), or ``None`` (vault BACKLOG
    #5657). The owner and entry rules of :func:`_windows_access_problem`: every granting entry is
    read, an inherit-only one included, and any conditional, object or callback allow entry is
    refused whatever its mask. A list that could not be read is the caller's to report. Kept free
    of ctypes so the decision is testable on every platform."""
    if security.aces is None:
        return "it has no access list at all, so every account on the host can read or change it"
    owner = security.owner
    if owner is None:
        return "its owner could not be read"
    if (what := _screened_principal(owner)) is not None:
        return f"its owner is {what}, and an owner can change its access list"
    for ace_type, _flags, ace_mask, sid in security.aces:
        if ace_type not in _GRANTING_ACE_TYPES:
            continue  # a deny or audit entry grants nothing
        if ace_type != ACCESS_ALLOWED_ACE_TYPE:
            return "its access list holds a conditional entry this check cannot interpret"
        if ace_mask & _HOLDER_REPLACE_MASK and _is_broad_group(sid):
            return f"{describe_sid(sid)} {_HOLDER_REACH}"
        if ace_mask & _HOLDER_REPLACE_MASK and _is_package_sid(sid):
            return f"the application package {sid} {_HOLDER_REACH}"
    return None


#: What an entry within :data:`_HOLDER_REPLACE_MASK` lets its holder do, for the refusal text.
_HOLDER_REACH = "can delete or replace a file in it"


def _windows_engine_owner_problem(owner_sid: str | None, engine_sid: str | None) -> str | None:
    """Why a file only the engine writes, such as its minted TLS pair, is owned by an account that
    did not make it, or ``None``. The engine's own account, SYSTEM and Administrators may own it:
    an elevated administrator's files are owned by Administrators. Any other owner may have planted
    the file through a right to add one to the directory, which the holder rule does not refuse
    (vault BACKLOG #5657). An engine running as LOCAL SERVICE or NETWORK SERVICE shares that account
    with other services, so there the engine's owning the file does not show it made the file; that
    is accepted here and open on the same row. An owner or an engine account that could not be read
    is refused too.
    Kept free of ctypes so the decision is testable on every platform."""
    if owner_sid is None:
        return "its owner could not be read"
    if owner_sid in (SYSTEM_SID, ADMINISTRATORS_SID) or owner_sid == engine_sid:
        return None
    if engine_sid is None:
        return "the account the engine runs as could not be read, so its owner cannot be vetted"
    return (
        f"it is owned by {describe_sid(owner_sid)}, not the account the engine runs as, SYSTEM or "
        "Administrators, so the engine did not make it and another account may hold its key"
    )


def _windows_engine_sid() -> str | None:
    """The engine process's own user SID, or ``None`` when its token could not be read. Windows
    only. :func:`broad_access_problem` reads it from the host readers it builds instead."""
    from messagefoundry.config.wiring import _win32_config_source_probes

    return _win32_config_source_probes().self_sid


def _windows_cause_problem(cause: WalkCause | None) -> str | None:
    """Why a walk of a key file's path (:func:`~messagefoundry.auth.anchor_path.windows_chain`)
    that stopped with ``cause`` does not show where the file is, or ``None`` (vault BACKLOG #5657).
    A walk that reached a network share passes: the walk does not read past it, and the file's own
    access list is still read. Any other cause is refused. A cause's ``kind`` names no path."""
    if cause is not None and cause.kind != SHARE_CAUSE:
        return f"the folders on its path could not be walked ({cause.kind})"
    return None


#: What a link finding is about, by the kind of object it names, for the refusal text.
_LINK_FINDING_SUBJECT: Mapping[str, str] = MappingProxyType(
    {
        LINK: "a junction or link on its path",
        DIRECTORY: "a folder holding or above a junction or link on its path",
    }
)


def _link_finding_problem(finding: ChainFinding) -> str:
    """The refusal for one anchor-path ``finding`` about a link on a key file's path. The finding's
    reason names accounts and modes, never a path, so it is quoted."""
    subject = _LINK_FINDING_SUBJECT.get(finding.kind, "a part of its path")
    if not finding.insecure:
        return f"{subject} could not be judged: {finding.reason}"
    return (
        f"{subject} can be changed by an account this check does not trust, so where the file is "
        f"depends on it: {finding.reason}"
    )


def _windows_link_problem(
    chain: Sequence[tuple[str, str]],
    read_security: Callable[[str, str], WinSecurity],
    trust: WinTrust,
) -> str | None:
    """Why a junction or link in a walked ``chain`` lets an account this check does not trust move
    the key file, or ``None`` (vault BACKLOG #5657). A link is judged by who can change it: its own owner and access
    list, and every folder above it up to the volume root, any of which could delete, rename or
    re-point what lies below, each by the trust-anchor rule
    (:func:`~messagefoundry.auth.anchor_path.evaluate_windows_object`, whose ``WinTrust`` trusts at
    least SYSTEM, Administrators, TrustedInstaller and the local Administrators group's direct
    members, and the engine's own account unless it is LOCAL SERVICE or NETWORK SERVICE). So a
    junction only those can change passes, such as
    ``C:\\Users\\All Users`` or a folder an administrator mounted a volume on. A finding that could
    not be settled is refused too. A volume root cannot be renamed, so ``DELETE`` on one is not
    counted. Kept free of ctypes so the decision is testable everywhere."""
    judged: set[str] = set()
    for obj, kind in chain:
        if kind != LINK:
            continue
        targets = [(obj, LINK)]
        folder = ntpath.dirname(obj)
        while folder.lower() not in judged:
            judged.add(folder.lower())
            targets.append((folder, DIRECTORY))
            above = ntpath.dirname(folder)
            if above == folder:
                break
            folder = above
        for target, as_kind in targets:
            security = read_security(target, as_kind)
            if ntpath.dirname(target) == target and security.aces is not None:
                security = replace(
                    security,
                    aces=tuple((t, f, m & ~DELETE_ACCESS, s) for t, f, m, s in security.aces),
                )
            findings = evaluate_windows_object(target, as_kind, security, trust)
            if findings:
                return _link_finding_problem(findings[0])
    return None


#: The suffix Windows uses to spell an IPv6 address as a UNC server name.
_IPV6_LITERAL_SUFFIX = ".ipv6-literal.net"


def _share_server(path: str) -> str:
    """The server name of a UNC ``path`` (``\\\\server\\share``, ``\\\\?\\UNC\\server\\share`` or
    ``\\\\.\\UNC\\server\\share``), lower-cased and without the decorations below, or ``""`` when
    it names none."""
    text = path.replace("/", "\\")
    if text[:8].lower() in ("\\\\?\\unc\\", "\\\\.\\unc\\"):
        rest = text[8:]
    elif text.startswith("\\\\"):
        rest = text[2:]
    else:
        return ""
    server = rest.split("\\", 1)[0].lower()
    # At least the WebDAV forms (``host@SSL``, ``host@8080``) and the offline-files bypass
    # (``host$NOCSC$``) decorate the name of the same server.
    return server.partition("@")[0].replace("$nocsc$", "")


_LOOPBACK_SHARE = (
    "it is reached through a network share that may be on this host itself; name it by its local "
    "path if it is on this host"
)


def _loopback_share_problem(
    path: str,
    host_name: str,
    source_of: Callable[[Any], Any],
) -> str | None:
    """Why a key file reached through a share may be on this host's own disk, or ``None`` (vault
    BACKLOG #5657). Such a share is refused, and the refusal asks for the local path instead; ADR
    0214's 2026-11-17 amendment states when this test runs.

    The server counts as this host when ``config.settings._names_this_host`` reads it as loopback
    or unspecified (shorthand and decimal forms included); when it is ``host_name``, the whole
    name; or when it is an address that ``source_of`` (the route to it) answers with itself. An
    address whose route cannot be read is refused too, failing closed. Any other name is not
    recognized, at least a part of ``host_name``, a longer name that starts with it, and a name
    that resolves to this host by DNS alone. Kept free of I/O, ``source_of`` aside."""
    from messagefoundry.config.settings import _bare_host, _host_ip_literal, _names_this_host

    # A trailing dot (the fully qualified spelling) goes before the suffix test.
    server = _share_server(path).rstrip(".")
    if not server:
        return None
    if server.endswith(_IPV6_LITERAL_SUFFIX):
        # 0--1.ipv6-literal.net is ::1: dashes for colons, an "s" before the zone index.
        server = server.removesuffix(_IPV6_LITERAL_SUFFIX).replace("-", ":").replace("s", "%")
    bare = _bare_host(server)
    own = _bare_host(host_name)
    if _names_this_host(bare) or (own and bare == own):
        return _LOOPBACK_SHARE
    addr = _host_ip_literal(bare)
    if addr is None:
        return None
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        addr = addr.ipv4_mapped
    source = source_of(addr)
    if source is None:
        return (
            "it is on a network share named by an address whose route this host could not read, "
            "so the share cannot be told apart from this host; name it by a local path"
        )
    if int(source) == int(addr) and source.version == addr.version:
        return _LOOPBACK_SHARE
    return None


def _route_source(addr: Any) -> Any:
    """The address this host would send from to reach ``addr``, or ``None`` when the OS will not
    say. Connecting a UDP socket sends nothing; it asks the routing table, which answers one of
    this host's own addresses with itself. The same probe as
    ``config.settings._local_source_address``, which fails open and logs a note naming another
    setting, so it is not called here."""
    import socket

    family = socket.AF_INET6 if addr.version == 6 else socket.AF_INET
    try:
        with socket.socket(family, socket.SOCK_DGRAM) as probe:
            probe.connect((str(addr), 9))  # the discard port; nothing is sent
            return ipaddress.ip_address(probe.getsockname()[0])
    except (OSError, ValueError, TypeError):
        return None


def _windows_surroundings_problem(path: Path, host: WinHost) -> str | None:
    """Why the folders on ``path`` let an account this check does not trust move or replace it, or
    ``None``: at least a walk that did not finish (:func:`_windows_cause_problem`), a share that
    may be this host itself (:func:`_loopback_share_problem`), a junction or link above it that an
    account this check does not trust can change (:func:`_windows_link_problem`), then the
    directory that holds it
    (:func:`_windows_holder_problem`). Windows only.

    The folder holding ``path`` is walked, or ``path`` itself when it is a drive root, so a
    ``subst`` drive root is resolved. The holder is where that walk ends, after every junction,
    link and ``subst`` drive on the way, or for a drive root the folder holding where it leads
    (none for a volume root), and its owner and entries are read there. Where the walk ends on a
    link back to a folder already on the path, ``full.parent`` is read by its path as written
    instead (:func:`_windows_holder_as_written_problem`); for a drive root no holder is read. Off
    a share, ``full.parent`` is also read that way otherwise. On that walk each
    volume's drive type is read, not its file system, and a volume whose drive type cannot be read
    ends it and is refused. A UNC share or a mapped network drive (``GetDriveTypeW`` answers
    ``DRIVE_REMOTE``) stops it; what is then refused, and where the holder is read, is stated once
    in ADR 0214's 2026-11-17 amendment. The caller has read ``path`` itself and refused it if it is
    a link. ``host`` holds the readers."""
    if sys.platform != "win32":  # pragma: no cover - guard for the type checker on POSIX
        raise OSError("the folders on a Windows path are walked on Windows only")
    # abspath collapses ``.`` and ``..`` the open may read otherwise: as names after a verbatim
    # prefix, or, after a ``\\.\`` one, as climbing out of the drive. So a device prefix is judged
    # as written, by the walk's own rule (vault BACKLOG #5515), before abspath runs. A spelling that
    # passes is walked as before, except an NT ``\??\`` one: the open reads it as the plain path,
    # where abspath reads a rooted name on the current drive (``D:\??\C:\...``), so its stripped
    # form is walked instead.
    text = os.fspath(path)
    if text[:4].replace("/", "\\") in ("\\\\.\\", "\\\\?\\", "\\??\\"):
        plain = _strip_win_prefix(text)
        if plain is None or _drive_relative(plain):
            return _windows_cause_problem(WalkCause.plain(_DEVICE_PATH))
        if text.startswith("\\??\\"):
            text = plain
    try:
        full = Path(os.path.abspath(text))
    except OSError as exc:  # the working directory
        return f"the folders on its path could not be walked ({exc.strerror or type(exc).__name__})"
    # The path's own name is not walked, so a stream name, or a name ending in a dot or a space, is
    # not refused by the walk. The device-prefix guard above still refuses one, since it reads every
    # name (an over-refusal for the last name, which only the open reads).
    walked = full if full.parent == full else full.parent
    # The open passes through the walk's last name as a folder, so a DOS device name there, which
    # the walk would read as the device, is refused (vault BACKLOG #5515).
    through = walked != full
    substituted: list[str] = []
    remote: list[str] = []

    def drive_target(drive: str) -> str | None:
        answer = host.drive_target(drive)
        if answer is not None:
            substituted.append(drive)
        return answer

    def volume_cause(root: str) -> str | None:
        # Walked as a local volume, a junction on the file server would be spliced in as a path on
        # this host, and the holder read here instead of on the server. A drive type that cannot
        # be read ends the walk with a cause, which is refused, rather than escaping the check.
        # Only the drive type is read: host.volume_cause's file-system read would refuse volumes,
        # such as CSVFS or FAT, that this check judged before the walk read any volume.
        try:
            if _is_remote_drive(root):
                remote.append(root)
                return SHARE_CAUSE
        except OSError as exc:
            return f"its drive type could not be read ({exc.strerror or type(exc).__name__})"
        return None

    chain, cause = windows_chain(
        str(walked),
        os.getcwd,
        _win_probe,
        volume_cause=volume_cause,
        drive_target=drive_target,
        last_is_folder=through,
    )
    if remote:  # the volume cause above ends the walk, so this is the cause it answered
        cause = WalkCause.plain(SHARE_CAUSE)
    trust = WinTrust(host.engine_sid, host.admin_member)
    problem = _windows_cause_problem(cause)
    if problem is None and cause is not None:
        if substituted or any(kind == LINK for _obj, kind in chain):
            # The loopback test reads the share the path names, not the one the walk reached.
            return (
                "it is reached through a junction, link or subst drive onto a network share or a "
                "mapped network drive, whose folders this check does not walk; name it by its "
                "share path instead"
            )
        if remote:
            # Before drive types were read, a mapped drive was walked as a local volume and the
            # junctions and links met on it were judged by the link rule. That walk is kept.
            local_chain, local_cause = windows_chain(
                str(walked),
                os.getcwd,
                _win_probe,
                drive_target=host.drive_target,
                last_is_folder=through,
            )
            problem = _windows_cause_problem(local_cause)
            if problem is None:
                try:
                    problem = _windows_link_problem(local_chain, host.read_security, trust)
                except OSError as exc:  # a reader that could not be run
                    reason = exc.strerror or type(exc).__name__
                    return f"a junction or link on its path could not be judged ({reason})"
            if problem is not None:
                return problem
        try:
            host_name = _host_name()
        except OSError as exc:  # fail closed: a share this host cannot rule out may be itself
            return (
                "it is on a network share, and this host's own name could not be read "
                f"({exc.strerror or type(exc).__name__}), so the share cannot be told apart from "
                "this host; fix the host's name, or name the file by a local path"
            )
        as_share = str(full)
        if remote:
            # A mapped drive names its server only through the share it is mapped to.
            try:
                mapped = _mapped_drive_share(full.drive)
            except OSError as exc:
                return (
                    "it is on a mapped network drive whose share could not be read "
                    f"({exc.strerror or type(exc).__name__}), so the share cannot be told apart "
                    "from this host; name it by its share path or a local path"
                )
            as_share = mapped.rstrip("\\") + str(full)[len(full.drive) :]
        problem = _loopback_share_problem(as_share, host_name, _route_source)
    if problem is not None:
        return problem
    holder_path: str | None
    as_written = False
    if cause is not None:  # a share: the walk stops there, and the holder is read through it
        holder_path = str(full.parent)
        if holder_path == str(full):
            holder_path = None  # a share's root: no holder is read
    elif chain[-1][1] == LINK:  # a walk with no cause has added at least the volume root
        # windows_chain adds an object once, so a path that resolves to a folder it already
        # passed ends on the link that led there, and does not record which folder that is.
        holder_path = None if walked == full else str(full.parent)
        as_written = True
    elif walked == full:  # a drive root: the folder that holds where it leads
        holder_path = ntpath.dirname(chain[-1][0])
        if holder_path == chain[-1][0]:
            holder_path = None  # a volume root: nothing holds it, but the links are judged
    else:
        holder_path = chain[-1][0]
    try:
        problem = _windows_link_problem(chain, host.read_security, trust)
        if holder_path is None or problem is not None:
            return problem
        if as_written:
            return _windows_holder_as_written_problem(Path(holder_path))
        if cause is None and walked != full:
            # Read as written too, as it was before the holder was read where the path resolves
            # to: a junction or link holding the path is then read by its own list, whatever the
            # path's spelling or the subst drives it passes through.
            problem = _windows_holder_as_written_problem(walked)
            if problem is not None:
                return problem
        if cause is not None and _is_reparse_point(holder_path):
            # Read with FILE_FLAG_OPEN_REPARSE_POINT, a junction's own list would stand in for the
            # folder it points at, which is not read.
            return (
                "the folder that holds it is a reparse point, such as a junction or link; set it "
                "to a path whose folder is not a link, junction or other reparse point"
            )
        holder = host.read_security(holder_path, DIRECTORY)
    except OSError as exc:  # a reader that could not be run
        reason = exc.strerror or type(exc).__name__
        return f"the folders on its path could not be judged ({reason})"
    if (unread := _holder_read_problem(holder)) is not None:
        return unread
    problem = _windows_holder_problem(holder)
    return None if problem is None else f"the directory that holds it is not restricted: {problem}"


def _windows_holder_as_written_problem(holder_path: Path) -> str | None:
    """Why ``holder_path``, read by its path as written with the config-source reader, lets a broad group or an application package replace a key file in it, or ``None``.
    This is the holder read the check made before it read the holder where the path resolves to
    (:func:`_windows_surroundings_problem`). Windows
    only."""
    from messagefoundry.config.wiring import _win32_config_source_probes

    holder = _win32_config_source_probes().read_path(holder_path)
    if holder.status != 0:
        detail = f": {holder.status_text}" if holder.status_text else ""
        return (
            f"the permissions of the directory that holds it could not be read (Win32 error "
            f"{holder.status}{detail}); give the account the engine runs as the right to read "
            "that folder's permissions"
        )
    problem = _windows_access_problem(holder, _HOLDER_REPLACE_MASK, reach=_HOLDER_REACH)
    return None if problem is None else f"the directory that holds it is not restricted: {problem}"


def _is_reparse_point(path: str) -> bool:
    """Whether ``path`` is itself a reparse point, read without following it. Raises ``OSError``
    when it cannot be read. Windows only."""
    attributes = getattr(os.lstat(path), "st_file_attributes", 0)
    return bool(attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT)


#: ``GetDriveTypeW``'s answer for a mapped network drive.
_DRIVE_REMOTE = 4
#: ``GetDriveTypeW``'s answers when it cannot tell: ``DRIVE_UNKNOWN`` and ``DRIVE_NO_ROOT_DIR``.
_DRIVE_TYPE_UNREADABLE = (0, 1)


def _is_remote_drive(root: str) -> bool:
    """Whether ``GetDriveTypeW`` answers ``root`` (``Z:\\``) is a network drive. Raises ``OSError``
    when it answers ``DRIVE_UNKNOWN`` or ``DRIVE_NO_ROOT_DIR``, so the drive type cannot be read. A
    seam for tests. Windows only."""
    if sys.platform != "win32":  # pragma: no cover - guard for the type checker on POSIX
        raise OSError("the drive type is read only on Windows")
    import ctypes

    drive_type = ctypes.WinDLL("kernel32").GetDriveTypeW(root)
    if drive_type in _DRIVE_TYPE_UNREADABLE:
        raise OSError(errno.EIO, f"drive type {drive_type}")
    return bool(drive_type == _DRIVE_REMOTE)


def _mapped_drive_share(drive: str) -> str:
    """The share a mapped network ``drive`` (``Z:``) stands for (``\\\\server\\share``), as
    ``WNetGetConnectionW`` answers it. Raises ``OSError`` when it does not answer. A seam for tests.
    Windows only."""
    if sys.platform != "win32":  # pragma: no cover - guard for the type checker on POSIX
        raise OSError("a mapped drive is read only on Windows")
    import ctypes
    from ctypes import wintypes

    get_connection = ctypes.WinDLL("mpr").WNetGetConnectionW
    get_connection.restype = wintypes.DWORD
    get_connection.argtypes = [wintypes.LPCWSTR, wintypes.LPWSTR, ctypes.POINTER(wintypes.DWORD)]
    size = wintypes.DWORD(1024)
    buf = ctypes.create_unicode_buffer(size.value)
    error = get_connection(drive, buf, ctypes.byref(size))
    if error or not buf.value:
        raise OSError(errno.EIO, f"Win32 error {error}")
    return str(buf.value)


def _host_name() -> str:
    """This host's own name, for :func:`_loopback_share_problem`. Read from the system, not from
    an environment variable a caller could have set. A seam for tests."""
    import socket

    return socket.gethostname()


def _posix_access_problem(mode: int) -> str | None:
    """Why an account other than the owner can read or change a file of this mode, or ``None``."""
    if mode & 0o066:  # group or other, read or write
        return (
            f"its mode is {stat.S_IMODE(mode):04o}, so accounts other than its owner can read or "
            "change it"
        )
    return None


#: The account besides the engine's own that may own a POSIX key file or the directory holding it.
#: Root reaches every file on the host whatever the owner, so its ownership adds no account.
_POSIX_ROOT_UID = 0


def _posix_key_file_problem(
    *, mode: int, uid: int, parent_mode: int, parent_uid: int, euid: int
) -> str | None:
    """Why a POSIX key file is open beyond the account ``euid``, or ``None`` (vault BACKLOG #5636).

    ``mode`` and ``uid`` are the file's own, read without following a link; ``parent_mode`` and
    ``parent_uid`` are the directory that holds it. Refused, in this order: a link, since the file
    behind it was not judged; a file another account owns, since its owner may change its mode or
    replace it at will; a group or other read or write bit (:func:`_posix_access_problem`); a
    directory another account owns; and a directory with a group or other write bit and no sticky
    bit, since every account that may write it may also delete the file and put another in its
    place. The engine's own account and root are the owners allowed. Kept free of I/O so the
    decision is testable on every platform."""
    return _posix_own_problem(mode=mode, uid=uid, euid=euid) or _posix_holder_problem(
        parent_mode=parent_mode, parent_uid=parent_uid, euid=euid
    )


def _posix_own_problem(*, mode: int, uid: int, euid: int) -> str | None:
    """The part of :func:`_posix_key_file_problem` that reads the file alone: a link, another
    owner, a group or other read or write bit."""
    if stat.S_ISLNK(mode):
        return "it is a link, so the file behind it was not examined"
    # The same owner rule as the config-source guard (config/wiring.py, _enforce_posix_paths).
    if uid not in (euid, _POSIX_ROOT_UID):
        return (
            f"it is owned by uid {uid}, neither the account the engine runs as (uid {euid}) nor "
            "root, so its owner can change its mode or replace it"
        )
    return _posix_access_problem(mode)


def _posix_holder_problem(*, parent_mode: int, parent_uid: int, euid: int) -> str | None:
    """The part of :func:`_posix_key_file_problem` that reads the directory holding the file."""
    if parent_uid not in (euid, _POSIX_ROOT_UID):
        return (
            f"the directory that holds it is owned by uid {parent_uid}, neither the account the "
            f"engine runs as (uid {euid}) nor root, so that account can replace it"
        )
    # Write and search on a directory let an account delete or rename any entry in it, unless the
    # sticky bit limits that to the entry's owner, the directory's owner and root.
    if parent_mode & 0o022 and not parent_mode & stat.S_ISVTX:
        return (
            f"the directory that holds it has mode {stat.S_IMODE(parent_mode):04o} with no sticky "
            "bit, so accounts other than its owner can delete it and put another file in its place"
        )
    return None


def _posix_parent(path: Path) -> Path:
    """The directory that holds ``path``. ``Path.parent`` is lexical, so for a path ending in
    ``..``, or one with no name such as ``.``, the directory above is reached through the kernel."""
    return path / ".." if path.name in {"", ".."} else path.parent


#: At least these Linux file system types, and every subtype of one, such as ``fuse.sshfs``, leave
#: who may read or replace a file to a server, another host or operating system, or a user-space
#: program, so the owner and mode bits they report can look clean while another account can still
#: reach the file (vault BACKLOG #5657 step 6 (f)). A type not named here is not judged by this
#: rule. Unlike the closed lists elsewhere in this module, this list is open, so a type it misses
#: passes.
_POSIX_DELEGATED_FILE_SYSTEMS = frozenset(
    {
        "nfs",
        "nfs4",
        "cifs",
        "smb3",
        "smbfs",
        "9p",
        "fuse",
        "fuseblk",
        "ceph",
        "afs",
        "coda",
        "lustre",
        "gpfs",
        "beegfs",
        "orangefs",
        "pvfs2",
        "glusterfs",
        "ocfs2",
        "gfs2",
        "virtiofs",
        "vboxsf",
        "drvfs",
        "fakeowner",
    }
)
#: The types, named whole, that are not judged at ``/``: a sandbox whose root is a ``9p`` or
#: ``virtiofs`` share, or a ``fuse-overlayfs`` overlay, as at least some container runtimes give,
#: would otherwise refuse every key. Every other delegated type, every other FUSE subtype included,
#: is refused at ``/`` too (vault BACKLOG #5636): a host whose root is an NFS export, as a diskless
#: one boots, or a cluster file system other hosts write, leaves who may reach every file on it to
#: them.
_POSIX_SANDBOX_ROOT_TYPES = frozenset({"9p", "virtiofs", "fuse.fuse-overlayfs"})
#: The characters a type name the refusal quotes may hold. A FUSE subtype is chosen by whoever
#: mounts it, so any other name is not quoted.
_PRINTABLE_FILE_SYSTEM_TYPE = re.compile(r"[A-Za-z0-9._+-]{1,64}")
#: The type ``/proc/self/mountinfo`` gives an automount point. Until the automounter mounts a file
#: system on it, the type that file system will have is not named.
_POSIX_AUTOMOUNT_TYPE = "autofs"


def _posix_mount_refused(point: str, fstype: str) -> bool:
    """Whether a path on the mount at ``point`` of type ``fstype``, as ``/proc/self/mountinfo``
    names it, is refused for its type: a type in :data:`_POSIX_DELEGATED_FILE_SYSTEMS`, or a
    subtype of one, such as ``fuse.sshfs`` or ``fuseblk.ntfs-3g``, and at ``/`` not one in
    :data:`_POSIX_SANDBOX_ROOT_TYPES`."""
    if fstype.split(".", 1)[0] not in _POSIX_DELEGATED_FILE_SYSTEMS:
        return False
    return point != "/" or fstype not in _POSIX_SANDBOX_ROOT_TYPES


#: Each visited part of a path, with the mount a table places it on (``None`` for none).
_Placed = list[tuple[str, tuple[str, str] | None]]


def _posix_mounts_judged(placed: _Placed) -> tuple[str | None, bool]:
    """The first refused type among the ``placed`` parts of a walked path
    (:func:`_posix_mount_refused`), and whether some part has no type judged: no mount holds it, as
    a table read inside a chroot whose root is not a mount can leave, or the walk ended on an
    ``autofs`` mount, an automount point not mounted (vault BACKLOG #5636). A folder the walk
    passed through on ``autofs``, such as an indirect automount map's own ``/home``, which stays
    ``autofs`` once the mount below it is made, is not one: the parts after it decide. Kept free of
    I/O."""
    refused: str | None = None
    unjudged = (
        bool(placed) and placed[-1][1] is not None and placed[-1][1][1] == _POSIX_AUTOMOUNT_TYPE
    )
    for _part, mounted in placed:
        if mounted is None:
            unjudged = True
        elif refused is None and _posix_mount_refused(*mounted):
            refused = mounted[1]
    return refused, unjudged


class UncheckedProblem(str):
    """A :func:`broad_access_problem` answer that says the check could not be completed, rather
    than that it found ``path`` open to another account (vault BACKLOG #5657). Some of the check
    may have run and passed first, such as the owner and mode of ``path`` itself on POSIX. The
    text carries its own remedy, and no change to the owner or mode of ``path`` or its folders
    clears it, so a caller says that ``path`` could not be fully checked and appends no
    owner-and-mode remedy of its own. Told apart from a finding by its type, never by its text.
    The type is lost by any operation that builds a new string, so a caller tests the answer as
    returned. At least the unread Linux mount table (:data:`MOUNT_TABLE_UNREAD`), one that leaves
    a part of the path with no type judged (:data:`MOUNT_TABLE_INCOMPLETE`) and one that did not
    settle while the path was walked (:data:`MOUNT_TABLE_UNSETTLED`) are answered this way; other
    answers that the check could not be completed are still plain strings."""

    __slots__ = ()


#: The sentence every not-fully-checked mount answer ends with.
_MOUNT_TABLE_NOT_CLEARED = (
    "Changing the owner or mode of the checked path or of the folders above it, or replacing what "
    "is at that path, does not clear it"
)

#: What :func:`broad_access_problem` answers, as an :class:`UncheckedProblem`, on Linux where
#: ``/proc/self/mountinfo`` cannot be read and the rest of its POSIX check, the path walk and the
#: holding folder's owner and mode, finds nothing; a finding there is answered in its place, and
#: under ``holder_judged`` the walk, and so this answer, does not run. It is worded for a refusal
#: and a warning alike, since a caller may give either.
MOUNT_TABLE_UNREAD: Final = (
    "/proc/self/mountinfo could not be read, so the type of the file system under the checked "
    "path, and of the folders its path runs through, was not judged. This clears once the engine "
    "can read /proc/self/mountinfo, for example with procfs mounted where the engine runs, or "
    "with an AppArmor or SELinux policy that allows the read. " + _MOUNT_TABLE_NOT_CLEARED
)

#: What :func:`broad_access_problem` answers, as an :class:`UncheckedProblem`, on Linux where
#: ``/proc/self/mountinfo`` reads but lists no mount holding a part of the checked path, as a table
#: read inside a chroot whose root is not a mount can, or ends on an automount point not mounted
#: (:func:`_posix_mounts_judged` states the rule, vault BACKLOG #5636). Answered, like
#: :data:`MOUNT_TABLE_UNREAD`, only where the rest of the POSIX check finds nothing, and worded for
#: a refusal and a warning alike.
MOUNT_TABLE_INCOMPLETE: Final = (
    "/proc/self/mountinfo lists no mount holding at least one folder or file on the checked path, "
    "or lists one there only as an automount point not mounted yet, so the type of the file system "
    "there was not judged. A mount table read inside a chroot whose root is not a mount can do "
    "this. This clears once the engine runs where /proc/self/mountinfo lists the mount under every "
    "part of the checked path, for example outside such a chroot, or once the checked path names "
    "a folder below an automount point rather than the point itself. " + _MOUNT_TABLE_NOT_CLEARED
)

#: What :func:`broad_access_problem` answers, as an :class:`UncheckedProblem`, on Linux where
#: ``/proc/self/mountinfo`` did not give one settled answer while the path was walked
#: (:func:`_posix_link_problem` states the rule, vault BACKLOG #5636). Answered, like
#: :data:`MOUNT_TABLE_UNREAD`, only where the rest of the POSIX check finds nothing, and worded for
#: a refusal and a warning alike.
MOUNT_TABLE_UNSETTLED: Final = (
    "/proc/self/mountinfo did not give the same answer each time it was read while the checked "
    "path was walked: a read of it failed, or a mount on the path was made or removed between the "
    "reads, so the type of the file system there was not judged against a settled table. This "
    "clears once every read of /proc/self/mountinfo succeeds and the mounts on the checked path "
    "stop changing, for example on the next check. " + _MOUNT_TABLE_NOT_CLEARED
)


def _posix_link_problem(
    path: str,
    *,
    cwd: str | Callable[[], str],
    euid: int,
    lstat_fn: Callable[[str], PosixStat],
    readlink_fn: Callable[[str], str],
    mounts_fn: Callable[[], list[tuple[str, str]] | None] | None = None,
) -> str | None:
    """Why a link on ``path`` lets another account move the key file, or the file system under
    ``path`` is not one whose owner and mode bits decide who reaches it, or ``None`` (vault BACKLOG
    #5656, #5657). The walk is :func:`~messagefoundry.auth.anchor_path.posix_path_verdict`, ``..`` and
    links followed as the kernel does, and only its findings about a link are kept: one about the
    link itself (another account owns it in a folder others may write), one about a folder that
    holds a link or lies above one (another account owns it, or a group or other may write it
    without the sticky bit, so it could rename or re-point what lies below), and one about a part
    of the path it could not read. A link's own owner and mode change nothing on POSIX, since a
    symbolic link cannot be re-pointed in place. So a link only root or the engine's own account
    can change passes, such as macOS ``/tmp`` or an ostree host's ``/home``.

    ``mounts_fn`` answers the mount table as ``(mount point, type)`` pairs, or ``None`` where it
    cannot be read; no type is judged when it is left out or both calls answer ``None``. It is
    called before the walk and again after it, since the walk's own reads can make a mount, such as
    an automount below a folder it passes, and a mount can also go between the two reads (vault
    BACKLOG #5636). Where the two tables place a visited part on different mounts, the walk runs
    again, since the owner and mode it read at that point may be from before the mount was made,
    and the table is read a third time. The findings of both walks are kept, and the first walk's
    parts are still judged on both tables, so a link re-pointed between the walks cannot hide a
    refusal only the first walk's placement shows. Where only one of the first two calls answers
    ``None``, the two walks visit different parts, or the third call answers ``None`` or places the
    second walk's parts on different mounts than the second call did, the path was not checked
    against a settled table, so where nothing else is found the answer is
    :data:`MOUNT_TABLE_UNSETTLED`, never a pass. Each placement is judged by
    :func:`_posix_mounts_judged`: a type any table refuses is refused, since the owner and mode bits
    this whole check reads are not what decides who reaches the file there (vault BACKLOG #5657
    step 6 (f)), and where the last placement made leaves a part with no type judged, and nothing
    else is found, the answer is :data:`MOUNT_TABLE_INCOMPLETE`. A local mount that a later mount
    on a folder above it hides is judged by that later mount, since the walk visits that folder,
    which ``mount_of`` places on it. Kept free of I/O so the decision is testable everywhere."""
    links: list[str] = []
    visited: list[str] = []

    def recording(part: str) -> PosixStat:
        status = lstat_fn(part)
        if stat.S_ISLNK(status.mode):
            links.append(part)
        return status

    def typed(part: str) -> tuple[str, str]:
        visited.append(part)
        # The walk's own type rule is not this one, so it is told every type is one it trusts.
        return ("/", "ext4")

    def walk() -> tuple[PathVerdict, list[str], list[str]]:
        links.clear()
        visited.clear()
        verdict = posix_path_verdict(
            path, cwd=cwd, euid=euid, lstat_fn=recording, readlink_fn=readlink_fn, fstype_fn=typed
        )
        return verdict, list(links), list(visited)

    def place(parts: list[str], table: list[tuple[str, str]]) -> _Placed:
        return [(part, mount_of(part, table)) for part in parts]

    def read() -> list[tuple[str, str]] | None:
        return None if mounts_fn is None else mounts_fn()

    before = read()
    walks = [walk()]
    after = read()
    judged: list[_Placed] = []
    unsettled = (before is None) != (after is None)
    if before is not None:
        judged.append(place(walks[0][2], before))
    if after is not None:
        judged.append(place(walks[0][2], after))
        if before is not None and judged[0] != judged[1]:
            # Appended, never in place of walk 1's: a link re-pointed between the walks must not
            # hide a refusal only walk 1's placement on the after table shows. A path whose walks
            # differ did not stay put, so what walk 1 alone saw is never cleared by walk 2.
            walks.append(walk())
            judged.append(place(walks[1][2], after))
            unsettled = walks[0][2] != walks[1][2]
            settled = read()
            if settled is None:
                unsettled = True
            else:
                judged.append(place(walks[1][2], settled))
                unsettled = unsettled or judged[-1] != judged[-2]
    refused: str | None = None
    unjudged = False
    for placed in judged:
        # Any table's refusal stands. The last placement made decides what was not judged; where
        # that is not the last table read, the reads did not settle, answered before this is.
        found, unjudged = _posix_mounts_judged(placed)
        refused = refused or found

    if refused is not None:
        # The mount point is a path; this text names none. "It" is whatever the caller names, a key
        # file, the secrets directory or the custody directory, so the remedy is the same for each
        # and names no role (vault BACKLOG #5657).
        shown = refused if _PRINTABLE_FILE_SYSTEM_TYPE.fullmatch(refused) else "network or FUSE"
        return (
            f"its path is on a mount of type {shown}, where something other than the owner and "
            "mode bits this check reads decides who may read or replace it; keep it, and the "
            "folders its path runs through, on a local file system"
        )
    for verdict, walked_links, _parts in walks:
        problem = _posix_walk_problem(verdict, walked_links)
        if problem is not None:
            return problem
    if unsettled:
        return UncheckedProblem(MOUNT_TABLE_UNSETTLED)
    return UncheckedProblem(MOUNT_TABLE_INCOMPLETE) if unjudged else None


def _posix_walk_problem(verdict: PathVerdict, links: list[str]) -> str | None:
    """The finding :func:`_posix_link_problem` keeps from one walk's ``verdict``, whose links are
    ``links``, or ``None``."""

    def above_a_link(folder: str) -> bool:
        prefix = folder.rstrip("/") + "/"
        return any(link.startswith(prefix) for link in links)

    for finding in verdict.findings:
        about_holder = finding.kind == DIRECTORY and above_a_link(finding.path)
        # A folder that could not be read, ``/`` included: the walk stopped there, so no link
        # below it was judged. Every type answers trusted to the walk, so no other directory
        # finding is neither insecure nor about an owner or a write bit.
        if finding.kind == DIRECTORY and not finding.insecure:
            return (
                "a folder on its path could not be read, so no link on it was judged: "
                f"{finding.reason}"
            )
        if finding.kind in (LINK, PATH) or (about_holder and (finding.owner or finding.writable)):
            if finding.kind == LINK and finding.owner:
                # Its reason quotes the folder's path; this text names none.
                return (
                    "a link on its path is owned by another account and sits in a folder others "
                    "may write, so where the file is depends on it"
                )
            return _link_finding_problem(finding)
    return None


def _posix_host_link_problem(path: Path) -> str | None:
    """:func:`_posix_link_problem` for ``path`` on this host. A read that fails is a finding whose
    reason quotes the error, so the error is rebuilt without the file name it carries. The mount
    types are read from ``/proc/self/mountinfo``, and judged only where that can be read. On Linux,
    where ``/proc/self/mountinfo`` itself cannot be read, the walk still runs with no type judged
    and its findings are answered; where it finds nothing, ``path`` is refused, since no type on it
    was judged, and the refusal says how to clear that, which no change to the owner or mode of
    ``path`` or its folders does. Elsewhere, for example on macOS and the BSDs, which have mount
    tables this does not read, no type is judged. Where the table is read, a part of the path no
    mount it lists holds, as a table read inside a chroot whose root is not a mount can leave, is
    answered as not judged (:data:`MOUNT_TABLE_INCOMPLETE`). The table is read before and after
    the walk, and a third time after a second walk, as :func:`_posix_link_problem` says. A type the rule does not name is still not
    judged. ``docs/PHI.md`` lists at least these cases
    too. POSIX only."""
    if sys.platform == "win32":  # pragma: no cover - guard for the type checker on Windows
        raise OSError("a POSIX path is walked on POSIX only")

    # Each error is raised outside its handler, so it carries no __context__ holding the original,
    # whose filename names the path.
    def lstat_fn(part: str) -> PosixStat:
        failed: tuple[int, str] | None = None
        try:
            status = os.lstat(part)
        except OSError as exc:
            failed = (exc.errno or 0, exc.strerror or type(exc).__name__)
        if failed is not None:
            raise OSError(*failed)
        return PosixStat(status.st_uid, status.st_mode)

    def readlink_fn(part: str) -> str:
        failed: tuple[int, str] | None = None
        try:
            target = os.readlink(part)
        except OSError as exc:
            failed = (exc.errno or 0, exc.strerror or type(exc).__name__)
        if failed is not None:
            raise OSError(*failed)
        return target

    tables: list[list[tuple[str, str]] | None] = []

    def mounts_fn() -> list[tuple[str, str]] | None:
        # Kept, so an answer of no table from every read is told apart from one from a table.
        tables.append(read_mounts())
        return tables[-1]

    try:
        # With no table the walk still runs, judging links and folders with no type judged, so a
        # link finding is answered as it is where the table reads (vault BACKLOG #5657).
        problem = _posix_link_problem(
            os.fspath(path),
            cwd=os.getcwd,
            euid=os.geteuid(),
            lstat_fn=lstat_fn,
            readlink_fn=readlink_fn,
            mounts_fn=mounts_fn,
        )
    except OSError as exc:  # the working directory, which the walk does not guard
        return f"its path could not be examined ({exc.strerror or type(exc).__name__})"
    if (
        problem is None
        and all(table is None for table in tables)
        and sys.platform.startswith("linux")
    ):
        return UncheckedProblem(MOUNT_TABLE_UNREAD)
    return problem


#: The extended attribute that holds a Linux file's POSIX access control list.
POSIX_ACL_XATTR = "system.posix_acl_access"


def posix_access_acl(fd: int) -> bytes | None:
    """The raw POSIX access control list of the open file ``fd``, or ``None`` when it has none.

    Linux only, where the list is an extended attribute; raises :class:`RestrictedFileError`
    elsewhere. No such attribute (``ENODATA``) and a file system that keeps no POSIX list
    (``ENOTSUP``) both mean no list. Every other error propagates as the ``OSError`` it is, because a
    list that could not be read is not a list shown absent. **A file system with its own access
    model, such as an NFSv4 or CIFS mount, also answers ``ENOTSUP``**, so its access list, if it has
    one, is not read here."""
    if sys.platform != "linux":
        raise RestrictedFileError("a POSIX access control list is read on Linux only")
    try:
        return os.getxattr(fd, POSIX_ACL_XATTR)
    except OSError as exc:
        if exc.errno in {errno.ENODATA, errno.ENOTSUP, errno.EOPNOTSUPP}:
            return None
        raise


#: Linux file systems a key custody HOST file may be kept on, by their ``statfs`` magic
#: (``linux/magic.h``; ZFS's from OpenZFS): local disk file systems whose access this host's own
#: kernel keeps, through the mode and, where one is set, the POSIX list. **An allowlist, so it fails
#: closed:** a file system not named here is refused whatever it is, so a network, cluster, FUSE or
#: overlay file system, or one stacked over such a file system, is refused without being named.
#: ecryptfs is left out on purpose: it is local, but it may be stacked over NFS, and its own magic
#: does not say what lies beneath it. ext2, ext3 and ext4 share one magic.
LINUX_HOST_FILE_SYSTEMS: Mapping[int, str] = MappingProxyType(
    {
        0xEF53: "ext2/3/4",
        0x58465342: "xfs",
        0x9123683E: "btrfs",
        0x2FC12FC1: "zfs",
        0xF2F52010: "f2fs",
        0xCA451A4E: "bcachefs",
    }
)

#: Linux file systems a systemd credential may be read from: the in-memory file systems systemd
#: mounts a unit's credentials directory on. An allowlist, as :data:`LINUX_HOST_FILE_SYSTEMS` is.
LINUX_CREDENTIAL_FILE_SYSTEMS: Mapping[int, str] = MappingProxyType(
    {0x858458F6: "ramfs", 0x01021994: "tmpfs"}
)


def linux_file_system_problem(magic: int, allowed: Mapping[int, str], what: str) -> str | None:
    """Why a ``what`` must not be kept on a file system of ``statfs`` magic ``magic``, or ``None``
    when ``allowed`` names it. The refusal names the magic in hex. Kept free of I/O so the decision
    is testable on every platform."""
    if magic in allowed:
        return None
    names = list(allowed.values())
    if not names:
        return f"it is on a file system of type {magic:#010x}, and no file system holds a {what}"
    listed = names[0] if len(names) == 1 else f"{', '.join(names[:-1])} or {names[-1]}"
    return f"it is on a file system of type {magic:#010x}, and a {what} is kept on {listed} only"


def linux_file_system_refusal(fd: int, allowed: Mapping[int, str], what: str) -> str | None:
    """Why the open file ``fd`` must not be used as a ``what``: its file system could not be read,
    or ``allowed`` does not name it (:func:`linux_file_system_problem`). ``None`` when it may. Read
    through the descriptor. Linux only, as :func:`linux_file_system_type` is."""
    try:
        magic = linux_file_system_type(fd)
    except OSError as exc:
        return f"its file system could not be read ({exc.strerror or type(exc).__name__})"
    return linux_file_system_problem(magic, allowed, what)


def linux_file_system_type(fd: int) -> int:
    """The ``statfs`` magic of the file system that holds the open file ``fd`` (``fstatfs``).

    Read through the descriptor, so it is the file system of the file that was opened, not of
    whatever a name points to now. Linux only; raises :class:`RestrictedFileError` elsewhere, and
    ``OSError`` when the call fails or the C library offers no ``fstatfs``, chained from the error
    that said so."""
    if sys.platform != "linux":
        raise RestrictedFileError("a file system type is read on Linux only")
    try:
        import ctypes

        # The process's own symbols, which hold the C library's; no library search, so no
        # subprocess. fstatfs64 first: on a 32-bit C library plain fstatfs refuses a large file
        # system with EOVERFLOW. Both structs open with f_type.
        libc = ctypes.CDLL(None, use_errno=True)
        fstatfs = getattr(libc, "fstatfs64", None) or libc.fstatfs
    except (ImportError, AttributeError) as exc:  # no ctypes, or a C library with no fstatfs
        raise OSError(errno.ENOSYS, "this process's C library offers no fstatfs") from exc
    fstatfs.argtypes = [ctypes.c_int, ctypes.c_void_p]
    fstatfs.restype = ctypes.c_int
    # struct statfs opens with f_type: an unsigned int on s390x, and a native long (__fsword_t) on
    # the other Linux ABIs. The rest of the struct is under 128 bytes everywhere; the buffer is
    # larger.
    buffer = ctypes.create_string_buffer(256)
    if fstatfs(fd, buffer) != 0:
        code = ctypes.get_errno()
        raise OSError(code, os.strerror(code))
    field = ctypes.c_uint if os.uname().machine == "s390x" else ctypes.c_ulong
    return field.from_buffer(buffer).value & 0xFFFFFFFF


#: ``IsReparseTagNameSurrogate``'s bit: a reparse tag with it stands for another name. A symbolic
#: link (``IO_REPARSE_TAG_SYMLINK``) and a junction or volume mount point
#: (``IO_REPARSE_TAG_MOUNT_POINT``) carry it, and so do other links, such as a WSL one.
_REPARSE_TAG_NAME_SURROGATE: Final = 0x20000000


def names_another_path(status: os.stat_result | Any) -> bool:
    """Whether ``status``, read without following a link (``os.lstat``), is of a link: a POSIX or
    Windows symbolic link, or a Windows reparse point whose tag names another path, such as a
    junction (:data:`_REPARSE_TAG_NAME_SURROGATE`, as ``transports/file.py`` reads it). A Windows
    reparse point of another kind, such as a deduplicated, cloud-backed or tiered file, is not a
    link (vault BACKLOG #4708)."""
    if stat.S_ISLNK(status.st_mode):
        return True
    attributes = getattr(status, "st_file_attributes", 0)
    tag = getattr(status, "st_reparse_tag", 0)
    return bool(
        attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT and tag & _REPARSE_TAG_NAME_SURROGATE
    )


def windows_reparse_problem(status: os.stat_result | Any) -> str | None:
    """Why the Windows path ``status`` was read from (``os.lstat``) is not judged by its own access
    list, or ``None`` when it is no reparse point. A link (:func:`names_another_path`) is refused
    as one. Any other reparse point is refused too, as every reparse point was before its tag was
    read, and named by its tag rather than as a link (vault BACKLOG #4708). Kept free of I/O so the
    decision is testable everywhere."""
    if not getattr(status, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT:
        return None
    if names_another_path(status):
        return "it is a link, so the access list of the file behind it was not read"
    # Python's lstat follows a reparse point whose tag names no other path, and may then answer no
    # tag at all, so a tag of 0 is not printed as though it were read.
    tag = getattr(status, "st_reparse_tag", 0)
    shown = f" (tag {tag:#010x})" if tag else ""
    return (
        f"it is a reparse point that is not a link{shown}, such as a deduplicated, cloud-backed "
        "or tiered file or folder, which this check does not pass; keep it as a plain file or "
        "folder"
    )


def handle_access_problem(handle: int) -> str | None:
    """Windows: why a known broad group or an application package can read or change the file
    open as ``handle``, or ``None`` (:func:`_windows_access_problem`, the rule
    :func:`broad_access_problem` applies to a file). The owner and access list are read through
    the handle (:func:`_read_handle_security`), so what is judged is the file that was opened,
    whatever its name reaches now (vault BACKLOG #4708). Windows only."""
    from messagefoundry.config.wiring import _WinPathSecurity

    read = _read_handle_security(handle)
    if read.error is not None:
        return f"its owner and access list could not be read ({read.error})"
    security = _WinPathSecurity(
        dacl_present=read.dacl_present,
        owner_sid=read.owner_sid,
        aces=tuple((ace_type, mask, sid) for ace_type, _flags, mask, sid in read.aces),
    )
    return _windows_access_problem(security, _REACH_MASK)


def open_unfollowed_for_read(path: Path) -> int:
    """A read-only descriptor for ``path``, opened without following a link there, so a link
    swapped in after an access check is opened as itself, or refused by the open, and never
    followed (vault BACKLOG #4708). The caller judges what was opened through the descriptor and
    closes it. Raises ``OSError``.

    POSIX: ``O_NOFOLLOW``, which refuses a link with ``ELOOP``, and ``O_NONBLOCK``, so a FIFO does
    not hold the open; ``O_NONBLOCK`` is cleared once the file is open, so the read blocks as a
    plain read does and is not refused with ``EAGAIN``. The open itself is still non-blocking, so
    on Linux a conflicting lease another process holds fails it with ``EWOULDBLOCK`` where a
    blocking open would wait for the lease to break. A caller still refuses a FIFO by an
    ``lstat`` before the open and an ``fstat`` after it. Windows: ``CreateFileW`` with
    ``FILE_FLAG_OPEN_REPARSE_POINT``, sharing read and write but not delete, so while the
    descriptor is open the name cannot be renamed, replaced or deleted, and it keeps naming the
    file that was opened."""
    if sys.platform != "win32":
        import fcntl

        nonblock = getattr(os, "O_NONBLOCK", 0)
        flags = (
            os.O_RDONLY
            | getattr(os, "O_NOFOLLOW", 0)
            | nonblock
            | getattr(os, "O_NOCTTY", 0)
            | getattr(os, "O_CLOEXEC", 0)
        )
        fd = os.open(path, flags)
        try:
            fcntl.fcntl(fd, fcntl.F_SETFL, fcntl.fcntl(fd, fcntl.F_GETFL) & ~nonblock)
        except BaseException:
            os.close(fd)
            raise
        return fd
    import ctypes
    import msvcrt
    from ctypes import wintypes

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    create = kernel32.CreateFileW
    create.argtypes = [
        wintypes.LPCWSTR,
        wintypes.DWORD,
        wintypes.DWORD,
        ctypes.c_void_p,
        wintypes.DWORD,
        wintypes.DWORD,
        wintypes.HANDLE,
    ]
    create.restype = wintypes.HANDLE
    kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
    kernel32.CloseHandle.restype = wintypes.BOOL
    generic_read, share_read_write, open_existing = 0x80000000, 0x1 | 0x2, 3
    # FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT: a link is opened as itself.
    flags_and_attributes = 0x00000080 | 0x00200000
    handle = create(
        os.fspath(path),
        generic_read,
        share_read_write,
        None,
        open_existing,
        flags_and_attributes,
        None,
    )
    if handle is None or handle == wintypes.HANDLE(-1).value:
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        return msvcrt.open_osfhandle(handle, os.O_RDONLY | os.O_BINARY)
    except BaseException:
        kernel32.CloseHandle(handle)
        raise


def broad_access_problem(
    path: Path, *, directory: bool = False, holder_judged: bool = False, engine_owned: bool = False
) -> str | None:
    """Why ``path`` is open beyond the accounts a key file is for, or ``None`` when it is not.

    With ``directory``, ``path`` is a directory that holds such files, and on Windows a broad
    group's right to delete a file inside it (FILE_DELETE_CHILD) is a problem too. On POSIX the
    group and other write bits, which the check already refuses, are that right. With
    ``holder_judged``, the caller has already judged the directory that holds ``path``, with
    ``directory``, so the folders above it are not walked again, nor, on Windows, its access list
    read again; the POSIX holder's owner and mode, one stat, are still read. With
    ``engine_owned``, ``path`` is a file only the engine writes, such as the TLS pair it mints, so
    on Windows its owner must also be the engine's own account, SYSTEM or Administrators
    (:func:`_windows_engine_owner_problem`); POSIX already holds every key file to the engine's
    own uid or root.

    Windows: an allow entry that lets a known broad group read the file, change it, or take it
    over, and an owner that is such a group. The groups are at least Everyone, Authenticated Users
    and the local Users group; the whole list is :func:`_is_broad_group`, and it is a list of known
    groups, not a proof that only the intended accounts can reach the file. An application package
    or capability SID (:func:`_is_package_sid`) is reported the same way. POSIX
    (:func:`_posix_key_file_problem`): a file owned by an account other than the engine's own or
    root, a group or other read or write bit, and a directory holding it that such an account owns
    or that a group or other may write with no sticky bit. Where ``/proc/self/mountinfo`` can be
    read, the walk below also refuses a path on a mount of at least the types
    :func:`_posix_mount_refused` refuses, since those owner and mode bits do not decide who
    reaches the file there; the list is open, so a type it does not name passes. That walk, and
    with it the mount check, is skipped under ``holder_judged``. Its answers where the table
    cannot be read (:data:`MOUNT_TABLE_UNREAD`), reads but leaves a part of the path with no type
    judged (:data:`MOUNT_TABLE_INCOMPLETE`), or does not settle while the path is walked
    (:data:`MOUNT_TABLE_UNSETTLED`), and at least some of what it does not judge, are
    :func:`_posix_host_link_problem`'s, and ``docs/PHI.md`` lists at least those too. Each answer
    is an :class:`UncheckedProblem`, told apart by its type: the check was not completed, though the
    file's own owner and mode were judged first, and the text carries its own remedy. It is
    answered only where the walk, which still runs with no type judged, and the holding folder's
    owner and mode find nothing; a finding there is answered in its place. What a caller does with
    the answer is the caller's: at least
    :func:`~messagefoundry.config.key_file_access.key_file_problem`'s callers in ``__main__``, for
    ``serve``'s own key files, refuse under ``enforce`` and warn under ``warn``, while
    :func:`messagefoundry.engine_secrets._check` and
    :func:`messagefoundry.store.custody_host._own_directory_refusal` refuse whatever the
    ``[security].enforcement`` setting, and
    :func:`messagefoundry.secrets_dpapi.load_protected_key` warns, before it reads the key file
    and so off Windows too, where the unprotect then refuses for want of DPAPI; it tests the type
    only to give no warning of this answer off Windows, right before that refusal.

    On both, the folders above ``path`` are walked too (vault BACKLOG #5656, #5657). A junction or
    link among them is refused when an account the check does not trust can change it: on
    Windows by its own access list or that of any folder above it
    (:func:`_windows_link_problem`), on POSIX by the owner or mode of the folder that holds it or of
    any folder above it (:func:`_posix_link_problem`). Those folders are judged that way only
    where a link is (:func:`_windows_surroundings_problem`). On Windows a directory holding
    ``path`` that lets a broad group delete a file in it or change its access list is refused too
    (:func:`_windows_holder_problem`), read where :func:`_windows_surroundings_problem` says. A
    file whose access cannot be read is reported as a problem, and so is a path that is itself a
    link, on every platform, because the file behind it was not judged.

    The answer names accounts and modes only, never the path or the file's contents."""
    try:
        # lstat, so a link is seen as itself and refused rather than followed.
        status = os.lstat(path)
    except OSError as exc:
        return f"it could not be examined ({exc.strerror or type(exc).__name__})"
    if sys.platform == "win32":
        from messagefoundry.config.wiring import _win32_config_source_probes

        reparse = windows_reparse_problem(status)
        if reparse is not None:
            return reparse
        security = _win32_config_source_probes().read_path(path)
        problem = _windows_access_problem(
            security, _DIRECTORY_REACH_MASK if directory else _REACH_MASK
        )
        if problem is not None or (holder_judged and not engine_owned):
            return problem
        try:
            # Built once per call: the engine's account and the readers for the folders above.
            host = windows_host_readers()
        except OSError as exc:
            reason = exc.strerror or type(exc).__name__
            return f"the readers this check needs could not be built ({reason})"
        if engine_owned:
            problem = _windows_engine_owner_problem(security.owner_sid, host.engine_sid)
            if problem is not None or holder_judged:
                return problem
        return _windows_surroundings_problem(path, host)
    own = _posix_own_problem(mode=status.st_mode, uid=status.st_uid, euid=os.geteuid())
    if own is not None:
        return own
    # The holder's owner and mode are one stat, so they are read again even when holder_judged:
    # a directory widened since its own check is still caught at the read.
    problem = None if holder_judged else _posix_host_link_problem(path)
    if problem is not None and not isinstance(problem, UncheckedProblem):
        return problem
    # An unread mount table leaves the types unjudged, not the holder's stat: a holder that a broad
    # account may write is still a finding, so it is answered rather than the UncheckedProblem,
    # which a caller that warns would otherwise print in its place (vault BACKLOG #5657).
    try:
        # stat, following a link, so the directory judged is the one the file is actually in. A
        # link on the way was judged by the walk above, unless holder_judged skipped it.
        parent = os.stat(_posix_parent(path))
    except OSError as exc:
        return (
            "the directory that holds it could not be examined "
            f"({exc.strerror or type(exc).__name__})"
        )
    holder = _posix_holder_problem(
        parent_mode=parent.st_mode, parent_uid=parent.st_uid, euid=os.geteuid()
    )
    return holder if holder is not None else problem


# --- the exact check, through an open handle (Windows) --------------------------------------------

_SE_DACL_PROTECTED = 0x1000


@dataclass(frozen=True, slots=True)
class _HandleSecurity:
    """The owner and access list ``GetSecurityInfo`` read from one open handle, before any policy.

    ``aces`` holds ``(type, flags, mask, sid)`` per entry, with ``sid`` empty for an entry type
    whose account the reader does not parse. ``error`` is set when the read did not finish."""

    error: str | None = None
    owner_sid: str | None = None
    dacl_present: bool = True
    protected: bool = False
    aces: tuple[tuple[int, int, int, str], ...] = ()


def _who(sid: str) -> str:
    return f"the application package {sid}" if _is_package_sid(sid) else describe_sid(sid)


def _exact_descriptor_problem(
    security: _HandleSecurity, expected: Mapping[str, int], *, engine_sid: str
) -> str | None:
    """Why the file ``security`` was read from is not owned and listed exactly as a key file is,
    or ``None`` when it is.

    Exactly means: owned by SYSTEM, Administrators (the owner of a file an elevated administrator
    creates) or ``engine_sid``, because an owner keeps READ_CONTROL and WRITE_DAC whatever the list
    says; a protected list; and ``expected`` (an :func:`_expected_access` result) entry for entry:
    no extra entry of any kind, a deny included, no missing one and no inheritance flag. Kept free
    of ctypes so the decision is testable on every platform."""
    if security.error is not None:
        return f"its owner and access list could not be read ({security.error})"
    owner = security.owner_sid
    if owner is None:
        return "its owner could not be read"
    if owner not in {SYSTEM_SID, ADMINISTRATORS_SID, engine_sid}:
        return (
            f"it is owned by {_who(owner)}, not by SYSTEM, Administrators or the account the "
            "engine runs as"
        )
    if not security.dacl_present:
        return "it has no access list at all, so every account on the host can read or change it"
    if not security.protected:
        return "its access list does not block inheritance from the directory"
    wanted = sorted((ACCESS_ALLOWED_ACE_TYPE, 0, mask, sid) for sid, mask in expected.items())
    if sorted(security.aces) == wanted:
        return None
    for ace_type, flags, mask, sid in security.aces:
        if (ace_type, flags, mask, sid) in wanted:
            continue
        if ace_type != ACCESS_ALLOWED_ACE_TYPE or flags:
            return (
                f"its access list holds an entry of type {ace_type:#04x} with flags {flags:#04x}, "
                "beyond the key file's own"
            )
        return f"its access list grants {_who(sid)} access {mask:#010x}, beyond the key file's own"
    return "its access list lacks or repeats an entry the key file's own list names"


def _read_handle_security(handle: int) -> _HandleSecurity:
    """Read the owner and access list of the object open as ``handle`` with ``GetSecurityInfo``, so
    what is read belongs to the open file and not to whatever its name reaches now. The handle needs
    READ_CONTROL, which a read handle holds. Windows only."""
    if sys.platform != "win32":  # pragma: no cover - guard for the type checker on POSIX
        raise RestrictedFileError("a handle's access list is read on Windows only")
    import ctypes
    from ctypes import wintypes

    advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    pvoid_p = ctypes.POINTER(ctypes.c_void_p)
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
    advapi32.GetSecurityInfo.restype = wintypes.DWORD
    advapi32.GetSecurityDescriptorControl.argtypes = [
        ctypes.c_void_p,
        ctypes.POINTER(wintypes.WORD),
        ctypes.POINTER(wintypes.DWORD),
    ]
    advapi32.GetSecurityDescriptorControl.restype = wintypes.BOOL
    advapi32.ConvertSidToStringSidW.argtypes = [ctypes.c_void_p, ctypes.POINTER(wintypes.LPWSTR)]
    advapi32.ConvertSidToStringSidW.restype = wintypes.BOOL
    kernel32.LocalFree.argtypes = [ctypes.c_void_p]
    kernel32.LocalFree.restype = ctypes.c_void_p

    def sid_text(address: int | None) -> str | None:
        if not address:
            return None
        text = wintypes.LPWSTR()
        if not advapi32.ConvertSidToStringSidW(address, ctypes.byref(text)):
            return None
        try:
            return text.value
        finally:
            kernel32.LocalFree(ctypes.cast(text, ctypes.c_void_p))

    owner = ctypes.c_void_p()
    dacl = ctypes.c_void_p()
    descriptor = ctypes.c_void_p()
    status = advapi32.GetSecurityInfo(
        handle,
        1,  # SE_FILE_OBJECT
        0x00000001 | 0x00000004,  # OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION
        ctypes.byref(owner),
        None,
        ctypes.byref(dacl),
        None,
        ctypes.byref(descriptor),
    )
    if status != 0:
        return _HandleSecurity(error=f"Win32 error {status}: {ctypes.FormatError(status).strip()}")
    try:
        # The owner and list pointers point INTO the descriptor, so all is copied out before it is
        # freed.
        control = wintypes.WORD()
        revision = wintypes.DWORD()
        if not advapi32.GetSecurityDescriptorControl(
            descriptor, ctypes.byref(control), ctypes.byref(revision)
        ):
            return _HandleSecurity(error=f"Win32 error {ctypes.get_last_error()}")
        owner_sid = sid_text(owner.value)
        if not dacl.value:
            return _HandleSecurity(owner_sid=owner_sid, dacl_present=False)
        # Copy exactly the DACL's own AclSize bytes, bounded by the descriptor's allocation, and
        # walk the copy with the shared walk, so each entry is read from its own bytes: an entry
        # too short to hold the rights or SID its type carries never takes them from the next
        # entry or from past the DACL (BACKLOG #5622 added item 1). A DACL that does not fit its
        # descriptor, or an incomplete walk, is an unreadable list, which every caller refuses.
        copied = copy_dacl(kernel32, descriptor.value, dacl.value)
        if isinstance(copied, str):
            return _HandleSecurity(error=copied)
        acl = ctypes.create_string_buffer(copied, len(copied))
        aces, reason = dacl_aces(
            dacl_entries(acl.raw), lambda offset: sid_text(ctypes.addressof(acl) + offset)
        )
        if reason is not None:
            return _HandleSecurity(error=reason)
        return _HandleSecurity(
            owner_sid=owner_sid,
            protected=bool(control.value & _SE_DACL_PROTECTED),
            aces=tuple(aces),
        )
    finally:
        kernel32.LocalFree(descriptor)


#: Volumes whose owner and access list this host's own kernel keeps. On any other, a remote server
#: or a user-mode file system reports them, and can report any owner and any list.
_LOCAL_ACCESS_MODEL_VOLUMES = frozenset({"NTFS", "REFS"})
_FILE_REMOTE_DEVICE = 0x00000010
#: FILE_DEVICE_DISK, what a file on a local disk volume answers (measured on Windows 11, NTFS and
#: ReFS). Every other device type, a network or DFS redirector's included, is refused.
_FILE_DEVICE_DISK = 0x07


@dataclass(frozen=True, slots=True)
class _HandleVolume:
    """What was read about the volume that holds one open handle, before any policy."""

    error: str | None = None
    file_system: str = ""
    device_type: int = 0
    characteristics: int = 0


def _volume_problem(volume: _HandleVolume) -> str | None:
    """Why the owner and access list of a file on ``volume`` cannot be taken as this host's, or
    ``None``. A remote volume, and a file system other than NTFS or ReFS, report a descriptor this
    host's kernel did not keep. A user-mode file system that calls itself NTFS on a local device is
    not caught here. Kept free of ctypes so the decision is testable on every platform."""
    if volume.error is not None:
        return f"its volume could not be read ({volume.error})"
    if volume.characteristics & _FILE_REMOTE_DEVICE:
        return "it is on a network volume, whose owner and access list this host does not keep"
    if volume.device_type != _FILE_DEVICE_DISK:
        return (
            f"it is on a volume of device type {volume.device_type:#04x}, not a local disk, so "
            "this host may not keep its owner and access list"
        )
    if volume.file_system.upper() not in _LOCAL_ACCESS_MODEL_VOLUMES:
        return (
            f"it is on a {volume.file_system or 'nameless'} volume, and a key file is read on "
            "NTFS or ReFS only, whose owner and access list this host keeps"
        )
    return None


def _read_handle_volume(handle: int) -> _HandleVolume:
    """Read the file system name and the device type and characteristics of the volume that holds
    the object open as ``handle``, through the handle. Windows only."""
    if sys.platform != "win32":  # pragma: no cover - guard for the type checker on POSIX
        raise RestrictedFileError("a handle's volume is read on Windows only")
    import ctypes
    from ctypes import wintypes

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    ntdll = ctypes.WinDLL("ntdll")
    kernel32.GetVolumeInformationByHandleW.argtypes = [
        wintypes.HANDLE,
        wintypes.LPWSTR,
        wintypes.DWORD,
        ctypes.c_void_p,
        ctypes.c_void_p,
        ctypes.c_void_p,
        wintypes.LPWSTR,
        wintypes.DWORD,
    ]
    kernel32.GetVolumeInformationByHandleW.restype = wintypes.BOOL

    class _IoStatusBlock(ctypes.Structure):
        _fields_ = (("status", ctypes.c_void_p), ("information", ctypes.c_void_p))

    class _FsDeviceInformation(ctypes.Structure):
        _fields_ = (("device_type", wintypes.ULONG), ("characteristics", wintypes.ULONG))

    ntdll.NtQueryVolumeInformationFile.argtypes = [
        wintypes.HANDLE,
        ctypes.POINTER(_IoStatusBlock),
        ctypes.c_void_p,
        wintypes.ULONG,
        ctypes.c_int,
    ]
    ntdll.NtQueryVolumeInformationFile.restype = wintypes.LONG

    name = ctypes.create_unicode_buffer(64)
    if not kernel32.GetVolumeInformationByHandleW(handle, None, 0, None, None, None, name, 64):
        return _HandleVolume(error=f"Win32 error {ctypes.get_last_error()}")
    status_block = _IoStatusBlock()
    device = _FsDeviceInformation()
    status = ntdll.NtQueryVolumeInformationFile(
        handle,
        ctypes.byref(status_block),
        ctypes.byref(device),
        ctypes.sizeof(device),
        4,  # FileFsDeviceInformation
    )
    if status != 0:
        return _HandleVolume(error=f"NTSTATUS {status & 0xFFFFFFFF:#010x}")
    return _HandleVolume(
        file_system=name.value,
        device_type=int(device.device_type),
        characteristics=int(device.characteristics),
    )


def can_add_a_file(directory: Path) -> bool | None:
    """Whether this process may create a FILE in ``directory``, as a key file's write must, or
    ``None`` when that cannot be told (PR 2804 thirteenth hold).

    Windows: the directory is opened, following a junction or link to its target as the key
    file's create does, and the owner, group and access list are read from that handle and handed
    to the system's own access check, with an impersonation copy of this process's token, asking
    for the add-file right alone. The access list decides: no privilege is applied, so a token
    with the restore privilege enabled, which opens the directory with backup semantics whatever
    the list says, still answers no where the list denies add-file, as the key file's own create
    does (PR 2804 fifteenth hold). A right to add a folder does not answer yes, as it does for
    :func:`messagefoundry.startupcode._can_add_files`, which asks about planting start-up code.
    Where the list cannot be read, because it does not grant this account the right to read it,
    the directory is opened asking for add-file instead: access denied is no and an open is yes,
    a yes that such a privilege can give. Any other failure is ``None``. Elsewhere ``os.access``
    asks the kernel for write and search, with the effective ids where the platform supports that.

    What it does not see, at least: a thread impersonating another account, since the process
    token is the one checked; on a network share, the share's own permissions and the server's
    view of the token's groups; a central access policy; and, on the fallback open, the
    privilege's yes above. Windows adds the rights to read attributes and to wait on the handle
    to every open, so a directory that grants add-file and the right to read its list without
    them answers no."""
    if sys.platform != "win32":
        try:
            effective = os.access in os.supports_effective_ids
            return os.access(directory, os.W_OK | os.X_OK, effective_ids=effective)
        except OSError:
            return None
    import ctypes
    from ctypes import wintypes

    class _GenericMapping(ctypes.Structure):
        _fields_ = (
            ("read", wintypes.DWORD),
            ("write", wintypes.DWORD),
            ("execute", wintypes.DWORD),
            ("all", wintypes.DWORD),
        )

    try:
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
    except OSError:  # pragma: no cover - both are always present on win32
        return None
    pvoid_p = ctypes.POINTER(ctypes.c_void_p)
    kernel32.CreateFileW.argtypes = [
        wintypes.LPCWSTR,
        wintypes.DWORD,
        wintypes.DWORD,
        ctypes.c_void_p,
        wintypes.DWORD,
        wintypes.DWORD,
        wintypes.HANDLE,
    ]
    kernel32.CreateFileW.restype = wintypes.HANDLE
    kernel32.GetCurrentProcess.restype = wintypes.HANDLE
    kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
    kernel32.LocalFree.argtypes = [ctypes.c_void_p]
    kernel32.LocalFree.restype = ctypes.c_void_p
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
    advapi32.GetSecurityInfo.restype = wintypes.DWORD
    advapi32.OpenProcessToken.argtypes = [
        wintypes.HANDLE,
        wintypes.DWORD,
        ctypes.POINTER(wintypes.HANDLE),
    ]
    advapi32.DuplicateToken.argtypes = [
        wintypes.HANDLE,
        ctypes.c_int,
        ctypes.POINTER(wintypes.HANDLE),
    ]
    advapi32.AccessCheck.argtypes = [
        ctypes.c_void_p,
        wintypes.HANDLE,
        wintypes.DWORD,
        ctypes.POINTER(_GenericMapping),
        ctypes.c_void_p,
        ctypes.POINTER(wintypes.DWORD),
        ctypes.POINTER(wintypes.DWORD),
        ctypes.POINTER(wintypes.BOOL),
    ]
    invalid = wintypes.HANDLE(-1).value

    def open_directory(access: int) -> int | None:
        opened: int | None = kernel32.CreateFileW(
            str(directory),
            access,
            0x07,  # share read, write and delete
            None,
            3,  # OPEN_EXISTING
            0x02000000,  # FILE_FLAG_BACKUP_SEMANTICS: a directory opens only with it
            None,
        )
        return opened

    handle = open_directory(_READ_CONTROL)
    if handle is None or handle == invalid:
        if ctypes.get_last_error() != 5:  # 5: ERROR_ACCESS_DENIED
            return None
        # The list is not readable to this account: ask the system for add-file directly.
        probe = open_directory(0x0002)  # FILE_ADD_FILE, and nothing else
        if probe is None or probe == invalid:
            return False if ctypes.get_last_error() == 5 else None
        kernel32.CloseHandle(probe)
        return True
    descriptor = ctypes.c_void_p()
    try:
        # OWNER, GROUP and DACL, which AccessCheck needs, and the integrity label, so a label
        # above this token's level answers no, as the create would.
        status = advapi32.GetSecurityInfo(
            handle,
            1,  # SE_FILE_OBJECT
            0x1 | 0x2 | 0x4 | 0x10,
            None,
            None,
            None,
            None,
            ctypes.byref(descriptor),
        )
    finally:
        kernel32.CloseHandle(handle)
    if status != 0 or not descriptor.value:
        return None
    try:
        process_token = wintypes.HANDLE()
        # TOKEN_QUERY | TOKEN_DUPLICATE
        if not advapi32.OpenProcessToken(
            kernel32.GetCurrentProcess(), 0x0008 | 0x0002, ctypes.byref(process_token)
        ):
            return None
        try:
            checked = wintypes.HANDLE()
            # SecurityImpersonation: AccessCheck takes an impersonation token, never a primary.
            if not advapi32.DuplicateToken(process_token, 2, ctypes.byref(checked)):
                return None
            try:
                # The file generic rights, so any generic entry maps as a file's would.
                mapping = _GenericMapping(0x120089, 0x120116, 0x1200A0, 0x1F01FF)
                privileges = ctypes.create_string_buffer(256)
                privileges_size = wintypes.DWORD(256)
                granted = wintypes.DWORD(0)
                allowed = wintypes.BOOL(False)
                if not advapi32.AccessCheck(
                    descriptor,
                    checked,
                    0x0002,  # FILE_ADD_FILE, and nothing else
                    ctypes.byref(mapping),
                    privileges,
                    ctypes.byref(privileges_size),
                    ctypes.byref(granted),
                    ctypes.byref(allowed),
                ):
                    return None
                return bool(allowed.value) and bool(granted.value & 0x0002)
            finally:
                kernel32.CloseHandle(checked)
        finally:
            kernel32.CloseHandle(process_token)
    finally:
        kernel32.LocalFree(descriptor)


def key_directory_volume_problem(directory: Path) -> str | None:
    """Why a key file written into ``directory`` with ``local_volume_only`` would be refused for
    its volume, or ``None`` when it would not. The same rule :func:`write_restricted_file` applies
    to the new file (:func:`_volume_problem` on Windows, :func:`linux_file_system_refusal` over
    :data:`LINUX_HOST_FILE_SYSTEMS` on Linux, and a refusal on any other platform), read through a
    handle on the directory, so a mint can refuse before it shows a recovery key (PR 2804 eleventh
    hold). The file the write makes is still judged by its own handle: this is the early answer,
    not the check of record. ``OSError`` when the directory cannot be opened, which says nothing
    about its volume (PR 2804 twelfth hold)."""
    if sys.platform == "win32":
        import ctypes
        from ctypes import wintypes

        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel32.CreateFileW.argtypes = [
            wintypes.LPCWSTR,
            wintypes.DWORD,
            wintypes.DWORD,
            ctypes.c_void_p,
            wintypes.DWORD,
            wintypes.DWORD,
            wintypes.HANDLE,
        ]
        kernel32.CreateFileW.restype = wintypes.HANDLE
        kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
        handle = kernel32.CreateFileW(
            str(directory),
            0x80,  # FILE_READ_ATTRIBUTES
            0x07,  # share read, write and delete
            None,
            3,  # OPEN_EXISTING
            0x02000000,  # FILE_FLAG_BACKUP_SEMANTICS: a directory opens only with it
            None,
        )
        if handle is None or handle == wintypes.HANDLE(-1).value:
            raise ctypes.WinError(ctypes.get_last_error())
        try:
            return _volume_problem(_read_handle_volume(handle))
        finally:
            kernel32.CloseHandle(handle)
    if sys.platform != "linux":
        return "the host key provider mints a store key on Linux and Windows only"
    # O_PATH: fstatfs reads through it (Linux 3.12 and later), and it needs no read permission on
    # the directory, which the write, needing only write and search, does not need either.
    fd = os.open(directory, os.O_PATH | os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        return linux_file_system_refusal(fd, LINUX_HOST_FILE_SYSTEMS, "key custody host file")
    finally:
        os.close(fd)


def key_file_handle_problem(handle: int, *, engine_read_only: bool) -> str | None:
    """Windows: why the key file open as ``handle`` is not owned and listed exactly as one, or
    ``None`` when it is.

    The volume, owner and access list are read through the handle, never by name, so a link in a
    parent directory re-pointed after the open does not change what is judged. The file must be on
    a local NTFS or ReFS volume (:func:`_volume_problem`), owned by SYSTEM, Administrators or the
    account this process runs as, and its protected list must be exactly SYSTEM and Administrators
    with full control and that account with read and delete (``engine_read_only``, the handoff's
    list: what :func:`write_restricted_file` writes with ``creator_access`` off, ``read_delete`` on
    and a read grant to that account) or with full control (the host file's list: what it writes
    for its own creator, with no read grant). Any other entry, a deny entry included, is refused.
    An engine that runs as SYSTEM, LOCAL SERVICE or NETWORK SERVICE is refused for either list
    (:func:`custody_account_problem`). An account that holds a privilege to set any owner, such as
    the restore privilege Administrators and Backup Operators hold, can still make a file that
    passes. Raises :class:`RestrictedFileError` off Windows, and ``OSError`` or a ctypes error when
    a call cannot be made at all."""
    if sys.platform != "win32":
        raise RestrictedFileError("a key file's handle is checked on Windows only")
    from messagefoundry.config.wiring import _win32_config_source_probes

    volume = _volume_problem(_read_handle_volume(handle))
    if volume is not None:
        return volume
    engine_sid = _win32_config_source_probes().self_sid
    refused = custody_engine_problem(engine_sid)
    if refused is not None or engine_sid is None:
        return refused
    # The two lists write_restricted_file makes: the handoff's and the host file's.
    if engine_read_only:
        expected = _expected_access(
            engine_sid, [engine_sid], creator_access=False, read_delete=True
        )
    else:
        expected = _expected_access(engine_sid, ())
    return _exact_descriptor_problem(_read_handle_security(handle), expected, engine_sid=engine_sid)


#: FILE_INFO_BY_HANDLE_CLASS FileDispositionInfo and FileDispositionInfoEx, the delete and POSIX
#: semantics flags, and the errors that say a volume has no POSIX-semantics delete
#: (ERROR_INVALID_FUNCTION, ERROR_NOT_SUPPORTED, ERROR_INVALID_PARAMETER).
_FILE_DISPOSITION_INFO = 4
_FILE_DISPOSITION_INFO_EX = 21
_DISPOSITION_DELETE = 0x1
_DISPOSITION_DELETE_POSIX = _DISPOSITION_DELETE | 0x2
#: FILE_DISPOSITION_FLAG_IGNORE_READONLY_ATTRIBUTE: a read-only attribute that a copy or a restore
#: left on the file does not stop the delete, which the deleting account could not clear.
_DISPOSITION_IGNORE_READONLY = 0x10
_WIN_UNSUPPORTED = frozenset({1, 50, 87})


def delete_through_handle(handle: int) -> None:
    """Windows: delete the file open as ``handle``, through that handle, so what is deleted is the
    file the handle reached and never whatever its name reaches now.

    ``SetFileInformationByHandle``, POSIX semantics first (``FileDispositionInfoEx``, ignoring a
    read-only attribute, then without that flag on a build that predates it), so the name goes
    when THIS handle closes, even while another handle holds the file open. Where the volume has
    no such delete, ``FileDispositionInfoEx`` without POSIX semantics, ignoring a read-only
    attribute, and failing that the classic ``FileDispositionInfo``; both remove the name only when
    the last handle to the file closes, and the classic one refuses a read-only file. Either way the name is still there
    until the handle closes. The handle must hold DELETE. Raises ``OSError`` when Windows refuses,
    and :class:`RestrictedFileError` off Windows."""
    if sys.platform != "win32":
        raise RestrictedFileError("a file is deleted through its handle on Windows only")
    import ctypes
    from ctypes import wintypes

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.SetFileInformationByHandle.argtypes = [
        wintypes.HANDLE,
        ctypes.c_int,
        ctypes.c_void_p,
        wintypes.DWORD,
    ]
    kernel32.SetFileInformationByHandle.restype = wintypes.BOOL
    for value in (
        _DISPOSITION_DELETE_POSIX | _DISPOSITION_IGNORE_READONLY,
        _DISPOSITION_DELETE_POSIX,
        # A volume with no POSIX-semantics delete may still take the Ex class without it, and then
        # a read-only attribute does not stop the delete, which the classic class below refuses.
        _DISPOSITION_DELETE | _DISPOSITION_IGNORE_READONLY,
    ):
        flags = ctypes.c_uint32(value)  # FILE_DISPOSITION_INFO_EX.Flags
        if kernel32.SetFileInformationByHandle(
            handle, _FILE_DISPOSITION_INFO_EX, ctypes.byref(flags), ctypes.sizeof(flags)
        ):
            return
        error = ctypes.get_last_error()
        if error not in _WIN_UNSUPPORTED:
            raise ctypes.WinError(error)
    delete = ctypes.c_ubyte(1)  # FILE_DISPOSITION_INFO.DeleteFile
    if not kernel32.SetFileInformationByHandle(
        handle, _FILE_DISPOSITION_INFO, ctypes.byref(delete), ctypes.sizeof(delete)
    ):
        raise ctypes.WinError(ctypes.get_last_error())


# --- removing a file the engine wrote -------------------------------------------------------------

#: Windows ERROR_SHARING_VIOLATION: another process holds the file open without delete sharing.
WINERROR_SHARING_VIOLATION = 32
#: Windows ERROR_ACCESS_DENIED: what a REPLACE onto a file held open elsewhere returns, measured on
#: Windows 11 with a reader holding the destination (a delete returns the sharing violation).
WINERROR_ACCESS_DENIED = 5
_HELD_RETRY_S = 2.0
_HELD_POLL_S = 0.05


def ride_out_a_held_file(action: Callable[[], None], held: frozenset[int]) -> None:
    """Run ``action``, retrying for :data:`_HELD_RETRY_S` while Windows refuses it with one of the
    ``held`` codes.

    On Windows a file another process holds open cannot be deleted or replaced, and a certificate or
    key is exactly the file other processes open: the tray pins it, and backup or antivirus may scan
    it. That hold is momentary, so the refusal is retried before it propagates. Any other error, and
    every error off Windows, propagates at once.
    """
    deadline = time.monotonic() + _HELD_RETRY_S
    while True:
        try:
            action()
            return
        except PermissionError as exc:
            if getattr(exc, "winerror", None) not in held or time.monotonic() >= deadline:
                raise
        time.sleep(_HELD_POLL_S)


def unlink_generated(path: Path) -> None:
    """Delete one file, riding out a brief Windows sharing violation. Shared by the API's minted
    pair and the `cert` commands' cleanup, so neither imports the other, and the code-set editor."""
    ride_out_a_held_file(path.unlink, frozenset({WINERROR_SHARING_VIOLATION}))


def replace_generated(staged: Path, live: Path) -> None:
    """Move ``staged`` over ``live``, riding out a brief Windows hold on either file.

    Both codes count: a hold on ``staged`` answers the sharing violation and a hold on ``live``
    answers access denied, the same code a true denial answers, so a true denial waits out the
    short retry before it propagates. Shared by the API's minted pair and the config editors."""
    ride_out_a_held_file(
        lambda: os.replace(staged, live),
        frozenset({WINERROR_SHARING_VIOLATION, WINERROR_ACCESS_DENIED}),
    )


# --- creating the file ----------------------------------------------------------------------------


class OwnerRefused(RestrictedFileError):
    """The file could not be created owned by the account asked for, so nothing was written to it."""


@functools.cache
def _sid_libraries() -> tuple[Any, Any]:
    """``advapi32`` and ``kernel32``, loaded once, with the prototypes of the SID calls this
    module's account helpers share declared once: converting a SID to and from its string form,
    looking up a SID's account, checking a token's membership, and freeing what those return. At
    least the name lookup and the create still declare their own. Windows only."""
    if sys.platform != "win32":  # pragma: no cover - guard for the type checker on POSIX
        raise RestrictedFileError("a SID is converted on Windows only")
    import ctypes
    from ctypes import wintypes

    advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    advapi32.ConvertStringSidToSidW.argtypes = [wintypes.LPCWSTR, ctypes.POINTER(ctypes.c_void_p)]
    advapi32.ConvertStringSidToSidW.restype = wintypes.BOOL
    advapi32.ConvertSidToStringSidW.argtypes = [ctypes.c_void_p, ctypes.POINTER(wintypes.LPWSTR)]
    advapi32.ConvertSidToStringSidW.restype = wintypes.BOOL
    advapi32.CheckTokenMembership.argtypes = [
        wintypes.HANDLE,
        ctypes.c_void_p,
        ctypes.POINTER(wintypes.BOOL),
    ]
    advapi32.CheckTokenMembership.restype = wintypes.BOOL
    advapi32.LookupAccountSidW.argtypes = [
        wintypes.LPCWSTR,  # lpSystemName (NULL = this machine)
        ctypes.c_void_p,  # Sid
        wintypes.LPWSTR,  # Name
        ctypes.POINTER(wintypes.DWORD),  # cchName
        wintypes.LPWSTR,  # ReferencedDomainName
        ctypes.POINTER(wintypes.DWORD),  # cchReferencedDomainName
        ctypes.POINTER(ctypes.c_int),  # peUse
    ]
    advapi32.LookupAccountSidW.restype = wintypes.BOOL
    kernel32.LocalFree.argtypes = [ctypes.c_void_p]
    kernel32.LocalFree.restype = ctypes.c_void_p
    return advapi32, kernel32


#: ERROR_INVALID_OWNER: the creating token may not make the SID asked for a new object's owner.
_WINERROR_INVALID_OWNER = 1307
_READ_CONTROL = 0x00020000


def administrators_enabled() -> bool:
    """Whether this process's token holds Administrators as an enabled group: at least an elevated
    administrator's and SYSTEM's do, and a filtered token's (an administrator not elevated, where
    the group is deny-only) does not.

    A pre-check only, for a clear refusal before anything is made. Windows decides who may make a
    SID a new file's owner by the group's owner attribute or an enabled restore privilege, not by
    this answer, so the create's own refusal (ERROR_INVALID_OWNER) and the read-back of the owner
    stay the binding checks. Windows only."""
    if sys.platform != "win32":  # pragma: no cover - guard for the type checker on POSIX
        raise RestrictedFileError("a token's groups are read on Windows only")
    import ctypes
    from ctypes import wintypes

    advapi32, kernel32 = _sid_libraries()
    sid = ctypes.c_void_p()
    if not advapi32.ConvertStringSidToSidW(ADMINISTRATORS_SID, ctypes.byref(sid)):
        raise RestrictedFileError(
            f"the group to check could not be built (Win32 error {ctypes.get_last_error()})"
        )
    try:
        member = wintypes.BOOL()
        # A null token: the thread's impersonation token, else a copy of the process's own.
        if not advapi32.CheckTokenMembership(None, sid, ctypes.byref(member)):
            raise RestrictedFileError(
                f"this process's groups could not be read (Win32 error {ctypes.get_last_error()})"
            )
        return bool(member.value)
    finally:
        kernel32.LocalFree(sid)


def write_restricted_file(
    path: Path,
    data: bytes,
    *,
    read_grants: Sequence[str] = (),
    creator_access: bool = True,
    owner: str | None = None,
    read_delete: bool = False,
    local_volume_only: bool = False,
) -> None:
    """Create ``path`` restricted, confirm its access, then write ``data`` to it.

    ``read_grants`` (Windows only) names further accounts to grant read: an account name such as
    ``NT SERVICE\\MessageFoundry``, or a SID, with or without a leading ``*``. A name must resolve
    to a user, a well-known or a computer account (:data:`_GRANT_NAME_KINDS`); a name of any other
    kind is refused, at least a group, an alias, a domain, and one that resolves to no live account.

    ``owner`` (Windows only) is the account the file is created owned by, in the call that creates
    it, and read back through the creating handle before a byte is written. It is a SID, with or
    without a leading ``*``, or a name, which must resolve to a user or a well-known account
    (:data:`_OWNER_NAME_KINDS`). A name of any other kind is refused, at least a group, an alias, a
    domain, a computer account (a read grant admits one; an owner name does not), a label, a logon
    session and one that resolves to no live account, so a group such as Administrators is named by
    its SID. A name it
    reports as a well-known group (SID_NAME_USE 5, as SYSTEM, a service's virtual account and
    Everyone all report) passes that gate, and a SID is taken as given. Then an
    application package, and at least the broad groups :func:`_is_broad_group` knows, are refused
    as an owner, as they are as a read grant; other groups are not screened here. A token that may
    not make that account an owner, or a file that reads back owned by anyone else, raises
    :class:`RestrictedFileError`. Left out, the owner is the creating token's default.

    ``creator_access`` (Windows only to turn off) gives the creating account full control. With it
    off the list is SYSTEM and Administrators with full control and each read grant with read, and
    nothing for the creating account: the key custody draft's descriptor (rule 5) when the one read
    grant is the service. The creator still writes the file through the handle that creates it, and
    reads the list back as its owner, or through Administrators' entry when ``owner`` names
    Administrators. Removing the file after a failure then takes the right
    to delete it from the directory, or Administrators' full control, so an elevated administrator
    is the caller this is for.

    ``read_delete`` (Windows only) gives each read grant DELETE beside read (SDDL ``FRSD``), so the
    account it names can delete the file through the handle it reads it with: the key custody
    handoff, which the service deletes once it has converted it (draft rule 3 step 2).

    ``local_volume_only`` refuses, while the new file is still empty, a file on a volume whose
    access this host does not keep: on Windows anything but a local NTFS or ReFS disk
    (:func:`_volume_problem`, read through the creating handle), and on Linux a file system
    :data:`LINUX_HOST_FILE_SYSTEMS` does not name (``fstatfs`` on the creating descriptor). The
    empty file is then removed, so no byte reaches a network, cluster or user-mode file system. Any
    other POSIX host refuses it before a file is made. The key custody writers pass it; it is off
    by default, so the volume of every other key file is not checked.

    On Windows every new file's owner and access list, whatever the flags, are read back through the
    creating handle and judged by the same exact check a key custody read makes
    (:func:`_exact_descriptor_problem`): owned by SYSTEM, Administrators or the creating account (or
    by ``owner``, when given), a protected list, and exactly the entries asked for, with no
    inheritance flag. So a file that reads back owned by anyone else, as a share's server may
    report it, is refused and removed.

    Raises ``FileExistsError`` when ``path`` already exists, as a file or as a link, and leaves
    what is there untouched. Raises :class:`RestrictedFileError` when the file cannot be created
    restricted or does not read back as asked, and ``OSError`` when the write itself fails. After
    any failure but ``FileExistsError`` there is no file at ``path``, or, where it could not be
    removed, the :class:`RestrictedFileError` raised says so."""
    # The exclusive create sits OUTSIDE the cleanup guard on purpose: a name that is taken raises
    # FileExistsError HERE, and that file belongs to someone. Unlinking it would be the overwrite
    # the exclusive create exists to prevent.
    fd = _create_restricted(
        path,
        read_grants,
        creator_access=creator_access,
        owner=owner,
        read_delete=read_delete,
        local_volume_only=local_volume_only,
    )
    try:
        try:
            handle = os.fdopen(fd, "wb")
        except BaseException:
            os.close(fd)  # nothing owns the descriptor yet, and Windows cannot unlink an open file
            raise
        with handle:
            handle.write(data)
    except BaseException as failure:
        # A write that dies partway (a full volume) would otherwise leave a TRUNCATED file that
        # nothing removes, and the exclusive create then refuses it on every retry. The error is
        # re-raised as it came unless the file cannot be removed (_remove_failed). This runs after
        # the `with` closed the handle, which Windows requires before an unlink.
        _remove_failed(path, failure)
        raise


def _remove_failed(path: Path, failure: BaseException) -> None:
    """Remove the file ``failure`` left at ``path``, riding out a brief Windows hold on it.

    Called while ``failure`` is handled, and the caller re-raises it. Where the file cannot be
    removed (a creator with no entry of its own, ``creator_access`` off, and no right to delete in
    the directory, or a hold that outlasts the retry), an ``Exception`` is replaced by a
    :class:`RestrictedFileError` that names both, chained from it; any other ``BaseException`` keeps
    its own type and gains a note. Neither message carries the bytes that were to be written."""
    reason: str | None = None
    try:
        unlink_generated(path)
    except FileNotFoundError:
        pass  # nothing was left
    except OSError as exc:
        reason = exc.strerror or type(exc).__name__
    if reason is None:
        return
    left = f"{path} was left behind and could not be removed ({reason}); remove it by hand"
    if not isinstance(failure, Exception):
        failure.add_note(left)
        return
    raise RestrictedFileError(f"{left}. It was left by this failure: {failure}") from failure


def _create_restricted(
    path: Path,
    read_grants: Sequence[str],
    *,
    creator_access: bool,
    owner: str | None,
    read_delete: bool = False,
    local_volume_only: bool = False,
) -> int:
    """Exclusively create ``path`` restricted and return a write-only descriptor for it.

    The access, and with ``local_volume_only`` the volume, are confirmed here, while the file is
    still empty, so no byte is ever written to a file whose access was not what was asked for. A
    file that fails either check is removed."""
    if sys.platform == "win32":
        return _create_restricted_windows(
            path,
            read_grants,
            creator_access=creator_access,
            owner=owner,
            read_delete=read_delete,
            local_volume_only=local_volume_only,
        )
    if read_grants or read_delete:
        raise RestrictedFileError("a read grant for another account is supported on Windows only")
    if not creator_access:
        raise RestrictedFileError("a file without its creator's access is made on Windows only")
    if owner is not None:
        # Refused even when it names this account: POSIX takes no owner at create (vault BACKLOG #6674).
        raise RestrictedFileError(
            "an owner is named for a new file on Windows only; on POSIX the account that creates "
            "a file owns it"
        )
    if local_volume_only and sys.platform != "linux":
        raise RestrictedFileError(
            "a file system is checked before a key file is written on Linux and Windows only"
        )
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC
    fd = os.open(path, flags, 0o600)
    try:
        if local_volume_only:
            # Before the inherited list is asked for, so a refused file system is not asked.
            refused = linux_file_system_refusal(
                fd, LINUX_HOST_FILE_SYSTEMS, "key custody host file"
            )
            if refused is not None:
                raise RestrictedFileError(f"{path} was not written: {refused}")
        if sys.platform == "linux":
            _drop_inherited_acl(path, fd)
        # A default list or a umask can leave the owner without read; set the mode exactly, so a
        # reader that opens the file as its owner can read what was written. A file system that
        # keeps no modes (vfat, exFAT) refuses the chmod; that is a create that did not restrict.
        status: os.stat_result | None = None
        reason = ""
        try:
            os.fchmod(fd, 0o600)
            status = os.fstat(fd)
        except OSError as exc:
            reason = exc.strerror or type(exc).__name__
        if status is None:
            raise RestrictedFileError(
                f"{path} could not be created readable by its owner alone: its mode could not be "
                f"set or read back ({reason})"
            )
        if stat.S_IMODE(status.st_mode) & 0o077 or status.st_uid != os.geteuid():
            raise RestrictedFileError(
                f"{path} could not be created readable by its owner alone: it reads back as mode "
                f"{stat.S_IMODE(status.st_mode):04o}, owner {status.st_uid}"
            )
    except BaseException as failure:
        os.close(fd)
        _remove_failed(path, failure)
        raise
    return fd


def _drop_inherited_acl(path: Path, fd: int) -> None:
    """Remove the access list a new, still empty file inherited from a default list on its
    directory, and read back that it is gone, so the file's mode is its whole access.

    The ``0o600`` create masks the inherited named entries to nothing, but they stay in the list,
    where a later ``chmod`` would widen them again and a reader that judges the entries themselves
    (the key custody reads) refuses them."""
    if sys.platform != "linux":  # pragma: no cover - guard for the type checker off Linux
        raise RestrictedFileError("a POSIX access control list is removed on Linux only")
    reason: str | None = None
    try:
        if posix_access_acl(fd) is not None:
            os.removexattr(fd, POSIX_ACL_XATTR)
            if posix_access_acl(fd) is not None:
                reason = "it still carries one after it was removed"
    except OSError as exc:
        reason = exc.strerror or type(exc).__name__
    if reason is not None:
        raise RestrictedFileError(
            f"{path} could not be created without an inherited POSIX access control list: {reason}"
        )


def _create_restricted_windows(
    path: Path,
    read_grants: Sequence[str],
    *,
    creator_access: bool,
    owner: str | None,
    read_delete: bool,
    local_volume_only: bool,
) -> int:
    if sys.platform != "win32":  # pragma: no cover - guard for the type checker on POSIX
        raise RestrictedFileError("the Windows create runs only on Windows")
    import ctypes
    import msvcrt
    from ctypes import wintypes

    from messagefoundry.config.wiring import _win32_config_source_probes

    probes = _win32_config_source_probes()
    if probes.self_sid is None:
        raise RestrictedFileError(
            f"{path} was not created: this process's own account could not be read, so the file "
            "could not be restricted to it"
        )
    read_sids = [resolve_sid(name) for name in read_grants]
    # Resolved as a grant is, so only a SID Windows itself rendered reaches the descriptor, and the
    # read-back compares like with like.
    owner_sid = None if owner is None else resolve_sid(owner, as_owner=True)
    for name, sid in zip(read_grants, read_sids, strict=True):
        # A grant that would make the file broadly readable is not a restricted create.
        if (what := _screened_principal(sid)) is not None:
            raise RestrictedFileError(
                f"{path} was not created: {name!r} is {what}, and a key file cannot be granted "
                "to it. Name the one account the engine runs as"
            )
    # An owner holds READ_CONTROL and WRITE_DAC whatever the list says, so it could grant itself
    # read: the owner gets the screens a read grant gets (vault BACKLOG #6674 item 1).
    if owner_sid is not None and (what := _screened_principal(owner_sid)) is not None:
        raise RestrictedFileError(
            f"{path} was not created: {owner!r} is {what}, and a key file cannot be owned by it, "
            "because a file's owner may rewrite its access list"
        )
    expected = _expected_access(
        probes.self_sid, read_sids, creator_access=creator_access, read_delete=read_delete
    )

    advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)

    class _SECURITY_ATTRIBUTES(ctypes.Structure):
        _fields_ = (
            ("nLength", wintypes.DWORD),
            ("lpSecurityDescriptor", ctypes.c_void_p),
            ("bInheritHandle", wintypes.BOOL),
        )

    convert = advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW
    convert.argtypes = [
        wintypes.LPCWSTR,
        wintypes.DWORD,
        ctypes.POINTER(ctypes.c_void_p),
        ctypes.c_void_p,
    ]
    convert.restype = wintypes.BOOL
    kernel32.CreateFileW.argtypes = [
        wintypes.LPCWSTR,  # lpFileName
        wintypes.DWORD,  # dwDesiredAccess
        wintypes.DWORD,  # dwShareMode
        ctypes.POINTER(_SECURITY_ATTRIBUTES),
        wintypes.DWORD,  # dwCreationDisposition
        wintypes.DWORD,  # dwFlagsAndAttributes
        wintypes.HANDLE,  # hTemplateFile
    ]
    kernel32.CreateFileW.restype = wintypes.HANDLE
    kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
    kernel32.CloseHandle.restype = wintypes.BOOL
    kernel32.LocalFree.argtypes = [ctypes.c_void_p]
    kernel32.LocalFree.restype = ctypes.c_void_p

    generic_write = 0x40000000
    create_new = 1
    # FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT. With the second, a name that is a link
    # is opened as itself, so CREATE_NEW refuses it as it refuses a file, and nothing is created
    # at whatever the link points to.
    flags_and_attributes = 0x00000080 | 0x00200000
    invalid_handle = wintypes.HANDLE(-1).value

    # READ_CONTROL too, so the new file's owner and list are read back through this handle.
    desired_access = generic_write | _READ_CONTROL
    sddl_text = ("" if owner_sid is None else f"O:{owner_sid}") + _protected_sddl(expected)
    descriptor = ctypes.c_void_p()
    if not convert(sddl_text, 1, ctypes.byref(descriptor), None):
        raise RestrictedFileError(
            f"{path} was not created: its access list could not be built (Win32 error "
            f"{ctypes.get_last_error()})"
        )
    try:
        attributes = _SECURITY_ATTRIBUTES(
            ctypes.sizeof(_SECURITY_ATTRIBUTES), descriptor.value, False
        )
        # Share mode 0: until this handle closes, nothing else can open the file for data.
        handle = kernel32.CreateFileW(
            str(path),
            desired_access,
            0,
            ctypes.byref(attributes),
            create_new,
            flags_and_attributes,
            None,
        )
        if handle is None or handle == invalid_handle:
            error = ctypes.get_last_error()
            if owner_sid is not None and error == _WINERROR_INVALID_OWNER:
                raise OwnerRefused(
                    f"{path} was not created: this process may not make {describe_sid(owner_sid)} "
                    "the owner of a new file"
                )
            # ERROR_FILE_EXISTS and ERROR_ALREADY_EXISTS both arrive as FileExistsError.
            raise ctypes.WinError(error)
    finally:
        kernel32.LocalFree(descriptor)

    try:
        if local_volume_only:
            volume = _volume_problem(_read_handle_volume(handle))
            if volume is not None:
                raise RestrictedFileError(f"{path} was not written: {volume}")
        # Read through the creating handle, never by name, and judged by the check a key custody
        # read makes, so the create and the read hold one standard.
        security = _read_handle_security(handle)
        if owner_sid is not None:
            if security.error is not None or security.owner_sid is None:
                raise OwnerRefused(
                    f"{path} could not be created owned by {describe_sid(owner_sid)}: its owner "
                    f"could not be read back ({security.error or 'none was returned'})"
                )
            if security.owner_sid != owner_sid:
                raise OwnerRefused(
                    f"{path} could not be created owned by {describe_sid(owner_sid)}: it reads back "
                    f"owned by {_who(security.owner_sid)}"
                )
        mismatch = _exact_descriptor_problem(
            security, expected, engine_sid=owner_sid or probes.self_sid
        )
        if mismatch is not None:
            raise RestrictedFileError(f"{path} could not be created restricted: {mismatch}")
        return msvcrt.open_osfhandle(handle, os.O_WRONLY | os.O_BINARY)
    except BaseException as failure:
        kernel32.CloseHandle(handle)
        _remove_failed(path, failure)
        raise


def resolve_sid(principal: str, *, as_owner: bool = False) -> str:
    """The string SID of ``principal``: an account name, or a SID with or without a leading ``*``.

    A NAME must resolve to a kind :func:`_name_kind_problem` admits. A SID literal is taken as
    given.

    Every answer comes back from ``ConvertSidToStringSidW``, so what reaches the access list is a
    SID Windows itself rendered and never the caller's text. A name that does not resolve raises
    :class:`RestrictedFileError`: an entry that cannot be written is a failure, not a file created
    without it."""
    if sys.platform != "win32":  # pragma: no cover - guard for the type checker on POSIX
        raise RestrictedFileError("an account name resolves to a SID on Windows only")
    import ctypes

    advapi32, kernel32 = _sid_libraries()
    refusal = RestrictedFileError(f"the account {principal!r} could not be resolved")
    literal = principal.removeprefix("*")
    if literal.upper().startswith("S-1-"):
        sid_pointer = ctypes.c_void_p()
        if not advapi32.ConvertStringSidToSidW(literal, ctypes.byref(sid_pointer)):
            raise refusal
        try:
            rendered = _render_sid(sid_pointer)
        finally:
            kernel32.LocalFree(sid_pointer)
    else:
        found = lookup_account_name(principal)
        if found is None:
            raise refusal
        rendered, use = found
        problem = _name_kind_problem(principal, use, as_owner=as_owner)
        if problem is not None:
            raise RestrictedFileError(problem)
    if rendered is None:
        raise refusal
    return rendered


def _render_sid(sid_pointer: object) -> str | None:
    """``ConvertSidToStringSidW`` of the binary SID at ``sid_pointer``, or ``None`` when it fails.
    Windows only."""
    if sys.platform != "win32":  # pragma: no cover - guard for the type checker on POSIX
        return None
    import ctypes
    from ctypes import wintypes

    advapi32, kernel32 = _sid_libraries()
    text = wintypes.LPWSTR()
    if not advapi32.ConvertSidToStringSidW(sid_pointer, ctypes.byref(text)):
        return None
    try:
        return text.value
    finally:
        kernel32.LocalFree(ctypes.cast(text, ctypes.c_void_p))


def lookup_account_name(name: str) -> tuple[str, int] | None:
    """``(SID, SID_NAME_USE)`` that ``LookupAccountNameW`` answers for ``name`` on this machine, or
    ``None`` when it maps the name to nothing or the SID could not be rendered. Windows only."""
    if sys.platform != "win32":  # pragma: no cover - guard for the type checker on POSIX
        return None
    import ctypes
    from ctypes import wintypes

    advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
    advapi32.LookupAccountNameW.argtypes = [
        wintypes.LPCWSTR,  # lpSystemName (NULL = this machine)
        wintypes.LPCWSTR,  # lpAccountName
        ctypes.c_void_p,  # Sid
        ctypes.POINTER(wintypes.DWORD),  # cbSid
        wintypes.LPWSTR,  # ReferencedDomainName
        ctypes.POINTER(wintypes.DWORD),  # cchReferencedDomainName
        ctypes.POINTER(ctypes.c_int),  # peUse
    ]
    advapi32.LookupAccountNameW.restype = wintypes.BOOL
    size = wintypes.DWORD(0)
    domain_size = wintypes.DWORD(0)
    use = ctypes.c_int(0)
    # Sizing probe: fails by design and fills the two lengths.
    advapi32.LookupAccountNameW(
        None, name, None, ctypes.byref(size), None, ctypes.byref(domain_size), ctypes.byref(use)
    )
    if size.value == 0:
        return None
    sid_buffer = ctypes.create_string_buffer(size.value)
    domain = ctypes.create_unicode_buffer(max(domain_size.value, 1))
    if not advapi32.LookupAccountNameW(
        None,
        name,
        sid_buffer,
        ctypes.byref(size),
        domain,
        ctypes.byref(domain_size),
        ctypes.byref(use),
    ):
        return None
    rendered = _render_sid(sid_buffer)
    return None if rendered is None else (rendered, int(use.value))
