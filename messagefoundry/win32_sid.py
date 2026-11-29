# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""Win32 SID calls that more than one Windows reader of owners and access lists uses
(BACKLOG #6281).

:func:`~messagefoundry.auth.anchor_path.windows_host_readers` and ``_win32_config_source_probes``
in ``config/wiring.py`` take them from here. They open an object differently and report a failed
read differently, so each keeps its own reader. Each also keeps its own read of the local
Administrators group, because the two answer a partial read differently. What they share is
here: the prototypes of the SID, account and token calls, the text of a binary SID, and the SID of
the account this process runs as. The DACL walk is here too (:func:`dacl_entries`): it reads each
entry from that entry's own bytes, within the DACL's own AclSize, so a short entry never takes its
rights or SID from the next one. The anchor reader, ``wiring.py``'s reader and
``restricted_file.py``'s handle reader each copy a DACL's bytes and walk the copy with it, none
through ``GetAce`` (BACKLOG #5622, #6281).

It imports only the standard library and sits outside ``auth/``, so ``config/`` reaches it without
loading the auth package. ctypes stays behind the platform guard in each function, so mypy and lint
pass on the Linux CI leg. On Windows the two libraries are typed as ``ctypes.WinDLL``, so mypy still
checks every prototype a caller declares on them.
"""

from __future__ import annotations

import sys
from collections.abc import Callable
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING and sys.platform == "win32":
    from ctypes import WinDLL as Library
else:
    # Off Windows every function here refuses before it touches a library.
    Library = Any


def sid_libraries() -> tuple[Library, Library]:
    """A new ``advapi32`` and ``kernel32``, with the shared prototypes declared.

    Each call loads its own pair, so the prototypes a caller declares beside these do not reach
    another caller. Declaring them keeps a 64-bit pointer from being cut to a default ``c_int``."""
    if sys.platform != "win32":
        raise OSError("the Windows SID readers run only on Windows")
    import ctypes
    from ctypes import wintypes

    advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    pvoid_p = ctypes.POINTER(ctypes.c_void_p)
    advapi32.ConvertSidToStringSidW.restype = wintypes.BOOL
    advapi32.ConvertSidToStringSidW.argtypes = [ctypes.c_void_p, ctypes.POINTER(wintypes.LPWSTR)]
    advapi32.ConvertStringSidToSidW.restype = wintypes.BOOL
    advapi32.ConvertStringSidToSidW.argtypes = [wintypes.LPCWSTR, pvoid_p]
    advapi32.LookupAccountSidW.restype = wintypes.BOOL
    advapi32.LookupAccountSidW.argtypes = [
        wintypes.LPCWSTR,  # lpSystemName (NULL = this machine)
        ctypes.c_void_p,  # Sid
        wintypes.LPWSTR,  # Name
        ctypes.POINTER(wintypes.DWORD),  # cchName
        wintypes.LPWSTR,  # ReferencedDomainName
        ctypes.POINTER(wintypes.DWORD),  # cchReferencedDomainName
        ctypes.POINTER(ctypes.c_int),  # peUse (SID_NAME_USE)
    ]
    advapi32.OpenProcessToken.restype = wintypes.BOOL
    advapi32.OpenProcessToken.argtypes = [
        wintypes.HANDLE,
        wintypes.DWORD,
        ctypes.POINTER(wintypes.HANDLE),
    ]
    advapi32.GetTokenInformation.restype = wintypes.BOOL
    advapi32.GetTokenInformation.argtypes = [
        wintypes.HANDLE,
        ctypes.c_int,  # TOKEN_INFORMATION_CLASS
        ctypes.c_void_p,  # TokenInformation (buffer)
        wintypes.DWORD,
        ctypes.POINTER(wintypes.DWORD),
    ]
    kernel32.GetCurrentProcess.restype = wintypes.HANDLE
    kernel32.LocalFree.restype = ctypes.c_void_p
    kernel32.LocalFree.argtypes = [ctypes.c_void_p]
    kernel32.CloseHandle.restype = wintypes.BOOL
    kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
    return advapi32, kernel32


def sid_text(advapi32: Library, kernel32: Library, sid_ptr: int | None) -> str | None:
    """The binary SID at ``sid_ptr`` as text, such as ``S-1-5-18``, or ``None`` for a null pointer
    or a SID ``ConvertSidToStringSidW`` could not render. ``advapi32`` and ``kernel32`` are a pair
    from :func:`sid_libraries`."""
    if sys.platform != "win32":
        raise OSError("the Windows SID readers run only on Windows")
    import ctypes
    from ctypes import wintypes

    if not sid_ptr:
        return None
    out = wintypes.LPWSTR()
    if not advapi32.ConvertSidToStringSidW(sid_ptr, ctypes.byref(out)):
        return None
    try:
        return out.value
    finally:
        # ConvertSidToStringSidW allocates the string with LocalAlloc; free its address.
        if out:
            kernel32.LocalFree(ctypes.cast(out, ctypes.c_void_p))


def dacl_extent_problem(descriptor_size: int, dacl_offset: int, length: int) -> str | None:
    """Why ``length`` bytes of a DACL at ``dacl_offset`` in a security descriptor of
    ``descriptor_size`` bytes cannot be read from it, or ``None`` when they all lie inside it.
    Kept free of ctypes so every platform tests it (BACKLOG #5622)."""
    if dacl_offset < 0 or dacl_offset + 8 > descriptor_size:
        return "its DACL lies outside its security descriptor"
    if dacl_offset + length > descriptor_size:
        return "its DACL's size runs past the end of its security descriptor"
    return None


def copy_dacl(kernel32: Library, descriptor: int | None, dacl: int | None) -> bytes | str:
    """The bytes of the DACL at ``dacl`` inside the security descriptor at ``descriptor``, which
    ``GetNamedSecurityInfoW`` or ``GetSecurityInfo`` allocated with ``LocalAlloc``, or why they
    cannot be read. The copy is bounded by the descriptor's own allocation, read with
    ``LocalSize``, as well as by the DACL's AclSize, so a forged AclSize is refused rather than
    read past the allocation (BACKLOG #5622). A ``LocalSize`` that fails reads as 0, so it refuses."""
    if sys.platform != "win32":
        raise OSError("the Windows DACL reader runs only on Windows")
    import ctypes

    if not descriptor:
        return "its security descriptor was not returned"
    if not dacl:
        return "its DACL was not returned"
    kernel32.LocalSize.argtypes = [ctypes.c_void_p]
    kernel32.LocalSize.restype = ctypes.c_size_t
    size = int(kernel32.LocalSize(ctypes.c_void_p(descriptor)))
    offset = dacl - descriptor
    problem = dacl_extent_problem(size, offset, 8)
    if problem is None:
        acl_size = int.from_bytes(ctypes.string_at(dacl + 2, 2), "little")
        problem = dacl_extent_problem(size, offset, acl_size)
        if problem is None:
            return ctypes.string_at(dacl, acl_size)
    return problem


def process_user_sid(advapi32: Library, kernel32: Library) -> str | None:
    """The SID of the account this process runs as, from its token's ``TokenUser``, or ``None``
    when the token could not be read. ``advapi32`` and ``kernel32`` are a pair from
    :func:`sid_libraries`."""
    if sys.platform != "win32":
        raise OSError("the Windows SID readers run only on Windows")
    import ctypes
    from ctypes import wintypes

    token = wintypes.HANDLE()
    token_query = 0x0008
    token_user = 1
    if not advapi32.OpenProcessToken(
        kernel32.GetCurrentProcess(), token_query, ctypes.byref(token)
    ):
        return None
    try:
        size = wintypes.DWORD(0)
        # The sizing call fails by design and fills ``size``.
        advapi32.GetTokenInformation(token, token_user, None, 0, ctypes.byref(size))
        if size.value == 0:
            return None
        buf = ctypes.create_string_buffer(size.value)
        if not advapi32.GetTokenInformation(token, token_user, buf, size.value, ctypes.byref(size)):
            return None
        # TOKEN_USER is SID_AND_ATTRIBUTES { PSID Sid; DWORD Attributes; }; the SID pointer leads.
        return sid_text(advapi32, kernel32, ctypes.cast(buf, ctypes.POINTER(ctypes.c_void_p))[0])
    finally:
        kernel32.CloseHandle(token)


#: ACE types that can GRANT a right in a DACL. Type 0 is the only one the walk parses in full. A
#: callback or object allow entry grants conditionally, so a reader cannot say whether it applies.
ACCESS_ALLOWED_ACE_TYPE = 0x00
GRANTING_ACE_TYPES = frozenset({0x00, 0x04, 0x05, 0x09, 0x0B})


def dacl_entry_fields(entry: bytes) -> tuple[int, int, int] | str:
    """``(type, flags, mask)`` of one DACL entry, from the bytes it is given, or what those bytes
    are too short to hold. :func:`dacl_entries` gives an entry only its own bytes: up to its
    AceSize, or up to the DACL's end where its AceSize runs past it, or its header alone where its
    AceSize is below 4.

    Only a granting entry's mask is read, and the mask is 0 for any other type. At least
    ``anchor_path.evaluate_windows_object``, ``restricted_file.py``'s link and holder checks and
    ``wiring._evaluate_config_dacl`` read these entries, and each skips every type that grants
    nothing; a new reader that
    needs a deny entry's rights cannot get them here. An entry of a type Windows does not define
    may be its 4-byte header alone, so reading a mask from it would read the next entry, or past
    the DACL. Every granting type carries its mask right after the header. An allow entry must also
    hold its whole SID, which starts at offset 8 and is 8 bytes plus 4 per sub-authority; the SID's
    second byte, at offset 9, counts them. :func:`dacl_aces` renders that SID once this answers.
    Kept free of ctypes so every platform tests it."""
    if len(entry) < 4:
        return "too short to hold its header"
    ace_type, flags = entry[0], entry[1]
    if ace_type not in GRANTING_ACE_TYPES:
        return ace_type, flags, 0
    if len(entry) < 8:
        return "too short to hold its rights"
    if ace_type == ACCESS_ALLOWED_ACE_TYPE and (len(entry) < 16 or len(entry) < 16 + 4 * entry[9]):
        return "too short to hold its SID"
    return ace_type, flags, int.from_bytes(entry[4:8], "little")


#: The ACL revisions Windows defines, ACL_REVISION (2) to ACL_REVISION_DS (4). ``GetAce`` refuses
#: a DACL of any other revision, and so does :func:`dacl_entries`.
_ACL_REVISIONS = frozenset({2, 3, 4})


@dataclass(frozen=True)
class DaclWalk:
    """What :func:`dacl_entries` read of one DACL.

    ``entries`` holds ``(index, type, flags, mask, sid_offset)`` per entry read, where ``index`` is
    the entry's place in the DACL and ``sid_offset`` is where an allow entry's SID starts in the
    DACL's bytes, ``None`` for any other type. ``reason`` is the first reason the read is
    incomplete, or ``None``. ``malformed`` holds the index of each granting entry whose own bytes
    are too short for its rights or SID."""

    entries: tuple[tuple[int, int, int, int, int | None], ...]
    reason: str | None = None
    malformed: tuple[int, ...] = ()


def dacl_entries(acl: bytes) -> DaclWalk:
    """Each entry of one DACL, read from that entry's own bytes only.

    ``acl`` is the DACL's bytes from its start. The walk is bounded by the smaller of ``len(acl)``
    and the header's own AclSize, so bytes past the DACL are never read as an entry, whatever the
    caller copied. A revision Windows does not define reads no entry.

    The walk steps from entry to entry by each one's own AceSize, as ``GetAce`` does. An entry is
    read from its own bytes: up to its AceSize, or up to the bound where its AceSize runs past it,
    or its header alone where its AceSize is below 4. Bytes after an entry are never read as part
    of it, so an entry too short for its body never takes its rights or SID from the next entry. A
    granting entry too short for its rights or SID is left out and recorded as malformed, and the
    walk goes on. An AceSize that cannot be trusted stops the walk: one below 4 would make every
    later index read the same entry again, or the next entry from inside this one, and one past the
    bound gives no next entry. Kept free of ctypes so every platform tests it."""
    if len(acl) < 8:
        return DaclWalk((), "its DACL is too short to hold its header")
    # ACL header: revision, sbz1 (bytes), AclSize, AceCount, sbz2 (words).
    if acl[0] not in _ACL_REVISIONS:
        return DaclWalk((), f"its DACL has revision {acl[0]}, which Windows does not define")
    bound = min(len(acl), int.from_bytes(acl[2:4], "little"))
    if bound < 8:
        return DaclWalk((), "its DACL is too short to hold its header")
    count = int.from_bytes(acl[4:6], "little")
    entries: list[tuple[int, int, int, int, int | None]] = []
    malformed: list[int] = []
    reasons: list[str] = []
    offset = 8
    for index in range(count):
        if offset + 4 > bound:
            reasons.append(f"entry {index} of its DACL starts past the end of the DACL")
            break
        size = int.from_bytes(acl[offset + 2 : offset + 4], "little")
        if size < 4:
            reasons.append(f"entry {index} of its DACL is shorter than an entry header")
            end = offset + 4
        elif offset + size > bound:
            reasons.append(f"entry {index} of its DACL runs past the end of the DACL")
            end = bound
        else:
            end = offset + size
        fields = dacl_entry_fields(acl[offset:end])
        if isinstance(fields, str):
            reasons.append(f"entry {index} of its DACL is {fields}")
            if acl[offset] in GRANTING_ACE_TYPES:
                malformed.append(index)
        else:
            ace_type, flags, mask = fields
            sid_offset = offset + 8 if ace_type == ACCESS_ALLOWED_ACE_TYPE else None
            entries.append((index, ace_type, flags, mask, sid_offset))
        if end != offset + size:
            break
        offset += size
    return DaclWalk(tuple(entries), reasons[0] if reasons else None, tuple(malformed))


def dacl_aces(
    walk: DaclWalk, render: Callable[[int], str | None]
) -> tuple[tuple[tuple[int, int, int, str], ...], str | None]:
    """The ``(type, flags, mask, sid)`` entries from a :func:`dacl_entries` walk, and the first
    reason the read is incomplete.

    ``render`` gives the text of the SID at an offset in the DACL, or ``None`` when it will not
    render. An allow entry whose SID will not render is left out, its reason is kept when the walk
    gave none, and the entries after it are still kept, so a definite grant after it still counts.
    Kept free of ctypes so every platform tests it."""
    aces: list[tuple[int, int, int, str]] = []
    reason = walk.reason
    for index, ace_type, flags, mask, sid_offset in walk.entries:
        sid = ""
        if sid_offset is not None:
            parsed = render(sid_offset)
            if parsed is None:
                reason = reason or f"the SID in entry {index} of its DACL could not be read"
                continue
            sid = parsed
        aces.append((ace_type, flags, mask, sid))
    return tuple(aces), reason
