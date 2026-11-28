# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""DACL bytes a test lays in memory for a Windows reader whose security call it replaces
(BACKLOG #5622 added item 1). Windows will not store a malformed DACL on a file, so a test of how a
reader walks one hands the reader these bytes in place of the descriptor Windows would return."""

from __future__ import annotations

import sys

#: S-1-5-18 (SYSTEM) as a binary SID: revision 1, one sub-authority, authority 5, sub-authority 18.
SYSTEM_SID_BYTES = bytes([1, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0])

#: Where :func:`local_descriptor` puts the owner SID and the DACL in the descriptor it builds.
OWNER_OFFSET = 20
DACL_OFFSET = OWNER_OFFSET + len(SYSTEM_SID_BYTES)


def crafted_acl(*entries: bytes) -> bytes:
    """A revision-2 DACL holding ``entries``, its AclSize the 8-byte header plus their own bytes."""
    size = 8 + sum(len(entry) for entry in entries)
    header = bytes([2, 0]) + size.to_bytes(2, "little") + len(entries).to_bytes(2, "little")
    return header + bytes(2) + b"".join(entries)


def allow_entry(mask: int, sid: bytes) -> bytes:
    """An ACCESS_ALLOWED entry (type 0x00) granting ``mask`` to the binary ``sid``."""
    size = (8 + len(sid)).to_bytes(2, "little")
    return bytes([0x00, 0]) + size + mask.to_bytes(4, "little") + sid


def forged_size(dacl: bytes, acl_size: int) -> bytes:
    """``dacl`` with its header's AclSize replaced by ``acl_size``."""
    return dacl[:2] + acl_size.to_bytes(2, "little") + dacl[4:]


def local_descriptor(dacl: bytes, slack: bytes) -> int:
    """The address of a self-relative security descriptor, owned by SYSTEM and holding ``dacl``
    with ``slack`` after it, in memory from ``LocalAlloc`` sized to exactly those bytes, as
    ``GetNamedSecurityInfoW`` and ``GetSecurityInfo`` hand one back. The reader under test frees
    it with ``LocalFree``. The owner is at :data:`OWNER_OFFSET` and the DACL at
    :data:`DACL_OFFSET`."""
    if sys.platform != "win32":  # also what narrows the ctypes names below for mypy
        raise RuntimeError("a descriptor is allocated through Win32; this host is not Windows")
    import ctypes

    # Revision 1, control SE_SELF_RELATIVE | SE_DACL_PROTECTED | SE_DACL_PRESENT, then the owner,
    # group, SACL and DACL offsets.
    header = bytes([1, 0]) + (0x8000 | 0x1000 | 0x0004).to_bytes(2, "little")
    header += OWNER_OFFSET.to_bytes(4, "little") + bytes(8) + DACL_OFFSET.to_bytes(4, "little")
    data = header + SYSTEM_SID_BYTES + dacl + slack
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.LocalAlloc.argtypes = [ctypes.c_uint, ctypes.c_size_t]
    kernel32.LocalAlloc.restype = ctypes.c_void_p
    address = kernel32.LocalAlloc(0, len(data))  # LMEM_FIXED
    if not address:
        raise ctypes.WinError(ctypes.get_last_error())
    ctypes.memmove(address, data, len(data))
    return int(address)
