# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""DACL bytes a test lays in memory for a Windows reader whose security call it replaces
(BACKLOG #5622 added item 1). Windows will not store a malformed DACL on a file, so a test of how a
reader walks one hands the reader these bytes in place of the descriptor Windows would return."""

from __future__ import annotations

#: S-1-5-18 (SYSTEM) as a binary SID: revision 1, one sub-authority, authority 5, sub-authority 18.
SYSTEM_SID_BYTES = bytes([1, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0])


def crafted_acl(*entries: bytes) -> bytes:
    """A revision-2 DACL holding ``entries``, its AclSize the 8-byte header plus their own bytes."""
    size = 8 + sum(len(entry) for entry in entries)
    header = bytes([2, 0]) + size.to_bytes(2, "little") + len(entries).to_bytes(2, "little")
    return header + bytes(2) + b"".join(entries)


def allow_entry(mask: int, sid: bytes) -> bytes:
    """An ACCESS_ALLOWED entry (type 0x00) granting ``mask`` to the binary ``sid``."""
    size = (8 + len(sid)).to_bytes(2, "little")
    return bytes([0x00, 0]) + size + mask.to_bytes(4, "little") + sid
