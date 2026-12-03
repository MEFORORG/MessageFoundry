# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""ASVS 6.7.1 (BACKLOG #1142, the directory arm): can another principal replace a trust anchor
through its path?

Three layers:

1. Pure tests of the Windows rule over recorded ``(type, flags, mask, sid)`` entries, and of the
   POSIX rule over recorded ``(uid, mode)`` tables. They run on every platform, so the Linux CI leg
   exercises the logic of both arms. The Windows entries were read on a Windows 11 host on
   2026-09-24 with this module's own reader; the machine SID is replaced by ``_M``.
2. Real-file-system tests, gated by platform.
3. The liveness receipt: a real directory grant makes ``run_anchor_preflight`` refuse, and
   removing it makes the same preflight pass.

Where a test names "red under", that is the one edit to the rule that must turn it red.
"""

from __future__ import annotations

import hashlib
import json
import os
import posixpath
import re
import shlex
import shutil
import stat
import subprocess
import sys
import uuid
from collections.abc import AsyncIterator, Iterator
from pathlib import Path
from typing import Any

import pytest

from messagefoundry.auth import anchor_path as ap
from messagefoundry.auth import trust_anchors as ta
from messagefoundry.auth.anchor_path import (
    DIRECTORY,
    FILE,
    LINK,
    PATH,
    PosixStat,
    WinSecurity,
    WinTrust,
    evaluate_windows_object,
    posix_path_verdict,
    windows_chain,
    windows_path_verdict,
)
from messagefoundry.auth.trust_anchors import AUDIT_ACTION, AnchorSpec, TrustAnchorError
from messagefoundry.service_status import _system_exe
from messagefoundry.store import MessageStore
from tests.test_trust_anchors import _block

_windows_only = pytest.mark.skipif(sys.platform != "win32", reason="reads a real NTFS DACL")
_posix_only = pytest.mark.skipif(sys.platform == "win32", reason="reads real POSIX mode bits")

# --- recorded Windows data ------------------------------------------------------------------------

_M = "S-1-5-21-1000000001-1000000002-1000000003"  # the measured host's machine authority, replaced
USER = f"{_M}-1002"  # the interactive user: a direct member of Administrators
OTHER = f"{_M}-1003"  # a local user who is not
SERVICE = "S-1-5-80-1111111111-2222222222-3333333333-4444444444-5555555555"
TI = ap.TRUSTED_INSTALLER_SID
SYSTEM = "S-1-5-18"
ADMINS = "S-1-5-32-544"
USERS = "S-1-5-32-545"
AUTH_USERS = "S-1-5-11"
INTERACTIVE = "S-1-5-4"

# C:\ as Windows 11 ships it. The Authenticated Users entry with flags 0x0b is inherit-only and
# carries GENERIC_ALL-ish bits plus DELETE; the one with flags 0x00 is add-subdirectory alone.
ROOT = WinSecurity(
    TI,
    (
        (0, 0x03, 0x001F01FF, ADMINS),
        (0, 0x03, 0x001F01FF, SYSTEM),
        (0, 0x03, 0x001200A9, USERS),
        (0, 0x0B, 0xE0010000, AUTH_USERS),
        (0, 0x00, 0x00000004, AUTH_USERS),
        (0, 0x00, 0x001000A1, "S-1-15-3-65536-1888954469-739942743-1668119174-2468466756"),
    ),
)
PROGRAMDATA = WinSecurity(
    SYSTEM,
    (
        (0, 0x03, 0x001F01FF, SYSTEM),
        (0, 0x03, 0x001F01FF, ADMINS),
        (0, 0x0B, 0x10000000, "S-1-3-0"),
        (0, 0x03, 0x001200A9, USERS),
        (0, 0x02, 0x00000116, USERS),
    ),
)
# A directory made under C:\ProgramData by New-Item, as the user, with nothing changed after.
PD_NEW = WinSecurity(
    USER,
    (
        (0, 0x13, 0x001F01FF, SYSTEM),
        (0, 0x13, 0x001F01FF, ADMINS),
        (0, 0x10, 0x001F01FF, USER),
        (0, 0x1B, 0x10000000, "S-1-3-0"),
        (0, 0x13, 0x001200A9, USERS),
        (0, 0x12, 0x00000116, USERS),
    ),
)
PD_ANCHOR = WinSecurity(
    USER,
    (
        (0, 0x10, 0x001F01FF, SYSTEM),
        (0, 0x10, 0x001F01FF, ADMINS),
        (0, 0x10, 0x001F01FF, USER),
        (0, 0x10, 0x001200A9, USERS),
    ),
)
# The profiles root and its Public folder. Public's INTERACTIVE entry on the folder itself is 0x1200af:
# read, traverse, add-file, add-subdirectory. Its inherit-only twin is 0x1301ff, which includes
# DELETE and delete-child, and a new subdirectory inherits that one onto itself.
USERS_DIR = WinSecurity(
    SYSTEM,
    (
        (0, 0x03, 0x001F01FF, SYSTEM),
        (0, 0x03, 0x001F01FF, ADMINS),
        (0, 0x00, 0x001200A9, USERS),
        (0, 0x0B, 0xA0000000, USERS),
        (0, 0x00, 0x001200A9, "S-1-1-0"),
        (0, 0x0B, 0xA0000000, "S-1-1-0"),
    ),
)
PUBLIC = WinSecurity(
    SYSTEM,
    (
        (0, 0x03, 0x001F01FF, ADMINS),
        (0, 0x0B, 0x001F01FF, "S-1-3-0"),
        (0, 0x03, 0x001F01FF, SYSTEM),
        (0, 0x0B, 0x001301FF, INTERACTIVE),
        (0, 0x00, 0x001200AF, INTERACTIVE),
        (0, 0x0B, 0x001301FF, "S-1-5-6"),
        (0, 0x00, 0x001200AF, "S-1-5-6"),
        (0, 0x0B, 0x001301FF, "S-1-5-3"),
        (0, 0x00, 0x001200AF, "S-1-5-3"),
    ),
)
PUBLIC_NEW = WinSecurity(
    USER,
    (
        (0, 0x13, 0x001F01FF, ADMINS),
        (0, 0x10, 0x001F01FF, USER),
        (0, 0x1B, 0x001F01FF, "S-1-3-0"),
        (0, 0x13, 0x001F01FF, SYSTEM),
        (0, 0x13, 0x001301FF, INTERACTIVE),
        (0, 0x13, 0x001301FF, "S-1-5-6"),
        (0, 0x13, 0x001301FF, "S-1-5-3"),
    ),
)
# A file locked the way the installer locks one: SYSTEM F, Administrators F, Users RX, nothing else.
LOCKED_FILE = WinSecurity(
    ADMINS,
    ((0, 0x00, 0x001F01FF, SYSTEM), (0, 0x00, 0x001F01FF, ADMINS), (0, 0x00, 0x001200A9, USERS)),
)
# A clean directory, owned by Administrators: nobody but the trusted can change anything.
CLEAN_DIR = WinSecurity(
    ADMINS,
    ((0, 0x03, 0x001F01FF, SYSTEM), (0, 0x03, 0x001F01FF, ADMINS), (0, 0x03, 0x001200A9, USERS)),
)


def _dir(*extra: tuple[int, int, int, str], owner: str = ADMINS) -> WinSecurity:
    """CLEAN_DIR with extra entries appended."""
    assert CLEAN_DIR.aces is not None
    return WinSecurity(owner, CLEAN_DIR.aces + extra)


def _trust(
    engine: str | None = USER, members: frozenset[str] = frozenset({USER}), complete: bool = True
) -> WinTrust:
    def member(sid: str) -> bool | None:
        if sid in members:
            return True
        return False if complete else None

    return WinTrust(engine, member)


def _findings(
    sec: WinSecurity, kind: str = DIRECTORY, trust: WinTrust | None = None
) -> list[ap.ChainFinding]:
    return evaluate_windows_object("X", kind, sec, trust or _trust())


def _verdict(sec: WinSecurity, kind: str = DIRECTORY, trust: WinTrust | None = None) -> bool | None:
    return ap._combine(_findings(sec, kind, trust))


def _win_chain_verdict(
    objects: dict[str, tuple[str, WinSecurity]],
    anchor: str,
    *,
    links: dict[str, str] | None = None,
    trust: WinTrust | None = None,
    volume: dict[str, str] | None = None,
) -> ap.PathVerdict:
    """Run the whole Windows chain over recorded objects. ``objects`` maps a path to its kind and
    security; ``links`` maps a link path to its target."""
    links = links or {}
    lower = {k.lower(): v for k, v in objects.items()}
    lower_links = {k.lower(): v for k, v in links.items()}

    def probe(path: str) -> tuple[str, str | None]:
        if path.lower() in lower_links:
            return LINK, lower_links[path.lower()]
        if path.lower() not in lower:
            raise FileNotFoundError(2, "not recorded", path)
        return lower[path.lower()][0], None

    def read(path: str, _kind: str) -> WinSecurity:
        return lower[path.lower()][1]

    return windows_path_verdict(
        anchor,
        cwd="C:\\cwd",
        probe=probe,
        read_security=read,
        volume_cause=lambda root: (volume or {}).get(root.lower()),
        trust=trust or _trust(),
    )


# --- the Windows rule, one object -----------------------------------------------------------------


def test_masks_match_the_config_guard_and_leave_out_the_add_rights() -> None:
    from messagefoundry.config.wiring import _WIN_WRITE_MASK

    assert ap.WIN_FILE_MASK == _WIN_WRITE_MASK
    assert ap.WIN_DIR_MASK == 0x100D0040
    assert not ap.WIN_DIR_MASK & (0x2 | 0x4 | 0x40000000)  # add-file, add-subdir, GENERIC_WRITE


def test_volume_root_as_shipped_passes() -> None:
    # Red under: removing the inherit-only skip (Authenticated Users 0xE0010000 carries DELETE).
    assert _findings(ROOT) == []


def test_programdata_and_a_fresh_subdirectory_pass() -> None:
    # Red under: adding 0x2 or 0x4 to the directory mask (Users holds 0x116 on both).
    assert _findings(PROGRAMDATA) == []
    assert _findings(PD_NEW) == []
    assert _findings(PD_ANCHOR, FILE) == []


def test_users_and_public_directories_pass_on_their_own() -> None:
    assert _findings(USERS_DIR) == []
    assert _findings(PUBLIC) == []


def test_delete_child_alone_refuses_the_directory() -> None:
    """THE DEFECT TEST. The file is clean; only its directory grants Users delete-child, and nothing
    else. Red under: removing 0x40 from the directory mask."""
    found = _findings(_dir((0, 0x00, 0x00000040, USERS)))
    assert [f.insecure for f in found] == [True]
    assert "delete or rename entries" in found[0].reason
    assert found[0].sids == (USERS,)
    assert _findings(LOCKED_FILE, FILE) == []


def test_public_subdirectory_refuses_even_with_a_locked_file() -> None:
    # INTERACTIVE 0x1301FF, flags 0x13: both DELETE and delete-child, so this is not the defect test.
    found = _findings(PUBLIC_NEW)
    assert {f.sids for f in found if f.insecure} == {(INTERACTIVE,), ("S-1-5-6",), ("S-1-5-3",)}


def test_new_directory_under_the_root_refuses_through_delete() -> None:
    # Authenticated Users 0x1301BF (M) inherited onto the directory itself. Red under: removing
    # 0x10000 from the directory mask.
    found = _findings(_dir((0, 0x10, 0x001301BF, AUTH_USERS)))
    assert found and found[0].insecure and "rename or delete it" in found[0].reason


def test_foreign_owner_refuses() -> None:
    # Red under: removing the owner test. The ProgramData squatting case.
    found = _findings(_dir(owner=OTHER))
    assert [f.insecure for f in found] == [True]
    assert "owned by" in found[0].reason


def test_incomplete_membership_is_indeterminate() -> None:
    # Red under: mapping an incomplete lookup to False or to True.
    assert _verdict(_dir(owner=OTHER), trust=_trust(complete=False)) is None


def test_incomplete_membership_does_not_hide_a_definite_grant() -> None:
    # Red under: running the owner test before the entry scan and returning there.
    sec = _dir((0, 0, 0x40, INTERACTIVE), owner=OTHER)
    assert _verdict(sec, trust=_trust(complete=False)) is False


def test_a_callback_entry_is_indeterminate() -> None:
    # Red under: skipping allow types the reader does not parse.
    assert _verdict(_dir((0x09, 0, 0x40, ""))) is None


def test_a_callback_entry_first_does_not_hide_a_later_grant() -> None:
    # Red under: returning at the first unknown entry.
    assert _verdict(_dir((0x09, 0, 0x40, ""), (0, 0, 0x40, OTHER))) is False


def test_null_dacl_refuses() -> None:
    # Red under: treating NULL as unreadable.
    assert _verdict(WinSecurity(ADMINS, None)) is False


def test_deny_entries_are_ignored() -> None:
    # Red under: counting deny entries as grants.
    assert _verdict(_dir((1, 0, 0x40, USERS))) is True


def test_named_admin_member_holding_full_control_passes() -> None:
    # Red under: dropping the membership trust. The engine here is a service, not the user.
    trust = _trust(engine=SERVICE)
    assert _verdict(_dir((0, 0, 0x001F01FF, USER)), trust=trust) is True


def test_named_non_member_holding_delete_child_refuses() -> None:
    # Red under: switching to a broad-SID deny-list.
    assert _verdict(_dir((0, 0, 0x40, OTHER))) is False


def test_foreign_domain_admin_rid_is_trusted_as_owner_only() -> None:
    # Red under: applying the admin-RID arm to grantees.
    domain_admins = "S-1-5-21-7-8-9-512"
    assert _verdict(_dir((0, 0, 0x40, domain_admins))) is False
    assert _verdict(_dir(owner=domain_admins)) is True


def test_the_engines_own_account_is_trusted() -> None:
    # Red under: dropping self-trust. The installer grants the run-as account M on the data dir.
    trust = _trust(engine=SERVICE, members=frozenset())
    assert _verdict(_dir((0, 0x03, 0x001301BF, SERVICE)), trust=trust) is True


def test_a_shared_service_account_is_not_self_trusted() -> None:
    # Red under: trusting LocalService because the engine runs as it.
    trust = _trust(engine="S-1-5-19", members=frozenset())
    assert _verdict(_dir((0, 0x03, 0x001301BF, "S-1-5-19")), trust=trust) is False


def test_inherit_only_entries_grant_nothing() -> None:
    assert _verdict(_dir((0, 0x0B, 0x001F01FF, OTHER))) is True


def test_add_rights_and_generic_write_do_not_count_on_a_directory() -> None:
    assert _verdict(_dir((0, 0, 0x116, OTHER), (0, 0, 0x40000000, OTHER))) is True


def test_the_same_add_rights_do_count_on_a_file() -> None:
    assert _verdict(WinSecurity(ADMINS, ((0, 0, 0x2, OTHER),)), FILE) is False


def test_unreadable_engine_sid_still_refuses_a_group() -> None:
    trust = _trust(engine=None)
    assert _verdict(_dir((0, 0, 0x40, INTERACTIVE)), trust=trust) is False
    assert _verdict(_dir((0, 0, 0x40, USERS)), trust=trust) is False
    # A user SID might be the engine itself, so it answers indeterminate rather than refusing.
    assert _verdict(_dir((0, 0, 0x40, OTHER)), trust=trust) is None


def test_a_read_error_is_indeterminate() -> None:
    assert _verdict(WinSecurity(None, (), "Win32 error 5")) is None


# --- the Windows chain ----------------------------------------------------------------------------


def _pd_objects() -> dict[str, tuple[str, WinSecurity]]:
    return {
        "C:\\": (DIRECTORY, ROOT),
        "C:\\ProgramData": (DIRECTORY, PROGRAMDATA),
        "C:\\ProgramData\\mefor": (DIRECTORY, PD_NEW),
        "C:\\ProgramData\\mefor\\ca.pem": (FILE, PD_ANCHOR),
    }


def test_default_programdata_placement_passes_as_the_user_and_as_a_service() -> None:
    anchor = "C:\\ProgramData\\mefor\\ca.pem"
    assert _win_chain_verdict(_pd_objects(), anchor).ok is True
    assert _win_chain_verdict(_pd_objects(), anchor, trust=_trust(engine=SERVICE)).ok is True


def test_public_placements_refuse() -> None:
    objects = {
        "C:\\": (DIRECTORY, ROOT),
        "C:\\Users": (DIRECTORY, USERS_DIR),
        "C:\\Users\\Public": (DIRECTORY, PUBLIC),
        "C:\\Users\\Public\\d": (DIRECTORY, PUBLIC_NEW),
        "C:\\Users\\Public\\d\\ca.pem": (FILE, LOCKED_FILE),
    }
    v = _win_chain_verdict(objects, "C:\\Users\\Public\\d\\ca.pem")
    assert v.ok is False
    # Only the directory fails: the locked file passes the file rule. The file arm alone passes it.
    assert {f.path for f in v.findings} == {"C:\\Users\\Public\\d"}


def test_an_unreadable_ancestor_does_not_stop_the_walk() -> None:
    # Red under: stopping at the first unreadable object.
    objects = _pd_objects()
    objects["C:\\ProgramData"] = (DIRECTORY, WinSecurity(None, (), "Win32 error 5"))
    anchor = "C:\\ProgramData\\mefor\\ca.pem"
    assert _win_chain_verdict(objects, anchor).ok is None
    objects["C:\\ProgramData\\mefor"] = (DIRECTORY, _dir((0, 0, 0x40, USERS)))
    assert _win_chain_verdict(objects, anchor).ok is False


def test_a_junction_object_owned_by_a_non_admin_refuses() -> None:
    # Red under: not reading the link object's own descriptor.
    objects = _pd_objects()
    objects["C:\\ProgramData\\jn"] = (LINK, WinSecurity(OTHER, ((0, 0, 0x001F01FF, OTHER),)))
    links = {"C:\\ProgramData\\jn": "\\\\?\\C:\\ProgramData\\mefor"}
    v = _win_chain_verdict(objects, "C:\\ProgramData\\jn\\ca.pem", links=links)
    assert v.ok is False
    assert {f.path for f in v.findings} == {"C:\\ProgramData\\jn"}
    assert {f.kind for f in v.findings} == {LINK}


def test_a_clean_link_passes_and_its_target_is_walked() -> None:
    objects = _pd_objects()
    objects["C:\\ProgramData\\jn"] = (LINK, LOCKED_FILE)
    links = {"C:\\ProgramData\\jn": "mefor"}  # relative: against the directory holding the link
    chain, cause = windows_chain(
        "C:\\ProgramData\\jn\\ca.pem",
        "C:\\cwd",
        lambda p: (LINK, links[p]) if p in links else (objects[p][0], None),
    )
    assert cause is None
    assert chain == [
        ("C:\\", DIRECTORY),
        ("C:\\ProgramData", DIRECTORY),
        ("C:\\ProgramData\\jn", LINK),
        ("C:\\ProgramData\\mefor", DIRECTORY),
        ("C:\\ProgramData\\mefor\\ca.pem", FILE),
    ]
    assert _win_chain_verdict(objects, "C:\\ProgramData\\jn\\ca.pem", links=links).ok is True


def test_dotdot_is_collapsed_as_text_before_any_link() -> None:
    # Red under: resolving `..` physically on Windows. Win32 collapses it in the string first.
    objects = {
        "C:\\": (DIRECTORY, ROOT),
        "C:\\a": (DIRECTORY, CLEAN_DIR),
        "C:\\a\\ca.pem": (FILE, LOCKED_FILE),
    }
    links = {"C:\\a\\lnk": "D:\\elsewhere"}

    def probe(p: str) -> tuple[str, str | None]:
        return (LINK, links[p]) if p in links else (objects[p][0], None)

    chain, cause = windows_chain("C:\\a\\lnk\\..\\ca.pem", "C:\\cwd", probe)
    assert cause is None
    assert [p for p, _k in chain] == ["C:\\", "C:\\a", "C:\\a\\ca.pem"]


def test_a_link_cycle_ends_indeterminate() -> None:
    links = {"C:\\a": "C:\\b", "C:\\b": "C:\\a"}
    chain, cause = windows_chain("C:\\a\\ca.pem", "C:\\cwd", lambda p: (LINK, links[p]))
    assert cause is not None and "links" in cause


def test_a_relative_anchor_is_made_absolute_against_the_working_directory() -> None:
    objects = {"C:\\": (DIRECTORY, ROOT), "C:\\cwd": (DIRECTORY, CLEAN_DIR)}
    objects["C:\\cwd\\ca.pem"] = (FILE, LOCKED_FILE)
    assert _win_chain_verdict(objects, "ca.pem").ok is True


def test_a_unc_path_or_a_fat_volume_is_indeterminate() -> None:
    # Red under: trusting a volume that keeps no DACL, or a share the host cannot read.
    assert _win_chain_verdict({}, "\\\\server\\share\\ca.pem").ok is None
    assert _win_chain_verdict({}, "\\\\?\\UNC\\server\\share\\ca.pem").ok is None
    objects = {"E:\\": (DIRECTORY, WinSecurity(ADMINS, None)), "E:\\ca.pem": (FILE, CLEAN_DIR)}
    fat = {"e:\\": "it is a FAT32 volume"}
    assert _win_chain_verdict(objects, "E:\\ca.pem", volume=fat).ok is None


def test_a_prefixed_path_reads_as_its_plain_form() -> None:
    assert _win_chain_verdict(_pd_objects(), "\\\\?\\C:\\ProgramData\\mefor\\ca.pem").ok is True
    assert _win_chain_verdict({}, "\\\\.\\PhysicalDrive0").ok is False  # definite, vault #5197


def _probe(links: dict[str, str] | None = None) -> ap.WinProbe:
    """A probe where every name is a folder or a ``.pem`` file, except the ``links``."""
    links = {k.lower(): v for k, v in (links or {}).items()}

    def probe(p: str) -> tuple[str, str | None]:
        key = p.lower()
        if key in links:
            return LINK, links[key]
        return (FILE if key.endswith(".pem") else DIRECTORY), None

    return probe


@pytest.mark.parametrize(
    "path",
    [
        # Verbatim: Win32 hands the text to the kernel as written, where normpath collapses it.
        r"\\?\C:\certs\..\other\ca.pem",
        r"\\?\C:\certs\.\ca.pem",
        r"\\?\C:\certs/ca.pem",
        r"\\?\C:\certs\\ca.pem",
        r"\??\C:\certs\..\ca.pem",
        r"\\?\Volume{0000}\certs\..\ca.pem",
        r"\\?\UNC\files.test\share\..\..\C$\ca.pem",
        # A normalized device path: Win32 collapses `..` against the prefix itself, so this opens
        # the share \\files.test\share, where normpath stopped at C: and walked C:\UNC\...
        r"\\.\C:\..\UNC\files.test\share\ca.pem",
        r"\\.\C:\certs\..\..\D:\ca.pem",
        "//?/Volume{0000}/../C:/certs/ca.pem",
        "//./C:/../UNC/files.test/share/ca.pem",
        # A final `.` or `..` that lands on the first name opens the volume device \\.\C:, where
        # normpath walked and cleared the root folder C:\.
        r"\\.\C:\certs\..",
        r"\\.\C:\.",
        r"\\.\Volume{0000}\certs\..",
        # A forward-slash climb from one volume GUID into another: was walked under the first.
        "//?/Volume{0000}/x/../../Volume{1111}/certs/ca.pem",
        # A drive letter or volume GUID with no separator after it opens the volume device.
        r"\\?\C:",
        r"\\.\C:",
        r"\\?\Volume{0000}",
        r"\\.\Volume{0000}",
        "//?/Volume{0000}",
    ],
)
def test_a_device_path_normpath_would_read_as_another_object_is_not_walked(path: str) -> None:
    """Vault BACKLOG #5515. Red under origin/main's strip-then-normpath, though not every case was
    cleared there: most were walked and cleared, but ``\\\\.\\C:\\certs\\..\\..\\D:\\ca.pem`` and
    ``//?/Volume{0000}/../C:/...`` ended as a stream name, ``\\\\?\\C:`` and ``\\\\.\\C:`` as
    drive-relative, the verbatim UNC case as a share, and ``//./C:/../UNC/...`` already as a
    device path. This pins the device-path cause for each."""
    chain, cause = windows_chain(path, "C:\\cwd", _probe())
    assert (chain, cause) == ([], "the path is a device path this check does not read")


@pytest.mark.parametrize(
    "path",
    [
        r"\\?\C:\certs\NUL",
        r"\\.\C:\certs\NUL",
        r"\??\C:\certs\nul",
        r"\\?\C:\certs\COM1.pem",
        r"\\.\C:\certs\aux.ca.pem",
        r"\\?\C:\certs\CONOUT$",
        "\\\\?\\C:\\certs\\LPT\u00b9.pem",
        r"\\?\C:\NUL\ca.pem",
        # The other names ntpath.isreserved reports. A verbatim open reads them as written; the
        # walk refused them before too, only later and by another cause.
        r"\\?\C:\certs\ca.pem.",
        r"\\.\C:\certs\ca.pem ",
        r"\\?\C:\certs\ca.pem:stream",
    ],
)
def test_a_device_path_holding_a_dos_device_name_is_walked_up_to_that_name(path: str) -> None:
    """Vault BACKLOG #5515 remainder. A device prefix skips Win32's DOS device-name rule, so the
    open reads a file named ``NUL`` where the walk's stripped ``C:\\certs\\NUL`` opens the device.
    Measured on Windows 10.0.26300: ``\\\\?\\`` and ``\\\\.\\`` paths ending in ``NUL`` read the
    file, the stripped path read ``\\Device\\Null`` and the verdict judged the device's DACL. The
    walk stops before the reserved name with the definite cause, and the folders before it, which
    Win32 opens as the same objects, are still in the chain (vault BACKLOG #5197)."""
    chain, cause = windows_chain(path, "C:\\cwd", _probe())
    assert cause is not None and cause.kind == _RESERVED_KIND
    folders = [("C:\\", DIRECTORY)] + ([] if "\\NUL\\" in path else [("C:\\certs", DIRECTORY)])
    assert chain == folders


_RESERVED_KIND = (
    "the text after a device prefix holds a name that is a DOS device name, ends in a space or a "
    "dot, or holds a character Windows reserves, such as a colon, which the walk cannot read as "
    "the object the open reads"
)
_EVERYONE = "S-1-1-0"


def _writable_dir() -> WinSecurity:
    return _dir((0, 0x03, 0x001F01FF, _EVERYONE))


@pytest.mark.parametrize(
    "path",
    [
        r"\\?\C:\writable\NUL\ca.pem",
        r"\\.\C:\writable\NUL\ca.pem",
        r"\??\C:\writable\NUL\ca.pem",
        r"\\?\C:\writable\x\COM1.pem",
        r"\\?\C:\writable\ca.pem.",
        r"\\?\C:\writable\NUL",
        r"\\?\Volume{0000}\writable\NUL\ca.pem",
    ],
)
def test_a_reserved_name_after_a_prefix_still_judges_the_folders_above_it(path: str) -> None:
    """Vault BACKLOG #5197, on engine PR 3392. The reserved name refuses definitely, and a folder
    above it that anyone can write is still judged, so neither can pass on a pin. Red under
    origin/main, which answered ``ok=None`` with an empty chain, where its parent judged the
    writable folder and refused."""
    volume = "\\\\?\\Volume{0000}\\" if "Volume{" in path else "C:\\"
    objects = {volume: (DIRECTORY, CLEAN_DIR), volume + "writable": (DIRECTORY, _writable_dir())}
    objects[volume + "writable\\x"] = (DIRECTORY, CLEAN_DIR)
    v = _win_chain_verdict(objects, path)
    assert v.ok is False
    assert any(f.path == volume + "writable" and f.insecure for f in v.findings), v.findings
    assert any(f.kind == ap.PATH and f.insecure for f in v.findings), v.findings
    # Nothing at or past the reserved name was probed or judged as the object it would open.
    assert all(
        "NUL" not in f.path and "COM1" not in f.path for f in v.findings if f.kind != ap.PATH
    )


@pytest.mark.parametrize(
    ("path", "links", "subst"),
    [
        (r"C:\certs\NUL\ca.pem", {}, None),
        (r"C:\certs\WRITAB~1\NUL\ca.pem", {}, None),
        (r"C:\certs\lnk", {"C:\\certs\\lnk": r"C:\real\NUL"}, None),
        (r"S:\NUL\ca.pem", {}, r"\??\C:\keys"),
        (r"\\?\C:\certs\NUL\ca.pem", {}, None),
        # Every other spelling the walk does not read as the object the open reaches.
        (r"C:\certs\x.\ca.pem", {}, None),
        (r"C:\certs\x \ca.pem", {}, None),
        (r"C:\certs\ca.pem:s", {}, None),
        (r"C:\certs\lnk", {"C:\\certs\\lnk": r"real\ca.pem."}, None),
        (r"C:\certs\lnk", {"C:\\certs\\lnk": r"real\x:y"}, None),
        (r"C:\certs\lnk", {"C:\\certs\\lnk": r"\RPC Control\x"}, None),
        (r"C:\certs\lnk", {"C:\\certs\\lnk": r"\\.\C:\real\ca.pem"}, None),
        (r"S:\ca.pem", {}, r"\\.\C:\real"),
        (r"//./C:/certs/ca.pem", {}, None),
        (r"\\?\C:\certs\..\ca.pem", {}, None),
        (r"\\?\C:NUL", {}, None),
        (r"C:ca.pem", {}, None),
        # A link spliced in under a verbatim path: the kernel reads the names after it as written.
        (r"\\?\C:\certs\lnk\ca.pem.", {"C:\\certs\\lnk": r"C:\real"}, None),
        # A verbatim link or subst target holding a reserved name, under a plain path.
        (r"C:\certs\lnk\ca.pem", {"C:\\certs\\lnk": r"\??\C:\real\NUL"}, None),
        (r"C:\certs\lnk", {"C:\\certs\\lnk": r"\??\C:\real\ca.pem."}, None),
        (r"S:\ca.pem", {}, r"\??\C:\real\NUL"),
    ],
)
def test_a_name_the_walk_cannot_open_refuses_definitely(
    path: str, links: dict[str, str], subst: str | None
) -> None:
    """Vault BACKLOG #5197, on engine PR 3392. A DOS device name the walk would open as the device,
    a reserved name after a device prefix, and every other spelling the walk does not read as the
    object the open reaches, give a definite finding, so a matching pin cannot load the anchor
    past them at ``enforce``. Red under origin/main, which answered ``ok=None``."""
    lower_links = {k.lower(): v for k, v in links.items()}

    def probe(p: str) -> tuple[str, str | None]:
        if p.lower() in lower_links:
            return LINK, lower_links[p.lower()]
        return (FILE if p.lower().endswith(".pem") else DIRECTORY), None

    v = windows_path_verdict(
        path,
        cwd="C:\\cwd",
        probe=probe,
        read_security=lambda _p, _k: CLEAN_DIR,
        volume_cause=lambda _r: None,
        trust=_trust(),
        drive_target=lambda drive: subst if drive == "S:" else None,
    )
    assert v.ok is False, v.findings
    assert [f.kind for f in v.findings if f.insecure] == [ap.PATH]


def test_a_reserved_link_target_still_judges_the_folders_it_names() -> None:
    """A verbatim link target holding a reserved name is read up to that name, so a folder in it
    that anyone can write is judged, and the name refuses definitely. Red under origin/main,
    which stopped at the link with an indeterminate cause."""
    objects = {
        "C:\\": (DIRECTORY, CLEAN_DIR),
        "C:\\certs": (DIRECTORY, CLEAN_DIR),
        "C:\\writable": (DIRECTORY, _writable_dir()),
        "C:\\certs\\lnk": (LINK, CLEAN_DIR),
    }
    v = _win_chain_verdict(
        objects, r"C:\certs\lnk\ca.pem", links={"C:\\certs\\lnk": r"\??\C:\writable\NUL"}
    )
    assert v.ok is False
    assert any(f.path == "C:\\writable" and f.insecure for f in v.findings), v.findings
    assert any(f.kind == ap.PATH and f.insecure for f in v.findings), v.findings


@pytest.mark.parametrize(
    "anchor",
    [
        r"\\files.test\share\ca.pem",
        r"\\?\UNC\files.test\share\NUL\ca.pem",
        r"C:\gone\ca.pem",
    ],
)
def test_an_indeterminate_walk_cause_stays_pin_escapable(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, anchor: str
) -> None:
    """The must-not-trip twin: a cause about what the host could not read, a share or a name the
    probe could not read, is still indeterminate, and a matching pin loads it at ``enforce``, as
    item 6 of trust_anchors says. A share is one past a reserved name too: the walk reads nothing
    past a share, as for the same path with no reserved name."""
    verdict = _win_chain_verdict({"C:\\": (DIRECTORY, CLEAN_DIR)}, anchor)
    assert verdict.ok is None
    p = _pem(tmp_path)
    monkeypatch.setattr(ta, "dacl_is_owner_only", lambda _p: True)
    monkeypatch.setattr(ta, "anchor_path_verdict", lambda _p: verdict)
    digest = hashlib.sha256(p.read_bytes()).hexdigest()
    assert ta.enforce_anchor(AnchorSpec("t", "[x]", str(p), digest, "[x].pin"), enforcing=True)


@pytest.mark.parametrize("volume", [None, "it is a network drive"])
def test_a_reserved_name_past_a_walk_that_stops_first_keeps_its_cause(volume: str | None) -> None:
    """A verbatim walk that stops before the reserved name, at a folder it could not read or at a
    volume it cannot judge, keeps that cause, indeterminate, as the same path with no reserved
    name would: one object gets one pin policy however it is spelled."""
    v = _win_chain_verdict(
        {"C:\\": (DIRECTORY, CLEAN_DIR)},
        r"\\?\C:\locked\NUL\ca.pem",
        volume={"c:\\": volume} if volume else None,
    )
    assert v.ok is None
    (finding,) = [f for f in v.findings if f.kind == ap.PATH]
    assert not finding.insecure and not finding.reason.endswith(_RESERVED_KIND)


@pytest.mark.parametrize(
    "path",
    [r"\\?\C:\certs\NULL.pem", r"\\?\C:\certs\COM10", r"\\?\C:\console\ca.pem", r"C:\certs\NUL"],
)
def test_a_name_that_only_looks_like_a_device_name_is_still_walked(path: str) -> None:
    """The must-not-trip twins: a name that only starts like a device name, and a plain path's own
    last name, which the open reads as the device too (``os.devnull`` is ``nul`` on Windows)."""
    _chain, cause = windows_chain(path, "C:\\cwd", _probe())
    assert cause is None


_DEVICE_NAME_KIND = "a name in the path is a DOS device name, which Windows may open as the device"


@pytest.mark.parametrize(
    ("path", "links", "subst"),
    [
        # Plain: the open passes through a folder named NUL, the probe opens \Device\Null.
        (r"C:\certs\NUL\ca.pem", {}, None),
        (r"NUL\ca.pem", {}, None),
        (r"C:\certs\Aux .d\ca.pem", {}, None),
        # Spliced in by a link the kernel reads as written, relative or unprefixed.
        (r"C:\certs\lnk", {"C:\\certs\\lnk": "NUL"}, None),
        (r"C:\certs\lnk", {"C:\\certs\\lnk": r"..\real\NUL"}, None),
        (r"C:\certs\lnk", {"C:\\certs\\lnk": r"C:\real\NUL"}, None),
        (r"C:\certs\lnk\ca.pem", {"C:\\certs\\lnk": r"C:\real\com1"}, None),
        # Reached under a subst drive's target.
        (r"S:\NUL\ca.pem", {}, r"\??\C:\keys"),
    ],
)
def test_a_path_reaching_a_dos_device_name_is_not_walked(
    path: str, links: dict[str, str], subst: str | None
) -> None:
    """Vault BACKLOG #5515 remainder. The walk probes and reads each object by its own Win32 text,
    and Win32 opens a last name ``NUL`` as the device, so a folder of that name, or a file a link
    names, was judged by the device's DACL. Measured on Windows 10.0.26300: a key file under a
    folder named ``NUL`` that Everyone can write passed the key-file folder check. Red under
    origin/main, which walked each."""
    _chain, cause = windows_chain(
        path,
        "C:\\cwd",
        _probe(links),
        drive_target=lambda drive: subst if drive == "S:" else None,
    )
    assert cause is not None and cause.kind == _DEVICE_NAME_KIND


def test_the_dos_device_names_are_cpythons() -> None:
    """The walk's copy of the device names is CPython's ``ntpath`` list, so the two cannot drift."""
    import ntpath

    assert ntpath._reserved_names == ap._DOS_DEVICE_NAMES  # type: ignore[attr-defined]


@pytest.mark.parametrize("path", [r"C:\keys\NUL", r"C:\keys\com1.d", r"NUL"])
def test_a_last_name_the_open_passes_through_is_judged_as_a_folder(path: str) -> None:
    """Vault BACKLOG #5197, on the #5515 rule. A caller that walks the folder holding a file, or a
    folder whose entries a driver opens, says the open passes through the last name
    (``last_is_folder``), and the walk refuses a device name there. Its control is the same path
    as a file the open reads, which the walk still walks. Red under: each caller copying the rule
    for its own last name, which the ODBC ``sslcapath`` folder walk had not."""
    _chain, cause = windows_chain(path, "C:\\cwd", _probe(), last_is_folder=True)
    assert cause is not None and cause.kind == _DEVICE_NAME_KIND
    _chain, cause = windows_chain(path, "C:\\cwd", _probe())
    assert cause is None


def test_a_share_folder_named_like_a_device_is_still_a_share() -> None:
    """Win32 applies no device-name rule to a share path, and the walk stops at the share before
    any name, so a key folder ``\\\\host\\share\\NUL`` reads as a share, not a device name."""
    _chain, cause = windows_chain(
        r"\\files.test\share\NUL", "C:\\cwd", _probe(), last_is_folder=True
    )
    assert cause is not None and cause.kind == ap.SHARE_CAUSE


def test_walk_name_cause_is_the_walks_name_rule() -> None:
    """The walk's own name rules, which the ODBC entry shortcut reads too."""
    assert ap.walk_name_cause("ca.pem", r"C:\x\ca.pem", device=True) is None
    assert ap.walk_name_cause("ca.pem:s", r"C:\x\ca.pem:s", device=False) is not None
    assert ap.walk_name_cause("ca.pem.", r"C:\x\ca.pem.", device=False) is not None
    assert ap.walk_name_cause("NUL", r"C:\x\NUL", device=False) is None
    cause = ap.walk_name_cause("NUL", r"C:\x\NUL", device=True)
    assert cause is not None and cause.kind == _DEVICE_NAME_KIND


@pytest.mark.parametrize("target", [r"\??\C:\real\NUL", r"\\?\C:\real\com1.pem"])
def test_a_link_to_a_prefixed_dos_device_name_is_walked_up_to_that_name(target: str) -> None:
    """A prefixed link target holding a device name is walked up to that name, which it is
    refused at definitely (vault BACKLOG #5197), never probed as the device."""
    links = {"C:\\certs\\lnk": target}
    chain, cause = windows_chain("C:\\certs\\lnk", "C:\\cwd", _probe(links))
    assert cause is not None and cause.kind == _RESERVED_KIND
    assert chain[-1] == ("C:\\real", DIRECTORY)


@pytest.mark.parametrize("target", [r"\??\C:\real\NULL.pem", r"\\?\C:\real\COM10", r"..\console.d"])
def test_a_link_to_a_name_that_only_looks_like_a_device_name_is_still_walked(target: str) -> None:
    """The must-not-trip twins of the test above."""
    links = {"C:\\certs\\lnk": target}
    _chain, cause = windows_chain("C:\\certs\\lnk", "C:\\cwd", _probe(links))
    assert cause is None


@pytest.mark.parametrize("target", [r"\??\C:\real\..\other", r"\\.\C:\real\..\other"])
def test_a_link_to_a_device_path_normpath_would_change_is_not_walked(target: str) -> None:
    """A junction or symlink target is an NT path, read as written, so not even a ``\\\\.\\``
    target is normalized. Red as above."""
    links = {"C:\\certs\\lnk": target}
    _chain, cause = windows_chain("C:\\certs\\lnk\\ca.pem", "C:\\cwd", _probe(links))
    assert cause is not None and cause.kind == "a link points at a path this check does not read"


def test_a_link_in_the_form_readlink_returns_is_judged_by_its_rest() -> None:
    """``os.readlink`` hands back ``\\\\?\\`` where the reparse point stores ``\\??\\``. A plain
    one is walked; one holding ``..`` is not. Red under: stripping it and normalizing the rest."""
    plain = {"C:\\certs\\lnk": r"\\?\C:\real"}
    chain, cause = windows_chain("C:\\certs\\lnk\\ca.pem", "C:\\cwd", _probe(plain))
    assert cause is None and chain[-1][0] == "C:\\real\\ca.pem"
    dotted = {"C:\\certs\\lnk": r"\\?\C:\real\..\other"}
    _chain, cause = windows_chain("C:\\certs\\lnk\\ca.pem", "C:\\cwd", _probe(dotted))
    assert cause is not None and cause.kind == "a link points at a path this check does not read"


def test_a_subst_drive_onto_a_verbatim_path_normpath_would_change_is_not_walked() -> None:
    """A ``subst`` target goes through the same check. Red as above: it walked C:\\other."""
    _chain, cause = windows_chain(
        r"S:\ca.pem",
        r"C:\cwd",
        _probe(),
        drive_target=lambda drive: r"\??\C:\certs\..\other" if drive == "S:" else None,
    )
    assert cause is not None and cause.kind == "a drive stands for a path this check does not read"


def test_a_config_link_to_a_verbatim_path_normpath_would_change_is_refused() -> None:
    """The config-source link walk shares :func:`_strip_win_prefix` with the anchor walk, so a
    verbatim link target holding ``..`` refuses in both. That holds for verbatim targets only: the
    anchor walk reads link targets through the stricter ``_strip_nt_target``, while
    ``config/wiring.py``'s ``_windows_link_target`` still normalizes a ``\\\\.\\`` or mixed-slash
    target. Red as above."""
    from messagefoundry.config.wiring import _windows_link_target

    with pytest.raises(OSError, match="device path"):
        _windows_link_target(r"\??\C:\real\..\other")
    assert _windows_link_target(r"\??\C:\real") == r"C:\real"


@pytest.mark.parametrize("anchor", [r".\certs\ca.pem", "certs/ca.pem", r"..\certs\ca.pem"])
def test_a_relative_anchor_under_a_verbatim_working_directory_is_still_walked(anchor: str) -> None:
    """Win32 normalizes a relative name joined to the working directory, so the join is not read
    as a verbatim path. Red under: running the verbatim check over the joined text."""
    _chain, cause = windows_chain(anchor, r"\\?\C:\svc", _probe())
    assert cause is None


@pytest.mark.parametrize(
    ("cwd", "anchor"),
    [
        # A `..` past the first name may be collapsed against the prefix and reach a share.
        (r"\\.\C:\svc", r"..\..\..\UNC\files.test\share\ca.pem"),
        (r"\\?\C:\svc", r"..\..\..\UNC\files.test\share\ca.pem"),
        # The same under a volume GUID working directory, which the strip leaves as written.
        (r"\\?\Volume{0000}\svc", r"..\..\Volume{1111}\certs\ca.pem"),
        ("//?/Volume{0000}/svc", r"..\..\..\UNC\files.test\share\ca.pem"),
        # A rooted relative name joins to the drive or volume, not to the folder.
        (r"\\.\C:\svc", r"\..\UNC\files.test\share\ca.pem"),
        (r"\\?\C:\svc", r"\certs\ca.pem"),
        (r"\\?\Volume{0000}\svc", r"\certs\ca.pem"),
        # A bare drive or volume GUID working directory names the volume device.
        (r"\\?\C:", r"certs\ca.pem"),
        (r"\\.\C:", r"certs\ca.pem"),
        (r"\\?\Volume{0000}", r"certs\ca.pem"),
        ("//?/Volume{0000}", r"certs\ca.pem"),
    ],
)
def test_a_relative_anchor_under_a_prefixed_working_directory_it_cannot_place_is_not_walked(
    cwd: str, anchor: str
) -> None:
    """Which object Win32 resolves a relative name to there is not emulated, so these refuse.
    Red under: joining by normpath, which clamped each at the drive or volume and cleared it."""
    chain, cause = windows_chain(anchor, cwd, _probe())
    assert (chain, cause) == ([], "the path is a device path this check does not read")


@pytest.mark.parametrize(
    ("cwd", "anchor", "walked"),
    [
        (r"\\.\C:\svc", r"..\certs\ca.pem", "C:\\certs\\ca.pem"),
        (r"\\?\Volume{0000}\svc", r"..\certs\ca.pem", "\\\\?\\Volume{0000}\\certs\\ca.pem"),
        (r"\\?\Volume{0000}\svc", r"certs\ca.pem", "\\\\?\\Volume{0000}\\svc\\certs\\ca.pem"),
        ("\\\\?\\C:\\", r"certs\ca.pem", "C:\\certs\\ca.pem"),  # the root, with its separator
        (r"C:\svc", r"\certs\ca.pem", "C:\\certs\\ca.pem"),  # a plain working directory
        (r"C:\svc", r"..\..\..\certs\ca.pem", "C:\\certs\\ca.pem"),
    ],
)
def test_a_relative_anchor_under_a_working_directory_it_can_place_is_still_walked(
    cwd: str, anchor: str, walked: str
) -> None:
    """The must-not-trip twins: a `..` that stays inside a prefixed working directory, a root
    with its separator, and a plain working directory, which Win32 normalizes as normpath does."""
    chain, cause = windows_chain(anchor, cwd, _probe())
    assert cause is None
    assert chain[-1][0] == walked


@pytest.mark.parametrize(
    ("path", "anchor"),
    [
        (r"\\?\C:\certs\ca.pem", "C:\\certs\\ca.pem"),
        ("\\\\?\\C:\\certs\\", "C:\\certs"),  # one trailing separator
        (r"\\.\C:\certs\..\other\ca.pem", "C:\\other\\ca.pem"),  # `..` that stays under C:
        (r"\\.\C:/certs/ca.pem", "C:\\certs\\ca.pem"),  # Win32 turns `/` into `\` here
        ("//?/Volume{0000}/certs/./ca.pem", "\\\\?\\Volume{0000}\\certs\\ca.pem"),
        (r"\\.\C:\certs\sub\..", "C:\\certs"),  # a final `..` that stays under C:
    ],
)
def test_a_device_path_windows_normalizes_the_same_way_is_still_walked(
    path: str, anchor: str
) -> None:
    """The controls: a plain verbatim path, and a normalized one whose `..` stays inside it."""
    chain, cause = windows_chain(path, "C:\\cwd", _probe())
    assert cause is None
    assert chain[-1][0] == anchor


def test_a_missing_component_is_indeterminate_not_insecure() -> None:
    v = _win_chain_verdict(_pd_objects(), "C:\\ProgramData\\mefor\\gone.pem")
    assert v.ok is None


def test_an_alternate_data_stream_refuses_definitely() -> None:
    """A stream name is a spelling the walk does not read, so it is definite (vault BACKLOG
    #5197), and a pin does not load past it."""
    assert _win_chain_verdict(_pd_objects(), "C:\\ProgramData\\mefor\\ca.pem:alt").ok is False


# --- the POSIX rule -------------------------------------------------------------------------------

D755 = stat.S_IFDIR | 0o755
D777 = stat.S_IFDIR | 0o777
D1777 = stat.S_IFDIR | 0o1777
F644 = stat.S_IFREG | 0o644
F664 = stat.S_IFREG | 0o664
LNK = stat.S_IFLNK | 0o777

# Read with `stat -c "%a %U(%u) %F %n"` on WSL Ubuntu 24.04.3, 2026-09-24. The ISRG link target
# is as `readlink` printed it there.
_ETC = {
    "/": (0, D755),
    "/etc": (0, D755),
    "/etc/ssl": (0, D755),
    "/etc/ssl/certs": (0, D755),
    "/etc/ssl/certs/ca-certificates.crt": (0, F644),
    "/etc/ssl/certs/ISRG_Root_X1.pem": (0, LNK),
    "/usr": (0, D755),
    "/usr/share": (0, D755),
    "/usr/share/ca-certificates": (0, D755),
    "/usr/share/ca-certificates/mozilla": (0, D755),
    "/usr/share/ca-certificates/mozilla/ISRG_Root_X1.crt": (0, F644),
    "/tmp": (0, D1777),
}
_ETC_LINKS = {
    "/etc/ssl/certs/ISRG_Root_X1.pem": "/usr/share/ca-certificates/mozilla/ISRG_Root_X1.crt"
}


def _posix(
    anchor: str,
    table: dict[str, tuple[int, int]],
    *,
    links: dict[str, str] | None = None,
    euid: int = 10001,
    fstype: dict[str, str] | None = None,
) -> ap.PathVerdict:
    full = {**_ETC, **table}
    all_links = {**_ETC_LINKS, **(links or {})}
    mounts = [("/", "ext4")] + list((fstype or {}).items())
    # A /proc/self/mountinfo in table order, each mount made on the mount that held its folder
    # then, so a later mount on a folder above hides it. The host reader reads it, so these tests
    # run the same fstype_fn and mounted_on_fn a Linux host does.
    lines: list[str] = []
    for i, (point, kind) in enumerate(mounts):
        holder = ap.mount_of(posixpath.dirname(point), mounts[:i]) if i else None
        parent = 100 + mounts[:i].index(holder) if holder else 1
        lines.append(f"{100 + i} {parent} 0:{i} / {point} rw - {kind} src rw")
    fstype_fn, mounted_on_fn = ap.host_mount_readers("\n".join(lines))

    def lstat_fn(p: str) -> PosixStat:
        if p not in full:
            raise FileNotFoundError(2, "not recorded", p)
        return PosixStat(*full[p])

    def readlink_fn(p: str) -> str:
        return all_links[p]

    return posix_path_verdict(
        anchor,
        cwd="/work",
        euid=euid,
        lstat_fn=lstat_fn,
        readlink_fn=readlink_fn,
        fstype_fn=fstype_fn,
        mounted_on_fn=mounted_on_fn,
    )


def test_posix_system_bundle_passes() -> None:
    assert _posix("/etc/ssl/certs/ca-certificates.crt", {}).ok is True


def test_posix_link_into_a_root_owned_tree_passes() -> None:
    assert _posix("/etc/ssl/certs/ISRG_Root_X1.pem", {}).ok is True


def test_posix_sticky_tmp_with_the_engines_own_entry_passes() -> None:
    table = {"/tmp/r": (1000, D755), "/tmp/r/anchor.pem": (1000, F644)}
    assert _posix("/tmp/r/anchor.pem", table, euid=1000).ok is True


def test_posix_sticky_tmp_with_another_uids_entry_refuses() -> None:
    table = {"/tmp/r": (1000, D755), "/tmp/r/anchor.pem": (1000, F644)}
    v = _posix("/tmp/r/anchor.pem", table, euid=10001)
    assert v.ok is False
    # The entry is named, never the shared sticky folder: the fix belongs on the entry.
    bad = [f.path for f in v.findings if f.insecure]
    assert "/tmp/r" in bad and "/tmp" not in bad


def test_posix_world_writable_directory_refuses() -> None:
    table = {"/tmp/ww": (1000, D777), "/tmp/ww/anchor.pem": (1000, F644)}
    v = _posix("/tmp/ww/anchor.pem", table, euid=1000)
    assert v.ok is False
    assert [f.path for f in v.findings if f.insecure] == ["/tmp/ww"]


def test_posix_link_to_a_good_target_inside_a_writable_directory_refuses() -> None:
    table = {"/tmp/ww": (1000, D777), "/tmp/ww/link.pem": (1000, LNK)}
    links = {"/tmp/ww/link.pem": "/etc/ssl/certs/ca-certificates.crt"}
    v = _posix("/tmp/ww/link.pem", table, links=links, euid=1000)
    assert v.ok is False
    assert [f.path for f in v.findings if f.insecure] == ["/tmp/ww"]


@pytest.mark.parametrize(
    ("anchor", "entry", "kind"),
    [
        ("/tmp/ca.pem", "/tmp/ca.pem", FILE),
        ("/tmp/gone/ca.pem", "/tmp/gone", DIRECTORY),
        ("/tmp/gone/../ca.pem", "/tmp/gone", DIRECTORY),
    ],
    ids=["anchor", "folder", "folder-then-dotdot"],
)
def test_posix_a_missing_entry_in_a_sticky_shared_folder_refuses(
    anchor: str, entry: str, kind: str
) -> None:
    """Vault BACKLOG #6063 (S12-13): an entry missing from a sticky folder others can write, such
    as ``/tmp``, can be created by any account that can write there, and that account then owns
    what the walk would reach. That is a definite finding naming the missing entry, never the
    shared folder. The unread entry is still reported, so a caller that keeps only that finding
    sees it as before. Red under the indeterminate answer the walk gave for every missing entry."""
    v = _posix(anchor, {})
    assert v.ok is False
    assert [(f.path, f.kind) for f in v.findings if f.insecure] == [(entry, kind)]
    assert any(f.kind == PATH and not f.insecure and f.path == entry for f in v.findings)


@pytest.mark.parametrize(
    ("anchor", "table", "links", "entry"),
    [
        ("/srv/g/ca.pem", {"/srv/g": (0, stat.S_IFDIR | 0o1770)}, {}, "/srv/g/ca.pem"),
        ("/etc/ca.pem", {"/etc/ca.pem": (0, LNK)}, {"/etc/ca.pem": "/tmp/ca.pem"}, "/tmp/ca.pem"),
    ],
    ids=["group-writable-sticky", "dangling-link-into-tmp"],
)
def test_posix_a_missing_entry_in_other_sticky_shared_folders_refuses(
    anchor: str, table: dict[str, tuple[int, int]], links: dict[str, str], entry: str
) -> None:
    """Vault BACKLOG #6063 (S12-13): a sticky folder only its group can write counts as shared,
    and a root-owned link whose target is missing from ``/tmp`` is refused on the missing target.
    Red under a rule that read only the other-write bit, or the indeterminate missing entry."""
    v = _posix(anchor, {"/srv": (0, D755), **table}, links=links)
    assert v.ok is False
    assert [(f.path, f.kind) for f in v.findings if f.insecure] == [(entry, FILE)]


@pytest.mark.parametrize("anchor", ["/tmp/ca.pem/", "/tmp/ca.pem/."], ids=["slash", "slash-dot"])
def test_posix_a_missing_entry_named_as_a_folder_in_a_sticky_shared_folder_is_indeterminate(
    anchor: str,
) -> None:
    """Nothing created in the shared folder makes ``ca.pem/`` open as a regular file: a file there
    is refused by the kernel, and a folder names a directory. So the missing entry is the unread
    finding alone, not a replaceable one."""
    v = _posix(anchor, {})
    assert v.ok is None
    assert [(f.path, f.kind) for f in v.findings] == [("/tmp/ca.pem", PATH)]


def test_the_refusal_for_a_missing_entry_on_a_trusted_mount_gives_the_restore_fix() -> None:
    """Lander hold on vault BACKLOG #6063, items 2 and 3: the missing-entry finding is shown apart
    from the replaceable header, says the check did not confirm replacement, and its fix is to
    restore a checked copy and point the setting or link at it, in a folder whose whole path is on
    mounts the check trusts. No chown or chmod, which would suggest changing the shared folder, and
    no pin, which a definite finding does not clear. Red under the text that put it under "can be
    replaced through its path" and offered no restore."""
    v = _posix("/tmp/ca.pem", {})
    text = _path_text(v, "/tmp/ca.pem", pin_setting="[x].pin")
    low = text.lower()
    assert "can be replaced through its path" not in text, text
    assert "did not confirm" in low and "/tmp/ca.pem" in text, text
    assert "restore a copy of the ca" in low and "point the setting, or the link" in low, text
    assert "whole path is on mounts the check trusts" in low, text
    assert "chown" not in text and "chmod" not in text and "set [x].pin to" not in text, text
    # Lander hold 2, item 1: an update may be swapping the file; check again once it is done.
    assert "check again after it finishes" in low, text


def _sentences(text: str) -> list[str]:
    """``text`` split into sentences, for a test that checks what one sentence claims."""
    return [s for line in text.splitlines() for s in line.split(". ") if s.strip()]


@pytest.mark.parametrize("by_path", [False, True], ids=["verified-bytes", "by-path"])
def test_the_missing_entry_fix_below_root_ties_the_mount_limits_to_a_copy_left_under_it(
    by_path: bool,
) -> None:
    """Lander hold 2, item 1: under an NFS ``/srv``, a copy whose whole path is on trusted mounts
    outside ``/srv`` can pass, so the mount limits (the mount finding stays, a by-path anchor
    cannot pass at enforce) are said only of a copy left under ``/srv``. The copy must still pass
    every other check. Red under the text that said both limits of every copy."""
    table = {"/srv": (0, D755), "/srv/s": (0, D1777)}
    full = {**_ETC, **table}

    def lstat_fn(p: str) -> PosixStat:
        if p not in full:
            raise FileNotFoundError(2, "not recorded", p)
        return PosixStat(*full[p])

    mounts = [("/", "ext4"), ("/srv", "nfs")]
    v = posix_path_verdict(
        "/srv/s/ca.pem",
        cwd="/",
        euid=10001,
        lstat_fn=lstat_fn,
        readlink_fn=lambda p: "",
        fstype_fn=lambda p: ap.mount_of(p, mounts),
    )
    text = _path_text(v, "/srv/s/ca.pem", pin_setting="[x].pin", loads_verified_bytes=not by_path)
    low = text.lower()
    assert "outside '/srv'" in low and "every other check" in low, text
    limits = [
        s
        for s in _sentences(low)
        if "not the mount finding" in s or "cannot pass at enforce" in s or "pin made from" in s
    ]
    assert limits, text
    for sentence in limits:
        assert "under '/srv'" in sentence, (sentence, text)
    assert "check again after it finishes" in low, text


def test_a_path_past_a_file_below_a_replaceable_folder_is_listed_apart_from_it() -> None:
    """Lander hold 2, item 3: a writable parent folder is proof the path can be replaced; that the
    path continues past a file is not, so it is listed under a heading of its own. Red under the
    past-a-file line listed under "can be replaced through its path"."""
    v = _posix("/srv/a.pem/x", {"/srv": (0, D777), "/srv/a.pem": (0, F644)})
    assert v.ok is False
    lines = _path_text(v, "/srv/a.pem/x", pin_setting="[x].pin").splitlines()
    head = next(i for i, line in enumerate(lines) if "can be replaced through its path" in line)
    past = next(
        i
        for i, line in enumerate(lines)
        if line.startswith("  ") and "continues past a file" in line
    )
    assert head < past, lines
    assert any(not line.startswith("  ") for line in lines[head + 1 : past]), lines


def test_a_path_past_a_file_below_a_replaceable_folder_corrects_the_path_before_any_chmod() -> None:
    """Lander hold 2, item 4: where the path continues past a file, the path is corrected and
    checked again before any permission fix, a writable parent folder's included."""
    v = _posix("/srv/a.pem/x", {"/srv": (0, D777), "/srv/a.pem": (0, F644)})
    low = _path_text(v, "/srv/a.pem/x", pin_setting="[x].pin").lower()
    first = low.index("first, correct the path")
    assert low.index("run the check again") > first, low
    assert "chmod" not in low or low.index("chmod") > first, low


def test_a_missing_entry_beside_a_replaceable_folder_fixes_the_folder_before_the_copy() -> None:
    """Lander hold 2, item 4: a confirmed risk on a path the restored copy or link will still use
    is fixed before the copy is trusted. Red under the restore step given first."""
    table = {"/srv": (0, D755), "/srv/ww": (0, D777), "/srv/ww/t": (0, D1777)}
    low = _path_text(_posix("/srv/ww/t/ca.pem", table), "/srv/ww/t/ca.pem").lower()
    assert low.index("chmod go-w /srv/ww") < low.index("restore a copy of the ca"), low


def _kind_spec(kind: str, anchor: str) -> AnchorSpec:
    """The spec of each anchor kind the fix text names: a CA, the API listener's CRL, and the SQL
    Server store's server-certificate pin, the last two from their own factories."""
    from messagefoundry.config.settings import ApiSettings, StoreBackend, StoreSettings

    spec: AnchorSpec | None
    if kind == "ca":
        spec = AnchorSpec("t", "[x]", anchor, None, "[x].pin")
    elif kind == "crl":
        spec = ta.api_client_crl_spec(ApiSettings.model_construct(tls_client_crl_file=anchor))
    else:
        spec = ta.store_pin_anchor_spec(
            StoreSettings.model_construct(backend=StoreBackend.SQLSERVER, ssl_root_cert=anchor)
        )
    assert spec is not None
    return spec


def _kind_text(kind: str, verdict: ap.PathVerdict, anchor: str) -> str:
    found = ta.AnchorVerdict(_FINGERPRINT, True, None, verdict.ok, verdict)
    return ta._path_message(_kind_spec(kind, anchor), found)


_KIND_NOUN = {"ca": "the ca", "crl": "the crl", "pin": "the pinned server certificate"}


@pytest.mark.parametrize("kind", ["ca", "crl", "pin"])
def test_the_missing_entry_fix_names_the_anchor_kind(kind: str) -> None:
    """Lander hold at a76af56c3, item 1: ``[api].tls_client_crl_file`` and the SQL Server
    ``[store].ssl_root_cert`` pin reach the missing-entry fix too, so "restore a copy of the CA" is
    false for them. The fix names the kind the spec is. Red for the CRL and the pin under the text
    that said "the CA" for every anchor."""
    v = _posix("/tmp/ca.pem", {})
    low = _kind_text(kind, v, "/tmp/ca.pem").lower()
    assert f"restore a copy of {_KIND_NOUN[kind]}" in low, low
    if kind != "ca":
        assert not re.search(r"\bthe ca\b", low), low
    # A pin is checked against the server's installed certificate, never a connection's; a CRL
    # restored elsewhere must still be refreshed there.
    assert ("installed on the server" in low) is (kind == "pin"), low
    assert ("whatever refreshes the crl" in low) is (kind == "crl"), low


@pytest.mark.parametrize("kind", ["crl", "pin"])
def test_the_missing_entry_fix_under_an_untrusted_mount_offers_no_pin_to_a_pinless_anchor(
    kind: str,
) -> None:
    """The CRL and the SQL Server pin have no pin setting and are read again by path, so under a
    mount the check cannot vouch for the fix says no pin helps rather than describing a pin of
    the CRL or the certificate."""
    v = _missing_under({"/": "overlay"})
    low = _kind_text(kind, v, "/tmp/ca.pem").lower()
    assert "no pin helps" in low and "pin made from" not in low, low


@pytest.mark.parametrize("kind", ["ca", "crl", "pin"])
def test_the_past_a_file_fix_names_the_anchor_kind(kind: str) -> None:
    """Lander hold at a76af56c3, item 1: the past-a-file fix names the kind's own file. Red for the
    CRL and the pin under "names the CA file itself"."""
    v = _posix("/srv/a.pem/x", {"/srv": (0, D777), "/srv/a.pem": (0, F644)})
    low = _kind_text(kind, v, "/srv/a.pem/x").lower()
    assert f"names {_KIND_NOUN[kind]} file itself" in low, low
    if kind != "ca":
        assert not re.search(r"\bthe ca\b", low), low


@pytest.mark.parametrize(
    "anchor", ["/srv/a.pem/x", "/srv/a.pem/"], ids=["name-after-file", "trailing-slash"]
)
def test_the_past_a_file_fix_names_a_path_that_changed_while_checked(anchor: str) -> None:
    """Lander hold at a76af56c3, item 2: the read refuses a setting that continues past a file
    before the walk runs, so only a path that changed between the read and the walk reaches this
    refusal. The fix names that cause and says to check again; it does not present the setting's
    spelling as the cause. Red under the text that named neither."""
    v = _posix(anchor, {"/srv": (0, D777), "/srv/a.pem": (0, F644)})
    low = _kind_text("ca", v, anchor).lower()
    assert "changed while it was checked" in low, low
    assert "check again" in low, low
    assert "in the setting or in the target of a link" not in low, low


def test_the_second_warning_names_or_points_to_the_findings_its_fix_names(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """Lander hold 2, item 4: at warn, beside permissions that could not be read, the second
    warning's fix speaks of the findings named above. Those are in the path warning, so the second
    warning lists them or points to that warning. Red under a fix that named findings absent from
    its own warning."""
    table = {"/srv": (0, D755), "/srv/ww": (0, D777), "/srv/ww/t": (0, D1777)}
    v = _posix("/srv/ww/t/ca.pem", table)
    monkeypatch.setattr(ta, "dacl_is_owner_only", lambda _p: None)
    monkeypatch.setattr(ta, "anchor_path_verdict", lambda _p: v)
    with caplog.at_level("WARNING", logger=ta.log.name):
        ta.enforce_anchor(
            AnchorSpec("t", "[x]", str(_pem(tmp_path)), None, "[x].pin"), enforcing=False
        )
    second = next(r.message for r in caplog.records if "could not settle" in r.message)
    assert "named above" in second, second
    assert "'/srv/ww'" in second or "path warning" in second.lower(), second


@pytest.mark.parametrize("mode", [0o1722, 0o1757, 0o1772, 0o1703], ids=oct)
def test_posix_a_missing_entry_under_each_shared_sticky_mode_refuses(mode: int) -> None:
    """The path-check result alone, for the modes the hold names and a folder only others can
    write: each refuses on the missing entry, and names the entry, not the folder. This hold
    changes no verdict, so this passes before and after it."""
    v = _posix("/srv/s/ca.pem", {"/srv": (0, D755), "/srv/s": (0, stat.S_IFDIR | mode)})
    assert v.ok is False
    assert [f.path for f in v.findings if f.insecure] == ["/srv/s/ca.pem"]


@pytest.mark.parametrize("mode", [0o1722, 0o1757, 0o1772, 0o1703], ids=oct)
def test_the_missing_entry_finding_says_what_the_check_saw_not_that_anyone_can_create_it(
    mode: int,
) -> None:
    """Lander hold item 2: in a 1722 folder, or on a read-only mount, nobody may be able to create
    the entry, so the finding states what the check saw, a missing entry and a write bit, and that
    it did not confirm replacement. It is marked unconfirmed. Red under "another account could
    create it"."""
    v = _posix("/srv/s/ca.pem", {"/srv": (0, D755), "/srv/s": (0, stat.S_IFDIR | mode)})
    (finding,) = [f for f in v.findings if f.insecure]
    assert finding.unconfirmed is True
    assert "does not exist" in finding.reason and "write bit" in finding.reason
    assert "did not confirm" in finding.reason
    assert "could create it" not in finding.reason


@pytest.mark.parametrize(
    ("anchor", "ok"),
    [
        ("/tmp/gone/..", False),
        ("/tmp/gone/ca.pem/", False),
        ("/tmp/gone/ca.pem/.", False),
        ("/tmp/ca.pem/", None),
        ("/tmp/ca.pem/.", None),
    ],
    ids=["gone-dotdot", "gone-name-slash", "gone-name-slash-dot", "slash", "slash-dot"],
)
def test_posix_missing_names_followed_by_more_keep_their_verdict(
    anchor: str, ok: bool | None
) -> None:
    """The path-check result alone: a missing name followed by ``..``, ``name/`` or ``name/.``
    keeps the verdict this branch gave it, and only ``.`` names after the missing entry leave it
    indeterminate. This hold changes no verdict, so this passes before and after it."""
    assert _posix(anchor, {}).ok is ok


@pytest.mark.parametrize("anchor", ["/tmp/gone/..", "/tmp/gone/ca.pem/"], ids=["dotdot", "slash"])
def test_a_missing_name_followed_by_more_is_not_called_replaceable(anchor: str) -> None:
    """Lander hold item 2: for ``/tmp/gone/..`` nothing created at ``gone`` replaces a file, so the
    refusal must not say the anchor can be replaced through its path. Red under that header."""
    text = _path_text(_posix(anchor, {}), anchor, pin_setting="[x].pin")
    assert "can be replaced through its path" not in text, text
    assert "did not confirm" in text.lower(), text


def _missing_under(fstype: dict[str, str] | None, anchor: str = "/tmp/ca.pem") -> ap.PathVerdict:
    """A missing entry in ``/tmp`` under the given mount types, or with no mount table (None)."""

    def lstat_fn(p: str) -> PosixStat:
        if p not in _ETC:
            raise FileNotFoundError(2, "not recorded", p)
        return PosixStat(*_ETC[p])

    mounts = [("/", "ext4"), *(fstype or {}).items()]
    return posix_path_verdict(
        anchor,
        cwd="/",
        euid=10001,
        lstat_fn=lstat_fn,
        readlink_fn=lambda p: "",
        fstype_fn=(lambda p: None) if fstype is None else (lambda p: ap.mount_of(p, mounts)),
    )


@pytest.mark.parametrize("by_path", [False, True], ids=["verified-bytes", "by-path"])
def test_the_missing_entry_fix_under_an_overlay_root_names_a_mount_on_it(by_path: bool) -> None:
    """Follow-up to vault BACKLOG #8390 item 31: under an overlay ``/`` a copy on a trusted mount
    of its own can pass (the mount-boundary rule), so the fix says so instead of that no location
    passes. Red on the #8390 item 31 text, which said no location passes on this host."""
    v = _missing_under({"/": "overlay"})
    text = _path_text(v, "/tmp/ca.pem", pin_setting="[x].pin", loads_verified_bytes=not by_path)
    low = text.lower()
    assert "no location passes" not in low, text
    assert (
        "a copy on a mount of its own that the check trusts, mounted directly on the overlay" in low
    )
    assert "the mount-boundary rule of posix_path_verdict" in low, text
    assert "a copy left on the overlay clears the missing entry but not the mount finding" in low
    assert "read again by path cannot pass at enforce there" in low, text
    assert "chmod" not in text and "chown" not in text, text


@pytest.mark.parametrize("fstype", [{"/": "nfs4"}, None], ids=["nfs4-root", "unread-mount-table"])
@pytest.mark.parametrize("by_path", [False, True], ids=["verified-bytes", "by-path"])
def test_the_missing_entry_fix_under_an_untrusted_root_says_no_location_passes(
    fstype: dict[str, str] | None, by_path: bool
) -> None:
    """Lander hold item 3: with ``/`` on NFS, or no mount table, no location passes. Restoring
    the file in a safe folder clears the missing entry but not the mount finding; then a pin made
    from the verified CA helps only an anchor that loads the checked bytes and whose permission
    check does not refuse it, and an anchor read again by path cannot pass at enforce there. It
    does not call the path replaceable. Red under "The path is also replaceable"."""
    v = _missing_under(fstype)
    text = _path_text(v, "/tmp/ca.pem", pin_setting="[x].pin", loads_verified_bytes=not by_path)
    low = text.lower()
    assert "no location passes" in low, text
    assert "can clear the missing entry, but not the mount finding" in low, text
    assert "loads the checked bytes" in low and "permission check does not refuse it" in low, text
    assert "read again by path cannot pass at enforce" in low, text
    assert "the path is also replaceable" not in low, text
    assert "can be replaced through its path" not in text, text
    assert "chmod" not in text and "chown" not in text, text


def test_the_missing_entry_fix_under_an_untrusted_mount_below_root_names_where_it_can_pass() -> (
    None
):
    """Under an NFS ``/srv``, a new location passes only with its whole path on mounts the check
    trusts, outside ``/srv``."""
    table = {"/srv": (0, D755), "/srv/s": (0, D1777)}
    full = {**_ETC, **table}

    def lstat_fn(p: str) -> PosixStat:
        if p not in full:
            raise FileNotFoundError(2, "not recorded", p)
        return PosixStat(*full[p])

    mounts = [("/", "ext4"), ("/srv", "nfs")]
    v = posix_path_verdict(
        "/srv/s/ca.pem",
        cwd="/",
        euid=10001,
        lstat_fn=lstat_fn,
        readlink_fn=lambda p: "",
        fstype_fn=lambda p: ap.mount_of(p, mounts),
    )
    text = _path_text(v, "/srv/s/ca.pem", pin_setting="[x].pin")
    low = text.lower()
    assert "whole path is on mounts the check trusts, outside '/srv'" in low, text
    assert "no location passes" not in low and "the path is also replaceable" not in low, text


def test_a_missing_entry_beside_a_replaceable_folder_keeps_both_and_says_the_commands_do_not_fix_it() -> (
    None
):
    """Lander hold items 2 and 3: a writable folder keeps its replaceable finding and its chmod;
    the missing entry below it is listed apart, and the text says the commands fix only the other
    findings, not the missing entry. Red under one header for both and no such sentence."""
    table = {"/srv": (0, D755), "/srv/ww": (0, D777), "/srv/ww/t": (0, D1777)}
    v = _posix("/srv/ww/t/ca.pem", table)
    assert v.ok is False
    text = _path_text(v, "/srv/ww/t/ca.pem", pin_setting="[x].pin")
    head = text.index("can be replaced through its path")
    unconfirmed = text.lower().index("did not confirm")
    assert text.index("'/srv/ww':") < unconfirmed < text.index("'/srv/ww/t/ca.pem':"), text
    assert head < unconfirmed, text
    assert "  chmod go-w /srv/ww" in text, text
    assert "not the missing entry" in text.lower(), text


#: The walk's reason where only ``.`` names follow a file, which a trailing ``/`` or ``/.`` gives,
#: in the setting or in a link target: the check cannot tell which (Lander hold item 3).
_TRAILING_REASON = "the path continues past a file: a '/' or '/.' follows it"

_PAST = [
    ("/srv/a.pem/x", {"/srv/a.pem": (0, F664)}, "group or others can write to it"),
    ("/srv/p/x", {"/srv/p": (0, stat.S_IFIFO | 0o644)}, "it is not a regular file"),
]


@pytest.mark.parametrize(("anchor", "table", "definite"), _PAST, ids=["writable-file", "fifo"])
@pytest.mark.parametrize("fstype", [None, {"/": "overlay"}], ids=["trusted", "overlay-root"])
def test_a_path_past_a_file_says_to_correct_the_path_first(
    anchor: str,
    table: dict[str, tuple[int, int]],
    definite: str,
    fstype: dict[str, str] | None,
) -> None:
    """Lander hold item 3: where a path continues past a file, the fix is, in this order, correct
    the path or link, check again, then fix only the permissions still reported. No command comes
    first, since it could change the wrong file, and the text does not call the anchor replaceable
    or offer a pin. Under an untrusted mount too. Red under the chmod offered for the file."""
    v = _posix(anchor, {"/srv": (0, D755), **table}, fstype=fstype)
    assert v.ok is False
    text = _path_text(v, anchor, pin_setting="[x].pin")
    low = text.lower()
    first = low.index("first, correct the path")
    again = low.index("run the check again")
    then = low.index("fix only the permissions it still reports")
    assert first < again < then, text
    assert definite in text and "the path continues past a file" in text, text
    assert "chmod" not in text and "chown" not in text, text
    assert "can be replaced through its path" not in text, text
    assert "set [x].pin to" not in text and "pin it to" not in text, text
    if fstype:
        assert _s1("/", "overlay").lower() in low, text


@pytest.mark.parametrize(("anchor", "table", "definite"), _PAST, ids=["writable-file", "fifo"])
async def test_a_path_past_a_file_audits_and_remembers_the_past_a_file_reason(
    store: MessageStore,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    anchor: str,
    table: dict[str, tuple[int, int]],
    definite: str,
) -> None:
    """Lander hold item 3: beside a definite finding, the ``path_insecure`` row adds the
    past-a-file reason, and nothing else indeterminate, and ``_warned_state`` carries it too. Red
    under the row and the state that held only the definite findings."""
    v = _posix(anchor, {"/srv": (0, D755), **table})
    monkeypatch.setattr(ta, "dacl_is_owner_only", lambda _p: True)
    monkeypatch.setattr(ta, "anchor_path_verdict", lambda _p: v)
    spec = AnchorSpec("t", "[x]", str(_pem(tmp_path)), None)
    await ta.run_anchor_preflight([spec], store, enforcing=False)
    row = next(r for r in await _events(store) if r["event"] == "path_insecure")
    reasons = [c["reason"] for c in row["components"]]
    # Exactly the definite finding and the past-a-file reason: nothing else uncertain.
    assert sorted(reasons) == sorted([definite, "the path continues past a file"]), reasons
    state = ta._warned_state(ta.evaluate_anchor(spec))
    assert state is not None and "the path continues past a file" in repr(state), state


_TRAILING = [
    ("/etc/ssl/certs/ca-certificates.crt/", {}),
    ("/etc/ssl/certs/ca-certificates.crt/.", {}),
    ("/etc/l", {"/etc/l": "/etc/ssl/certs/ca-certificates.crt/"}),
    ("/etc/l", {"/etc/l": "ssl/certs/ca-certificates.crt/."}),
]


@pytest.mark.parametrize(
    ("anchor", "links"),
    _TRAILING,
    ids=["setting-slash", "setting-slash-dot", "link-slash", "link-slash-dot"],
)
def test_a_trailing_slash_after_a_file_says_to_remove_it_where_it_is(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, anchor: str, links: dict[str, str]
) -> None:
    """Lander hold item 3: the check cannot tell a trailing ``/`` from ``/.``, or the setting from
    a link target, so the refusal says to remove either from whichever has it, in the safe order,
    and offers no pin. Red under the move-or-pin fix of an indeterminate read."""
    v = _posix(anchor, {"/etc/l": (0, LNK)} if links else {}, links=links)
    assert v.ok is None
    text = _refusal(tmp_path, monkeypatch, v, pin_setting="[x].pin")
    low = text.lower()
    assert "'/' or '/.'" in text and "whichever" in low, text
    assert "the setting" in low and "link" in low, text
    assert low.index("first, correct the path") < low.index("run the check again"), text
    assert "set [x].pin to" not in text and "move the anchor" not in low, text


@pytest.mark.parametrize(
    "case",
    ["missing", "writable-file-past", "fifo-past"],
)
def test_the_second_warning_offers_no_pin_for_a_new_definite_finding(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
    case: str,
) -> None:
    """Lander hold item 3: at warn, beside permissions that could not be read, the second warning
    (the could-not-settle one) offers no pin for a definite missing entry or a path past a file.
    Red under the pin offer that warning made for any definite path finding with no mount."""
    if case == "missing":
        v = _posix("/tmp/ca.pem", {})
    else:
        anchor, table, _definite = _PAST[0 if case == "writable-file-past" else 1]
        v = _posix(anchor, {"/srv": (0, D755), **table})
    assert v.ok is False
    monkeypatch.setattr(ta, "dacl_is_owner_only", lambda _p: None)
    monkeypatch.setattr(ta, "anchor_path_verdict", lambda _p: v)
    with caplog.at_level("WARNING", logger=ta.log.name):
        ta.enforce_anchor(
            AnchorSpec("t", "[x]", str(_pem(tmp_path)), None, "[x].pin"), enforcing=False
        )
    second = [r.message for r in caplog.records if "could not settle" in r.message]
    assert len(second) == 1, [r.message for r in caplog.records]
    assert "set [x].pin to" not in second[0] and "pin it to" not in second[0], second[0]


@pytest.mark.parametrize("case", ["missing", "writable-file-past", "fifo-past"])
def test_a_matching_pin_does_not_load_past_a_new_definite_finding_at_enforce(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, case: str
) -> None:
    """The path-check result at enforce with a matching pin: a definite missing entry, and a
    definite finding on a file the path continues past, refuse whatever the pin. This hold changes
    no verdict or pin, so this passes before and after it."""
    if case == "missing":
        v = _posix("/tmp/ca.pem", {})
    else:
        anchor, table, _definite = _PAST[0 if case == "writable-file-past" else 1]
        v = _posix(anchor, {"/srv": (0, D755), **table})
    digest = hashlib.sha256(_pem(tmp_path).read_bytes()).hexdigest()
    text = _refusal(tmp_path, monkeypatch, v, pin_setting="[x].pin", pin=digest)
    assert "enforce refuses it" in text, text


def test_posix_a_missing_entry_in_a_non_sticky_shared_folder_names_only_the_folder() -> None:
    """A folder others can write without the sticky bit already refuses on its own finding, so the
    missing entry below it adds no second definite finding: the fix is the folder's."""
    v = _posix("/srv/ww/ca.pem", {"/srv": (0, D755), "/srv/ww": (0, D777)})
    assert v.ok is False
    assert [f.path for f in v.findings if f.insecure] == ["/srv/ww"]


@pytest.mark.parametrize(
    ("table", "error"),
    [
        ({}, FileNotFoundError),
        ({"/srv": (0, stat.S_IFDIR | 0o1755)}, FileNotFoundError),
        ({"/srv": (0, D1777)}, PermissionError),
    ],
    ids=["root-owned-755", "sticky-not-shared", "sticky-shared-unreadable"],
)
def test_posix_a_missing_entry_elsewhere_stays_indeterminate(
    table: dict[str, tuple[int, int]], error: type[OSError]
) -> None:
    """The negative control for the sticky-shared refusal tests earlier in this file
    (``test_posix_a_missing_entry_in_a_sticky_shared_folder_refuses`` and the one after it): a
    missing entry in a folder others cannot write, sticky or not, and an entry that could not be
    read for another reason, still answer indeterminate."""
    full = {**_ETC, "/srv": (0, D755), **table}

    def lstat_fn(p: str) -> PosixStat:
        if p not in full:
            raise error(2 if error is FileNotFoundError else 13, "not recorded", p)
        return PosixStat(*full[p])

    v = posix_path_verdict(
        "/srv/ca.pem",
        cwd="/",
        euid=10001,
        lstat_fn=lstat_fn,
        readlink_fn=lambda p: "",
        fstype_fn=lambda p: ("/", "ext4"),
    )
    assert v.ok is None
    assert [(f.path, f.kind) for f in v.findings] == [("/srv/ca.pem", PATH)]


@pytest.mark.parametrize(
    ("anchor", "table", "definite"),
    [
        ("/srv/a.pem/x", {"/srv/a.pem": (0, F664)}, "group or others can write to it"),
        ("/srv/a.pem/.", {"/srv/a.pem": (0, F664)}, "group or others can write to it"),
        ("/srv/p/x", {"/srv/p": (0, stat.S_IFIFO | 0o644)}, "it is not a regular file"),
        ("/srv/a.pem/x", {"/srv/a.pem": (2000, F644)}, "not root or the engine"),
    ],
    ids=["writable-file", "writable-file-slash-dot", "fifo", "foreign-owner"],
)
def test_posix_a_path_past_a_file_keeps_the_files_definite_findings(
    anchor: str, table: dict[str, tuple[int, int]], definite: str
) -> None:
    """Vault BACKLOG #6063 (S12-14): a path that continues past a file is indeterminate, and the
    file's own definite findings are still made, so the verdict is insecure. The writable-file and
    FIFO cases followed by a name are red under the elif chain, where the indeterminate finding hid
    the write bit and the file type. The writable-file-slash-dot case is red for the opposite
    reason: that chain skipped the trailing ``.``, made the write finding and no indeterminate one,
    and set the file as reached. The foreign-owner case is a control, since the owner finding was
    made before that chain and passes either way."""
    v = _posix(anchor, {"/srv": (0, D755), **table})
    assert v.ok is False
    assert any(f.insecure and definite in f.reason for f in v.findings), v.findings
    assert any(not f.insecure and "continues past a file" in f.reason for f in v.findings)
    assert v.regular_file is None


@pytest.mark.parametrize(
    ("anchor", "links"),
    [
        ("/etc/ssl/certs/ca-certificates.crt/", {}),
        ("/etc/l", {"/etc/l": "/etc/ssl/certs/ca-certificates.crt/"}),
        ("/etc/l", {"/etc/l": "ssl/certs/ca-certificates.crt/"}),
    ],
    ids=["path", "absolute-link-target", "relative-link-target"],
)
def test_posix_a_trailing_slash_after_a_file_does_not_pass(
    anchor: str, links: dict[str, str]
) -> None:
    """Vault BACKLOG #6063 (S12-14): the kernel refuses ``file/`` as it refuses ``file/.``, in the
    path or in a link target, so the walk reads a trailing ``/`` as a trailing ``.``. Red under the
    split that dropped the empty last name and passed the path as the file."""
    v = _posix(anchor, {"/etc/l": (0, LNK)} if links else {}, links=links)
    assert v.ok is None
    assert [f.reason for f in v.findings] == [_TRAILING_REASON]
    assert v.regular_file is None


@pytest.mark.parametrize(
    ("anchor", "links"),
    [("/etc/ssl/certs/", {}), ("/etc/l", {"/etc/l": "/etc/ssl/certs/"}), ("/", {})],
    ids=["folder", "link-to-folder", "root"],
)
def test_posix_a_trailing_slash_after_a_folder_still_names_a_folder(
    anchor: str, links: dict[str, str]
) -> None:
    """The control for the test above: a trailing ``/`` after a folder, in the path or a link
    target, still reaches that folder, which is not a file."""
    v = _posix(anchor, {"/etc/l": (0, LNK)} if links else {}, links=links)
    assert v.ok is False
    assert [f.reason for f in v.findings] == ["the path names a directory, not a file"]


@pytest.mark.parametrize(
    "anchor",
    ["/etc/ssl/certs/ca-certificates.crt/.", "/etc/ssl/certs/ca-certificates.crt/./."],
)
def test_posix_a_slash_dot_after_a_file_does_not_pass(anchor: str) -> None:
    """Vault BACKLOG #6063 (S12-14): the kernel does not open a file through ``file/.``, so the
    path continues past a file and the verdict is not a pass. Red under the test that skipped
    every trailing ``.`` and passed the path as the file."""
    v = _posix(anchor, {})
    assert v.ok is None
    assert [f.reason for f in v.findings] == [_TRAILING_REASON]
    assert v.regular_file is None


def test_posix_drvfs_reading_refuses_and_its_mount_is_named() -> None:
    table = {
        "/mnt": (0, D755),
        "/mnt/c": (1000, D777),
        "/mnt/c/ProgramData": (1000, D777),
        "/mnt/c/ProgramData/anchor.pem": (1000, stat.S_IFREG | 0o777),
    }
    v = _posix("/mnt/c/ProgramData/anchor.pem", table, fstype={"/mnt/c": "9p"})
    assert v.ok is False
    assert any(not f.insecure and "9p" in f.reason for f in v.findings)


def test_posix_foreign_owner_refuses() -> None:
    table = {"/srv": (0, D755), "/srv/ca": (2000, D755), "/srv/ca/a.pem": (0, F644)}
    assert _posix("/srv/ca/a.pem", table).ok is False


def test_posix_root_engine_trusts_only_root() -> None:
    table = {"/srv": (0, D755), "/srv/a.pem": (1000, F644)}
    assert _posix("/srv/a.pem", table, euid=0).ok is False
    assert _posix("/srv/a.pem", table, euid=1000).ok is True


def test_posix_clean_chain_on_a_network_mount_is_indeterminate() -> None:
    table = {"/srv": (0, D755), "/srv/a.pem": (0, F644)}
    for fs in ("nfs", "nfs4", "cifs", "fuse.sshfs", "9p"):
        v = _posix("/srv/a.pem", table, fstype={"/srv": fs})
        assert v.ok is None, fs
        assert [(f.path, f.mount) for f in v.findings] == [("/srv", True)], fs
        assert f"{fs} mount" in v.findings[0].reason, fs


def test_posix_clean_chain_on_an_overlay_mount_is_indeterminate() -> None:
    """vault BACKLOG #8390 item 31: an overlay answers as a network mount does (the
    ``POSIX_TRUSTED_FS`` comment says why). Red under ``overlay`` back in ``POSIX_TRUSTED_FS``."""
    table = {"/srv": (0, D755), "/srv/a.pem": (0, F644)}
    v = _posix("/srv/a.pem", table, fstype={"/srv": "overlay"})
    assert v.ok is None
    assert [(f.path, f.mount) for f in v.findings] == [("/srv", True)]
    assert "overlay mount" in v.findings[0].reason


@pytest.mark.parametrize(
    ("anchor", "fstype"),
    [
        ("/srv/a.pem", {"/": "overlay", "/srv": "ext4"}),
        ("/srv/a.pem", {"/": "overlay", "/srv/a.pem": "ext4"}),
        ("/srv/ca/a.pem", {"/": "overlay", "/srv/ca": "xfs"}),
        ("/srv/ca/a.pem", {"/": "overlay", "/srv": "overlay", "/srv/ca": "ext4"}),
    ],
    ids=["folder-bind", "file-bind", "deeper-bind", "stacked-overlays"],
)
def test_posix_a_bind_mounted_anchor_under_an_overlay_root_passes(
    anchor: str, fstype: dict[str, str]
) -> None:
    """Follow-up to vault BACKLOG #8390 item 31, the mount-boundary rule in
    :func:`posix_path_verdict`: an overlay that only holds the way down to a trusted mount point
    does not leave an anchor on that mount indeterminate, as a container's bind mount or volume
    under its overlay ``/``. Red on the #8390 item 31 walk, which answered indeterminate naming
    ``/``, and so refused every such anchor at enforce."""
    table = {"/srv": (0, D755), "/srv/ca": (0, D755), "/srv/a.pem": (0, F644), anchor: (0, F644)}
    v = _posix(anchor, table, fstype=fstype)
    assert v.ok is True, v.findings
    assert v.regular_file == anchor


@pytest.mark.parametrize(
    ("anchor", "links", "fstype", "named"),
    [
        # No mount point crossed: the anchor sits on the overlay itself.
        ("/srv/a.pem", {}, {"/": "overlay"}, ["/"]),
        # A link on the overlay leads to the mount: the link is not pinned by it.
        ("/l/a.pem", {"/l": "/srv"}, {"/": "overlay", "/srv": "ext4"}, ["/"]),
        # A folder on the overlay off the way down to the mount point: not pinned either.
        ("/opt/../srv/a.pem", {}, {"/": "overlay", "/srv": "ext4"}, ["/"]),
        # A link below the mount leads back onto the overlay.
        ("/srv/l", {"/srv/l": "/opt/a.pem"}, {"/": "overlay", "/srv": "ext4"}, ["/"]),
        # A network mount above the trusted mount can detach it, so its finding stays.
        ("/srv/a.pem", {}, {"/": "nfs4", "/srv": "ext4"}, ["/"]),
        # The overlay only holds the way down to the NFS mount, which keeps its own finding.
        ("/n/srv/a.pem", {}, {"/": "overlay", "/n": "nfs", "/n/srv": "ext4"}, ["/n"]),
        # An overlay mounted below the trusted mount is judged on its own.
        ("/srv/o/a.pem", {}, {"/": "overlay", "/srv": "ext4", "/srv/o": "overlay"}, ["/srv/o"]),
        # A mount point of an untrusted type under the overlay keeps its own finding.
        ("/srv/a.pem", {}, {"/": "overlay", "/srv": "cifs"}, ["/srv"]),
        # A link on the overlay read after the walk crossed the mount: still not pinned.
        ("/srv/../l/a.pem", {"/l": "/srv"}, {"/": "overlay", "/srv": "ext4"}, ["/"]),
        ("/srv/l", {"/srv/l": "/l/a.pem", "/l": "/srv"}, {"/": "overlay", "/srv": "ext4"}, ["/"]),
        # A later mount on a folder above hides the trusted one: the anchor is on that overlay.
        (
            "/srv/ca/a.pem",
            {},
            {"/": "overlay", "/srv/ca": "ext4", "/srv": "overlay"},
            ["/srv"],
        ),
        # A link on a trusted mount leads to a path under a hidden one: it lands on the overlay.
        (
            "/a/z/ca.pem",
            {"/a/z/ca.pem": "/a/b/c.pem"},
            {"/": "overlay", "/a/b": "ext4", "/a": "overlay", "/a/z": "ext4"},
            ["/a"],
        ),
        # An inner overlay mounted in a folder others can write does not pin the outer one.
        ("/tmp/o/m/a.pem", {}, {"/": "overlay", "/tmp/o": "overlay", "/tmp/o/m": "ext4"}, ["/"]),
    ],
    ids=[
        "on-overlay",
        "overlay-link",
        "off-path-folder",
        "link-back",
        "nfs-root",
        "nfs-between",
        "overlay-below",
        "cifs-mount",
        "link-after-crossing",
        "link-back-to-overlay-link",
        "hidden-mount",
        "link-into-hidden-mount",
        "inner-overlay-in-a-shared-folder",
    ],
)
def test_posix_the_mount_boundary_rule_keeps_what_the_mount_does_not_pin(
    anchor: str, links: dict[str, str], fstype: dict[str, str], named: list[str]
) -> None:
    """The cases the mount-boundary rule leaves indeterminate, as #8390 item 31 did: each reads
    an object the trusted mount point does not pin, or a mount that can detach it."""
    table = {
        "/srv": (0, D755),
        "/srv/a.pem": (0, F644),
        "/srv/l": (0, LNK),
        "/srv/o": (0, D755),
        "/srv/o/a.pem": (0, F644),
        "/srv/ca": (0, D755),
        "/srv/ca/a.pem": (0, F644),
        "/a": (0, D755),
        "/a/b": (0, D755),
        "/a/b/c.pem": (0, F644),
        "/a/z": (0, D755),
        "/a/z/ca.pem": (0, LNK),
        "/tmp": (0, D1777),
        "/tmp/o": (0, D755),
        "/tmp/o/m": (0, D755),
        "/tmp/o/m/a.pem": (0, F644),
        "/l": (0, LNK),
        "/opt": (0, D755),
        "/opt/a.pem": (0, F644),
        "/n": (0, D755),
        "/n/srv": (0, D755),
        "/n/srv/a.pem": (0, F644),
    }
    v = _posix(anchor, table, links=links, fstype=fstype)
    assert v.ok is None, v.findings
    assert sorted(f.path for f in v.findings if f.mount) == named


@pytest.mark.parametrize("mode", [0o777, 0o1777, 0o775], ids=["writable", "sticky", "group"])
def test_posix_the_mount_boundary_rule_needs_a_folder_only_trusted_accounts_write(
    mode: int,
) -> None:
    """A folder holding the mount point that others can write keeps the overlay finding: from
    another mount namespace that write renames the mount point, and ``lstat`` of the mount point
    reads the mounted root, so a sticky folder's per-entry owner test cannot be made there."""
    table = {"/tmp": (0, stat.S_IFDIR | mode), "/tmp/m": (0, D755), "/tmp/m/a.pem": (0, F644)}
    v = _posix("/tmp/m/a.pem", table, fstype={"/": "overlay", "/tmp/m": "ext4"})
    assert any(f.mount and f.fstype == "overlay" for f in v.findings), v.findings
    assert v.ok is (False if mode == 0o777 or mode == 0o775 else None)


def test_posix_a_dotdot_back_to_the_mount_point_stays_pinned() -> None:
    """``..`` from a mount's root lands on the overlay folder holding it, which the mount pins,
    and the walk then re-enters the same mount point: nothing unpinned is read."""
    table = {"/srv": (0, D755), "/srv/a.pem": (0, F644)}
    v = _posix("/srv/../srv/a.pem", table, fstype={"/": "overlay", "/srv": "ext4"})
    assert v.ok is True, v.findings


def test_mounted_on_reads_the_parent_mount_id() -> None:
    """The host reader: a mount counts as mounted on the overlay only by its parent mount id, so
    one a later mount hides is refused."""
    text = (
        "100 1 0:50 / / rw - overlay overlay rw\n"
        "200 100 8:1 /ca /srv/ca ro - ext4 /dev/sda1 rw\n"
        "300 100 0:60 / /srv rw - overlay overlay rw\n"
        "400 300 8:1 /x /srv/x\\040y ro - ext4 /dev/sda1 rw\n"
    )
    entries = ap._parse_mount_entries(text)
    assert entries[3] == ap.MountEntry(400, 300, "/srv/x y", "ext4")
    assert ap.mounted_on("/srv/x y", "/srv", entries) is True
    assert ap.mounted_on("/srv/ca", "/srv", entries) is False
    assert ap.mounted_on("/srv", "/", entries) is True
    assert ap.mounted_on("/srv/x y/z", "/srv/x y", entries) is False
    # A lookup crosses the first mount point on the way down, so the hidden /srv/ca is never the
    # mount a path lands on, where a longest-prefix match would place it.
    assert ap.visible_mount("/srv/ca/a.pem", entries) == entries[2]
    assert ap.mount_of("/srv/ca/a.pem", ap._parse_mountinfo(text)) == ("/srv/ca", "ext4")


@pytest.mark.parametrize(
    "text",
    [
        "x 1 0:50 / / rw - overlay overlay rw\n200 x 8:1 / /srv rw - ext4 /dev/sda1 rw\n",
        "100 1 0:50 / / rw - overlay overlay rw\n200 7 8:1 / /srv rw - ext4 /dev/sda1 rw\n",
    ],
    ids=["unparsed-id", "orphan-mount"],
)
def test_a_mount_tree_that_cannot_be_read_drops_no_overlay_finding(
    text: str, caplog: pytest.LogCaptureFixture
) -> None:
    """Where the ids do not parse, or a mount other than the root hangs from one outside the
    table, the host reader falls back to path matching with no mounted_on_fn, so the
    mount-boundary rule does not apply, and it says so in the log."""
    fstype_fn, mounted_on_fn = ap.host_mount_readers(text)
    assert mounted_on_fn is None
    assert fstype_fn("/srv/a.pem") == ("/srv", "ext4")
    assert "drops no overlay finding" in caplog.text


def test_without_mounted_on_fn_the_rule_never_applies() -> None:
    """The contract restricted_file's walk relies on: no mounted_on_fn, no drop."""
    table = {"/srv": (0, D755), "/srv/a.pem": (0, F644)}
    mounts = [("/", "overlay"), ("/srv", "ext4")]
    v = posix_path_verdict(
        "/srv/a.pem",
        cwd="/",
        euid=10001,
        lstat_fn=lambda p: PosixStat(*{**_ETC, **table}[p]),
        readlink_fn=lambda p: "",
        fstype_fn=lambda p: ap.mount_of(p, mounts),
    )
    assert v.ok is None
    assert [f.path for f in v.findings] == ["/"]


def test_an_overlay_anchor_refuses_at_enforce_unless_a_pin_matches(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Item 31's outcome at ``enforce``: an overlay verdict is refused as any indeterminate path
    is, and a matching pin loads it. Red under ``overlay`` back in ``POSIX_TRUSTED_FS``, where the
    unpinned anchor was accepted."""
    p = _pem(tmp_path)
    table = {"/srv": (0, D755), "/srv/a.pem": (0, F644)}
    overlay = _posix("/srv/a.pem", table, fstype={"/srv": "overlay"})
    monkeypatch.setattr(ta, "dacl_is_owner_only", lambda _p: True)
    monkeypatch.setattr(ta, "anchor_path_verdict", lambda _p: overlay)
    spec = AnchorSpec("t", "[x]", str(p), None, "[x].pin")
    with pytest.raises(TrustAnchorError, match="enforce refuses it") as err:
        ta.enforce_anchor(spec, enforcing=True)
    assert "could not settle" in str(err.value) and "overlay mount" in str(err.value)
    digest = hashlib.sha256(p.read_bytes()).hexdigest()
    assert ta.enforce_anchor(AnchorSpec("t", "[x]", str(p), digest, "[x].pin"), enforcing=True)
    # An anchor read again by path, as the store CAs and the outbound CAs are: a pin is no escape.
    by_path = AnchorSpec("t", "[x]", str(p), digest, "[x].pin", loads_verified_bytes=False)
    with pytest.raises(TrustAnchorError, match="at enforce it is refused") as err:
        ta.enforce_anchor(by_path, enforcing=True)
    assert "set [x].pin to" not in str(err.value).lower()


def test_a_spelling_refusal_beside_an_unread_acl_offers_no_pin(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """Vault BACKLOG #5197: at ``warn``, a definite spelling finding beside an ACL that could not
    be read warns twice, and neither warning offers a pin, since no pin clears the spelling. Red
    under the ACL warning's pin offer, which said to set the pin."""
    p = _pem(tmp_path)
    objects = {"C:\\": (DIRECTORY, CLEAN_DIR), "C:\\certs": (DIRECTORY, CLEAN_DIR)}
    verdict = _win_chain_verdict(objects, r"C:\certs\NUL\ca.pem")
    monkeypatch.setattr(ta, "dacl_is_owner_only", lambda _p: None)
    monkeypatch.setattr(ta, "anchor_path_verdict", lambda _p: verdict)
    with caplog.at_level("WARNING", logger=ta.log.name):
        ta.enforce_anchor(AnchorSpec("t", "[x]", str(p), None, "[x].pin"), enforcing=False)
    text = "\n".join(r.message for r in caplog.records)
    assert "could not settle" in text and "a pin does not stand in for that" in text
    assert "set [x].pin to" not in text, text


@pytest.mark.parametrize(
    "anchor", [r"C:\certs\NUL\ca.pem", r"\\?\C:\writable\NUL\ca.pem", r"\\?\C:\certs\ca.pem."]
)
def test_a_matching_pin_does_not_load_past_a_name_the_walk_cannot_open(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, anchor: str
) -> None:
    """Vault BACKLOG #5197, on engine PR 3392: at ``enforce``, a DOS device name the walk would
    open as the device, or a reserved name after a device prefix, refuses even with a matching
    pin. Red under origin/main, where each verdict was indeterminate and the pin loaded it."""
    p = _pem(tmp_path)
    objects = {
        "C:\\": (DIRECTORY, CLEAN_DIR),
        "C:\\certs": (DIRECTORY, CLEAN_DIR),
        "C:\\writable": (DIRECTORY, _writable_dir()),
    }
    verdict = _win_chain_verdict(objects, anchor)
    monkeypatch.setattr(ta, "dacl_is_owner_only", lambda _p: True)
    monkeypatch.setattr(ta, "anchor_path_verdict", lambda _p: verdict)
    digest = hashlib.sha256(p.read_bytes()).hexdigest()
    with pytest.raises(TrustAnchorError, match="enforce refuses it") as err:
        ta.enforce_anchor(AnchorSpec("t", "[x]", str(p), digest, "[x].pin"), enforcing=True)
    text = str(err.value)
    assert "a pin does not stand in for that" in text
    # A replaceable folder is named as one. No command on an object clears the path-wide finding,
    # so the fix is to move and respell the anchor, with no icacls commands.
    assert ("can be replaced through its path" in text) is ("writable" in anchor)
    assert "icacls" not in text and "plain drive path with no device prefix" in text


_FOLDER = "/etc/messagefoundry/"
# The fix under a mount the check cannot vouch for: S1 to S6, in this order, and nothing else.
_S2 = "The path is also replaceable; fix that first"
_S2_FILE = "this finding needs the file replaced by a regular file only root can change"
_S3 = "set [x].pin to"
_S4 = "At warn the anchor is used with a warning; at enforce it is refused."
_S6 = "docker/README.md"
# Sentences earlier passes wrote, each false in some case.
_GONE = (
    "no location below it passes",
    "clears the finding above",
    "Fixed in place",
    "Or use a pin",
    "moving the anchor",
    "move the anchor",
    "bind mount",
    _FOLDER,
)


def _s1(mount: str, kind: str) -> str:
    if kind == "overlay":
        # Followed later by _S1_OVERLAY: an anchor on a mount of its own can pass, so the sentence
        # names this anchor alone (follow-up to vault BACKLOG #8390 item 31).
        return (
            f"The check cannot vouch for the mount at {mount!r} (overlay), so it cannot settle "
            "this anchor."
        )
    return (
        f"The check cannot vouch for the mount at {mount!r} ({kind}), so it cannot settle any "
        "anchor below that mount."
    )


_S1_OVERLAY = (
    "An anchor on a mount of its own that the check trusts, mounted directly on the overlay, such "
    "as a container's volume or host-folder mount, can pass; the mount-boundary rule of "
    "posix_path_verdict"
)


def _s5(mount: str) -> str:
    return f"An anchor on a mount the check trusts, outside {mount!r}, can pass."


def _assert_template(text: str, present: list[str], absent: list[str]) -> None:
    """``present`` appear in this order; ``absent`` and every retired sentence do not. Case is
    ignored, so a sentence matches whether or not it opens the line."""
    low = text.lower()
    for s in [*absent, *_GONE]:
        assert s.lower() not in low, (s, text)
    at = [low.find(s.lower()) for s in present]
    assert -1 not in at and at == sorted(at), (present, text)


_MOUNT_TABLE = {
    "/srv": (0, D755),
    "/srv/a.pem": (0, F644),
    "/etc/x": (0, D755),
    "/etc/x/a.pem": (0, F644),
    "/etc/messagefoundry": (0, D755),
    "/etc/messagefoundry/ca.pem": (0, F644),
}


_FINGERPRINT = "ab" * 32


def _path_text(
    verdict: ap.PathVerdict,
    anchor: str,
    *,
    pin_setting: str | None = None,
    loads_verified_bytes: bool = True,
) -> str:
    """The insecure-path message for a POSIX anchor path, so the fix can tell the anchor's own file
    and folder from a folder above them. ``_refusal`` reads a real file, whose path is this host's."""
    spec = AnchorSpec(
        "t", "[x]", anchor, None, pin_setting, loads_verified_bytes=loads_verified_bytes
    )
    found = ta.AnchorVerdict(_FINGERPRINT, True, None, verdict.ok, verdict)
    return ta._path_message(spec, found)


def _no_mountinfo(anchor: str) -> ap.PathVerdict:
    """The host reader with no mount table: it answers no type for any path."""
    return posix_path_verdict(
        anchor,
        cwd="/",
        euid=10001,
        lstat_fn=lambda q: PosixStat(*{**_ETC, **_MOUNT_TABLE}[q]),
        readlink_fn=lambda q: "",
        fstype_fn=lambda q: None,
    )


@pytest.mark.parametrize(
    ("mount", "kind", "anchor", "fstype"),
    [
        ("/", "overlay", "/srv/a.pem", {"/": "overlay"}),
        ("/etc", "nfs", "/etc/x/a.pem", {"/etc": "nfs"}),
        ("/", "unread mount table", "/srv/a.pem", None),
        ("/", "unread mount table", _FOLDER + "ca.pem", None),
        ("/srv", "nfs", "/srv/a.pem", {"/srv": "nfs"}),
        ("/srv", "overlay", "/srv/a.pem", {"/srv": "overlay"}),
    ],
    ids=[
        "overlay-root",
        "nfs-etc",
        "no-mountinfo",
        "no-mountinfo-folder",
        "nfs-srv",
        "overlay-srv",
    ],
)
def test_the_fix_under_an_untrusted_mount_is_the_template(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    mount: str,
    kind: str,
    anchor: str,
    fstype: dict[str, str] | None,
) -> None:
    """An anchor that could not be settled because of a mount: S1, the pin only for an anchor whose
    consumer loads the verified bytes, S4, S5 only for a read mount other than '/', and the README
    pointer only for an overlay. Nothing about moving. An unread mount table (``fstype`` None)
    makes every path answer indeterminate, and its finding names '/'. Red under the earlier text,
    which said moving did or did not help."""
    v = _no_mountinfo(anchor) if fstype is None else _posix(anchor, _MOUNT_TABLE, fstype=fstype)
    assert v.ok is None and [(f.path, f.mount) for f in v.findings] == [(mount, True)]
    s5 = [_s5(mount)] if mount != "/" and fstype else []
    s6 = [_S6] if kind == "overlay" else []
    tail = [_S4, *s5, *s6]
    gone = [_s5(mount)] if not s5 else []
    gone += [_S6] if not s6 else []
    pinned = _refusal(tmp_path, monkeypatch, v, pin_setting="[x].pin")
    _assert_template(pinned, [_s1(mount, kind), _S3, *tail], [_S2, *gone])
    by_path = _refusal(tmp_path, monkeypatch, v, loads_verified_bytes=False)
    no_pin = [_S2, _S3, "pin it to", "A pin does not help here", *gone]
    _assert_template(by_path, [_s1(mount, kind), *tail], no_pin)


@pytest.mark.parametrize("by_path", [False, True], ids=["verified-bytes", "by-path"])
def test_an_insecure_path_under_an_untrusted_mount_is_the_template(by_path: bool) -> None:
    """An insecure path under an overlay '/': S1, S2 with the anchor's own folder's chmod, S4 and
    the README pointer. No pin, since a pin never clears a replaceable path, and no digest of
    bytes that may be substituted. Red under the text that offered a pin and talked of moving."""
    table = {**_MOUNT_TABLE, "/srv": (0, D777)}
    v = _posix("/srv/a.pem", table, fstype={"/": "overlay"})
    assert v.ok is False
    text = _path_text(v, "/srv/a.pem", pin_setting="[x].pin", loads_verified_bytes=not by_path)
    # /srv is the anchor's own folder, so dropping its write bits is the anchor's own fix.
    s2 = [_S2 + ":", "  chmod go-w /srv"]
    present = [_s1("/", "overlay"), *s2, _S4, _S1_OVERLAY, _S6]
    _assert_template(text, present, [_S3, _FINGERPRINT, _S2_FILE, "pin it to", "outside '/'"])


def test_a_path_that_is_not_a_regular_file_gets_no_command() -> None:
    """A path that is not a regular file is named without a command, as a folder above it is."""
    odd = ap.ChainFinding("/srv/a.pem", FILE, True, "it is not a regular file")
    overlay = _posix("/srv/a.pem", _MOUNT_TABLE, fstype={"/": "overlay"})
    (root,) = overlay.findings
    text = _path_text(ap.PathVerdict(False, (odd, root), "posix", "uid 7"), "/srv/a.pem")
    _assert_template(
        text, [_s1("/", "overlay"), _S2 + ".", _S4, _S1_OVERLAY, _S6], [_S2_FILE, "chmod"]
    )


def test_a_directory_named_as_the_anchor_gets_no_command() -> None:
    """The setting names a directory another account owns, under an overlay '/': no chown of that
    folder, which may be a user's home folder, and no word of replacing it with a file. Red under
    the own-file commands the configured path drew whatever it named."""
    table = {**_MOUNT_TABLE, **_USERS}
    v = _posix("/data/team", table, fstype={"/": "overlay"})
    assert v.ok is False
    text = _path_text(v, "/data/team", pin_setting="[x].pin")
    _assert_template(text, [_s1("/", "overlay"), _S2 + ".", _S4], [_S2_FILE, "chown", "chmod"])


def test_a_link_then_dotdot_draws_no_chmod_above_the_anchor() -> None:
    """``/data/team/link/../ca.pem`` with ``link`` pointing at ``/etc`` opens ``/ca.pem``, as the
    kernel resolves it, so the anchor's own folder is ``/``, not ``/data/team``. Red under the
    lexical folder, which drew ``chmod go-w /data/team``."""
    table = {
        **_MOUNT_TABLE,
        **_USERS,
        "/data/team": (0, D777),
        "/data/team/link": (0, LNK),
        "/ca.pem": (0, F644),
    }
    anchor = "/data/team/link/../ca.pem"
    v = _posix(anchor, table, links={"/data/team/link": "/etc"}, fstype={"/": "overlay"})
    assert v.ok is False and [f.path for f in v.findings if f.insecure] == ["/data/team"]
    text = _path_text(v, anchor, pin_setting="[x].pin")
    _assert_template(text, [_s1("/", "overlay"), _S2 + ".", _S4], ["chmod", "chown"])


@pytest.mark.parametrize(
    ("mount", "kind"), [("/", "overlay"), ("/srv", "nfs")], ids=["overlay-root", "nfs-srv"]
)
def test_the_acl_warning_under_an_untrusted_mount_is_the_template(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
    mount: str,
    kind: str,
) -> None:
    """At warn, an ACL that could not be read beside a replaceable path under an untrusted mount:
    the ACL's warning follows the same template as the path's, with no pin for a replaceable path,
    no digest, and no folder to move to. Red under the text that fell through to the folder and
    the pin."""
    table = {**_MOUNT_TABLE, "/srv": (0, D777)}
    v = _posix("/srv/a.pem", table, fstype={mount: kind})
    monkeypatch.setattr(ta, "dacl_is_owner_only", lambda _p: None)
    monkeypatch.setattr(ta, "anchor_path_verdict", lambda _p: v)
    p = _pem(tmp_path)
    ta.enforce_anchor(AnchorSpec("t", "[x]", str(p), None, "[x].pin"), enforcing=False)
    acl = [r.message for r in caplog.records if "could not settle" in r.message]
    assert len(acl) == 1, acl
    tail = [_S4, _S6] if kind == "overlay" else [_S4, _s5(mount)]
    digest = hashlib.sha256(p.read_bytes()).hexdigest()
    _assert_template(acl[0], [_s1(mount, kind), _S2, *tail], [_S3, "pin it to", digest])


def test_no_digest_of_a_file_a_non_owner_can_write(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """At warn, a file whose permissions let a non-owner write it, under an overlay '/': the fix
    quotes no digest of bytes that may be substituted. Red under the digest quoted whenever the
    path was not found replaceable."""
    v = _posix("/srv/a.pem", _MOUNT_TABLE, fstype={"/": "overlay"})
    monkeypatch.setattr(ta, "dacl_is_owner_only", lambda _p: False)
    monkeypatch.setattr(ta, "anchor_path_verdict", lambda _p: v)
    p = _pem(tmp_path)
    ta.enforce_anchor(AnchorSpec("t", "[x]", str(p), None, "[x].pin"), enforcing=False)
    assert "could not settle" in caplog.text and _S3 in caplog.text.lower(), caplog.text
    assert hashlib.sha256(p.read_bytes()).hexdigest() not in caplog.text, caplog.text


# A folder another account owns, standing in for a user's home folder.
_USERS = {
    "/data": (0, D755),
    "/data/team": (1000, D755),
    "/data/team/ca.pem": (0, F644),
    "/data/team/pki": (0, D755),
    "/data/team/pki/ca.pem": (0, F644),
    "/srv/x": (0, D755),
    "/srv/x/a.pem": (1000, F644),
}


@pytest.mark.parametrize(
    ("anchor", "fstype", "table"),
    [
        ("/data/team/ca.pem", {"/": "overlay"}, {}),
        ("/data/team/pki/ca.pem", {"/": "overlay"}, {}),
        ("/data/team/pki/ca.pem", None, {}),
        ("/data/team/pki/ca.pem", {"/data": "nfs"}, {}),
        ("/srv/x/a.pem", {"/srv": "nfs"}, {"/srv": (1000, D755)}),
    ],
    ids=["overlay-own-folder", "overlay-ancestor", "no-mountinfo", "nfs-data", "nfs-srv"],
)
def test_no_fix_under_an_untrusted_mount_chowns_a_folder(
    anchor: str,
    fstype: dict[str, str] | None,
    table: dict[str, tuple[int, int]],
) -> None:
    """Under a mount the check cannot vouch for, fixing the path in place does not make it pass,
    so the fix never hands a folder such as a user's home to root, and it follows the template.
    A command for the anchor's own file stays. Red under the chown of /data/team (or /srv) the
    fix offered."""
    full = {**_MOUNT_TABLE, **_USERS, **table}
    if fstype is None:
        v = posix_path_verdict(
            anchor,
            cwd="/",
            euid=10001,
            lstat_fn=lambda q: PosixStat(*{**_ETC, **full}[q]),
            readlink_fn=lambda q: "",
            fstype_fn=lambda q: None,
        )
    else:
        v = _posix(anchor, full, fstype=fstype)
    assert v.ok is False
    text = _path_text(v, anchor, pin_setting="[x].pin")
    lines = text.splitlines()
    assert lines, text  # the message the filter reads; v.ok False above proves a finding was made
    folders = [line for line in lines if "chown" in line and "a.pem" not in line]
    assert not folders, text
    mount = next(f.path for f in v.findings if f.mount)
    kind = (fstype or {}).get(mount, "unread mount table")
    s5 = [_s5(mount)] if mount != "/" and fstype else []
    _assert_template(text, [_s1(mount, kind), _S2, _S4, *s5], [_S3])
    if anchor == "/srv/x/a.pem":
        assert "  chown -h root /srv/x/a.pem" in text, text  # the anchor's own file


def test_a_by_path_anchor_with_a_pin_says_why_the_pin_does_not_help(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A by-path anchor under an overlay '/' whose pin matches: the refusal says why that pin does
    not help. Red under the template that dropped the sentence."""
    v = _posix("/srv/a.pem", _MOUNT_TABLE, fstype={"/": "overlay"})
    digest = hashlib.sha256(_pem(tmp_path).read_bytes()).hexdigest()
    text = _refusal(
        tmp_path, monkeypatch, v, pin_setting="[x].pin", loads_verified_bytes=False, pin=digest
    )
    no_pin = "A pin does not help here: this anchor is read again by path"
    _assert_template(text, [_s1("/", "overlay"), no_pin, _S4, _S1_OVERLAY, _S6], [_S3, _S2])


def test_a_pin_is_not_offered_for_a_replaceable_path(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """An insecure path under an overlay root whose pin already matches: a pin never clears a
    replaceable path, so the fix offers none, and does not tell the operator to set the pin they
    have."""
    table = {**_MOUNT_TABLE, "/srv": (0, D777)}
    v = _posix("/srv/a.pem", table, fstype={"/": "overlay"})
    digest = hashlib.sha256(_pem(tmp_path).read_bytes()).hexdigest()
    text = _refusal(tmp_path, monkeypatch, v, pin_setting="[x].pin", pin=digest)
    assert "set [x].pin to" not in text and "already matches" not in text, text


def test_posix_unknown_mount_table_is_indeterminate() -> None:
    table = {"/srv": (0, D755), "/srv/a.pem": (0, F644)}
    v = posix_path_verdict(
        "/srv/a.pem",
        cwd="/",
        euid=10001,
        lstat_fn=lambda p: PosixStat(*{**_ETC, **table}[p]),
        readlink_fn=lambda p: "",
        fstype_fn=lambda p: None,
    )
    assert v.ok is None


def test_posix_symlink_cycle_is_indeterminate_and_ends() -> None:
    table = {"/srv": (0, D755), "/srv/a": (0, LNK), "/srv/b": (0, LNK)}
    links = {"/srv/a": "b", "/srv/b": "a"}
    v = _posix("/srv/a", table, links=links)
    assert v.ok is None
    assert any("links" in f.reason for f in v.findings)


def test_posix_relative_link_and_dotdot_after_a_link_are_physical() -> None:
    # /srv/l -> /opt/deep/x (absolute). /srv/l/../ca.pem is /opt/deep/ca.pem, not /srv/ca.pem: the
    # kernel takes `..` from the directory the link led to.
    table = {
        "/srv": (0, D755),
        "/srv/l": (0, LNK),
        "/srv/ca.pem": (0, F644),
        "/opt": (0, D755),
        "/opt/deep": (0, D755),
        "/opt/deep/x": (0, D755),
        "/opt/deep/ca.pem": (2000, F644),  # foreign-owned: reached only if `..` is physical
        "/opt/deep/rel": (0, LNK),
    }
    links = {"/srv/l": "/opt/deep/x", "/opt/deep/rel": "x/../ca.pem"}
    assert _posix("/srv/l/../ca.pem", table, links=links).ok is False
    assert _posix("/srv/ca.pem", table, links=links).ok is True
    assert _posix("/opt/deep/rel", table, links=links).ok is False  # relative target, same file


def test_posix_relative_anchor_uses_the_working_directory() -> None:
    table = {"/work": (0, D755), "/work/a.pem": (0, F644)}
    assert _posix("a.pem", table).ok is True


def test_posix_group_writable_or_irregular_leaf_refuses() -> None:
    table = {"/srv": (0, D755), "/srv/a.pem": (0, F664), "/srv/fifo": (0, stat.S_IFIFO | 0o644)}
    assert _posix("/srv/a.pem", table).ok is False
    assert _posix("/srv/fifo", table).ok is False


def test_posix_missing_file_is_indeterminate() -> None:
    assert _posix("/srv/none.pem", {"/srv": (0, D755)}).ok is None


def test_posix_unreadable_part_does_not_hide_a_writable_ancestor() -> None:
    table = {"/srv": (0, D777)}
    assert _posix("/srv/none.pem", table).ok is False


def test_mountinfo_parses_escapes_and_the_longest_point_wins() -> None:
    text = (
        "22 1 8:1 / / rw,relatime shared:1 - ext4 /dev/sda1 rw\n"
        "40 22 0:35 / /mnt/my\\040share rw - cifs //s/x rw\n"
        "41 22 0:36 / /mnt rw - tmpfs tmpfs rw\n"
    )
    mounts = ap._parse_mountinfo(text)
    assert ("/mnt/my share", "cifs") in mounts
    assert ap.mount_of("/mnt/my share/a", mounts) == ("/mnt/my share", "cifs")
    assert ap.mount_of("/mnt/other", mounts) == ("/mnt", "tmpfs")
    assert ap.mount_of("/mntx", mounts) == ("/", "ext4")


# --- fixes from the first code-review round -------------------------------------------------------


def test_a_subst_drive_is_walked_from_the_folder_it_stands_for() -> None:
    """`subst X: C:\\ProgramData\\foo\\certs` makes X:\\ look like a volume root, but the folders
    above `certs` can still be renamed. Red under: treating every drive letter as a root."""
    objects = {
        "C:\\": (DIRECTORY, ROOT),
        "C:\\ProgramData": (DIRECTORY, PROGRAMDATA),
        "C:\\ProgramData\\foo": (DIRECTORY, _dir(owner=OTHER)),  # a standard user made it
        "C:\\ProgramData\\foo\\certs": (DIRECTORY, CLEAN_DIR),
        "C:\\ProgramData\\foo\\certs\\ca.pem": (FILE, LOCKED_FILE),
    }
    lower = {k.lower(): v for k, v in objects.items()}
    v = windows_path_verdict(
        "X:\\ca.pem",
        cwd="C:\\cwd",
        probe=lambda p: (lower[p.lower()][0], None),
        read_security=lambda p, _k: lower[p.lower()][1],
        volume_cause=lambda _r: None,
        trust=_trust(),
        drive_target=lambda d: "C:\\ProgramData\\foo\\certs" if d.upper() == "X:" else None,
    )
    assert v.ok is False
    assert [f.path for f in v.findings if f.insecure] == ["C:\\ProgramData\\foo"]


def test_a_volume_that_cannot_be_judged_is_never_walked() -> None:
    """A mapped network drive answers indeterminate before any folder on it is probed, so it costs
    no round trip per folder."""
    probed: list[str] = []

    def probe(p: str) -> tuple[str, str | None]:
        probed.append(p)
        return DIRECTORY, None

    chain, cause = windows_chain(
        "Z:\\certs\\ca.pem", "C:\\cwd", probe, volume_cause=lambda r: "it is a network drive"
    )
    assert chain == [] and probed == []
    assert cause is not None and "network drive" in cause


def test_another_name_surrogate_reparse_point_is_indeterminate(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A container layer link (0xA0000027) stands for another path, like a junction, but the probe
    cannot read its target. Red under: probing it as a plain folder."""

    class Stat:
        st_reparse_tag = 0xA0000027
        st_mode = stat.S_IFDIR | 0o755

    monkeypatch.setattr(os, "lstat", lambda _p: Stat())
    with pytest.raises(OSError, match="reparse point"):
        ap._win_probe("C:\\layer")
    Stat.st_reparse_tag = 0x9000001A  # a cloud-files placeholder is not a name surrogate
    assert ap._win_probe("C:\\layer") == (DIRECTORY, None)


def test_unreadable_engine_sid_never_softens_a_non_account_sid() -> None:
    """With no engine SID, only an account-shaped SID might be the engine. NetworkService is
    never self-trusted, and an AppContainer SID is never a token's user."""
    trust = _trust(engine=None)
    assert _verdict(_dir((0, 0, 0x40, "S-1-5-20")), trust=trust) is False
    assert _verdict(_dir((0, 0, 0x40, "S-1-15-2-1")), trust=trust) is False
    assert _verdict(_dir((0, 0, 0x40, SERVICE)), trust=trust) is None


def test_posix_sticky_folder_finding_names_the_link_not_the_shared_folder() -> None:
    """Red under: reporting the sticky folder itself, whose printed fix would strip world-write
    from /tmp for every user on the host."""
    table = {"/tmp/ca.pem": (1000, LNK)}
    links = {"/tmp/ca.pem": "/etc/ssl/certs/ca-certificates.crt"}
    v = _posix("/tmp/ca.pem", table, links=links, euid=10001)
    assert v.ok is False
    assert [(f.path, f.kind) for f in v.findings if f.insecure] == [("/tmp/ca.pem", LINK)]


def test_posix_findings_keep_case() -> None:
    table = {
        "/data": (0, D755),
        "/data/Certs": (0, D777),
        "/data/Certs/certs": (0, D777),
        "/data/Certs/certs/ca.pem": (0, F644),
    }
    v = _posix("/data/Certs/certs/ca.pem", table)
    assert [f.path for f in v.findings if f.insecure] == ["/data/Certs", "/data/Certs/certs"]


def test_a_lost_working_directory_is_indeterminate_not_a_crash(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def gone() -> str:
        raise FileNotFoundError(2, "No such file or directory")

    monkeypatch.setattr(os, "getcwd", gone)
    v = ap.anchor_path_verdict("relative-anchor.pem")
    assert v.ok is None
    assert "could not" in v.findings[0].reason


async def test_a_noisy_anchor_cannot_push_a_quiet_baseline_out_of_reach(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Red under: reading only one page of audit rows. One anchor on a mount the check cannot judge
    writes a row on every reload; after a page of them, a quiet anchor's baseline must still count,
    or its next swap reads as a first observation instead of a change."""
    s = await MessageStore.open(tmp_path / "audit.db")
    try:
        monkeypatch.setattr(ta, "_FINGERPRINT_PAGE", 5)
        await s.record_audit(
            AUDIT_ACTION, actor=None, detail=json.dumps({"label": "oidc", "fingerprint": "f1"})
        )
        for i in range(23):
            await s.record_audit(
                AUDIT_ACTION, actor=None, detail=json.dumps({"label": "ad", "n": i})
            )
        assert (await ta._last_fingerprint(s, "oidc")).found == ("sha256", "f1")  # BACKLOG #3425
        assert (await ta._last_fingerprint(s, "api_client")).found is None
    finally:
        await s.close()


# --- the verdict reaches evaluate_anchor and enforcement ------------------------------------------


def _pem(tmp_path: Path) -> Path:
    p = tmp_path / "anchor.pem"
    p.write_bytes(_block(b"anchor"))
    return p


def _bad_path(_p: object) -> ap.PathVerdict:
    finding = ap.ChainFinding("C:\\certs", DIRECTORY, True, "Users can delete entries", (USERS,))
    return ap.PathVerdict(False, (finding,), "windows", SERVICE)


def _unknown_path(_p: object) -> ap.PathVerdict:
    return ap.PathVerdict(None, (ap.ChainFinding("C:\\x", DIRECTORY, False, "access denied"),))


def test_path_false_refuses_at_enforce_and_warns_at_warn(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    p = _pem(tmp_path)
    monkeypatch.setattr(ta, "dacl_is_owner_only", lambda _p: True)
    monkeypatch.setattr(ta, "anchor_path_verdict", _bad_path)
    spec = AnchorSpec("t", "[api].tls_client_ca_file", str(p), None)
    with pytest.raises(TrustAnchorError) as err:
        ta.enforce_anchor(spec, enforcing=True)
    text = str(err.value)
    assert "can be replaced through its path" in text and "C:\\certs" in text
    assert "icacls 'C:\\certs' /inheritance:d" in text
    assert "icacls 'C:\\certs' /remove:g '*S-1-5-32-545'" in text
    # The fix removes only what the check named. A blanket reset would strip the engine's own
    # modify grant from its data folder; no grant finding here is about the owner, so no setowner.
    assert "/inheritance:r" not in text and "/grant" not in text and "/setowner" not in text
    assert f"account it ran as ({SERVICE})" in text
    assert "enforce refuses it" in text
    assert text.isascii()
    ta.enforce_anchor(spec, enforcing=False)
    assert "using it anyway" in caplog.text


def test_path_none_refuses_at_enforce_unless_a_pin_matches(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """BACKLOG #1142, slice 3 inverts this arm's degrade: a chain that could not be read refuses at
    enforce, names what could not be read and both fixes, and a matching pin lets it load."""
    p = _pem(tmp_path)
    monkeypatch.setattr(ta, "dacl_is_owner_only", lambda _p: True)
    monkeypatch.setattr(ta, "anchor_path_verdict", _unknown_path)
    spec = AnchorSpec("t", "[x]", str(p), None, "[x].pin")
    with pytest.raises(TrustAnchorError) as err:
        ta.enforce_anchor(spec, enforcing=True)
    text = str(err.value)
    # The finding's path is quoted with repr (BACKLOG #2358), so its backslash is escaped.
    assert "could not settle" in text and "directory 'C:\\\\x': access denied" in text
    assert "move the anchor" in text and "set [x].pin to" in text
    assert hashlib.sha256(p.read_bytes()).hexdigest() in text
    assert "enforce refuses it" in text and text.isascii()
    ta.enforce_anchor(spec, enforcing=False)
    assert "using it anyway" in caplog.text
    caplog.clear()
    pinned = AnchorSpec("t", "[x]", str(p), hashlib.sha256(p.read_bytes()).hexdigest(), "[x].pin")
    assert ta.enforce_anchor(pinned, enforcing=True)
    assert "[x].pin matches the bytes read" in caplog.text


def test_path_arm_runs_beside_the_file_arm(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Either arm refuses alone. Neither one's pass can clear the other's refusal."""
    p = _pem(tmp_path)
    spec = AnchorSpec("t", "[x]", str(p), None)
    monkeypatch.setattr(ta, "anchor_path_verdict", lambda _p: ap.PathVerdict(True))
    monkeypatch.setattr(ta, "dacl_is_owner_only", lambda _p: False)
    with pytest.raises(TrustAnchorError, match="writable by a non-owner"):
        ta.enforce_anchor(spec, enforcing=True)
    monkeypatch.setattr(ta, "dacl_is_owner_only", lambda _p: True)
    monkeypatch.setattr(ta, "anchor_path_verdict", _bad_path)
    with pytest.raises(TrustAnchorError, match="through its path"):
        ta.enforce_anchor(spec, enforcing=True)


def _refusal(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    verdict: ap.PathVerdict,
    *,
    pin_setting: str | None = None,
    loads_verified_bytes: bool = True,
    pin: str | None = None,
) -> str:
    monkeypatch.setattr(ta, "dacl_is_owner_only", lambda _p: True)
    monkeypatch.setattr(ta, "anchor_path_verdict", lambda _p: verdict)
    spec = AnchorSpec(
        "t",
        "[x]",
        str(_pem(tmp_path)),
        pin,
        pin_setting,
        loads_verified_bytes=loads_verified_bytes,
    )
    with pytest.raises(TrustAnchorError) as err:
        ta.enforce_anchor(spec, enforcing=True)
    return str(err.value)


def test_posix_fix_text_names_each_object(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    folder = ap.ChainFinding(
        "/srv/it's", DIRECTORY, True, "group or others can write to it", writable=True
    )
    link = ap.ChainFinding("/tmp/ca.pem", LINK, True, "it is owned by uid 1000", owner=True)
    text = _refusal(tmp_path, monkeypatch, ap.PathVerdict(False, (folder, link), "posix", "uid 7"))
    q = shlex.quote("/srv/it's")
    # Each finding gets its own command: the folder's is about write bits, so no chown.
    assert f"  chmod go-w {q}" in text
    assert not [line for line in text.splitlines() if "chown" in line and q in line]
    # A link is re-owned with -h, so the command acts on the link and not on what it points at.
    assert "  chown -h root /tmp/ca.pem" in text and "chmod go-w /tmp/ca.pem" not in text
    assert "account it ran as (uid 7)" in text


def test_posix_mode_only_finding_on_the_engines_folder_suggests_no_chown(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The container's ``/config`` belongs to the engine. Made group-writable, it earns a mode
    finding and nothing else, so the fix is the chmod alone. A chown to root would take the
    engine's own data folder away from it. Red under: printing a chown for every object."""
    table = {"/config": (10001, stat.S_IFDIR | 0o775), "/config/ca.pem": (10001, F644)}
    v = _posix("/config/ca.pem", table, euid=10001)
    assert [(f.path, f.owner) for f in v.findings if f.insecure] == [("/config", False)]
    text = _refusal(tmp_path, monkeypatch, v)
    assert "  chmod go-w /config" in text
    assert "chown" not in text


def test_posix_owner_finding_suggests_a_chown_that_keeps_the_group(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """An owner finding hands the object to root and changes nothing else. ``root:root`` would
    also take the group, and with it any access the engine held through that group."""
    table = {"/srv": (0, D755), "/srv/ca": (2000, D755), "/srv/ca/a.pem": (0, F644)}
    v = _posix("/srv/ca/a.pem", table)
    assert [(f.path, f.owner) for f in v.findings if f.insecure] == [("/srv/ca", True)]
    text = _refusal(tmp_path, monkeypatch, v)
    assert "  chown -h root /srv/ca" in text
    assert "root:root" not in text and "chmod" not in text


def test_windows_fix_text_for_an_owner_and_a_link(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    owned = ap.ChainFinding("C:\\d", DIRECTORY, True, "it is owned by X", (OTHER,), owner=True)
    link = ap.ChainFinding("C:\\d\\jn", LINK, True, "X can write to it", (OTHER,))
    text = _refusal(tmp_path, monkeypatch, ap.PathVerdict(False, (owned, link), "windows"))
    assert "icacls 'C:\\d' /setowner '*S-1-5-32-544'" in text
    assert "icacls 'C:\\d' /remove:g" not in text  # the owner finding names no grant to remove
    assert f"icacls 'C:\\d\\jn' /L /remove:g '*{OTHER}'" in text


@pytest.fixture
async def store(tmp_path: Path) -> AsyncIterator[MessageStore]:
    s = await MessageStore.open(tmp_path / "audit.db")
    yield s
    await s.close()


async def _events(store: MessageStore) -> list[dict[str, Any]]:
    rows = await store.list_audit(action=AUDIT_ACTION, limit=200)
    return [json.loads(r["detail"]) for r in rows]


async def test_preflight_audits_path_indeterminate_and_refuses_at_enforce(
    store: MessageStore, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The second receipt, inverted by BACKLOG #1142 slice 3 as the design memo planned:
    path_indeterminate is written, and then the preflight refuses at enforce."""
    monkeypatch.setattr(ta, "dacl_is_owner_only", lambda _p: True)
    monkeypatch.setattr(ta, "anchor_path_verdict", _unknown_path)
    spec = AnchorSpec("ad", "[auth].ad_tls_ca_cert_file", str(_pem(tmp_path)), None)
    with pytest.raises(TrustAnchorError, match="could not settle"):
        await ta.run_anchor_preflight([spec], store, enforcing=True)
    row = next(r for r in await _events(store) if r["event"] == "path_indeterminate")
    assert row["components"] == [{"path": "C:\\x", "kind": DIRECTORY, "reason": "access denied"}]
    assert row["enforcing"] is True and row["pinned"] is False


async def test_preflight_path_indeterminate_with_a_matching_pin_loads_and_says_so(
    store: MessageStore, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(ta, "dacl_is_owner_only", lambda _p: True)
    monkeypatch.setattr(ta, "anchor_path_verdict", _unknown_path)
    p = _pem(tmp_path)
    pin = hashlib.sha256(p.read_bytes()).hexdigest()
    spec = AnchorSpec(
        "api_client", "[api].tls_client_ca_file", str(p), pin, "[api].tls_client_ca_pin"
    )
    await ta.run_anchor_preflight([spec], store, enforcing=True)
    row = next(r for r in await _events(store) if r["event"] == "path_indeterminate")
    assert row["pinned"] is True


# --- real file systems ----------------------------------------------------------------------------


def _icacls(*args: str, check: bool = True) -> str:
    done = subprocess.run(  # noqa: S603
        [_system_exe("icacls.exe"), *args], check=check, capture_output=True, text=True
    )
    return done.stdout


@pytest.fixture
def programdata_dir() -> Iterator[Path]:
    """A new directory under %ProgramData%, made the ordinary way. Not ``tmp_path``: its ancestors
    are the host's temp directory, which refuses on some hosts (see tests/conftest.py)."""
    root = Path(os.environ.get("PROGRAMDATA", "C:\\ProgramData"))
    d = root / f"mefor-test-{uuid.uuid4().hex[:12]}"
    d.mkdir()
    try:
        yield d
    finally:
        _icacls(str(d), "/reset", "/T", "/C", "/Q", check=False)
        shutil.rmtree(d, ignore_errors=True)


@_windows_only
def test_windows_default_programdata_placement_passes(programdata_dir: Path) -> None:
    """The default-install receipt. This is also the Windows Server measurement on the CI legs."""
    anchor = programdata_dir / "anchor.pem"
    anchor.write_bytes(b"x")
    v = ap.anchor_path_verdict(anchor)
    assert v.ok is True, v.findings


@_windows_only
@pytest.mark.parametrize("prefix", ["\\\\?\\", "\\\\.\\"])
def test_windows_a_prefixed_anchor_named_nul_is_not_judged_as_the_device(
    programdata_dir: Path, prefix: str
) -> None:
    """Vault BACKLOG #5515 remainder, on the real host. The prefixed open reads the file named
    ``NUL``; the walk, judging ``C:\\...\\NUL``, read ``\\Device\\Null``'s DACL instead. The walk
    judges the folders above it and refuses the name definitely (vault BACKLOG #5197), with no
    finding naming the device's Everyone write."""
    anchor = prefix + str(programdata_dir) + "\\NUL"
    # Only a verbatim spelling reaches the file: the fixture's plain rmtree would aim at the device
    # and leave the folder behind.
    verbatim = Path("\\\\?\\" + str(programdata_dir) + "\\NUL")
    verbatim.write_bytes(b"x")
    try:
        assert Path(anchor).read_bytes() == b"x"  # the open reads the file, not the device
        v = ap.anchor_path_verdict(anchor)
    finally:
        verbatim.unlink()
    assert v.ok is False
    assert [(f.kind, f.insecure) for f in v.findings] == [(ap.PATH, True)], v.findings
    assert v.findings[0].reason.endswith(_RESERVED_KIND)


@_windows_only
def test_windows_public_placement_refuses() -> None:
    public = Path(os.environ.get("PUBLIC", "C:\\Users\\Public"))
    d = public / f"mefor-test-{uuid.uuid4().hex[:12]}"
    d.mkdir()
    try:
        (d / "anchor.pem").write_bytes(b"x")
        v = ap.anchor_path_verdict(d / "anchor.pem")
        assert v.ok is False, v.findings
        assert any(f.path.lower() == str(d).lower() and f.insecure for f in v.findings)
    finally:
        shutil.rmtree(d, ignore_errors=True)


@_windows_only
def test_windows_delete_child_on_the_directory_is_the_hole_the_file_arm_misses(
    programdata_dir: Path,
) -> None:
    """Section 4c of the design, pinned. The anchor's own DACL is locked, so the file arm reads it
    owner-only. Its directory grants Users delete-child alone, so Users can delete it and plant a
    substitute. Only the path arm sees that."""
    anchor = programdata_dir / "anchor.pem"
    anchor.write_bytes(b"x")
    _icacls(
        str(anchor),
        "/inheritance:r",
        "/grant:r",
        "*S-1-5-18:F",
        "*S-1-5-32-544:F",
        "*S-1-5-32-545:RX",
    )
    _icacls(str(programdata_dir), "/grant", "*S-1-5-32-545:(DC)")
    assert ta.dacl_is_owner_only(anchor) is True
    v = ap.anchor_path_verdict(anchor)
    assert v.ok is False
    bad = [f for f in v.findings if f.insecure]
    assert [(f.path.lower(), f.sids) for f in bad] == [(str(programdata_dir).lower(), (USERS,))]


@_windows_only
async def test_windows_liveness_receipt(
    programdata_dir: Path, store: MessageStore, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The liveness receipt, through the real reader: a delete-child grant to Users on the anchor's
    directory makes the enforcing preflight refuse and audit the directory; removing the grant makes
    the same preflight pass."""
    monkeypatch.setattr(ta, "anchor_path_verdict", ap.anchor_path_verdict)  # undo the conftest stub
    anchor = programdata_dir / "anchor.pem"
    anchor.write_bytes(_block(b"anchor"))
    spec = AnchorSpec("api_client", "[api].tls_client_ca_file", str(anchor), None)
    await ta.run_anchor_preflight([spec], store, enforcing=True)  # baseline: passes

    _icacls(str(programdata_dir), "/grant", "*S-1-5-32-545:(DC)")
    with pytest.raises(TrustAnchorError, match="delete or rename entries"):
        await ta.run_anchor_preflight([spec], store, enforcing=True)
    row = next(r for r in await _events(store) if r["event"] == "path_insecure")
    assert [c["path"].lower() for c in row["components"]] == [str(programdata_dir).lower()]
    assert "BUILTIN\\Users (S-1-5-32-545)" in row["components"][0]["reason"]

    _icacls(str(programdata_dir), "/remove:g", "*S-1-5-32-545")
    await ta.run_anchor_preflight([spec], store, enforcing=True)  # the grant is gone: passes again


@_posix_only
def test_posix_tmp_path_modes(tmp_path: Path) -> None:
    d = tmp_path / "ca"
    d.mkdir()
    anchor = d / "anchor.pem"
    anchor.write_bytes(b"x")
    os.chmod(anchor, 0o644)
    os.chmod(d, 0o755)
    assert ap.anchor_path_verdict(anchor).ok is True
    os.chmod(d, 0o777)
    assert ap.anchor_path_verdict(anchor).ok is False
    os.chmod(d, 0o1777)  # sticky, and the anchor is the engine's own
    assert ap.anchor_path_verdict(anchor).ok is True
    os.chmod(d, 0o755)


@_posix_only
async def test_posix_liveness_receipt(tmp_path: Path, store: MessageStore) -> None:
    """The POSIX liveness receipt, through the real reader: an o+w directory refuses the enforcing
    preflight and is audited; putting the mode back makes the same preflight pass."""
    d = tmp_path / "ca"
    d.mkdir(mode=0o755)
    anchor = d / "anchor.pem"
    anchor.write_bytes(_block(b"anchor"))
    os.chmod(anchor, 0o644)
    os.chmod(d, 0o755)
    spec = AnchorSpec("ad", "[auth].ad_tls_ca_cert_file", str(anchor), None)
    await ta.run_anchor_preflight([spec], store, enforcing=True)

    os.chmod(d, 0o757)
    with pytest.raises(TrustAnchorError, match="group or others can write to it"):
        await ta.run_anchor_preflight([spec], store, enforcing=True)
    row = next(r for r in await _events(store) if r["event"] == "path_insecure")
    assert [c["path"] for c in row["components"]] == [str(d)]

    os.chmod(d, 0o755)
    await ta.run_anchor_preflight([spec], store, enforcing=True)


# --- default-install placements under slice 3 (BACKLOG #1142) ------------------------------------
#
# Slice 3 refuses an ACL or path the engine could not read, at enforce, unless a pin matches. So the
# realistic secure placements must read DETERMINATE on both arms, or a default install stops starting.

_PEM_BLOCK = _block(b"anchor")  # a real certificate: the preflight loads it


@_windows_only
def test_windows_default_programdata_placement_loads_at_enforce_with_no_pin(
    programdata_dir: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Both arms read for real: the conftest path stub is put back. Measured on this CI leg, and on
    a Windows 11 dev host as the interactive user, 2026-09-25."""
    monkeypatch.setattr(ta, "anchor_path_verdict", ap.anchor_path_verdict)
    anchor = programdata_dir / "anchor.pem"
    anchor.write_bytes(_PEM_BLOCK)
    spec = AnchorSpec("t", "[api].tls_client_ca_file", str(anchor), None)
    v = ta.evaluate_anchor(spec)
    assert (v.acl_ok, v.path_ok) == (True, True), v.path_check
    assert ta.verified_anchor_cadata(spec, enforcing=True)


@_windows_only
def test_windows_temp_placement_refuses_at_enforce_where_it_cannot_be_read(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The placement slice 3 newly refuses. Measured on a Windows 11 dev host, not elevated,
    2026-09-25: reading C:\\Windows\\Temp's DACL fails with Win32 error 5, so the path check answers
    indeterminate. An account that can read it, such as an elevated CI runner, skips here."""
    monkeypatch.setattr(ta, "anchor_path_verdict", ap.anchor_path_verdict)
    temp = Path(os.environ.get("SYSTEMROOT", "C:\\Windows")) / "Temp"
    anchor = temp / f"mefor-test-{uuid.uuid4().hex[:12]}.pem"
    try:
        anchor.write_bytes(_PEM_BLOCK)
    except OSError as exc:
        pytest.skip(f"cannot write under {temp}: {exc}")
    try:
        spec = AnchorSpec(
            "t", "[api].tls_client_ca_file", str(anchor), None, "[api].tls_client_ca_pin"
        )
        v = ta.evaluate_anchor(spec)
        if v.path_ok is not None:
            pytest.skip(f"this account can read {temp} (path_ok={v.path_ok})")
        with pytest.raises(TrustAnchorError) as err:
            ta.enforce_anchor(spec, enforcing=True)
        text = str(err.value)
        assert "Win32 error 5" in text
        assert "move the anchor" in text and "set [api].tls_client_ca_pin to" in text
        pinned = AnchorSpec("t", "[x]", str(anchor), hashlib.sha256(_PEM_BLOCK).hexdigest())
        assert ta.verified_anchor_cadata(pinned, enforcing=True)  # the escape
    finally:
        anchor.unlink(missing_ok=True)


def test_posix_root_owned_755_placement_loads_at_enforce_with_no_pin(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The POSIX default: a root-owned 755 folder such as /etc/messagefoundry/, a 644 file, and the
    engine running as its own non-root account. Recorded modes, so both CI legs run it."""
    table = {"/etc/messagefoundry": (0, D755), "/etc/messagefoundry/ca.pem": (0, F644)}
    v = _posix("/etc/messagefoundry/ca.pem", table, euid=999)
    assert v.ok is True, v.findings
    monkeypatch.setattr(ta, "anchor_path_verdict", lambda _p: v)
    monkeypatch.setattr(ta, "dacl_is_owner_only", lambda _p: True)  # 644: no group or other write
    ta.enforce_anchor(AnchorSpec("t", "[x]", str(_pem(tmp_path)), None), enforcing=True)


# --- vault BACKLOG #5337: a drive-relative spelling reached through the working directory --------


def _plain_probe(p: str) -> tuple[str, str | None]:
    """Every name is a folder, or a file when it ends in ``.pem``; nothing is a link."""
    return (FILE if p.lower().endswith(".pem") else DIRECTORY), None


def _subst_s(drive: str) -> str | None:
    return "\\??\\C:\\real" if drive == "S:" else None


@pytest.mark.parametrize(
    ("anchor", "cwd", "drive_target"),
    [
        # ``C:`` joined to ``ca.pem`` reads ``C:ca.pem``. Red: walked as C:\ca.pem, from the root.
        ("ca.pem", "C:", ap._no_drive_target),
        # A subst drive as that working directory. Red: spliced as C:\realcerts\ca.pem.
        ("certs\\ca.pem", "S:", _subst_s),
    ],
)
def test_a_relative_anchor_under_a_drive_relative_working_directory_is_not_walked(
    anchor: str, cwd: str, drive_target: Any
) -> None:
    """Windows reads ``C:x`` from that drive's own working directory, which the walk does not know,
    so it refuses on every pass, not only on the text it was given (vault BACKLOG #5337)."""
    chain, cause = windows_chain(anchor, cwd, _plain_probe, drive_target=drive_target)
    assert chain == []
    assert cause is not None and "no separator after it" in cause


def test_a_subst_drive_splices_its_target_with_a_separator() -> None:
    """The control: a subst working directory with a separator is walked under its target."""
    chain, cause = windows_chain("certs\\ca.pem", "S:\\w", _plain_probe, drive_target=_subst_s)
    assert cause is None
    assert chain[-1] == ("C:\\real\\w\\certs\\ca.pem", FILE)


# --- BACKLOG #6281 member S12-15: the real reader reads a mask only where an entry holds one -----

#: ``S-1-1-0`` (Everyone) as a binary SID: revision 1, one sub-authority, authority 1, value 0.
_EVERYONE_SID_BYTES = bytes([1, 1, 0, 0, 0, 0, 0, 1]) + (0).to_bytes(4, "little")


def _ace(ace_type: int, body: bytes) -> bytes:
    """One access entry: type, flags, the entry's size counting its own 4-byte header, then body."""
    return bytes([ace_type, 0]) + (4 + len(body)).to_bytes(2, "little") + body


def _allow_everyone() -> bytes:
    return _ace(0x00, (0x001F01FF).to_bytes(4, "little") + _EVERYONE_SID_BYTES)


def _set_protected_dacl(path: Path, aces: list[bytes]) -> int:
    """Write ``aces`` as the protected DACL of ``path``, byte for byte, and return the Win32 status.
    The kernel validates the list, so a status other than 0 means it refused that shape."""
    if sys.platform != "win32":  # pragma: no cover - guard for the type checker on POSIX
        raise OSError("writes a real NTFS DACL")
    import ctypes
    from ctypes import wintypes

    body = b"".join(aces)
    # ACL header: revision 2, sbz1, AclSize, AceCount, sbz2.
    acl = (
        bytes([2, 0])
        + (8 + len(body)).to_bytes(2, "little")
        + len(aces).to_bytes(2, "little")
        + bytes(2)
        + body
    )
    buffer = ctypes.create_string_buffer(acl, len(acl))
    advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
    advapi32.SetNamedSecurityInfoW.restype = wintypes.DWORD
    advapi32.SetNamedSecurityInfoW.argtypes = [
        wintypes.LPWSTR,
        ctypes.c_int,
        wintypes.DWORD,
        ctypes.c_void_p,
        ctypes.c_void_p,
        ctypes.c_void_p,
        ctypes.c_void_p,
    ]
    # SE_FILE_OBJECT; DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION.
    return int(advapi32.SetNamedSecurityInfoW(str(path), 1, 0x80000004, None, None, buffer, None))


@_windows_only
def test_s12_15_an_entry_of_an_undefined_type_has_no_mask_read_past_its_end(
    tmp_path: Path,
) -> None:
    """An entry of a type Windows does not define may be its 4-byte header alone, and the kernel
    accepts it in a DACL. The reader records no rights for it, and reads nothing after its header
    as part of it, such as the next entry's header, ``0x00140000``. Why that changes no verdict is
    in :func:`~messagefoundry.auth.anchor_path.dacl_entry_fields`."""
    target = tmp_path / "short-entry.txt"
    target.write_bytes(b"synthetic")
    assert _set_protected_dacl(target, [_ace(0x20, b""), _allow_everyone()]) == 0
    sec = ap.windows_host_readers().read_security(str(target), FILE)
    assert sec.error is None
    assert sec.aces == ((0x20, 0, 0, ""), (0x00, 0, 0x001F01FF, "S-1-1-0"))


@_windows_only
def test_s12_52_the_shared_token_read_answers_the_sid_whoami_reports() -> None:
    """The shared run-as SID read answers the SID ``whoami`` reports for this process's account, an
    instrument outside every reader (BACKLOG #6281, member S12-52)."""
    from messagefoundry import win32_sid

    row = subprocess.run(
        [_system_exe("whoami.exe"), "/user", "/fo", "csv", "/nh"],
        capture_output=True,
        check=True,
    ).stdout.decode("ascii", errors="replace")
    expected = row.strip().rsplit(",", 1)[1].strip('"')
    assert expected.startswith("S-1-")
    advapi32, kernel32 = win32_sid.sid_libraries()
    assert win32_sid.process_user_sid(advapi32, kernel32) == expected
    assert win32_sid.sid_text(advapi32, kernel32, None) is None


@_windows_only
def test_s12_52_both_windows_readers_take_the_run_as_sid_from_the_shared_helper(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The anchor reader and the config-source reader each answer whatever the shared token read
    answers, so neither keeps a private copy of it."""
    from messagefoundry import win32_sid
    from messagefoundry.config.wiring import _win32_config_source_probes

    monkeypatch.setattr(win32_sid, "process_user_sid", lambda _a, _k: "S-1-5-21-1-2-3-4242")
    assert ap.windows_host_readers().engine_sid == "S-1-5-21-1-2-3-4242"
    assert _win32_config_source_probes().self_sid == "S-1-5-21-1-2-3-4242"


@_windows_only
def test_s12_52_the_config_source_readers_import_no_auth_module() -> None:
    """The shared helper is a leaf outside ``auth/``, so building the config-source readers loads
    nothing from the auth package."""
    # ``messagefoundry.author_output`` shares the prefix, so the package is matched by its dot.
    code = (
        "import sys\n"
        "from messagefoundry.config import wiring\n"
        "def auth():\n"
        "    return {m for m in sys.modules if (m + '.').startswith('messagefoundry.auth.')}\n"
        "before = auth()\n"
        "wiring._win32_config_source_probes()\n"
        "print(wiring.__file__)\n"
        "print(sorted(auth() - before))\n"
    )
    # Run from this tree, with it first on the path, so the child imports the code under test.
    repo = Path(__file__).resolve().parents[1]
    env = {
        **os.environ,
        "PYTHONPATH": os.pathsep.join(filter(None, [str(repo), os.environ.get("PYTHONPATH")])),
    }
    out = subprocess.run(
        [sys.executable, "-c", code], capture_output=True, text=True, check=True, cwd=repo, env=env
    ).stdout.splitlines()
    assert Path(out[0]).resolve().is_relative_to(repo), out[0]
    assert out[1] == "[]"


@pytest.mark.skipif(sys.platform == "win32", reason="the refusal is the non-Windows branch")
def test_s12_52_the_shared_sid_helpers_refuse_off_windows() -> None:
    from messagefoundry import win32_sid

    with pytest.raises(OSError, match="only on Windows"):
        win32_sid.sid_libraries()
    with pytest.raises(OSError, match="only on Windows"):
        win32_sid.sid_text(None, None, None)
    with pytest.raises(OSError, match="only on Windows"):
        win32_sid.process_user_sid(None, None)


@_windows_only
def test_s12_15_the_reader_still_reads_a_well_formed_allow_entry(tmp_path: Path) -> None:
    """The control: a well-formed allow entry reads with its mask and SID as before. The deny entry
    beside it now records no rights; it recorded ``0x2`` before. Which callers that leaves unchanged
    is in :func:`~messagefoundry.auth.anchor_path.dacl_entry_fields`."""
    target = tmp_path / "well-formed.txt"
    target.write_bytes(b"synthetic")
    deny_write = _ace(0x01, (0x00000002).to_bytes(4, "little") + _EVERYONE_SID_BYTES)
    assert _set_protected_dacl(target, [deny_write, _allow_everyone()]) == 0
    sec = ap.windows_host_readers().read_security(str(target), FILE)
    assert sec.error is None
    assert sec.aces == ((0x01, 0, 0, ""), (0x00, 0, 0x001F01FF, "S-1-1-0"))


@pytest.mark.parametrize(
    ("entry", "expected"),
    [
        # Less than a header.
        (bytes([0x00, 0]), "too short to hold its header"),
        # An undefined type, header only: no rights recorded, and nothing past the header read.
        (bytes([0x20, 0, 4, 0]), (0x20, 0, 0)),
        # A deny entry grants nothing, so its mask is not recorded.
        (_ace(0x01, (0x2).to_bytes(4, "little") + _EVERYONE_SID_BYTES), (0x01, 0, 0)),
        # A well-formed allow entry, with its inheritance flags.
        (
            bytes([0x00, 0x03])
            + (20).to_bytes(2, "little")
            + (0x1F01FF).to_bytes(4, "little")
            + _EVERYONE_SID_BYTES,
            (0x00, 0x03, 0x1F01FF),
        ),
        # A callback allow entry carries its mask after the header; its SID is not parsed here.
        (_ace(0x09, (0x40).to_bytes(4, "little")), (0x09, 0, 0x40)),
        # A granting entry with no room for a mask.
        (_ace(0x09, b""), "too short to hold its rights"),
        (_ace(0x00, b""), "too short to hold its rights"),
        # An allow entry with a mask but no room for a SID's fixed 8 bytes.
        (_ace(0x00, (0x1F01FF).to_bytes(4, "little")), "too short to hold its SID"),
        # An allow entry whose SID counts five sub-authorities but holds one.
        (
            _ace(
                0x00, (0x1F01FF).to_bytes(4, "little") + bytes([1, 5, 0, 0, 0, 0, 0, 1]) + bytes(4)
            ),
            "too short to hold its SID",
        ),
    ],
)
def test_s12_15_a_dacl_entry_is_read_only_as_far_as_it_reaches(
    entry: bytes, expected: tuple[int, int, int] | str
) -> None:
    """Every platform runs the entry parse the Windows reader uses (BACKLOG #6281, member S12-15).
    The kernel refuses a too-short granting entry in a file's DACL (error 1340, measured on Windows
    11, 2026-11-24), so these shapes reach no real-host test."""
    assert ap.dacl_entry_fields(entry) == expected


def _acl(entries: list[bytes], *, count: int | None = None, size: int | None = None) -> bytes:
    """A DACL's bytes: the 8-byte header, then ``entries``. ``count`` and ``size`` override the
    header's AceCount and AclSize; the bytes returned are always exactly ``size`` long, as the
    reader copies them."""
    body = b"".join(entries)
    acl_size = 8 + len(body) if size is None else size
    header = (
        bytes([2, 0])
        + acl_size.to_bytes(2, "little")
        + (len(entries) if count is None else count).to_bytes(2, "little")
        + bytes(2)
    )
    return (header + body + bytes(max(0, acl_size - 8 - len(body))))[:acl_size]


_EVERYONE_ALLOW = (0, 0x00, 0, 0x1F01FF, 16)  # entry 0, so its SID starts at 8 + 8


def _walk(
    acl: bytes,
) -> tuple[tuple[tuple[int, int, int, int, int | None], ...], str | None, tuple[int, ...]]:
    walk = ap.dacl_entries(acl)
    return walk.entries, walk.reason, walk.malformed


def test_s12_15_the_dacl_walk_reads_each_entry_where_it_starts() -> None:
    """The control: a well-formed DACL walks to each entry, and only the allow entry gets a SID
    offset. A header-only entry of an undefined type last reads nothing past it."""
    deny = _ace(0x01, (0x2).to_bytes(4, "little") + _EVERYONE_SID_BYTES)
    assert _walk(_acl([deny, _allow_everyone(), _ace(0x20, b"")])) == (
        ((0, 0x01, 0, 0, None), (1, 0x00, 0, 0x1F01FF, 8 + 20 + 8), (2, 0x20, 0, 0, None)),
        None,
        (),
    )
    assert _walk(_acl([])) == ((), None, ())


def test_s12_15_a_dacl_with_slack_after_its_last_entry_reads_in_full() -> None:
    """The control for the bound: Windows often leaves an AclSize larger than its entries, and the
    unused bytes after the last entry are not read as one."""
    assert _walk(_acl([_allow_everyone()], size=64)) == ((_EVERYONE_ALLOW,), None, ())


def test_s12_15_the_walk_is_bounded_by_the_dacls_own_aclsize() -> None:
    """Bytes past the header's AclSize are not read as an entry, whatever the caller passed."""
    entries, reason, _ = _walk(_acl([], count=1, size=8) + _allow_everyone())
    assert entries == ()
    assert reason is not None and "starts past the end of the DACL" in reason


_UNDEFINED_HEADER = (0, 0x20, 0, 0, None)
_SHORT_CALLBACK = _ace(0x09, b"")  # AceSize 4: a granting type with no room for its rights
_OVERRUNNING_EVERYONE = (
    _allow_everyone()[:2] + (0xFFFF).to_bytes(2, "little") + _allow_everyone()[4:]
)
#: An allow entry with room for its rights and none for its SID, then a grant to Everyone.
_SID_LESS_THEN_GRANT = _acl([_ace(0x00, (0x1F01FF).to_bytes(4, "little")), _allow_everyone()])
#: An allow entry whose SID has revision 0, which ConvertSidToStringSidW refuses, then a grant to
#: Everyone.
_BAD_SID_THEN_GRANT = _acl(
    [_ace(0x00, (0x1F01FF).to_bytes(4, "little") + bytes(8)), _allow_everyone()]
)


@pytest.mark.parametrize(
    ("acl", "read", "reason", "malformed"),
    [
        # An AceSize of 0 or 2 stops the walk: GetAce steps by it (measured on Windows 11,
        # 2026-11-24 US Central: with 0 it returned entry 0 again for index 1, with 2 an entry
        # starting inside entry 0), so no later entry can be found. The entry is read from its
        # header alone.
        pytest.param(
            _acl([bytes([0x20, 0, 0, 0]), _allow_everyone()]),
            (_UNDEFINED_HEADER,),
            "entry 0 of its DACL is shorter than an entry header",
            (),
            id="acesize-0-first",
        ),
        pytest.param(
            _acl([bytes([0x20, 0, 2, 0]), _allow_everyone()]),
            (_UNDEFINED_HEADER,),
            "entry 0 of its DACL is shorter than an entry header",
            (),
            id="acesize-2-first",
        ),
        pytest.param(
            _acl([_allow_everyone(), bytes([0x20, 0, 0, 0])]),
            (_EVERYONE_ALLOW, (1, 0x20, 0, 0, None)),
            "entry 1 of its DACL is shorter than an entry header",
            (),
            id="acesize-0-after-a-grant",
        ),
        # A granting entry with an AceSize of 0: its header alone cannot hold its rights.
        pytest.param(
            _acl([bytes([0x00, 0, 0, 0]), _allow_everyone()]),
            (),
            "entry 0 of its DACL is shorter than an entry header",
            (0,),
            id="granting-acesize-0",
        ),
        # An AceSize past AclSize: the entry is read from its own bytes up to the bound.
        pytest.param(
            _acl([_OVERRUNNING_EVERYONE]),
            (_EVERYONE_ALLOW,),
            "entry 0 of its DACL runs past the end of the DACL",
            (),
            id="acesize-past-aclsize",
        ),
        pytest.param(
            _acl(
                [
                    _ace(0x00, (0x1F01FF).to_bytes(4, "little"))[:2]
                    + (0xFFFF).to_bytes(2, "little")
                    + (0x1F01FF).to_bytes(4, "little")
                ]
            ),
            (),
            "entry 0 of its DACL runs past the end of the DACL",
            (0,),
            id="granting-past-aclsize-without-sid",
        ),
        # A granting entry too short for its body, inside the bound: left out as malformed, never
        # read from the next entry's bytes, and the walk goes on by its AceSize.
        pytest.param(
            _acl([_SHORT_CALLBACK, _allow_everyone()]),
            ((1, 0x00, 0, 0x1F01FF, 8 + 4 + 8),),
            "entry 0 of its DACL is too short to hold its rights",
            (0,),
            id="short-callback-then-grant",
        ),
        pytest.param(
            _acl(
                [
                    bytes([0x00, 0, 16, 0])
                    + (0x1F01FF).to_bytes(4, "little")
                    + _EVERYONE_SID_BYTES[:8],
                    _allow_everyone(),
                ]
            ),
            ((1, 0x00, 0, 0x1F01FF, 8 + 16 + 8),),
            "entry 0 of its DACL is too short to hold its SID",
            (0,),
            id="allow-sid-past-acesize",
        ),
        pytest.param(
            _SID_LESS_THEN_GRANT,
            ((1, 0x00, 0, 0x1F01FF, 8 + 8 + 8),),
            "entry 0 of its DACL is too short to hold its SID",
            (0,),
            id="allow-without-sid-then-grant",
        ),
        pytest.param(
            _acl([_allow_everyone()], count=2),
            (_EVERYONE_ALLOW,),
            "entry 1 of its DACL starts past the end of the DACL",
            (),
            id="count-past-aclsize",
        ),
        # An entry that starts within 3 bytes of AclSize, so its AceSize is not inside the DACL.
        pytest.param(
            _acl([_allow_everyone(), bytes(2)], count=2),
            (_EVERYONE_ALLOW,),
            "entry 1 of its DACL starts past the end of the DACL",
            (),
            id="header-split-by-aclsize",
        ),
        pytest.param(
            _acl([], size=4), (), "its DACL is too short to hold its header", (), id="under-8-bytes"
        ),
        # Eight bytes passed, but the header's own AclSize is 4.
        pytest.param(
            bytes([2, 0, 4, 0, 0, 0, 0, 0]),
            (),
            "its DACL is too short to hold its header",
            (),
            id="aclsize-below-8",
        ),
        # A revision Windows does not define reads no entry.
        pytest.param(
            bytes([9]) + _acl([_allow_everyone()])[1:], (), "revision 9", (), id="revision-9"
        ),
        pytest.param(
            bytes([0]) + _acl([_allow_everyone()])[1:], (), "revision 0", (), id="revision-0"
        ),
    ],
)
def test_s12_15_a_dacl_with_an_entry_out_of_its_bounds_is_read_as_incomplete(
    acl: bytes,
    read: tuple[tuple[int, int, int, int, int | None], ...],
    reason: str,
    malformed: tuple[int, ...],
) -> None:
    """The walk reads each entry from its own bytes only, and never past the DACL's bound. It
    returns every entry it could read, the first reason the read is incomplete, and the granting
    entries too short for their body (BACKLOG #6281, member S12-15)."""
    entries, stopped, bad = _walk(acl)
    assert entries == read
    assert stopped is not None and reason in stopped, stopped
    assert bad == malformed


def test_s12_15_the_dacl_revisions_windows_defines_are_read() -> None:
    """The control for the revision check: revisions 2, 3 and 4 read in full."""
    for revision in (2, 3, 4):
        acl = bytes([revision]) + _acl([_allow_everyone()])[1:]
        assert _walk(acl) == ((_EVERYONE_ALLOW,), None, ())


def _sid_at(acl: bytes, offset: int) -> str | None:
    """The text of the SID at ``offset``, or ``None`` where ``ConvertSidToStringSidW`` would refuse
    it: a revision other than 1, more than 15 sub-authorities, or bytes the DACL does not hold."""
    if offset + 8 > len(acl) or acl[offset] != 1 or acl[offset + 1] > 15:
        return None
    count = acl[offset + 1]
    if offset + 8 + 4 * count > len(acl):
        return None
    authority = int.from_bytes(acl[offset + 2 : offset + 8], "big")
    subs = (
        int.from_bytes(acl[offset + 8 + 4 * i : offset + 12 + 4 * i], "little")
        for i in range(count)
    )
    return "-".join(["S-1", str(authority), *map(str, subs)])


def _security(acl: bytes, owner: str = "S-1-5-18") -> WinSecurity:
    """What the reader records for ``acl``, with the pure SID renderer in place of ctypes."""
    walk = ap.dacl_entries(acl)
    aces, reason = ap.dacl_aces(walk, lambda offset: _sid_at(acl, offset))
    return WinSecurity(owner, aces, reason, walk.malformed, reason is not None)


@pytest.mark.parametrize(
    "acl",
    [
        pytest.param(_acl([_allow_everyone(), bytes([0x20, 0, 0, 0])]), id="acesize-0-after-grant"),
        pytest.param(_acl([_SHORT_CALLBACK, _allow_everyone()]), id="short-callback-then-grant"),
        pytest.param(_acl([_OVERRUNNING_EVERYONE]), id="grant-past-aclsize"),
        pytest.param(_SID_LESS_THEN_GRANT, id="allow-without-sid-then-grant"),
        pytest.param(_BAD_SID_THEN_GRANT, id="unrenderable-sid-then-grant"),
    ],
)
def test_s12_15_a_grant_the_reader_can_read_is_judged_insecure(acl: bytes) -> None:
    """Each DACL grants Everyone full control in an entry the reader can read, so the object is
    definitely insecure: the verdict is False, which no pin lets through, beside the failed read.
    A failed read is reported first. A SID that will not render leaves out its own entry only."""
    sec = _security(acl)
    trust = WinTrust("S-1-5-18", lambda _s: False)
    findings = evaluate_windows_object("C:\\x", DIRECTORY, sec, trust)
    assert findings[0].insecure is False and "could not be read" in findings[0].reason
    assert any(f.insecure and f.sids == ("S-1-1-0",) for f in findings)
    assert _verdict(sec, DIRECTORY, trust) is False


@pytest.mark.parametrize(
    "acl",
    [
        pytest.param(_acl([_SHORT_CALLBACK]), id="short-callback"),
        pytest.param(_acl([_ace(0x00, (0x1F01FF).to_bytes(4, "little"))]), id="allow-without-sid"),
        pytest.param(_SID_LESS_THEN_GRANT, id="allow-without-sid-then-grant"),
        pytest.param(
            _acl(
                [
                    bytes([0x00, 0, 16, 0])
                    + (0x1F01FF).to_bytes(4, "little")
                    + _EVERYONE_SID_BYTES[:8],
                    _allow_everyone(),
                ]
            ),
            id="allow-sid-past-acesize",
        ),
    ],
)
def test_s12_15_a_malformed_granting_entry_is_a_definite_finding_naming_no_principal(
    acl: bytes,
) -> None:
    """A granting entry too short for its body is reported as malformed, a definite finding that
    names no account, so no fix offers to remove an account the DACL does not hold. Every account
    a finding names is one an entry really holds: an entry is never read from the next entry's
    bytes, which would name an account no entry holds."""
    sec = _security(acl)
    trust = WinTrust("S-1-5-18", lambda _s: True)  # every account but a broad group is trusted
    findings = evaluate_windows_object("C:\\x", DIRECTORY, sec, trust)
    [bad] = [f for f in findings if f.insecure and not f.sids]
    assert "entry 0 of its access list is malformed" in bad.reason
    assert {sid for f in findings for sid in f.sids} <= {"S-1-1-0"}
    assert _verdict(sec, DIRECTORY, trust) is False


def test_s12_15_an_unrenderable_sid_is_left_out_and_the_walk_goes_on() -> None:
    """An allow entry whose SID will not render is left out with a reason naming its entry, and the
    entries after it are kept. Where the walk already gave a reason, that first reason is kept."""
    walk = ap.DaclWalk(
        ((0, 0x00, 0, 0x1F01FF, 100), (1, 0x00, 0, 0x1F01FF, 200), (2, 0x01, 0, 0, None))
    )
    texts = {200: "S-1-1-0"}
    aces, reason = ap.dacl_aces(walk, texts.get)
    assert aces == ((0x00, 0, 0x1F01FF, "S-1-1-0"), (0x01, 0, 0, ""))
    assert reason == "the SID in entry 0 of its DACL could not be read"
    earlier = ap.DaclWalk(walk.entries, "entry 3 of its DACL is shorter than an entry header")
    assert ap.dacl_aces(earlier, texts.get)[1] == earlier.reason
    assert ap.dacl_aces(ap.DaclWalk(walk.entries[1:]), texts.get) == (aces, None)


@_windows_only
def test_s12_15_the_real_sid_renderer_leaves_out_an_unrenderable_sid_and_keeps_the_grant() -> None:
    """The same with ``ConvertSidToStringSidW`` itself as the renderer, on a copy of the DACL, as
    the reader renders it."""
    import ctypes

    from messagefoundry import win32_sid

    advapi32, kernel32 = win32_sid.sid_libraries()
    buffer = ctypes.create_string_buffer(_BAD_SID_THEN_GRANT, len(_BAD_SID_THEN_GRANT))
    aces, reason = ap.dacl_aces(
        ap.dacl_entries(buffer.raw),
        lambda offset: win32_sid.sid_text(advapi32, kernel32, ctypes.addressof(buffer) + offset),
    )
    assert aces == ((0x00, 0, 0x1F01FF, "S-1-1-0"),)
    assert reason == "the SID in entry 0 of its DACL could not be read"


def test_s12_15_an_owner_read_before_a_failed_dacl_read_is_still_judged() -> None:
    """An untrusted owner is definitely insecure whether or not the DACL read failed."""
    trust = WinTrust("S-1-5-18", lambda _s: False)
    failed = "entry 0 of its DACL is shorter than an entry header"
    users = WinSecurity("S-1-5-32-545", (), failed)
    findings = evaluate_windows_object("C:\\x", DIRECTORY, users, trust)
    assert findings[0].reason == f"its permissions could not be read: {failed}"
    assert findings[1].insecure is True and findings[1].owner is True
    assert _verdict(users, DIRECTORY, trust) is False


def test_s12_15_an_owner_that_could_not_be_read_is_reported_beside_a_failed_read() -> None:
    """An owner that could not be read is reported beside a failed DACL read, the failed read
    first."""
    failed = "entry 0 of its DACL is shorter than an entry header"
    trust = WinTrust("S-1-5-18", lambda _s: False)
    findings = evaluate_windows_object("C:\\x", DIRECTORY, WinSecurity(None, (), failed), trust)
    assert [f.reason for f in findings] == [
        f"its permissions could not be read: {failed}",
        "its owner could not be read",
    ]
    assert not any(f.insecure for f in findings)


def test_s12_15_a_failed_read_is_reported_first() -> None:
    """The failed read leads, so a caller that quotes the first finding names it."""
    sec = _security(_acl([_allow_everyone(), bytes([0x20, 0, 0, 0])]))
    findings = evaluate_windows_object(
        "C:\\x", DIRECTORY, sec, WinTrust("S-1-5-18", lambda _s: False)
    )
    assert "could not be read" in findings[0].reason and findings[0].insecure is False
    assert findings[1].insecure is True


def test_s12_15_an_unreadable_dacl_is_never_judged_sound() -> None:
    """What the reader returns for a refused DACL, an error, makes the object indeterminate."""
    sec = WinSecurity("S-1-5-18", (), "entry 0 of its DACL is shorter than an entry header")
    trust = WinTrust("S-1-5-18", lambda _sid: True)
    [finding] = evaluate_windows_object("C:\\x", DIRECTORY, sec, trust)
    assert finding.insecure is False and "could not be read" in finding.reason


def test_s12_15_a_malformed_holder_list_is_told_to_replace_it_not_to_grant_read_access() -> None:
    """A holder whose list was read but is malformed is told to replace that list. Granting the
    right to read it, the fix for a refused read, would change nothing."""
    from messagefoundry import restricted_file

    damaged = WinSecurity("S-1-5-18", (), "entry 0 of its DACL is malformed", damaged=True)
    problem = str(restricted_file._holder_read_problem(damaged))
    assert "is malformed" in problem and "replace that folder's access list" in problem
    assert "right to read" not in problem
    # The control: a read that was refused keeps the read-access fix.
    refused = WinSecurity(None, (), "Win32 error 5 (Access is denied.)")
    assert "right to read that folder's permissions" in str(
        restricted_file._holder_read_problem(refused)
    )
    assert restricted_file._holder_read_problem(WinSecurity("S-1-5-18", ())) is None
