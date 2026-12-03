# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""The overlay root rule of the POSIX trust-anchor path check (vault BACKLOG #8509, decision
d20261203T162325304-fbf47f). ``anchor_path.posix_path_verdict`` states it, with the conditions (a)
to (f) these tests name.

Most tests drive the host reader over a recorded host, so one read path covers the mount table, the
open, ``fdinfo`` and ``fstatfs`` on every platform. No real kernel read runs there; the Linux-only
tests at the end make those.
"""

from __future__ import annotations

import io
import os
import stat
import sys
from collections.abc import Iterable
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from messagefoundry.auth import anchor_path as ap
from messagefoundry.auth import trust_anchors as ta
from messagefoundry.auth.trust_anchors import AnchorSpec, TrustAnchorError

_linux_only = pytest.mark.skipif(sys.platform != "linux", reason="reads real kernel mount facts")

D755 = stat.S_IFDIR | 0o755
D775 = stat.S_IFDIR | 0o775
D777 = stat.S_IFDIR | 0o777
D1777 = stat.S_IFDIR | stat.S_ISVTX | 0o777
F644 = stat.S_IFREG | 0o644
LNK = stat.S_IFLNK | 0o777

EXT, XFS, BTRFS, TMPFS = 0xEF53, 0x58465342, 0x9123683E, 0x01021994
OVERLAY = 0x794C7630
MAGIC = {"ext2": EXT, "ext3": EXT, "ext4": EXT, "xfs": XFS, "btrfs": BTRFS, "tmpfs": TMPFS}
#: Types the check cannot vouch for, each of which stays a finding wherever it is mounted.
UNTRUSTED = ["nfs", "nfs4", "cifs", "9p", "fuse.sshfs", "fuse.fuse-overlayfs", "virtiofs"]

_AGREE: Any = object()
_FOLDERS = ("/", "/srv", "/srv/pki", "/opt")
_TABLE = {**dict.fromkeys(_FOLDERS, (0, D755)), "/srv/pki/a.pem": (0, F644)}
_ANCHOR = "/srv/pki/a.pem"


def _mountinfo(mounts: Iterable[tuple[str, str]]) -> str:
    """A ``/proc/self/mountinfo`` text, its mount ids 100, 101 and so on in the order given."""
    return "".join(
        f"{100 + i} 1 0:{50 + i} / {point} rw,relatime - {fstype} src rw\n"
        for i, (point, fstype) in enumerate(mounts)
    )


def _host_verdict(
    monkeypatch: pytest.MonkeyPatch,
    mounts: list[tuple[str, str]] | None,
    *,
    anchor: str = _ANCHOR,
    table: dict[str, tuple[int, int]] | None = None,
    links: dict[str, str] | None = None,
    opened_id: Any = _AGREE,
    magic: Any = _AGREE,
    opened_mode: int = F644,
    table_after: Any = _AGREE,
) -> ap.PathVerdict:
    """The host reader's verdict on a recorded host. The kernel's answers about the open file agree
    with the mount table unless one is given; ``None`` is an answer that could not be read. ``mounts``
    ``None`` is an unreadable table. ``table_after`` is what every table read after the first gives."""
    entries = {**_TABLE, **(table or {})}
    reads: list[str] = []
    opened: list[str] = []

    def row() -> int:
        """The table row the kernel would really be on: the deepest, and at one point the last."""
        assert mounts is not None
        held = [
            (len(point), i)
            for i, (point, _t) in enumerate(mounts)
            if point == "/" or opened[0] == point or opened[0].startswith(point + "/")
        ]
        return max(held)[1]

    def fake_open(name: str, *_a: Any, **_k: Any) -> io.StringIO:
        if name == "/proc/self/mountinfo":
            reads.append(name)
            text = None if mounts is None else _mountinfo(mounts)
            if len(reads) > 1 and table_after is not _AGREE:
                text = table_after
            if text is None:
                raise FileNotFoundError(2, "no mount table", name)
            return io.StringIO(text)
        assert name == "/proc/self/fdinfo/7", name
        shown = str(100 + row()) if opened_id is _AGREE else opened_id
        return io.StringIO("pos:\t0\nflags:\t0\n" + (f"mnt_id:\t{shown}\n" if shown else ""))

    def fake_magic(fd: int) -> int:
        assert fd == 7 and mounts is not None
        found = MAGIC.get(mounts[row()][1], OVERLAY) if magic is _AGREE else magic
        if found is None:
            raise OSError(38, "no fstatfs")
        return int(found)

    def lstat(p: str) -> SimpleNamespace:
        if p not in entries:
            raise FileNotFoundError(2, "not recorded", p)
        uid, mode = entries[p]
        return SimpleNamespace(st_uid=uid, st_mode=mode)

    def os_open(p: str, _flags: int) -> int:
        if opened_mode == 0:
            raise PermissionError(13, "denied", p)
        opened.append(p)
        return 7

    fake_os = SimpleNamespace(
        lstat=lstat,
        readlink=lambda p: (links or {})[p],
        getcwd=lambda: "/",
        geteuid=lambda: 10001,
        open=os_open,
        fstat=lambda _fd: SimpleNamespace(st_mode=opened_mode),
        close=lambda _fd: None,
        O_PATH=1,
        O_NOFOLLOW=2,
        O_CLOEXEC=4,
    )
    with monkeypatch.context() as patch:
        patch.setattr(sys, "platform", "linux")
        patch.setattr(ap, "os", fake_os)
        patch.setattr(ap, "open", fake_open, raising=False)
        patch.setattr(ap, "linux_fstatfs_magic", fake_magic, raising=False)
        return ap._posix_host_verdict(anchor)


def _mounts(verdict: ap.PathVerdict) -> list[str]:
    """The mounts the verdict's findings name."""
    return [f.path for f in verdict.findings if f.mount]


# --- the rule holds -------------------------------------------------------------------------------


@pytest.mark.parametrize("fstype", sorted(MAGIC))
def test_an_anchor_on_a_trusted_mount_below_an_overlay_root_passes(
    monkeypatch: pytest.MonkeyPatch, fstype: str
) -> None:
    """Red on origin/main at 51d0a07d1f8, where the finding on ``/`` stood."""
    v = _host_verdict(monkeypatch, [("/", "overlay"), ("/srv", fstype)])
    assert (v.ok, v.findings, v.regular_file) == (True, (), _ANCHOR)


def test_a_file_bind_mount_whose_folder_is_on_the_overlay_passes(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The mount point is the anchor file itself. Red on origin/main at 51d0a07d1f8."""
    v = _host_verdict(monkeypatch, [("/", "overlay"), (_ANCHOR, "ext4")])
    assert (v.ok, v.findings) == (True, ())


#: A Kubernetes Secret volume: a sticky tmpfs folder, its links root's own.
_SECRET = {
    "/srv/pki": (0, D1777),
    "/srv/pki/a.pem": (0, LNK),
    "/srv/pki/..data": (0, LNK),
    "/srv/pki/..2026_12_03": (0, D755),
    "/srv/pki/..2026_12_03/a.pem": (0, F644),
}
_SECRET_LINKS = {"/srv/pki/a.pem": "..data/a.pem", "/srv/pki/..data": "..2026_12_03"}


def test_a_kubernetes_secret_volume_below_an_overlay_root_passes(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Every link is on the tmpfs, so condition (d) holds. Red on origin/main at 51d0a07d1f8."""
    v = _host_verdict(
        monkeypatch,
        [("/", "overlay"), ("/srv/pki", "tmpfs")],
        table=_SECRET,
        links=_SECRET_LINKS,
    )
    assert (v.ok, v.findings) == (True, ())
    assert v.regular_file == "/srv/pki/..2026_12_03/a.pem"


def test_an_anchor_read_again_by_path_is_accepted_at_enforce_below_an_overlay_root(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The enforcing outcome, for an anchor no pin helps, as ``[logging].forward_tls_ca_file``. Its
    control: with the anchor on the overlay itself, the same spec refuses, naming the mount."""
    good = _host_verdict(monkeypatch, [("/", "overlay"), ("/srv", "ext4")])
    bad = _host_verdict(monkeypatch, [("/", "overlay")])
    pem = tmp_path / "ca.pem"
    pem.write_bytes(b"synthetic\n")
    monkeypatch.setattr(ta, "dacl_is_owner_only", lambda _p: True)
    spec = AnchorSpec("t", "[x]", str(pem), None, None, loads_verified_bytes=False)
    monkeypatch.setattr(ta, "anchor_path_verdict", lambda _p: good)
    assert ta.enforce_anchor(spec, enforcing=True)
    monkeypatch.setattr(ta, "anchor_path_verdict", lambda _p: bad)
    with pytest.raises(TrustAnchorError, match="overlay mount") as err:
        ta.enforce_anchor(spec, enforcing=True)
    assert "An anchor can pass where its file is on another mount" in str(err.value)


# --- each condition on its own --------------------------------------------------------------------


def test_the_overlay_type_is_not_trusted_itself() -> None:
    """Red under ``overlay`` back in ``POSIX_TRUSTED_FS``."""
    assert "overlay" not in ap.POSIX_TRUSTED_FS
    assert set(MAGIC) == ap.POSIX_TRUSTED_FS
    assert dict(ap.POSIX_TRUSTED_FS_MAGIC) == MAGIC
    assert OVERLAY not in ap.POSIX_TRUSTED_FS_MAGIC.values()


@pytest.mark.parametrize("fstype", [*UNTRUSTED, "overlayfs", "fuse.overlay", "autofs"])
def test_a_root_of_any_other_untrusted_type_stays_a_finding(
    monkeypatch: pytest.MonkeyPatch, fstype: str
) -> None:
    """Condition (a), the type."""
    v = _host_verdict(monkeypatch, [("/", fstype), ("/srv", "ext4")])
    assert v.ok is None and _mounts(v) == ["/"]


@pytest.mark.parametrize("root", ["ext4", "overlay"])
def test_an_overlay_below_the_root_stays_a_finding(
    monkeypatch: pytest.MonkeyPatch, root: str
) -> None:
    """Condition (a), the mount point: an overlay at ``/srv`` is never passed over, with the anchor
    on ext4 below it, whatever ``/`` is."""
    v = _host_verdict(monkeypatch, [("/", root), ("/srv", "overlay"), ("/srv/pki", "ext4")])
    assert v.ok is None and _mounts(v) == ["/srv"]


def test_an_anchor_on_the_overlay_itself_stays_a_finding(monkeypatch: pytest.MonkeyPatch) -> None:
    """Condition (c): the anchor's own mount is the overlay."""
    v = _host_verdict(monkeypatch, [("/", "overlay"), ("/data", "ext4")])
    assert v.ok is None and _mounts(v) == ["/"]
    assert v.findings[0].reason.endswith(ap.OVERLAY_HOLDS_THE_ANCHOR)


@pytest.mark.parametrize("fstype", UNTRUSTED)
def test_an_anchor_on_an_untrusted_mount_keeps_both_findings(
    monkeypatch: pytest.MonkeyPatch, fstype: str
) -> None:
    """Condition (c), the type of the anchor's own mount. The fix names that mount, not ``/``, as
    the one the check cannot vouch for, and says where a copy can pass below the overlay."""
    v = _host_verdict(monkeypatch, [("/", "overlay"), ("/srv", fstype)])
    assert v.ok is None and _mounts(v) == ["/", "/srv"]
    spec = AnchorSpec("t", "[x]", _ANCHOR, None, None, loads_verified_bytes=False)
    fix = ta._indeterminate_fix(spec, ta.AnchorVerdict("ab" * 32, True, None, v.ok, v))
    assert f"cannot vouch for the mount at '/srv' ({fstype})" in fix, fix
    assert ta._OVERLAY_ROOT_PASS in fix and "outside '/srv', can pass" not in fix, fix


@pytest.mark.parametrize("fstype", [*UNTRUSTED, "overlay"])
def test_an_untrusted_mount_between_the_root_and_the_anchors_own_stays_a_finding(
    monkeypatch: pytest.MonkeyPatch, fstype: str
) -> None:
    v = _host_verdict(monkeypatch, [("/", "overlay"), ("/srv", fstype), ("/srv/pki", "ext4")])
    assert v.ok is None and _mounts(v) == ["/srv"]


def test_an_unread_mount_table_stays_a_finding(monkeypatch: pytest.MonkeyPatch) -> None:
    v = _host_verdict(monkeypatch, None)
    assert v.ok is None and _mounts(v) == ["/"]


@pytest.mark.parametrize(
    ("anchor", "table", "links"),
    [
        ("/srv/../opt/a.pem", {}, {}),
        ("/srv/l", {"/srv/l": (0, LNK)}, {"/srv/l": "/opt/a.pem"}),
        ("/srv/l", {"/srv/l": (0, LNK)}, {"/srv/l": "../opt/a.pem"}),
    ],
    ids=["dotdot", "absolute-link", "relative-link"],
)
def test_a_path_that_ends_back_on_the_overlay_stays_a_finding(
    monkeypatch: pytest.MonkeyPatch,
    anchor: str,
    table: dict[str, tuple[int, int]],
    links: dict[str, str],
) -> None:
    """Condition (c) is about the file the walk reached, not the folder the setting names."""
    v = _host_verdict(
        monkeypatch,
        [("/", "overlay"), ("/srv", "ext4")],
        anchor=anchor,
        table={"/opt/a.pem": (0, F644), **table},
        links=links,
    )
    assert v.ok is None and _mounts(v) == ["/"]


def test_a_link_on_the_overlay_stays_a_finding(monkeypatch: pytest.MonkeyPatch) -> None:
    """Condition (d): the link decides which file is the anchor, and it is on the overlay."""
    v = _host_verdict(
        monkeypatch,
        [("/", "overlay"), ("/srv", "ext4")],
        anchor="/opt/l",
        table={"/opt/l": (0, LNK)},
        links={"/opt/l": _ANCHOR},
    )
    assert v.ok is None and _mounts(v) == ["/"]
    assert v.findings[0].reason.endswith(ap.OVERLAY_HOLDS_AN_ENTRY)


@pytest.mark.parametrize(
    ("folder", "words"),
    [
        ((0, D777), "group or others can write to it"),
        ((0, D775), "group or others can write to it"),
        ((2000, D755), "it is owned by uid 2000"),
    ],
    ids=["world-writable", "group-writable", "foreign-owned"],
)
@pytest.mark.parametrize("mounted", [_ANCHOR, "/srv/pki"], ids=["file-mount", "folder-mount"])
def test_an_unsafe_overlay_folder_above_the_mount_is_still_refused(
    monkeypatch: pytest.MonkeyPatch, folder: tuple[int, int], words: str, mounted: str
) -> None:
    """The rule drops the mount finding alone: the folder's own finding is definite."""
    v = _host_verdict(monkeypatch, [("/", "overlay"), (mounted, "ext4")], table={"/srv": folder})
    assert v.ok is False and _mounts(v) == []
    (found,) = v.findings
    assert found.insecure and found.path == "/srv" and words in found.reason


@pytest.mark.parametrize("acl_unread", [False, True], ids=["path", "unread-acl"])
def test_a_fix_never_suggests_a_folder_on_the_overlay_the_rule_passed_over(
    monkeypatch: pytest.MonkeyPatch, acl_unread: bool
) -> None:
    """With the ``/`` finding dropped, no mount finding is left, and the general fix named
    ``/etc/messagefoundry/``, which is on the overlay here. Its control: the same finding on a host
    whose ``/`` is ext4 still names that folder."""
    for root, named in (("overlay", False), ("ext4", True)):
        table = {} if acl_unread else {_ANCHOR: (2000, F644)}
        v = _host_verdict(monkeypatch, [("/", root), ("/srv", "ext4")], table=table)
        assert v.ok is acl_unread and v.overlay_passed is (root == "overlay") and not _mounts(v)
        spec = AnchorSpec("t", "[x]", _ANCHOR, None, None, loads_verified_bytes=False)
        found = ta.AnchorVerdict("ab" * 32, None if acl_unread else True, None, v.ok, v)
        text = ta._indeterminate_fix(spec, found) if acl_unread else ta._path_message(spec, found)
        assert (ta._POSIX_FOLDER in text) is named, text
        assert ("not on the overlay at '/'" in text) is not named, text


def test_a_fix_does_not_move_an_anchor_that_is_already_on_a_trusted_mount(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Where the finding on ``/`` stands for a changed table, the fix says to check again, not to
    move the file. Where the kernel disagrees with the table, the file may be on the overlay, so
    the fix says where an anchor can pass."""
    spec = AnchorSpec("t", "[x]", _ANCHOR, None, None, loads_verified_bytes=False)
    for facts, again in (({"table_after": ""}, True), ({"magic": OVERLAY}, False)):
        v = _host_verdict(monkeypatch, [("/", "overlay"), ("/srv", "ext4")], **facts)
        fix = ta._indeterminate_fix(spec, ta.AnchorVerdict("ab" * 32, True, None, v.ok, v))
        assert ("Check again once no mount" in fix) is again, fix
        assert (ta._OVERLAY_ROOT_PASS in fix) is not again, fix


def test_a_link_on_the_overlay_above_an_nfs_mount_still_says_where_to_pass(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The NFS mount blocks first, so the fix names it and where an anchor can pass, not the
    overlay's link remedy."""
    v = _host_verdict(
        monkeypatch,
        [("/", "overlay"), ("/srv", "nfs"), ("/srv/pki", "ext4")],
        anchor="/opt/l",
        table={"/opt/l": (0, LNK)},
        links={"/opt/l": _ANCHOR},
    )
    spec = AnchorSpec("t", "[x]", _ANCHOR, None, None, loads_verified_bytes=False)
    fix = ta._indeterminate_fix(spec, ta.AnchorVerdict("ab" * 32, True, None, v.ok, v))
    assert "mount at '/srv' (nfs)" in fix and ta._OVERLAY_ROOT_PASS in fix, fix
    assert "Point the setting at the file itself" not in fix, fix


def test_a_foreign_link_in_a_sticky_folder_below_an_overlay_root_is_still_refused(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The control for the Secret volume above: the same volume with a link another uid owns."""
    v = _host_verdict(
        monkeypatch,
        [("/", "overlay"), ("/srv/pki", "tmpfs")],
        table={**_SECRET, "/srv/pki/..data": (2000, LNK)},
        links=_SECRET_LINKS,
    )
    assert v.ok is False
    assert [f.path for f in v.findings if f.insecure] == ["/srv/pki/..data"]


@pytest.mark.parametrize(
    ("anchor", "ok"),
    [("/srv/pki", False), (_ANCHOR + "/", None), (_ANCHOR + "/x", None), ("/srv/gone", None)],
    ids=["directory", "trailing-slash", "name-after-the-file", "missing"],
)
def test_a_path_that_does_not_end_on_a_regular_file_keeps_the_finding(
    monkeypatch: pytest.MonkeyPatch, anchor: str, ok: bool | None
) -> None:
    """Condition (b)."""
    v = _host_verdict(monkeypatch, [("/", "overlay"), ("/srv", "ext4")], anchor=anchor)
    assert v.ok is ok and _mounts(v) == ["/"]


@pytest.mark.parametrize(
    "facts",
    [
        {"opened_id": "100"},
        {"opened_id": "999"},
        {"opened_id": None},
        {"opened_id": "junk"},
        {"magic": OVERLAY},
        {"magic": 0x6969},
        {"magic": XFS},
        {"magic": None},
        {"opened_mode": 0},
        {"opened_mode": LNK},
    ],
    ids=[
        "id-of-the-overlay",
        "id-not-in-the-table",
        "no-id",
        "id-not-a-number",
        "overlay-magic",
        "nfs-magic",
        "another-trusted-types-magic",
        "no-magic",
        "open-refused",
        "no-longer-a-regular-file",
    ],
)
def test_kernel_facts_that_disagree_or_cannot_be_read_keep_the_finding(
    monkeypatch: pytest.MonkeyPatch, facts: dict[str, Any]
) -> None:
    """Condition (e)."""
    v = _host_verdict(monkeypatch, [("/", "overlay"), ("/srv", "ext4")], **facts)
    assert v.ok is None and _mounts(v) == ["/"]
    assert v.findings[0].reason.endswith(ap.OVERLAY_MOUNT_DISAGREES)


def test_the_mount_id_is_that_of_the_row_the_prefix_match_chose(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Two mounts stacked at ``/srv``: the table's last one is judged, so a kernel answer naming the
    one under it disagrees, though both rows are ext4. Its control: the kernel naming the last."""
    stacked = [("/", "overlay"), ("/srv", "ext4"), ("/srv", "ext4")]
    assert _host_verdict(monkeypatch, stacked, opened_id="102").ok is True
    assert _host_verdict(monkeypatch, stacked, opened_id="101").ok is None


@pytest.mark.parametrize(
    "after",
    [
        None,
        "",
        _mountinfo([("/", "overlay"), ("/srv", "ext4"), ("/other", "tmpfs")]),
        _mountinfo([("/", "overlay"), ("/srv", "ext4")]).replace("0:51", "0:99"),
    ],
    ids=["unread", "empty", "a-mount-was-made", "another-device-at-the-same-point"],
)
def test_a_mount_table_that_differs_after_the_walk_keeps_the_finding(
    monkeypatch: pytest.MonkeyPatch, after: str | None
) -> None:
    """Condition (f): the whole table is compared, so a mount swapped for one of the same id, point
    and type counts as a change."""
    v = _host_verdict(monkeypatch, [("/", "overlay"), ("/srv", "ext4")], table_after=after)
    assert v.ok is None and _mounts(v) == ["/"]
    assert v.findings[0].reason.endswith(ap.OVERLAY_TABLE_CHANGED)


def test_a_caller_that_passes_no_host_facts_never_gets_the_rule() -> None:
    """``restricted_file`` walks with the same function and passes no ``opened_fn``."""
    mounts = [("/", "overlay"), ("/srv", "ext4")]
    v = ap.posix_path_verdict(
        _ANCHOR,
        cwd="/",
        euid=10001,
        lstat_fn=lambda p: ap.PosixStat(*_TABLE[p]),
        readlink_fn=lambda p: "",
        fstype_fn=lambda p: ap.mount_of(p, mounts),
    )
    assert v.ok is None and _mounts(v) == ["/"]
    assert v.findings[0].reason.endswith("this check cannot vouch for")


# --- the real kernel reads, on the Linux legs only -------------------------------------------------


@_linux_only
def test_the_kernel_agrees_with_the_mount_table_about_a_real_file(tmp_path: Path) -> None:
    """The positive control for condition (e): on a real host the two reads name the same mount."""
    anchor = tmp_path.resolve() / "a.pem"
    anchor.write_bytes(b"synthetic\n")
    table = ap._read_mountinfo()
    assert table is not None
    rows = ap._mount_rows(table)
    held = ap.mount_of(str(anchor), [mounted for _id, mounted in rows])
    assert held is not None
    mount_id = [row_id for row_id, mounted in rows if mounted == held][-1]
    opened_id, magic = ap._opened_mount(str(anchor))
    assert opened_id == mount_id
    if held[1] not in MAGIC:
        pytest.skip(f"tmp_path is on {held[1]}, whose magic this test does not know")
    assert magic == MAGIC[held[1]]


@_linux_only
def test_the_real_reader_answers_nothing_for_a_link_a_folder_or_a_missing_name(
    tmp_path: Path,
) -> None:
    (tmp_path / "a.pem").write_bytes(b"synthetic\n")
    os.symlink("a.pem", tmp_path / "l")
    for name in ("l", ".", "gone"):
        assert ap._opened_mount(str(tmp_path / name)) == (None, None), name
