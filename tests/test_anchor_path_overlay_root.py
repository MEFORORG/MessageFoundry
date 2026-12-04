# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""The overlay-root rule of the POSIX trust-anchor path check (BACKLOG #8509).

``posix_path_verdict`` in ``messagefoundry/auth/anchor_path.py`` states the rule once, as
conditions a to f. Built under decision record d20261203T162325304-fbf47f, which relaxes one
fail-closed check: an overlay ``/`` above an anchor on a trusted mount of its own. Every test
here but the last runs the pure rule over recorded tables, so it runs on every platform; the last
reads this host's own kernel and runs on Linux only.

Each negative test names the condition that keeps its finding. The overlay ``/`` finding is
asserted present, not only the verdict, so a test cannot pass on another finding alone.
"""

from __future__ import annotations

import os
import stat
import sys
from collections.abc import Callable
from pathlib import Path

import pytest

from messagefoundry.auth import anchor_path as ap
from messagefoundry.auth.anchor_path import (
    AnchorMountRead,
    MountRow,
    PosixStat,
    posix_path_verdict,
)

D755 = stat.S_IFDIR | 0o755
D775 = stat.S_IFDIR | 0o775
D1777 = stat.S_IFDIR | 0o1777
F644 = stat.S_IFREG | 0o644
LNK = stat.S_IFLNK | 0o777

#: ``OVERLAYFS_SUPER_MAGIC`` in ``linux/magic.h``.
OVERLAY_MAGIC = 0x794C7630
#: The overlay ``/`` a container gives.
ROOT: MountRow = (21, "/", "overlay")
#: Folders on the overlay above every anchor below.
_BASE = {"/": (0, D755), "/srv": (0, D755), "/etc": (0, D755)}


class _Facts:
    """Stands in for the host reader: the facts it answers, and each path it was asked about."""

    def __init__(
        self,
        rows: list[MountRow],
        *,
        mount_id: Callable[[MountRow], int | None] = lambda row: row[0],
        magic: Callable[[MountRow], int | None] = lambda row: ap.POSIX_TRUSTED_FS_MAGIC.get(
            row[2], OVERLAY_MAGIC
        ),
        settled: bool = True,
        row: Callable[[str], MountRow | None] | None = None,
    ) -> None:
        self.rows = rows
        self.mount_id = mount_id
        self.magic = magic
        self.settled = settled
        self.row = row or (lambda p: ap.mount_row_of(p, rows))
        self.asked: list[str] = []

    def __call__(self, path: str) -> AnchorMountRead:
        self.asked.append(path)
        row = self.row(path)
        if row is None:
            return AnchorMountRead(None, None, None, self.settled)
        return AnchorMountRead(row, self.mount_id(row), self.magic(row), self.settled)


def _verdict(
    anchor: str,
    table: dict[str, tuple[int, int]],
    rows: list[MountRow] | None,
    *,
    links: dict[str, str] | None = None,
    facts: _Facts | None = None,
    euid: int = 10001,
) -> ap.PathVerdict:
    """The verdict for ``anchor`` over ``table``, with the mount table ``rows``, or no table at
    all (``None``), and the host facts ``facts`` (by default, facts that agree with ``rows``)."""
    full = {**_BASE, **table}
    pairs = None if rows is None else [(point, fstype) for _id, point, fstype in rows]

    def lstat_fn(p: str) -> PosixStat:
        if p not in full:
            raise FileNotFoundError(2, "not recorded", p)
        return PosixStat(*full[p])

    return posix_path_verdict(
        anchor,
        cwd="/",
        euid=euid,
        lstat_fn=lstat_fn,
        readlink_fn=lambda p: (links or {})[p],
        fstype_fn=lambda p: None if pairs is None else ap.mount_of(p, pairs),
        anchor_mount_fn=facts if facts is not None else _Facts(rows or []),
    )


def _overlay_root_finding(v: ap.PathVerdict) -> list[ap.ChainFinding]:
    return [f for f in v.findings if f.mount and f.path == "/" and f.fstype == "overlay"]


_SRV = {"/srv/m": (0, D755), "/srv/m/a.pem": (0, F644)}


def _rows(fstype: str) -> list[MountRow]:
    return [ROOT, (40, "/srv/m", fstype)]


# --- passes: an overlay '/' above an anchor on a trusted mount of its own --------------------------


@pytest.mark.parametrize("fstype", ["ext4", "xfs", "btrfs", "tmpfs"])
def test_an_overlay_root_passes_an_anchor_on_a_trusted_mount_of_its_own(fstype: str) -> None:
    """Conditions a to f all hold. Red on main, which has no such rule."""
    facts = _Facts(_rows(fstype))
    v = _verdict("/srv/m/a.pem", _SRV, _rows(fstype), facts=facts)
    assert v.ok is True and v.findings == (), v.findings
    assert facts.asked == ["/srv/m/a.pem"]


def test_an_overlay_root_passes_a_file_bind_mount_whose_folder_is_on_the_overlay() -> None:
    """``docker run -v /host/ca.pem:/etc/mf/ca.pem:ro``: the file is a mount of its own."""
    rows = [ROOT, (41, "/etc/mf/ca.pem", "ext4")]
    table = {"/etc/mf": (0, D755), "/etc/mf/ca.pem": (0, F644)}
    v = _verdict("/etc/mf/ca.pem", table, rows)
    assert v.ok is True and v.findings == (), v.findings


def test_an_overlay_root_passes_a_kubernetes_secret_volume() -> None:
    """The Kubernetes Secret shape: a sticky tmpfs volume whose name is a root-owned link through
    a root-owned ``..data`` link to a timestamped folder. The links are on the tmpfs, not the
    overlay, so condition d holds."""
    pki = "/etc/mefor/pki"
    rows = [ROOT, (42, pki, "tmpfs")]
    table = {
        "/etc/mefor": (0, D755),
        pki: (0, D1777),
        f"{pki}/ca.pem": (0, LNK),
        f"{pki}/..data": (0, LNK),
        f"{pki}/..2026_12_03": (0, D755),
        f"{pki}/..2026_12_03/ca.pem": (0, F644),
    }
    links = {f"{pki}/ca.pem": "..data/ca.pem", f"{pki}/..data": "..2026_12_03"}
    facts = _Facts(rows)
    v = _verdict(f"{pki}/ca.pem", table, rows, links=links, facts=facts)
    assert v.ok is True and v.findings == (), v.findings
    assert facts.asked == [f"{pki}/..2026_12_03/ca.pem"]


# --- refused or unsettled: each condition keeps the overlay '/' finding ----------------------------


def test_an_anchor_on_the_overlay_itself_stays_indeterminate() -> None:
    """Conditions c and d: the file is on the overlay. The host facts are never read."""
    facts = _Facts([ROOT])
    v = _verdict("/srv/a.pem", {"/srv/a.pem": (0, F644)}, [ROOT], facts=facts)
    assert v.ok is None and _overlay_root_finding(v), v.findings
    assert facts.asked == []


def test_overlay_at_another_mount_point_stays_indeterminate() -> None:
    """Condition a: overlay at ``/srv``, with an ext4 mount below it holding the anchor."""
    rows: list[MountRow] = [(21, "/", "ext4"), (30, "/srv", "overlay"), (40, "/srv/m", "ext4")]
    v = _verdict("/srv/m/a.pem", _SRV, rows)
    assert v.ok is None
    assert [(f.path, f.fstype) for f in v.findings if f.mount] == [("/srv", "overlay")]


_UNTRUSTED = ["nfs", "nfs4", "cifs", "9p", "fuse.sshfs", "fuse.fuse-overlayfs", "virtiofs"]


@pytest.mark.parametrize("fstype", _UNTRUSTED)
def test_an_untrusted_mount_holding_the_anchor_under_an_overlay_root_stays_indeterminate(
    fstype: str,
) -> None:
    """Condition c: the anchor's own mount is not a type the check trusts. Both findings stay."""
    v = _verdict("/srv/m/a.pem", _SRV, _rows(fstype))
    assert v.ok is None and _overlay_root_finding(v), v.findings
    assert ("/srv/m", fstype) in [(f.path, f.fstype) for f in v.findings if f.mount]


@pytest.mark.parametrize("fstype", _UNTRUSTED)
def test_an_untrusted_mount_holding_the_anchor_stays_indeterminate_whatever_the_kernel_says(
    fstype: str,
) -> None:
    """Condition c alone: the table names an untrusted type for the anchor's own mount, so the
    finding stays even where every kernel read reads as a trusted type's (``e`` holds)."""
    facts = _Facts(_rows(fstype), magic=lambda row: 0xEF53)
    v = _verdict("/srv/m/a.pem", _SRV, _rows(fstype), facts=facts)
    assert v.ok is None and _overlay_root_finding(v), v.findings
    assert facts.asked == []


@pytest.mark.parametrize("fstype", _UNTRUSTED)
def test_an_untrusted_mount_between_the_overlay_root_and_the_anchor_stays_indeterminate(
    fstype: str,
) -> None:
    """An untrusted mount between ``/`` and the anchor's trusted mount keeps its own finding,
    whatever the rule does with the overlay ``/`` one."""
    rows: list[MountRow] = [ROOT, (30, "/srv", fstype), (40, "/srv/m", "ext4")]
    v = _verdict("/srv/m/a.pem", _SRV, rows)
    assert v.ok is None
    assert ("/srv", fstype) in [(f.path, f.fstype) for f in v.findings if f.mount], v.findings


@pytest.mark.parametrize("root", ["fuse.fuse-overlayfs", "9p", "virtiofs", "nfs"])
def test_a_root_of_another_type_stays_indeterminate(root: str) -> None:
    """Condition a: only a type of exactly ``overlay`` at ``/`` is judged."""
    rows: list[MountRow] = [(21, "/", root), (40, "/srv/m", "ext4")]
    v = _verdict("/srv/m/a.pem", _SRV, rows)
    assert v.ok is None
    assert [(f.path, f.fstype) for f in v.findings if f.mount] == [("/", root)]


def test_an_unread_mount_table_stays_indeterminate() -> None:
    v = _verdict("/srv/m/a.pem", _SRV, None)
    assert v.ok is None
    assert [f.fstype for f in v.findings if f.mount] == [""]


def test_dotdot_ending_on_the_overlay_stays_indeterminate() -> None:
    """Condition c: ``..`` leaves the trusted mount, so the file is on the overlay."""
    table = {**_SRV, "/srv/a.pem": (0, F644)}
    v = _verdict("/srv/m/../a.pem", table, _rows("ext4"))
    assert v.ok is None and _overlay_root_finding(v), v.findings


def test_a_link_ending_on_the_overlay_stays_indeterminate() -> None:
    """Condition c: a link on the trusted mount points back onto the overlay."""
    table = {**_SRV, "/srv/m/l": (0, LNK), "/etc/ca.pem": (0, F644)}
    v = _verdict("/srv/m/l", table, _rows("ext4"), links={"/srv/m/l": "/etc/ca.pem"})
    assert v.ok is None and _overlay_root_finding(v), v.findings


def test_a_link_on_the_overlay_into_a_trusted_mount_stays_indeterminate() -> None:
    """Condition d: the link sits on the overlay, so not every object visited there is a folder,
    though the file it reaches is on a trusted mount of its own. The host facts are never read."""
    table = {**_SRV, "/etc/l": (0, LNK)}
    facts = _Facts(_rows("ext4"))
    v = _verdict("/etc/l", table, _rows("ext4"), links={"/etc/l": "/srv/m/a.pem"}, facts=facts)
    assert v.ok is None and _overlay_root_finding(v), v.findings
    assert facts.asked == []


@pytest.mark.parametrize(
    ("folder", "entry", "owner"),
    [
        ("/srv", (0, D775), False),
        ("/srv", (0, stat.S_IFDIR | 0o757), False),
        ("/srv", (1000, D755), True),
    ],
    ids=["group-writable", "other-writable", "foreign-owned"],
)
def test_an_unsafe_overlay_folder_above_the_mount_still_refuses(
    folder: str, entry: tuple[int, int], owner: bool
) -> None:
    """The owner and write-bit findings on overlay folders are unchanged, and definite."""
    table = {**_SRV, folder: entry}
    v = _verdict("/srv/m/a.pem", table, _rows("ext4"))
    assert v.ok is False
    (bad,) = [f for f in v.findings if f.insecure]
    assert bad.path == folder and bad.owner is owner and bad.writable is not owner


def test_a_path_naming_a_directory_still_refuses() -> None:
    """Condition b: the walk did not end on a file."""
    v = _verdict("/srv/m", _SRV, _rows("ext4"))
    assert v.ok is False and _overlay_root_finding(v), v.findings


@pytest.mark.parametrize("anchor", ["/srv/m/a.pem/x", "/srv/m/a.pem/", "/srv/m/a.pem/."])
def test_a_path_past_a_file_stays_unsettled(anchor: str) -> None:
    """Condition b: something follows the file."""
    v = _verdict(anchor, _SRV, _rows("ext4"))
    assert v.ok is None and _overlay_root_finding(v), v.findings


@pytest.mark.parametrize(
    ("change", "facts"),
    [
        ("mount id differs", _Facts(_rows("ext4"), mount_id=lambda row: row[0] + 1)),
        ("mount id unread", _Facts(_rows("ext4"), mount_id=lambda row: None)),
        ("magic is overlay's", _Facts(_rows("ext4"), magic=lambda row: OVERLAY_MAGIC)),
        ("magic is nfs's", _Facts(_rows("ext4"), magic=lambda row: 0x6969)),
        (
            "magic is another trusted type's",
            _Facts(_rows("ext4"), magic=lambda row: ap.POSIX_TRUSTED_FS_MAGIC["xfs"]),
        ),
        ("magic unread", _Facts(_rows("ext4"), magic=lambda row: None)),
        ("row not found", _Facts(_rows("ext4"), row=lambda p: None)),
        (
            "row is another mount",
            _Facts(_rows("ext4"), row=lambda p: ROOT, magic=lambda row: 0xEF53),
        ),
        ("table changed", _Facts(_rows("ext4"), settled=False)),
    ],
    ids=lambda x: x if isinstance(x, str) else "",
)
def test_host_facts_that_disagree_or_were_not_read_keep_the_finding(
    change: str, facts: _Facts
) -> None:
    """Conditions e and f, one fact at a time."""
    v = _verdict("/srv/m/a.pem", _SRV, _rows("ext4"), facts=facts)
    assert v.ok is None and _overlay_root_finding(v), (change, v.findings)
    assert facts.asked == ["/srv/m/a.pem"], change


def test_a_trusted_row_type_with_no_magic_keeps_the_finding(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A row type trusted by name with no entry in the magic table cannot agree with any
    ``fstatfs`` read, so the finding stays and nothing raises."""
    monkeypatch.setattr(ap, "POSIX_TRUSTED_FS", ap.POSIX_TRUSTED_FS | {"zfs"})
    facts = _Facts(_rows("zfs"), magic=lambda row: 0xEF53)
    v = _verdict("/srv/m/a.pem", _SRV, _rows("zfs"), facts=facts)
    assert v.ok is None and _overlay_root_finding(v), v.findings
    assert facts.asked == ["/srv/m/a.pem"]


def test_a_host_reader_that_raises_keeps_the_finding() -> None:
    def broken(_p: str) -> AnchorMountRead:
        raise OSError(5, "I/O error")

    full = {**_BASE, **_SRV}
    pairs = [(p, t) for _id, p, t in _rows("ext4")]
    v = posix_path_verdict(
        "/srv/m/a.pem",
        cwd="/",
        euid=10001,
        lstat_fn=lambda p: PosixStat(*full[p]),
        readlink_fn=lambda p: "",
        fstype_fn=lambda p: ap.mount_of(p, pairs),
        anchor_mount_fn=broken,
    )
    assert v.ok is None and _overlay_root_finding(v), v.findings


def test_with_no_host_reader_the_rule_drops_nothing() -> None:
    """A caller that passes no reader, as ``restricted_file``'s walk does, keeps the old verdict."""
    full = {**_BASE, **_SRV}
    pairs = [(p, t) for _id, p, t in _rows("ext4")]
    v = posix_path_verdict(
        "/srv/m/a.pem",
        cwd="/",
        euid=10001,
        lstat_fn=lambda p: PosixStat(*full[p]),
        readlink_fn=lambda p: "",
        fstype_fn=lambda p: ap.mount_of(p, pairs),
    )
    assert v.ok is None and _overlay_root_finding(v), v.findings


def test_overlay_stays_out_of_the_trusted_types() -> None:
    assert "overlay" not in ap.POSIX_TRUSTED_FS
    assert ap.OVERLAY_TYPE == "overlay"


def test_the_trusted_magics_name_exactly_the_trusted_types() -> None:
    assert set(ap.POSIX_TRUSTED_FS_MAGIC) == set(ap.POSIX_TRUSTED_FS)
    assert OVERLAY_MAGIC not in ap.POSIX_TRUSTED_FS_MAGIC.values()


# --- the host reader's parsers ---------------------------------------------------------------------

_MOUNTINFO = (
    "21 1 0:31 / / rw,relatime - overlay overlay rw,lowerdir=/l,upperdir=/u,workdir=/w\n"
    "40 21 8:1 /data /srv/m ro,relatime - ext4 /dev/sda1 rw\n"
    "41 21 8:1 /a\\040b /srv/a\\040b ro - xfs /dev/sdb1 rw\n"
    "x 21 0:5 / /odd rw - tmpfs tmpfs rw\n"
)


def test_the_mountinfo_rows_carry_the_mount_id() -> None:
    rows = ap._parse_mountinfo_rows(_MOUNTINFO)
    assert rows == [
        (21, "/", "overlay"),
        (40, "/srv/m", "ext4"),
        (41, "/srv/a b", "xfs"),
        (-1, "/odd", "tmpfs"),
    ]
    assert ap._parse_mountinfo(_MOUNTINFO) == [(p, t) for _id, p, t in rows]


@pytest.mark.parametrize("path", ["/", "/srv", "/srv/m", "/srv/m/a.pem", "/srv/a b/c", "/odd/x"])
def test_mount_row_of_and_mount_of_choose_the_same_mount(path: str) -> None:
    rows = ap._parse_mountinfo_rows(_MOUNTINFO + "50 40 0:9 / /srv/m rw - tmpfs tmpfs rw\n")
    row = ap.mount_row_of(path, rows)
    assert row is not None
    assert (row[1], row[2]) == ap.mount_of(path, [(p, t) for _id, p, t in rows])
    if path.startswith("/srv/m"):
        assert row[0] == 50  # the last mount stacked at a point wins


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("pos:\t0\nflags:\t02100000\nmnt_id:\t40\nino:\t12\n", 40),
        ("pos:\t0\nflags:\t02100000\n", None),
        ("mnt_id:\t40\nmnt_id:\t41\n", None),
        ("mnt_id:\tx\n", None),
    ],
    ids=["one", "none", "two", "not-a-number"],
)
def test_the_fdinfo_mount_id(text: str, expected: int | None) -> None:
    assert ap._parse_fdinfo_mount_id(text) == expected


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="reads this Linux host's kernel")
def test_the_host_reader_reads_this_hosts_kernel(tmp_path: Path) -> None:
    """A positive control of the kernel reads: for a real file the reader opens it, reads its
    ``mnt_id`` and ``fstatfs`` magic, and both agree with this host's own mount table."""
    anchor = tmp_path / "ca.pem"
    anchor.write_text("x", encoding="ascii")
    physical = os.path.realpath(anchor)
    rows = ap.read_mount_rows()
    assert rows, "control: this Linux host's mount table did not read"
    facts = ap._read_anchor_mount(physical, rows)
    assert facts.row == ap.mount_row_of(physical, rows)
    assert facts.settled is True
    assert facts.row is not None and facts.mount_id == facts.row[0], facts
    assert isinstance(facts.magic, int), facts
    if facts.row[2] in ap.POSIX_TRUSTED_FS_MAGIC:
        assert facts.magic == ap.POSIX_TRUSTED_FS_MAGIC[facts.row[2]], facts
    # A path that is not a regular file reads no kernel value.
    assert ap._read_anchor_mount(str(tmp_path), rows).mount_id is None
