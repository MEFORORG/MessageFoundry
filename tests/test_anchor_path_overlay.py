# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""The overlay rule of the POSIX trust-anchor path check (follow-up to vault BACKLOG #8390 item 31).

An overlay ``/``, as in a container, no longer makes an anchor on a trusted mount attached
directly to it indeterminate, as ``_overlays_cleared`` in ``messagefoundry/auth/anchor_path.py``
states. Everything else about overlay stands: an anchor on the overlay itself, a link on it, a
mount hidden or stacked, and a mount in a folder others can write all keep the overlay finding.

Each test models ``/proc/self/mountinfo`` and ``lstat``, so it runs on every platform. Where a
test names "red under", that is the edit that must turn it red.
"""

from __future__ import annotations

import os
import stat
from pathlib import Path
from types import SimpleNamespace

import pytest

from messagefoundry.auth import anchor_path as ap
from messagefoundry.auth import trust_anchors as ta
from messagefoundry.auth.anchor_path import PosixStat, posix_path_verdict
from messagefoundry.auth.trust_anchors import AnchorSpec, TrustAnchorError
from tests.test_anchor_path import _path_text, _pem

D755 = stat.S_IFDIR | 0o755
D775 = stat.S_IFDIR | 0o775
D1777 = stat.S_IFDIR | 0o1777
F644 = stat.S_IFREG | 0o644
LNK = stat.S_IFLNK | 0o777

ROOT = "100 50 0:45 / / rw,relatime - overlay overlay rw,lowerdir=/l,upperdir=/u,workdir=/w"
PROC = "101 100 0:50 / /proc rw,nosuid - proc proc rw"
CA_MOUNT = (
    "200 100 8:1 /home/runner/work/_temp/syslog-ca /syslog-ca ro,relatime - ext4 /dev/root rw"
)

#: The docker-smoke layout: an overlay root and the CA bind-mounted from an ext4 host folder.
SMOKE = {
    "/": (0, D755),
    "/syslog-ca": (0, D755),
    "/syslog-ca/ca.pem": (0, F644),
    "/config": (0, D755),
    "/config/pki": (0, D755),
    "/config/pki/ca.pem": (0, F644),
    "/etc": (0, D755),
    "/etc/ca.pem": (0, LNK),
    "/tmp": (0, D1777),
    "/tmp/ca": (0, D755),
    "/tmp/ca/ca.pem": (0, F644),
    "/shared": (0, D775),
    "/shared/ca": (0, D755),
    "/shared/ca/ca.pem": (0, F644),
}
LINKS = {"/etc/ca.pem": "/syslog-ca/ca.pem"}


def _verdict(
    anchor: str,
    lines: list[str],
    *,
    table: dict[str, tuple[int, int]] | None = None,
    links: dict[str, str] | None = None,
    euid: int = 10001,
) -> ap.PathVerdict:
    full = {**SMOKE, **(table or {})}
    # The host reader's own composition over one reading of the table.
    fstype_fn, attached_fn = ap._table_readers("\n".join(lines) + "\n")

    def lstat_fn(p: str) -> PosixStat:
        if p not in full:
            raise FileNotFoundError(2, "not recorded", p)
        return PosixStat(*full[p])

    return posix_path_verdict(
        anchor,
        cwd="/",
        euid=euid,
        lstat_fn=lstat_fn,
        readlink_fn=lambda p: {**LINKS, **(links or {})}[p],
        fstype_fn=fstype_fn,
        attached_fn=attached_fn,
    )


def test_a_bind_mounted_anchor_under_an_overlay_root_passes() -> None:
    """The docker-smoke case. Red on origin/main, where the overlay ``/`` left it indeterminate
    (and ``posix_path_verdict`` took no ``attached_fn``)."""
    v = _verdict("/syslog-ca/ca.pem", [ROOT, PROC, CA_MOUNT])
    assert v.ok is True, v.findings
    assert v.findings == ()


def test_without_the_attachment_reader_the_overlay_finding_stands() -> None:
    """A caller that passes no ``attached_fn`` keeps the 8390 behaviour, as restricted_file's
    walk and the existing tests do."""
    text = "\n".join([ROOT, CA_MOUNT])
    mounts = ap._parse_mountinfo(text)
    v = posix_path_verdict(
        "/syslog-ca/ca.pem",
        cwd="/",
        euid=10001,
        lstat_fn=lambda p: PosixStat(*SMOKE[p]),
        readlink_fn=lambda p: LINKS[p],
        fstype_fn=lambda p: ap.mount_of(p, mounts),
    )
    assert v.ok is None
    assert [(f.path, f.fstype) for f in v.findings] == [("/", "overlay")]


@pytest.mark.parametrize(
    ("anchor", "extra"),
    [
        ("/config/pki/ca.pem", []),  # baked into the image: on the overlay itself
        ("/etc/ca.pem", []),  # a link on the overlay, though its target is on the bind mount
        ("/syslog-ca/../config/pki/ca.pem", []),  # through the mount and back onto the overlay
        ("/syslog-ca/ca.pem", ["300 100 0:60 / / rw - overlay overlay rw"]),  # hidden by a later /
        ("/syslog-ca/ca.pem", ["300 200 0:61 / /syslog-ca rw - ext4 /dev/sdb rw"]),  # stacked
        ("/tmp/ca/ca.pem", ["210 100 8:1 /x /tmp/ca ro - ext4 /dev/root rw"]),  # in sticky /tmp
    ],
    ids=["baked", "link-on-overlay", "dotdot-back", "hidden", "stacked", "sticky-folder"],
)
def test_the_overlay_finding_stands(anchor: str, extra: list[str]) -> None:
    v = _verdict(anchor, [ROOT, PROC, CA_MOUNT, *extra])
    assert v.ok is None, v.findings
    assert any(f.mount and f.fstype == "overlay" for f in v.findings), v.findings


def test_a_mount_attached_elsewhere_keeps_the_overlay_finding() -> None:
    """The table names a parent that is not the overlay the folder sits on."""
    v = _verdict("/syslog-ca/ca.pem", [ROOT, "200 999 8:1 /x /syslog-ca ro - ext4 /dev/root rw"])
    assert v.ok is None
    assert [f.path for f in v.findings] == ["/"]


def test_a_mount_in_a_group_writable_folder_is_refused() -> None:
    """A non-sticky writable folder is a definite finding, and the overlay finding stays."""
    v = _verdict("/shared/ca/ca.pem", [ROOT, "210 100 8:1 /x /shared/ca ro - ext4 /dev/root rw"])
    assert v.ok is False
    assert any(f.writable and f.path == "/shared" for f in v.findings)
    assert any(f.fstype == "overlay" for f in v.findings)


def test_an_untrusted_mount_below_the_overlay_keeps_its_own_finding() -> None:
    v = _verdict("/syslog-ca/ca.pem", [ROOT, "200 100 0:70 :/export /syslog-ca ro - nfs4 h:/e rw"])
    assert v.ok is None
    assert [(f.path, f.fstype) for f in v.findings] == [("/syslog-ca", "nfs4")]


def test_owner_findings_on_the_overlay_folders_stand() -> None:
    v = _verdict("/syslog-ca/ca.pem", [ROOT, CA_MOUNT], table={"/": (1000, D755)})
    assert v.ok is False
    assert [(f.path, f.owner) for f in v.findings] == [("/", True)]


def test_an_unreadable_mount_table_line_clears_nothing() -> None:
    """A line left out could be any mount, so no type is read from such a table: the path is
    indeterminate on its unknown type, and nothing is typed by the lines that remain."""
    v = _verdict("/syslog-ca/ca.pem", [ROOT, CA_MOUNT, "garbage"])
    assert v.ok is None
    assert [(f.path, f.mount, f.fstype) for f in v.findings] == [("/", True, "")]


def test_visible_mount_follows_the_kernels_resolution() -> None:
    tree = ap.parse_mount_tree(
        "\n".join([ROOT, CA_MOUNT, "300 100 0:9 / /syslog-ca rw - tmpfs t rw"])
    )
    assert tree is not None
    # Two mounts attached to / at the same point: the table does not settle which one a walk reaches.
    assert ap.visible_mount("/syslog-ca/ca.pem", tree) is None
    tree = ap.parse_mount_tree("\n".join([ROOT, CA_MOUNT]))
    assert tree is not None
    mount = ap.visible_mount("/syslog-ca/ca.pem", tree)
    assert mount is not None and mount.mount_id == 200
    assert ap.mount_link("/syslog-ca", tree) == ap.MountLink(
        ("/syslog-ca", "ext4"), ("/", "overlay")
    )
    assert ap.mount_link("/", tree) is None


def test_a_self_parented_root_mount_is_not_stacked_on_itself() -> None:
    """A root mount that names itself as its parent, which :func:`visible_mount` admits as the
    root, is not a mount stacked on itself. Red under ``_top_of_stack`` without its
    ``m.mount_id != mount.mount_id`` condition, where every path typed as unknown."""
    self_root = "100 100 0:45 / / rw,relatime - overlay overlay rw"
    tree = ap.parse_mount_tree("\n".join([self_root, CA_MOUNT]))
    assert tree is not None
    assert ap.visible_mount("/", tree) == tree[0]
    mount = ap.visible_mount("/syslog-ca/ca.pem", tree)
    assert mount is not None and mount.mount_id == 200
    v = _verdict("/syslog-ca/ca.pem", [self_root, PROC, CA_MOUNT])
    assert v.ok is True, v.findings
    # A mount stacked at / on a self-parented root is still the one a walk reaches.
    hidden_root = "90 90 8:1 / / rw - ext4 /dev/root rw"
    tree = ap.parse_mount_tree("\n".join([hidden_root, "300 90 0:60 / / rw - overlay o rw"]))
    assert tree is not None
    top = ap.visible_mount("/", tree)
    assert top is not None and top.mount_id == 300


def _host_stubs(monkeypatch: pytest.MonkeyPatch, tables: list[str | None]) -> None:
    """Stand-ins for the module's ``os`` and ``sys``, so nothing outside anchor_path is patched.
    ``tables`` is what successive reads of the mount table return."""
    reads = iter(tables)

    def lstat(p: str) -> SimpleNamespace:
        if p not in SMOKE:
            raise FileNotFoundError(2, "not recorded", p)
        uid, mode = SMOKE[p]
        return SimpleNamespace(st_uid=uid, st_mode=mode)

    fake_os = SimpleNamespace(
        fspath=os.fspath, lstat=lstat, readlink=LINKS.__getitem__, getcwd=lambda: "/"
    )
    monkeypatch.setattr(ap, "os", fake_os)
    monkeypatch.setattr(ap, "sys", SimpleNamespace(platform="linux"))
    monkeypatch.setattr(ap, "_read_mountinfo", lambda: next(reads))


def test_the_host_reader_passes_the_table_it_read(monkeypatch: pytest.MonkeyPatch) -> None:
    """``anchor_path_verdict`` on POSIX reads ``/proc/self/mountinfo`` and clears the overlay
    finding from it. Red on origin/main, which has no ``_read_mountinfo`` and no overlay rule."""
    table = "\n".join([ROOT, PROC, CA_MOUNT]) + "\n"
    _host_stubs(monkeypatch, [table, table])
    v = ap.anchor_path_verdict("/syslog-ca/ca.pem")
    assert v.ok is True, v.findings


def test_a_table_that_changed_during_the_walk_clears_nothing(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A mount removed between the read of the table and the walk would leave the walk reading
    the overlay while the table still says the mount is there, so a second read that differs
    walks again without the overlay rule."""
    before = "\n".join([ROOT, PROC, CA_MOUNT]) + "\n"
    after = "\n".join([ROOT, PROC]) + "\n"
    _host_stubs(monkeypatch, [before, after])
    v = ap.anchor_path_verdict("/syslog-ca/ca.pem")
    assert v.ok is None
    assert [f.fstype for f in v.findings] == ["overlay"]


@pytest.mark.parametrize(
    ("anchor", "links"),
    [
        ("/data/sub/../../syslog-ca/ca.pem", {}),
        ("/syslog-ca/l.pem", {"/syslog-ca/l.pem": "../data/sub/../../syslog-ca/ca.pem"}),
    ],
    ids=["dotdot-detour", "link-detour"],
)
def test_a_detour_through_other_overlay_folders_keeps_the_overlay_finding(
    anchor: str, links: dict[str, str]
) -> None:
    """Only the folders above a mount point are held by it. One the walk passed and left with
    ``..`` is not, so the overlay finding stands. Red under the rule without its last condition,
    which answered ok for both."""
    table = {"/data": (0, D755), "/data/sub": (0, D755), "/syslog-ca/l.pem": (0, LNK)}
    v = _verdict(anchor, [ROOT, CA_MOUNT], table=table, links=links)
    assert v.ok is None, v.findings
    assert [f.fstype for f in v.findings] == ["overlay"]


def test_a_mount_tucked_under_another_is_typed_as_the_walk_reaches_it() -> None:
    """A mount tucked between a mount and its parent, as propagation can, is listed after the
    one it hides. The longest prefix took the last listed (ext4); the walk reaches the NFS mount,
    so its finding stands. Red under types from ``mount_of``, which answered ok."""
    lines = [
        ROOT,
        CA_MOUNT,
        "400 500 0:70 :/e /syslog-ca/sub ro - nfs4 h:/e rw",
        "500 200 8:2 / /syslog-ca/sub ro - ext4 /dev/sdb rw",
    ]
    table = {"/syslog-ca/sub": (0, D755), "/syslog-ca/sub/ca.pem": (0, F644)}
    v = _verdict("/syslog-ca/sub/ca.pem", lines, table=table)
    assert v.ok is None, v.findings
    assert [(f.path, f.fstype) for f in v.findings] == [("/syslog-ca/sub", "nfs4")]


def test_a_by_path_anchor_under_an_overlay_root_loads_at_enforce(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The refusal the nightly docker-smoke leg hit: ``[logging].forward_tls_ca_file`` is read
    again by path, so no pin escapes an indeterminate verdict. Under the overlay rule the verdict
    is settled, so enforce loads it; a baked copy is still refused."""
    p = _pem(tmp_path)
    monkeypatch.setattr(ta, "dacl_is_owner_only", lambda _p: True)
    spec = AnchorSpec("t", "[x]", str(p), None, "[x].pin", loads_verified_bytes=False)
    mounted = _verdict("/syslog-ca/ca.pem", [ROOT, PROC, CA_MOUNT])
    monkeypatch.setattr(ta, "anchor_path_verdict", lambda _p: mounted)
    assert ta.enforce_anchor(spec, enforcing=True)
    baked = _verdict("/config/pki/ca.pem", [ROOT, PROC, CA_MOUNT])
    monkeypatch.setattr(ta, "anchor_path_verdict", lambda _p: baked)
    with pytest.raises(TrustAnchorError, match="enforce refuses it") as err:
        ta.enforce_anchor(spec, enforcing=True)
    text = str(err.value)
    # The exception follows the "cannot settle any anchor" sentence at once.
    head = text.index("so it cannot settle any anchor below that mount.")
    assert text.index("attached directly to the overlay") > head, text


def test_the_missing_entry_fix_under_an_overlay_root_names_where_a_copy_can_pass() -> None:
    """Under an overlay ``/`` a copy on a trusted mount attached to it can pass, so the fix no
    longer says no location on the host passes, and says the exception once. Red on origin/main,
    which said no location on the host passes."""
    verdict = _verdict("/tmp/gone.pem", [ROOT, CA_MOUNT])
    assert verdict.ok is False
    text = _path_text(verdict, "/tmp/gone.pem", pin_setting="[x].pin")
    assert "No location passes on this host" not in text, text
    assert text.count("attached directly to the overlay") == 1, text
    assert "can pass only as said above" in text, text


def test_the_missing_entry_fix_under_a_lower_overlay_names_the_mounts_below_it() -> None:
    """Under an overlay below ``/`` the fix does not say only a copy outside it can pass, since a
    copy on a trusted mount attached to it can."""
    lines = [
        "100 50 8:1 / / rw - ext4 /dev/root rw",
        "150 100 0:45 / /ov rw - overlay overlay rw",
    ]
    table = {"/ov": (0, D755), "/ov/tmp": (0, D1777)}
    verdict = _verdict("/ov/tmp/gone.pem", lines, table=table)
    assert verdict.ok is False
    text = _path_text(verdict, "/ov/tmp/gone.pem", pin_setting="[x].pin")
    assert "outside '/ov', or on a mount below it as said above, can pass" in text, text
    assert text.count("attached directly to the overlay") == 1, text


def test_a_second_table_read_that_fails_clears_nothing(monkeypatch: pytest.MonkeyPatch) -> None:
    """If the table cannot be read again after a walk the overlay rule passed, the anchor is not
    settled on the first reading alone."""
    table = "\n".join([ROOT, PROC, CA_MOUNT]) + "\n"
    _host_stubs(monkeypatch, [table, None])
    v = ap.anchor_path_verdict("/syslog-ca/ca.pem")
    assert v.ok is None, v.findings


#: Characters ``str.splitlines`` breaks a line at, which the kernel does not escape in a field of
#: ``/proc/self/mountinfo``: it escapes only space, tab, newline and backslash.
_LINE_BREAKS = ["\r", "\x0b", "\x0c", "\x1c", "\x1d", "\x1e", "\x85", "\u2028", "\u2029"]
#: Unicode whitespace that is no line break, which ``str.split()`` splits a field at.
_FIELD_SPACES = ["\xa0", "\x1f", "\u2003", "\u3000"]


@pytest.mark.parametrize(
    "char",
    _LINE_BREAKS + _FIELD_SPACES,
    ids=[f"U+{ord(c):04X}" for c in _LINE_BREAKS + _FIELD_SPACES],
)
def test_a_mount_point_keeps_every_unescaped_character(char: str) -> None:
    """A mount point holding a character the kernel leaves unescaped is read whole. Red on
    2f7625b, which split lines with ``str.splitlines`` (the table could not be read, and
    ``_parse_mountinfo`` dropped the line) and fields with ``str.split()`` (the point was cut)."""
    point = f"/ca{char}dir"
    text = "\n".join([ROOT, f"200 100 8:1 /x{char}y {point} ro - ext4 /dev/root rw"]) + "\n"
    tree = ap.parse_mount_tree(text)
    assert tree is not None
    assert [(m.mount_id, m.point, m.fstype) for m in tree] == [
        (100, "/", "overlay"),
        (200, point, "ext4"),
    ]
    assert (point, "ext4") in ap._parse_mountinfo(text)


@pytest.mark.parametrize(
    "line",
    [
        "200 100 8:1 /x  /ca ro - ext4 d rw",  # an empty field before the separator
        "200 100 8:1  /x /ca ro - ext4 d rw",
        "200 100 8:1 /x /ca ro -  ext4 d rw",  # an empty type
        "２００ 100 8:1 /x /ca ro - ext4 d rw",  # an id that is not ASCII digits
        "200\xa0 100 8:1 /x /ca ro - ext4 d rw",
        "2_00 100 8:1 /x /ca ro - ext4 d rw",
        " ",  # a line of whitespace other than the final empty piece
        "\x1c\x1d",
    ],
)
def test_a_line_the_kernel_does_not_write_cannot_be_read(line: str) -> None:
    """Fields are split at a single space and lines at a newline, so a line the kernel never
    writes is unreadable rather than read with its fields shifted, its ids aliased, or skipped as
    blank. Red on 2f7625b, which read each of these lines or skipped it. A type of characters
    outside printable ASCII is read, not refused: the tests below it say why."""
    assert ap.parse_mount_tree("\n".join([ROOT, line, CA_MOUNT]) + "\n") is None


#: A FUSE mount whose subtype the mounter chose with characters outside printable ASCII, as an
#: AppImage with a non-ASCII name mounts itself, with a line separator and an escape as well.
_ODD_FUSE_TYPES = ["fuse.Gr\xfcn", "fuse.a\u2028b", "fuse.a\xa0b", "fuse.\x1b[2Jodd"]


@pytest.mark.parametrize("fstype", _ODD_FUSE_TYPES, ids=["umlaut", "U+2028", "U+00A0", "ESC"])
def test_a_table_with_an_odd_fuse_type_elsewhere_still_settles_anchors(fstype: str) -> None:
    """A FUSE mount off the anchor's path with such a subtype leaves the table readable, so the
    anchor is judged as it is without that line. Red on b0fc3ce, which refused the whole table, so
    every anchor's type was unknown."""
    odd = f"300 100 0:70 / /tmp/.mount_x rw,nosuid - {fstype} x rw"
    tree = ap.parse_mount_tree("\n".join([ROOT, PROC, CA_MOUNT, odd]) + "\n")
    assert tree is not None
    assert (tree[-1].point, tree[-1].fstype) == ("/tmp/.mount_x", fstype)
    with_odd = _verdict("/syslog-ca/ca.pem", [ROOT, PROC, CA_MOUNT, odd])
    without = _verdict("/syslog-ca/ca.pem", [ROOT, PROC, CA_MOUNT])
    assert (with_odd.ok, with_odd.findings) == (without.ok, without.findings)
    assert with_odd.ok is not None


@pytest.mark.parametrize("fstype", _ODD_FUSE_TYPES, ids=["umlaut", "U+2028", "U+00A0", "ESC"])
def test_an_odd_fuse_type_over_a_restricted_file_is_refused_through_fuse(fstype: str) -> None:
    """A key file under such a FUSE mount is refused through the ``fuse`` base type, and the
    refusal quotes no raw character of the subtype. Red on b0fc3ce, where ``_parse_mountinfo``
    dropped the line, so the file was judged on the overlay root below, a type the rule does not
    judge, and passed."""
    from messagefoundry import restricted_file

    text = "\n".join([ROOT, PROC, f"300 100 0:70 / /keys rw,nosuid - {fstype} x rw"]) + "\n"
    tree = {"/": (0, D755), "/keys": (10001, 0o40700), "/keys/k.key": (10001, 0o100600)}

    def lstat_fn(part: str) -> PosixStat:
        if part not in tree:
            raise FileNotFoundError(2, "not recorded", part)
        return PosixStat(*tree[part])

    problem = restricted_file._posix_link_problem(
        "/keys/k.key",
        cwd="/",
        euid=10001,
        lstat_fn=lstat_fn,
        readlink_fn=lambda _part: "",
        mounts_fn=lambda: ap._parse_mountinfo(text),
    )
    assert problem is not None and "on a mount of type network or FUSE," in problem
    assert problem.isascii() and problem.isprintable()


def test_an_empty_source_field_is_read() -> None:
    """The kernel writes an empty field after the type for a mount whose source is empty, so
    that line is read. Green on 2f7625b too: it pins that the tail is not held to the empty-field
    rule of the head, under which every host with such a mount would read no table."""
    tree = ap.parse_mount_tree("\n".join([ROOT, "200 100 0:60 / /syslog-ca rw - tmpfs  rw"]))
    assert tree is not None
    assert (tree[1].point, tree[1].fstype) == ("/syslog-ca", "tmpfs")


def test_an_nfs_mount_with_a_no_break_space_stacked_on_the_ca_keeps_its_finding() -> None:
    """An NFS mount stacked on the CA mount, with a no-break space in its root field (the path
    within the exported file system, which precedes the mount point). Red on 2f7625b, where
    ``str.split()`` cut that field in two, so the NFS mount's point read as ``port``, the walk
    reached the CA mount, and the anchor passed (ok=True). The source field holds one too; alone,
    after the separator, it never moved the type field, so it is no red case on its own."""
    nfs = "300 200 0:61 /ex\xa0port /syslog-ca ro - nfs4 h:/ex\xa0port rw"
    v = _verdict("/syslog-ca/ca.pem", [ROOT, PROC, CA_MOUNT, nfs])
    assert v.ok is not True, v.findings
    assert ("/syslog-ca", "nfs4") in [(f.path, f.fstype) for f in v.findings], v.findings
