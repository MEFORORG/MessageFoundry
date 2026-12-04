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
import sys
from pathlib import Path

import pytest

from messagefoundry.auth import anchor_path as ap
from messagefoundry.auth import trust_anchors as ta
from messagefoundry.auth.anchor_path import PosixStat, posix_path_verdict
from messagefoundry.auth.trust_anchors import AnchorSpec, TrustAnchorError
from tests.test_anchor_path import _pem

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
    euid: int = 10001,
) -> ap.PathVerdict:
    text = "\n".join(lines) + "\n"
    full = {**SMOKE, **(table or {})}
    mounts = ap._parse_mountinfo(text)
    tree = ap.parse_mount_tree(text)

    def lstat_fn(p: str) -> PosixStat:
        if p not in full:
            raise FileNotFoundError(2, "not recorded", p)
        return PosixStat(*full[p])

    return posix_path_verdict(
        anchor,
        cwd="/",
        euid=euid,
        lstat_fn=lstat_fn,
        readlink_fn=lambda p: LINKS[p],
        fstype_fn=lambda p: ap.mount_of(p, mounts),
        attached_fn=lambda p: ap.mount_link(p, tree) if tree else None,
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
    v = _verdict("/syslog-ca/ca.pem", [ROOT, CA_MOUNT, "garbage"])
    assert v.ok is None
    assert [f.fstype for f in v.findings] == ["overlay"]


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


class _St:
    def __init__(self, uid: int, mode: int) -> None:
        self.st_uid = uid
        self.st_mode = mode


def test_the_host_reader_passes_the_table_it_read(monkeypatch: pytest.MonkeyPatch) -> None:
    """``anchor_path_verdict`` on POSIX reads ``/proc/self/mountinfo`` once and clears the overlay
    finding from it. Red on origin/main, which has no ``_read_mountinfo`` and no overlay rule."""
    monkeypatch.setattr(ap, "_read_mountinfo", lambda: "\n".join([ROOT, PROC, CA_MOUNT]) + "\n")
    # ``ap.sys`` and ``ap.os`` are these modules, so the patches are global for the one call.
    monkeypatch.setattr(sys, "platform", "linux")
    monkeypatch.setattr(os, "lstat", lambda p: _St(*SMOKE[os.fspath(p)]))
    v = ap.anchor_path_verdict("/syslog-ca/ca.pem")
    monkeypatch.undo()
    assert v.ok is True, v.findings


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
    # The refusal names the exception rather than leaving "cannot settle any anchor" unqualified.
    assert "attached directly to the overlay" in str(err.value)


def test_the_missing_entry_fix_under_an_overlay_root_names_where_a_copy_can_pass() -> None:
    """Under an overlay ``/`` a copy on a trusted mount attached to it can pass, so the fix no
    longer says no location on the host passes. Red on origin/main, which said it did."""
    verdict = _verdict("/tmp/gone.pem", [ROOT, CA_MOUNT])
    assert verdict.ok is False
    mount = next(f for f in verdict.findings if f.mount)
    lines = ta._missing_entry_fix(AnchorSpec("t", "[x]", "/tmp/gone.pem", None, "[x].pin"), mount)
    text = " ".join(lines)
    assert "No location passes on this host" not in text, text
    assert "attached directly to the overlay" in text and "can pass" in text, text
