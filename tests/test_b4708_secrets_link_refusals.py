# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""Vault BACKLOG #4708: the secrets directory's link refusals, and the store key file's check order.

* Item 1: a junction or link in ANY folder above the secrets directory is refused, whoever can
  change it, where the access check alone passed one only trusted accounts can change.
* Item 2: a secret file is opened without following a link and judged through what was opened, so
  a file swapped in after the access check is not read unjudged.
* Item 4: a Windows reparse point is told apart by its tag: a link is refused as a link, and any
  other reparse point is still refused, named by its tag rather than as a link.
* Item 5: ``secrets_dpapi.load_protected_key`` checks its key file before it reads it.

Synthetic values only."""

from __future__ import annotations

import importlib
import logging
import os
import stat
import sys
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from messagefoundry import engine_secrets, restricted_file, secrets_dpapi
from messagefoundry.engine_secrets import SecretsDirectoryError, open_secrets_directory
from tests.test_engine_secrets import _FROM_FILE, _broaden, _directory, _env, _folder_link, _put
from tests.test_restricted_file import judge_links_only_under

# --- item 1: every link above the directory -----------------------------------------------------


def test_a_link_above_the_directory_is_refused_even_when_only_the_engine_can_change_it(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The engine's own junction (Windows) or link (POSIX) in its own folder, which the access
    check's link rule passes, is refused: a link above the directory is refused whoever can change
    it. Before #4708 this opened."""
    judge_links_only_under(monkeypatch, tmp_path)
    real = tmp_path / "real"
    real.mkdir(mode=0o700)
    directory = _directory(real)
    _put(directory, "MEFOR_STORE_PASSWORD", _FROM_FILE)
    assert open_secrets_directory(_env(directory)) is not None  # the control: no link on the path
    _folder_link(tmp_path / "mine", real)
    deeper = tmp_path / "mine" / "secrets"
    with pytest.raises(SecretsDirectoryError, match="on its path is a junction or link") as refused:
        open_secrets_directory(_env(deeper))
    assert str(tmp_path / "mine") in str(refused.value)
    assert _FROM_FILE not in str(refused.value)


@pytest.mark.skipif(sys.platform != "win32", reason="a subst drive is a Windows drive letter")
def test_a_directory_on_a_subst_drive_is_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A subst drive stands for another folder, whose own path, and any link on it, the walk of
    the path as written never reads, so a directory on one is refused. The drive's answer is
    faked; the directory is real, and opens when its drive is a real volume."""
    from messagefoundry.auth import anchor_path

    directory = _directory(tmp_path)
    assert open_secrets_directory(_env(directory)) is not None  # the control: a real volume
    asked: list[str] = []

    def subst(drive: str) -> str | None:
        asked.append(drive)
        return "\\??\\C:\\Users\\All Users\\synthetic"

    monkeypatch.setattr(anchor_path, "query_drive_target", subst)
    with pytest.raises(SecretsDirectoryError, match="is on a subst drive"):
        open_secrets_directory(_env(directory))
    assert asked == [directory.drive]


def test_a_missing_folder_above_the_directory_is_reported_as_a_missing_directory(
    tmp_path: Path,
) -> None:
    """The walk stops at a folder that does not exist, so the refusal is the one a missing
    directory always got, not a walk error."""
    with pytest.raises(SecretsDirectoryError, match="is not a directory, or does not exist"):
        open_secrets_directory(_env(tmp_path / "absent" / "secrets"))


# --- item 2: the file is judged through what was opened -----------------------------------------


def _swap_after_first_check(monkeypatch: pytest.MonkeyPatch, name: str, swap: Any) -> list[str]:
    """Run ``swap`` once, right after the first access check of the file ``name`` passes."""
    real_check = engine_secrets._check
    swapped: list[str] = []

    def check(path: Path, what: str, *, directory: bool = False) -> None:
        real_check(path, what, directory=directory)
        if path.name == name and not swapped:
            swapped.append(name)
            swap(path)

    monkeypatch.setattr(engine_secrets, "_check", check)
    return swapped


def test_a_broad_file_swapped_in_after_the_check_is_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A file a broad group can read, renamed over the checked one between the check and the read,
    is judged through the handle the read uses and refused. Before #4708 its value was read."""
    directory = _directory(tmp_path)
    _put(directory, "MEFOR_STORE_PASSWORD", _FROM_FILE)
    planted = _put(tmp_path, "planted", "synthetic-planted-value")
    _broaden(planted)
    secrets = open_secrets_directory(_env(directory))
    assert secrets is not None
    swapped = _swap_after_first_check(
        monkeypatch, "MEFOR_STORE_PASSWORD", lambda path: os.replace(planted, path)
    )
    with pytest.raises(SecretsDirectoryError, match="is not restricted") as refused:
        secrets.read("MEFOR_STORE_PASSWORD")
    assert swapped  # the control: the swap ran, after a check that passed
    assert "synthetic-planted-value" not in str(refused.value)


@pytest.mark.skipif(
    sys.platform == "win32", reason="a POSIX symbolic link, which needs no privilege"
)
def test_a_link_swapped_in_after_the_check_is_never_followed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A link swapped in after the check is refused by the open, which does not follow it. Before
    #4708 the stat and the open followed it and read the restricted file it names."""
    directory = _directory(tmp_path)
    _put(directory, "MEFOR_STORE_PASSWORD", _FROM_FILE)
    elsewhere = _put(tmp_path, "elsewhere", "synthetic-elsewhere-value")
    secrets = open_secrets_directory(_env(directory))
    assert secrets is not None

    def to_link(path: Path) -> None:
        path.unlink()
        path.symlink_to(elsewhere)

    swapped = _swap_after_first_check(monkeypatch, "MEFOR_STORE_PASSWORD", to_link)
    with pytest.raises(SecretsDirectoryError, match="replaced"):
        secrets.read("MEFOR_STORE_PASSWORD")
    assert swapped


def test_an_unswapped_file_still_reads(tmp_path: Path) -> None:
    """The control for the two tests above: with nothing swapped the value reads."""
    directory = _directory(tmp_path)
    _put(directory, "MEFOR_STORE_PASSWORD", _FROM_FILE + "\n")
    secrets = open_secrets_directory(_env(directory))
    assert secrets is not None
    assert secrets.read("MEFOR_STORE_PASSWORD") == _FROM_FILE


# --- item 4: reparse tags told apart --------------------------------------------------------------

_MOUNT_POINT, _SYMLINK, _DEDUP, _WSL_LINK = 0xA0000003, 0xA000000C, 0x80000013, 0xA000001D


def _windows_status(tag: int, *, mode: int = stat.S_IFREG | 0o600) -> SimpleNamespace:
    return SimpleNamespace(
        st_mode=mode, st_file_attributes=stat.FILE_ATTRIBUTE_REPARSE_POINT, st_reparse_tag=tag
    )


@pytest.mark.parametrize("tag", [_MOUNT_POINT, _SYMLINK, _WSL_LINK])
def test_a_name_surrogate_reparse_point_is_a_link(tag: int) -> None:
    assert restricted_file.names_another_path(_windows_status(tag))
    assert restricted_file.windows_reparse_problem(_windows_status(tag)) == (
        "it is a link, so the access list of the file behind it was not read"
    )


def test_a_reparse_point_that_names_no_other_path_is_refused_by_its_tag_not_as_a_link() -> None:
    status = _windows_status(_DEDUP)
    assert not restricted_file.names_another_path(status)
    problem = restricted_file.windows_reparse_problem(status)
    assert (
        problem is not None and "is a reparse point that is not a link (tag 0x80000013)" in problem
    )
    assert not problem.startswith("it is a link")
    # A tag Python's lstat did not read (it follows such a reparse point) is not printed as 0.
    unread = restricted_file.windows_reparse_problem(_windows_status(0))
    assert unread is not None and "not a link, such as" in unread and "tag" not in unread
    # Controls: no reparse point is no problem, and a POSIX link is a link.
    assert (
        restricted_file.windows_reparse_problem(
            SimpleNamespace(st_mode=stat.S_IFREG, st_file_attributes=0)
        )
        is None
    )
    assert restricted_file.names_another_path(SimpleNamespace(st_mode=stat.S_IFLNK | 0o777))


def test_the_access_check_names_a_non_link_reparse_point_by_its_tag(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """``broad_access_problem``'s Windows arm, forced on any platform. Before #4708 every reparse
    point was answered "it is a link"; it is still refused, so nothing a link check refused passes."""
    target = tmp_path / "MEFOR_STORE_PASSWORD"
    target.write_bytes(b"synthetic")
    importlib.import_module(
        "messagefoundry.config.wiring"
    )  # never loaded under the forced platform
    real_lstat = os.lstat
    tags = {"tag": _DEDUP}

    def lstat(path: Any, **kwargs: Any) -> Any:
        if os.fspath(path) == os.fspath(target):
            return _windows_status(tags["tag"])
        return real_lstat(path, **kwargs)

    monkeypatch.setattr(os, "lstat", lstat)
    monkeypatch.setattr(sys, "platform", "win32")
    problem = restricted_file.broad_access_problem(target, holder_judged=True)
    tags["tag"] = _MOUNT_POINT
    as_link = restricted_file.broad_access_problem(target, holder_judged=True)
    monkeypatch.undo()
    assert (
        problem is not None and "is a reparse point that is not a link (tag 0x80000013)" in problem
    )
    assert as_link == "it is a link, so the access list of the file behind it was not read"


# --- item 5: the store key file is checked before it is read --------------------------------------


def test_the_key_file_is_checked_before_it_is_read_and_warned_even_when_unprotect_fails(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    key_file = tmp_path / "store.key"
    key_file.write_bytes(b"synthetic-blob")
    order: list[str] = []

    def check(path: Path, **_kwargs: Any) -> str | None:
        order.append("check")
        return "a synthetic finding"

    def unprotect(blob: bytes) -> bytes:
        order.append("unprotect")
        raise secrets_dpapi.DpapiError("synthetic: cannot unprotect here")

    monkeypatch.setattr(restricted_file, "broad_access_problem", check)
    monkeypatch.setattr(secrets_dpapi, "dpapi_unprotect", unprotect)
    monkeypatch.setattr(secrets_dpapi, "_checked_key_files", set())
    monkeypatch.setattr(sys, "platform", "win32")  # the check runs where DPAPI is
    with (
        caplog.at_level(logging.WARNING, logger=secrets_dpapi.__name__),
        pytest.raises(secrets_dpapi.DpapiError),
    ):
        secrets_dpapi.load_protected_key(key_file)
    assert order == ["check", "unprotect"]
    assert "a synthetic finding" in caplog.text


def test_a_missing_key_file_is_not_checked(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """A file that does not exist is not checked, so the read reports it missing with no warning."""
    checked: list[Path] = []
    monkeypatch.setattr(
        restricted_file, "broad_access_problem", lambda path, **_k: checked.append(path)
    )
    monkeypatch.setattr(secrets_dpapi, "_checked_key_files", set())
    monkeypatch.setattr(sys, "platform", "win32")
    with pytest.raises(secrets_dpapi.DpapiError, match="cannot read encryption_key_file"):
        secrets_dpapi.load_protected_key(tmp_path / "absent.key")
    assert checked == []


def test_the_key_file_is_not_checked_off_windows(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Off Windows there is no DPAPI, so the check does not run and no warning with a Windows
    remedy is given before the unprotect refuses."""
    key_file = tmp_path / "store.key"
    key_file.write_bytes(b"synthetic-blob")
    checked: list[Path] = []
    monkeypatch.setattr(
        restricted_file, "broad_access_problem", lambda path, **_k: checked.append(path)
    )
    monkeypatch.setattr(secrets_dpapi, "_checked_key_files", set())
    monkeypatch.setattr(sys, "platform", "linux")

    def unavailable(blob: bytes) -> bytes:
        raise secrets_dpapi.DpapiUnavailable("synthetic: no DPAPI here")

    monkeypatch.setattr(secrets_dpapi, "dpapi_unprotect", unavailable)
    with pytest.raises(secrets_dpapi.DpapiUnavailable):
        secrets_dpapi.load_protected_key(key_file)
    assert checked == []
