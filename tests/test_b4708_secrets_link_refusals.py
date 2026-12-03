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
    with pytest.raises(
        SecretsDirectoryError, match="is a junction, link or mounted volume"
    ) as refused:
        open_secrets_directory(_env(deeper))
    assert str(tmp_path) not in str(refused.value)  # a folder is named by its place, never spelled
    assert _FROM_FILE not in str(refused.value)


def test_a_dot_dot_part_is_refused_before_the_walk_could_pass_over_a_link(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """``x\\missing\\..\\mine\\secrets`` reaches the link ``mine`` on Windows, which reads ``..``
    by spelling, while a walk of the parts as written stops at ``missing``. So a ``..`` part is
    refused whatever follows it."""
    judge_links_only_under(monkeypatch, tmp_path)
    real = tmp_path / "real"
    real.mkdir(mode=0o700)
    _directory(real)
    _folder_link(tmp_path / "mine", real)
    spelled = Path(f"{tmp_path}{os.sep}missing{os.sep}..{os.sep}mine{os.sep}secrets")
    with pytest.raises(SecretsDirectoryError, match="its path has a '..' part"):
        open_secrets_directory(_env(spelled))


@pytest.mark.skipif(sys.platform != "win32", reason="a subst drive is a Windows drive letter")
def test_a_directory_on_a_subst_drive_is_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A subst drive stands for another folder, whose own path, and any link on it, the walk of
    the path as written never reads, so a directory on one is refused. The drive's answer is
    faked; the directory is real, and opens when its drive is a real volume."""
    directory = _directory(tmp_path)
    assert open_secrets_directory(_env(directory)) is not None  # the control: a real volume
    asked: list[str] = []

    def subst(drive: str) -> str | None:
        asked.append(drive)
        return "\\??\\C:\\Users\\All Users\\synthetic"

    monkeypatch.setattr(engine_secrets, "_query_drive", subst)
    with pytest.raises(SecretsDirectoryError, match="is on a subst drive"):
        open_secrets_directory(_env(directory))
    assert asked == [directory.drive]


@pytest.mark.skipif(sys.platform != "win32", reason="a drive letter's target is a Windows device")
@pytest.mark.parametrize(
    "answer",
    ["\\Device\\HarddiskVolume3\\Users\\synthetic", "\\GLOBAL??\\C:\\synthetic", "\\Device\\Mup"],
)
def test_a_directory_on_a_drive_defined_by_a_raw_target_folder_is_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, answer: str
) -> None:
    """``DefineDosDeviceW`` with a raw NT target can make a drive stand for a folder past its
    device, which no ``\\??\\`` prefix marks; read as a real volume, a link above that folder was
    never walked. It is refused as a subst drive is. ``\\Device\\Mup`` alone, a whole device, is
    the control that still opens."""
    directory = _directory(tmp_path)
    monkeypatch.setattr(engine_secrets, "_query_drive", lambda drive: answer)
    if answer == "\\Device\\Mup":
        assert open_secrets_directory(_env(directory)) is not None
        return
    with pytest.raises(SecretsDirectoryError, match="a drive defined to stand for a folder"):
        open_secrets_directory(_env(directory))


@pytest.mark.parametrize(
    ("answer", "a_folder"),
    [
        (None, False),
        ("\\Device\\HarddiskVolume3", False),
        ("\\Device\\LanmanRedirector\\;Z:000000000001a2b3\\host\\share", False),
        ("\\Device\\LanmanRedirector\\;z:000000000001a2b3\\host\\share", False),
        ("\\??\\C:\\synthetic", True),
        ("\\??\\UNC\\host\\share", True),
        ("\\Device\\HarddiskVolume3\\synthetic", True),
        ("\\Device\\HarddiskVolume3\\", True),
        ("\\GLOBAL??\\C:\\synthetic", True),
        # A raw target onto a local folder whose name starts with ';' is no redirector answer.
        ("\\Device\\HarddiskVolume3\\;x\\link\\inner", True),
        ("\\Device\\LanmanRedirector\\;Y:000000000001a2b3\\host\\share", True),
        # A local folder ';Z' spelled with a stream suffix: the same letter, then no hex logon id.
        ("\\Device\\HarddiskVolume3\\;Z::$INDEX_ALLOCATION\\link\\inner", True),
        ("\\Device\\HarddiskVolume3\\;Z:$I30:$INDEX_ALLOCATION\\link", True),
    ],
)
def test_a_drive_answer_is_read_as_a_folder_unless_a_whole_device_or_a_share(
    answer: str | None, a_folder: bool
) -> None:
    assert engine_secrets._drive_stands_for_a_folder(answer, "Z:") is a_folder


@pytest.mark.parametrize(
    "answer",
    [
        "\\Device\\HarddiskVolume3\\x\\Device\\LanmanRedirector\\;Z:000000000001a2b3\\host\\share",
        "\\GLOBAL??\\C:\\Device\\LanmanRedirector\\;Z:000000000001a2b3\\host\\share",
        "x\\Device\\LanmanRedirector\\;Z:000000000001a2b3\\host\\share",
    ],
)
def test_a_redirector_shape_after_another_prefix_is_not_read_as_a_share(answer: str) -> None:
    """The redirector reading is anchored at the start of the answer: a folder whose path merely
    contains a redirector-shaped run further on is still a folder. A search for the shape anywhere
    in the answer would read these as shares and pass them."""
    assert engine_secrets._drive_stands_for_a_folder(answer, "Z:") is True
    # Control: the same redirector run with the prefix taken off is a share, so the prefix alone
    # is what makes the answer a folder.
    share = answer[answer.index("\\Device\\LanmanRedirector") :]
    assert engine_secrets._drive_stands_for_a_folder(share, "Z:") is False


@pytest.mark.parametrize(
    ("answer", "letter", "a_folder"),
    [
        ("\\Device\\LanmanRedirector\\;Z:000000000001a2b3\\host\\share", "z:", False),
        ("\\Device\\LanmanRedirector\\;z:000000000001a2b3\\host\\share", "z:", False),
        ("\\Device\\LanmanRedirector\\;Y:000000000001a2b3\\host\\share", "z:", True),
        # A Kelvin sign casefolds to 'k', but is no drive letter.
        ("\\Device\\LanmanRedirector\\;\u212a:000000000001a2b3\\host\\share", "K:", True),
    ],
)
def test_the_redirector_letter_is_compared_case_blind_and_ascii_only(
    answer: str, letter: str, a_folder: bool
) -> None:
    """The drive asked about may be spelled in lower case (``z:\\secrets``); the redirector's own
    letter is read as ``A`` to ``Z`` only."""
    assert engine_secrets._drive_stands_for_a_folder(answer, letter) is a_folder


@pytest.mark.skipif(sys.platform != "win32", reason="a stream part is a Windows path spelling")
@pytest.mark.parametrize("part", ["x::$INDEX_ALLOCATION", "mine::$INDEX_ALLOCATION"])
def test_a_part_with_a_colon_is_refused_before_the_walk_could_restart_on_another_drive(
    tmp_path: Path, part: str
) -> None:
    """``x::$INDEX_ALLOCATION`` names the folder ``x`` to Windows, but pathlib joins it as a path
    on drive ``x:``, so a walk of the parts as written would read the wrong folder."""
    assert (Path(tmp_path.anchor) / "x::$INDEX_ALLOCATION").drive == "x:"  # the restart itself
    spelled = Path(f"{tmp_path}{os.sep}{part}{os.sep}secrets")
    with pytest.raises(SecretsDirectoryError, match="has a stream suffix"):
        open_secrets_directory(_env(spelled))


@pytest.mark.skipif(sys.platform != "win32", reason="a GLOBALROOT path is a Windows device path")
@pytest.mark.parametrize(
    "spelled",
    [
        "\\\\?\\GLOBALROOT\\Device\\HarddiskVolume1\\synthetic\\secrets",
        "\\\\?\\Global\\GLOBALROOT\\Device\\HarddiskVolume1\\synthetic\\secrets",
        "\\\\?\\Global\\C:\\synthetic\\secrets",
        "\\\\?\\SYNTHETICDEV\\synthetic\\secrets",
        "\\\\.\\SYNTHETICDEV\\synthetic\\secrets",
    ],
)
def test_a_globalroot_path_is_refused_with_a_remedy_that_names_a_drive_or_share(
    spelled: str,
) -> None:
    """Before this, a ``\\\\?\\GLOBALROOT`` path was refused because lstat cannot read the object
    directory ``Device``, with a remedy to grant the engine the right to reach it, which no grant
    gives."""
    with pytest.raises(SecretsDirectoryError, match="its path is a device path") as refused:
        open_secrets_directory(_env(Path(spelled)))
    assert "Name it by a drive letter or share path" in str(refused.value)
    assert "right to reach it" not in str(refused.value)


def test_a_folder_above_of_an_unread_reparse_kind_is_refused_with_a_move_out_remedy(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A cloud-synced folder, such as OneDrive's, is a reparse point lstat may give no tag for. It
    sits at its real path, so the remedy says to move out of it, not to name it by its real path."""
    real_lstat = os.lstat
    above = tmp_path / "cloud"
    above.mkdir()

    def lstat(path: Any, *args: Any, **kwargs: Any) -> Any:
        status = real_lstat(path, *args, **kwargs)
        if Path(path) == above:
            return SimpleNamespace(
                st_mode=status.st_mode,
                st_file_attributes=stat.FILE_ATTRIBUTE_REPARSE_POINT,
                st_reparse_tag=0,
            )
        return status

    monkeypatch.setattr(os, "lstat", lstat)
    with pytest.raises(SecretsDirectoryError, match="whose kind could not be read") as refused:
        open_secrets_directory(_env(above / "secrets"))
    assert "Move the directory out of it" in str(refused.value)
    assert "by its real path" not in str(refused.value)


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
    """A link swapped in after every probe by name, right before the open, is refused by the open,
    which does not follow it (``O_NOFOLLOW``). Before #4708 the open followed it and read the
    restricted file it names; there was no unfollowed open to wrap, so the patch below fails."""
    directory = _directory(tmp_path)
    _put(directory, "MEFOR_STORE_PASSWORD", _FROM_FILE)
    elsewhere = _put(tmp_path, "elsewhere", "synthetic-elsewhere-value")
    secrets = open_secrets_directory(_env(directory))
    assert secrets is not None
    real_open = restricted_file.open_unfollowed_for_read
    swapped: list[str] = []

    def swap_then_open(path: Path) -> int:
        if path.name == "MEFOR_STORE_PASSWORD" and not swapped:
            swapped.append(path.name)
            path.unlink()
            path.symlink_to(elsewhere)
        return real_open(path)

    monkeypatch.setattr(restricted_file, "open_unfollowed_for_read", swap_then_open)
    with pytest.raises(SecretsDirectoryError, match="was replaced by a link") as refused:
        secrets.read("MEFOR_STORE_PASSWORD")
    assert swapped
    assert "synthetic-elsewhere-value" not in str(refused.value)


def test_an_argument_error_from_the_open_or_the_handle_check_is_a_refusal(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """``ctypes.ArgumentError`` is not an ``OSError``; uncaught, it left the read as a bare error
    rather than a refusal naming the setting."""
    import ctypes

    directory = _directory(tmp_path)
    _put(directory, "MEFOR_STORE_PASSWORD", _FROM_FILE)
    secrets = open_secrets_directory(_env(directory))
    assert secrets is not None

    def bad(*_args: Any) -> Any:
        raise ctypes.ArgumentError("synthetic")

    real_open = restricted_file.open_unfollowed_for_read
    monkeypatch.setattr(restricted_file, "open_unfollowed_for_read", bad)
    with pytest.raises(SecretsDirectoryError, match="could not be read \\(ArgumentError\\)"):
        secrets.read("MEFOR_STORE_PASSWORD")
    # The judging through the handle breaks only once the file is open, after the access check by
    # name, which on POSIX calls the same owner-and-mode judge; the first fstat of it raises.
    real_fstat = os.fstat

    def fstat_once(fd: int) -> Any:
        monkeypatch.setattr(os, "fstat", real_fstat)
        bad()

    def open_then_break(path: Path) -> int:
        fd = real_open(path)
        monkeypatch.setattr(os, "fstat", fstat_once)
        return fd

    monkeypatch.setattr(restricted_file, "open_unfollowed_for_read", open_then_break)
    with pytest.raises(SecretsDirectoryError, match="could not be read \\(ArgumentError\\)"):
        secrets.read("MEFOR_STORE_PASSWORD")


def test_a_close_that_fails_after_the_read_is_a_refusal(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The close sits inside the converting handler, as the ``with`` of the read on main did, so a
    failed close is a refusal naming the setting, not a bare ``OSError``."""
    import errno

    directory = _directory(tmp_path)
    _put(directory, "MEFOR_STORE_PASSWORD", _FROM_FILE)
    secrets = open_secrets_directory(_env(directory))
    assert secrets is not None
    real_close = os.close
    closed: list[int] = []

    def close(fd: int) -> None:
        real_close(fd)
        closed.append(fd)
        raise OSError(errno.EIO, "synthetic I/O error")

    monkeypatch.setattr(os, "close", close)
    with pytest.raises(SecretsDirectoryError, match="could not be read \\(synthetic I/O error\\)"):
        secrets.read("MEFOR_STORE_PASSWORD")
    assert closed  # the control: the descriptor was closed, and the failure came from the close


def test_a_close_that_fails_keeps_a_refusal_already_decided(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A refusal decided through the handle, here a file swapped after the check, is the one
    raised when the close then fails, not a generic read failure that hides it."""
    import errno

    directory = _directory(tmp_path)
    _put(directory, "MEFOR_STORE_PASSWORD", _FROM_FILE)
    secrets = open_secrets_directory(_env(directory))
    assert secrets is not None
    real_close = os.close

    def close(fd: int) -> None:
        real_close(fd)
        raise OSError(errno.EIO, "synthetic I/O error")

    monkeypatch.setattr(os.path, "samestat", lambda a, b: False)
    monkeypatch.setattr(os, "close", close)
    with pytest.raises(SecretsDirectoryError, match="was replaced after it was checked"):
        secrets.read("MEFOR_STORE_PASSWORD")


@pytest.mark.skipif(sys.platform == "win32", reason="O_NONBLOCK is a POSIX open flag")
def test_the_unfollowed_open_leaves_the_descriptor_blocking(tmp_path: Path) -> None:
    """``O_NONBLOCK`` keeps a FIFO from holding the open, and is cleared once the file is open, so
    the read blocks as main's did and is never refused with ``EAGAIN``."""
    plain = _put(tmp_path, "plain", "synthetic")
    fd = restricted_file.open_unfollowed_for_read(plain)
    try:
        import fcntl

        assert not fcntl.fcntl(fd, fcntl.F_GETFL) & os.O_NONBLOCK
        assert os.read(fd, 64) == b"synthetic"
    finally:
        os.close(fd)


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
    with pytest.raises(secrets_dpapi.DpapiError, match="cannot read encryption_key_file"):
        secrets_dpapi.load_protected_key(tmp_path / "absent.key")
    assert checked == []


@pytest.mark.parametrize("platform", ["linux", "win32"])
def test_an_unchecked_answer_is_not_warned_of_off_windows(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
    platform: str,
) -> None:
    """Off Windows, an answer that found nothing, only that the check could not be completed (an
    unread mount table), was warned of as "not restricted" right before the unprotect refused for
    want of DPAPI. It is no longer; on Windows, and for a finding anywhere, the warning stays."""
    key_file = tmp_path / "store.key"
    key_file.write_bytes(b"synthetic-blob")

    def unprotect(blob: bytes) -> bytes:
        raise secrets_dpapi.DpapiUnavailable("synthetic: no DPAPI here")

    monkeypatch.setattr(sys, "platform", platform)
    monkeypatch.setattr(secrets_dpapi, "dpapi_unprotect", unprotect)
    cases: list[tuple[str, bool]] = [
        (restricted_file.UncheckedProblem("synthetic mount table unread"), platform == "win32"),
        ("a synthetic finding", True),
    ]
    for answer, warned in cases:
        monkeypatch.setattr(
            restricted_file, "broad_access_problem", lambda path, _a=answer, **_k: _a
        )
        monkeypatch.setattr(secrets_dpapi, "_checked_key_files", set())
        caplog.clear()
        with (
            caplog.at_level(logging.WARNING, logger=secrets_dpapi.__name__),
            pytest.raises(secrets_dpapi.DpapiUnavailable),
        ):
            secrets_dpapi.load_protected_key(key_file)
        assert ("is not restricted" in caplog.text) is warned, answer
