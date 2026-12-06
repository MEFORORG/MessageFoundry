# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""BACKLOG #6633 item 1: the DR early staging sweep's fallback, by volume kind.

When no owner probe can be made in the staging root, as on a volume a killed run filled, the early
sweep went by the process's owner only where the staging root itself carried it. On the default
Windows install the data dir is owned by Administrators, not the service account, so that gate
failed, the sweep was off, and every later run would refuse with kind `space` until someone
deleted the leftover by hand. The owner ruled on engine PR 2764 (2026-11-04): on a local volume,
fall back to the process owner; keep the gate on network shares. On a local volume that owner is
the one a new entry gets, read without a write; a volume whose kind cannot be read is gated, as a
share is.

Every test uses synthetic bytes only. Severity is conditional (CLAUDE.md section 0)."""

from __future__ import annotations

import contextlib
import errno
import logging
import os
import shutil
import sys
import tempfile
from collections.abc import Iterator
from pathlib import Path
from types import SimpleNamespace
from typing import cast

import pytest

from messagefoundry.pipeline import dr_backup
from tests.test_b2420_staging_truncate import _abandoned, _exists_at_open, _store_and_runner
from tests.test_b4988_b4989_dr_staging import _probe_creation_fails_in


def _root_owned_by_another(root: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """``root`` itself reports an owner that is not the process's, as a data dir an installer made
    as Administrators does, read by path or through a descriptor. What is under it keeps its real
    owner."""
    real_owner = dr_backup._owner_of
    real_fd_owner = dr_backup._owner_of_fd

    def owner(path: Path) -> object | None:
        return "installer-owner" if Path(path).absolute() == root else real_owner(path)

    def fd_owner(fd: int, opened_as: Path) -> object | None:
        if Path(opened_as).absolute() == root:
            return "installer-owner"
        return real_fd_owner(fd, opened_as)

    monkeypatch.setattr(dr_backup, "_owner_of", owner)
    monkeypatch.setattr(dr_backup, "_owner_of_fd", fd_owner)


def _volume_reads(monkeypatch: pytest.MonkeyPatch, *, local: bool) -> list[Path]:
    """Every volume read answers ``local``. Returns the paths read."""
    seen: list[Path] = []

    def answer(fd: int, opened_as: Path) -> bool:
        seen.append(Path(opened_as))
        return local

    monkeypatch.setattr(dr_backup, "_volume_is_local", answer)
    return seen


def _local_entry_owner_is(monkeypatch: pytest.MonkeyPatch, owner: object | None) -> None:
    monkeypatch.setattr(dr_backup, "_local_entry_owner", lambda: owner)


def _fallback(root: Path, process: object | None, *, list_refused: bool) -> object | None:
    """``_fallback_root_owner`` in a run where no other probe was refused for its access list."""
    return dr_backup._fallback_root_owner(
        root, process, list_refused=list_refused, refusals=dr_backup._ListRefusedVolumes()
    )


def test_on_a_local_volume_the_fallback_is_a_new_entrys_owner_whoever_owns_the_root(
    tmp_path, monkeypatch
) -> None:
    root = (tmp_path / "root").absolute()
    root.mkdir()
    _root_owned_by_another(root, monkeypatch)
    seen = _volume_reads(monkeypatch, local=True)
    _local_entry_owner_is(monkeypatch, "new-entry-owner")
    assert _fallback(root, "process-owner", list_refused=False) == "new-entry-owner"
    assert seen == [root]


def test_on_a_local_volume_the_fallback_needs_no_process_owner(tmp_path, monkeypatch) -> None:
    """On Windows the process's owner is read by a probe in the OS temp dir, a write that a full
    volume refuses too. The owner a new local entry gets is read without one."""
    root = (tmp_path / "root").absolute()
    root.mkdir()
    _volume_reads(monkeypatch, local=True)
    _local_entry_owner_is(monkeypatch, "new-entry-owner")
    assert _fallback(root, None, list_refused=False) == "new-entry-owner"


def test_on_a_local_volume_an_unreadable_new_entry_owner_turns_the_sweep_off(
    tmp_path, monkeypatch, caplog
) -> None:
    root = (tmp_path / "root").absolute()
    root.mkdir()
    _volume_reads(monkeypatch, local=True)
    _local_entry_owner_is(monkeypatch, None)
    with caplog.at_level(logging.WARNING, logger=dr_backup.__name__):
        assert _fallback(root, "process-owner", list_refused=False) is None
    assert any("early sweep is off" in r.getMessage() for r in caplog.records)


def test_on_a_share_the_fallback_keeps_the_root_owner_gate(tmp_path, monkeypatch, caplog) -> None:
    root = (tmp_path / "root").absolute()
    root.mkdir()
    real = dr_backup._owner_of(root)
    assert real is not None
    _volume_reads(monkeypatch, local=False)
    _local_entry_owner_is(monkeypatch, "never-read-on-a-share")
    # The gate passes where the root carries the process's owner, as before, and says so ...
    with caplog.at_level(logging.INFO, logger=dr_backup.__name__):
        assert _fallback(root, real, list_refused=False) == real
    assert any("goes by that owner" in r.getMessage() for r in caplog.records)
    # ... and fails where it does not, or where the process's owner could not be read.
    assert _fallback(root, None, list_refused=False) is None
    _root_owned_by_another(root, monkeypatch)
    assert _fallback(root, real, list_refused=False) is None


def test_the_local_entry_owner_is_a_new_directorys_owner(tmp_path) -> None:
    """Measured, not stubbed: what the fallback goes by on a local volume is the owner a directory
    this process makes there gets, in the form the sweep compares."""
    made = tmp_path / "made"
    made.mkdir()
    owner = dr_backup._local_entry_owner()
    assert owner is not None
    assert owner == dr_backup._owner_of(made)


@pytest.mark.skipif(sys.platform != "win32", reason="Windows opens a link root as itself")
def test_a_junction_root_is_refused_on_a_local_volume_too(tmp_path, monkeypatch) -> None:
    from tests.test_b2420_staging_truncate import _link_dir

    target = (tmp_path / "target").absolute()
    target.mkdir()
    link = (tmp_path / "link").absolute()
    _link_dir(target, link)
    _volume_reads(monkeypatch, local=True)
    _local_entry_owner_is(monkeypatch, "new-entry-owner")
    assert _fallback(target, None, list_refused=False) == "new-entry-owner"  # the control
    assert _fallback(link, None, list_refused=False) is None


async def _full_data_dir_another_account_owns(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    """A SQLite store whose data dir another account owns, filled by a killed run's leftover, so no
    probe can be made there. Returns the store, its runner, the leftover and the refused probes."""
    store, runner = await _store_and_runner(tmp_path, monkeypatch)
    data = (tmp_path / "data").absolute()
    dead = _abandoned(data, "mefor-backup-")
    refused = _probe_creation_fails_in(data, monkeypatch)
    _root_owned_by_another(data, monkeypatch)
    # The leftover is what fills the volume: while it exists there is no room.
    monkeypatch.setattr(
        shutil,
        "disk_usage",
        lambda _path: SimpleNamespace(free=1 if dead.exists() else 1 << 40),
    )
    return store, runner, dead, refused


async def test_a_full_local_data_dir_another_account_owns_frees_a_killed_runs_leftover(
    tmp_path, monkeypatch
) -> None:
    """End to end, the default Windows install's case: the data dir is owned by another account,
    the volume is full of a killed run's leftover, so no probe can be made there. The early sweep
    goes by the process's owner, the leftover goes before the space check, and the run proceeds
    rather than refusing with `space`."""
    store, runner, dead, refused = await _full_data_dir_another_account_owns(tmp_path, monkeypatch)
    _volume_reads(monkeypatch, local=True)
    dead_at_open = _exists_at_open(monkeypatch, dead)
    try:
        result = await runner.run_once(now=1.0)
    finally:
        await store.close()
    assert result is not None and result.verify is not None and result.verify.ok
    assert refused  # the control: the probe really was refused
    assert dead_at_open[0] is False  # freed before this run's directory was opened


async def test_a_full_local_volume_that_refuses_every_probe_still_frees_the_leftover(
    tmp_path, monkeypatch
) -> None:
    """The default Windows install keeps the OS temp dir on the data dir's volume, so a full volume
    refuses the OS temp probe that reads the process's owner as well. On a local volume both the
    data dir's and the OS temp dir's owner are read without a write, so a killed run's leftover in
    each still goes. On POSIX the OS temp dir's owner is the effective uid, read without a probe, so
    this is red-then-green on Windows only; the control below says the probes were refused."""
    store, runner, dead, _refused = await _full_data_dir_another_account_owns(tmp_path, monkeypatch)
    temp_dead = _abandoned((tmp_path / "ostemp").absolute(), dr_backup._VERIFY_STAGING_PREFIX)
    _volume_reads(monkeypatch, local=True)
    refused: list[Path | None] = []

    @contextlib.contextmanager
    def no_probe(root: Path | None) -> Iterator[tuple[int, Path]]:
        refused.append(root)
        raise OSError(errno.ENOSPC, "No space left on device")
        yield  # pragma: no cover - a generator, for contextmanager

    monkeypatch.setattr(dr_backup, "_owner_probe", no_probe)
    dead_at_open = _exists_at_open(monkeypatch, dead)
    try:
        result = await runner.run_once(now=1.0)
    finally:
        await store.close()
    assert result is not None and result.verify is not None and result.verify.ok
    assert dead_at_open[0] is False
    assert not temp_dead.exists()
    # The control: the staging root's probe was refused, and on Windows the OS temp dir's too.
    assert (tmp_path / "data").absolute() in [Path(r).absolute() for r in refused if r is not None]
    assert (None in refused) is (sys.platform == "win32")


async def test_the_same_full_data_dir_on_a_share_still_refuses_with_space(
    tmp_path, monkeypatch
) -> None:
    """The control for the test above: on a volume not proven local the gate stands, the early
    sweep is off, and the run refuses with kind `space`, leaving the leftover for someone to free."""
    store, runner, dead, _refused = await _full_data_dir_another_account_owns(tmp_path, monkeypatch)
    _volume_reads(monkeypatch, local=False)
    try:
        with pytest.raises(dr_backup.BackupError) as caught:
            await runner.run_once(now=1.0)
    finally:
        await store.close()
    assert caught.value.kind == "space"
    assert dead.exists()


@pytest.mark.skipif(
    sys.platform not in ("win32", "linux"), reason="a local volume is proven on Windows and Linux"
)
def test_a_local_directory_reads_as_a_local_volume(tmp_path) -> None:
    fd = dr_backup._open_for_owner(tmp_path)
    try:
        assert dr_backup._volume_is_local(fd, tmp_path) is True
    finally:
        os.close(fd)


@pytest.mark.skipif(sys.platform != "win32", reason="a UNC path is a Windows share")
def test_a_loopback_share_does_not_read_as_a_local_volume(tmp_path) -> None:
    """The same directory reached as an administrative share is a network path, and is not local.
    Skipped where the administrative share cannot be opened."""
    drive, rest = os.path.splitdrive(str(tmp_path.resolve()))
    if len(drive) != 2:
        pytest.skip("the test directory is not on a drive letter")
    unc = Path(f"\\\\localhost\\{drive[0]}${rest}")
    try:
        fd = dr_backup._open_for_owner(unc)
    except OSError as exc:
        pytest.skip(f"the administrative share cannot be opened here: {type(exc).__name__}")
    try:
        assert dr_backup._volume_is_local(fd, unc) is False
    finally:
        os.close(fd)


@pytest.mark.skipif(sys.platform != "linux", reason="the fstatfs read is Linux only")
def test_a_linux_volume_whose_type_cannot_be_read_is_not_local(tmp_path, monkeypatch) -> None:
    from messagefoundry import restricted_file

    def unreadable(fd: int) -> int:
        raise OSError(38, "no fstatfs")

    monkeypatch.setattr(restricted_file, "linux_file_system_type", unreadable)
    fd = dr_backup._open_for_owner(tmp_path)
    try:
        assert dr_backup._volume_is_local(fd, tmp_path) is False
    finally:
        os.close(fd)


@pytest.mark.skipif(sys.platform == "win32", reason="a POSIX descriptor")
def test_a_posix_platform_other_than_linux_proves_no_volume_local(tmp_path, monkeypatch) -> None:
    fd = dr_backup._open_for_owner(tmp_path)
    try:
        monkeypatch.setattr(sys, "platform", "darwin")
        assert dr_backup._volume_is_local(fd, tmp_path) is False
    finally:
        os.close(fd)


# --- a probe refused for its access list keeps the root-owner gate --------------------------------
#
# The owner ruling covers a volume proven local. A Windows probe that was created but whose access
# list did not read back as asked says the volume did not act as a local NTFS or ReFS volume does,
# so the local-volume fallback must not run after it, whatever the volume read says.


def _list_refused(message: str, volume: int | None = None) -> OSError:
    """The refusal a probe whose list did not read back raises, on ``volume`` (``None``: one that
    could not be read). Plain ``OSError`` where the code has no class for it, so the tests below
    run, and fail, against a tree that lacks one."""
    kind = getattr(dr_backup, "_ProbeListRefused", None)
    if kind is None:
        return OSError(message)
    return cast(OSError, kind(message, volume=volume))


def _volume_of(directory: Path) -> int:
    """The volume ``directory`` is on, read as the code reads it."""
    fd = dr_backup._open_for_owner(directory)
    try:
        volume = dr_backup._fd_volume(fd)
    finally:
        os.close(fd)
    assert volume is not None
    return volume


def _probe_list_refused_in(data: Path, monkeypatch: pytest.MonkeyPatch) -> list[Path | None]:
    """Every owner probe in ``data``, and in the OS temp dir (``root`` ``None``), is refused for its
    access list. Returns the refused attempts."""
    refused: list[Path | None] = []
    real_probe = dr_backup._owner_probe

    @contextlib.contextmanager
    def probe(root: Path | None) -> Iterator[tuple[int, Path]]:
        if root is None or Path(root).absolute() == data:
            refused.append(root)
            raise _list_refused("owner probe does not carry the protected access list")
        with real_probe(root) as made:
            yield made

    monkeypatch.setattr(dr_backup, "_owner_probe", probe)
    return refused


def test_a_probe_refused_for_its_list_skips_the_local_fallback(tmp_path, monkeypatch) -> None:
    root = (tmp_path / "root").absolute()
    root.mkdir()
    _root_owned_by_another(root, monkeypatch)
    seen = _volume_reads(monkeypatch, local=True)
    _local_entry_owner_is(monkeypatch, "new-entry-owner")
    assert _fallback(root, "process-owner", list_refused=False) == "new-entry-owner"  # control
    seen.clear()
    got = _fallback(root, "process-owner", list_refused=True)
    assert got is None  # the root-owner gate, which this root fails
    assert seen == []  # the volume was never asked
    # The gate still passes where the root carries the process's owner, as before the ruling.
    real = dr_backup._owner_of(tmp_path)
    assert _fallback(tmp_path, real, list_refused=True) == real


def test_the_probe_reports_a_list_refusal_apart_from_a_creation_failure(
    tmp_path, monkeypatch
) -> None:
    data = (tmp_path / "data").absolute()
    data.mkdir()
    _probe_list_refused_in(data, monkeypatch)
    refusals = dr_backup._ListRefusedVolumes()
    assert dr_backup._probe_owner(data, refusals) == (None, True)
    fd = dr_backup._open_for_owner(tmp_path)
    try:
        assert refusals.covers(fd) is True  # this stand-in's refusal names no volume: every one
    finally:
        os.close(fd)
    other = (tmp_path / "other").absolute()
    other.mkdir()
    refused = _probe_creation_fails_in(other, monkeypatch)
    assert dr_backup._probe_owner(other, dr_backup._ListRefusedVolumes()) == (None, False)
    assert refused


@pytest.mark.skipif(sys.platform != "win32", reason="the probe's access list is the Windows half")
def test_the_real_windows_probe_reports_a_list_that_does_not_read_back_as_refused(
    tmp_path, monkeypatch
) -> None:
    """Not stubbed at the probe: the real create, with its list read back altered, as on a volume
    that does not apply the list a create asks for, answers a list refusal, not a failed create."""
    root = tmp_path / "root"
    root.mkdir()
    owner, refused = dr_backup._probe_owner(root, dr_backup._ListRefusedVolumes())
    assert owner is not None and refused is False  # the control
    real_sddl = dr_backup._win_handle_sddl

    def inherited(handle: int, info: int) -> str | None:
        got = real_sddl(handle, info)
        return None if got is None else got.replace("D:P", "D:AI") + "(A;ID;FA;;;WD)"

    monkeypatch.setattr(dr_backup, "_win_handle_sddl", inherited)
    refusals = dr_backup._ListRefusedVolumes()
    assert dr_backup._probe_owner(root, refusals) == (None, True)
    # The refusal is recorded on the volume read from the probe's own handle, which is the volume
    # the directory's descriptor reads, and on no other.
    fd, elsewhere = dr_backup._open_for_owner(root), dr_backup._open_for_owner(tmp_path)
    try:
        assert refusals.covers(fd) is True
        real_fstat = os.fstat
        volume = _volume_of(root)

        def fstat(of: int) -> os.stat_result | SimpleNamespace:
            return SimpleNamespace(st_dev=volume + 1) if of == elsewhere else real_fstat(of)

        monkeypatch.setattr(os, "fstat", fstat)
        assert refusals.covers(elsewhere) is False  # another volume is not covered
    finally:
        monkeypatch.undo()
        os.close(fd)
        os.close(elsewhere)


@pytest.mark.skipif(sys.platform != "win32", reason="the probe's access list is the Windows half")
def test_a_failed_close_does_not_hide_a_list_refusal(tmp_path, monkeypatch) -> None:
    """Closing the refused probe can fail. That failure is logged, and the refusal still reaches
    the run's record, rather than reading as a probe that could not be created."""
    root = tmp_path / "root"
    root.mkdir()
    real_sddl = dr_backup._win_handle_sddl
    real_close = os.close
    failed: list[int] = []

    def inherited(handle: int, info: int) -> str | None:
        got = real_sddl(handle, info)
        return None if got is None else got.replace("D:P", "D:AI") + "(A;ID;FA;;;WD)"

    def close(fd: int) -> None:
        real_close(fd)
        if not failed:
            failed.append(fd)
            raise OSError(errno.EIO, "close failed")

    monkeypatch.setattr(dr_backup, "_win_handle_sddl", inherited)
    monkeypatch.setattr(os, "close", close)
    refusals = dr_backup._ListRefusedVolumes()
    try:
        got = dr_backup._probe_owner(root, refusals)
    finally:
        monkeypatch.undo()
    assert failed  # the control: the close did fail
    assert got == (None, True)
    fd = dr_backup._open_for_owner(root)
    try:
        assert refusals.covers(fd) is True
    finally:
        os.close(fd)


async def test_a_full_local_data_dir_whose_probe_is_refused_for_its_list_still_refuses_space(
    tmp_path, monkeypatch
) -> None:
    """End to end: the default Windows install's case, but the probe in the data dir was created and
    refused for its access list rather than failing to be created. The local-volume fallback does not
    run, the root-owner gate stands, the early sweep is off, and the run refuses with kind `space`,
    as on a share. The probe in the OS temp dir is refused the same way, so no sweep there takes
    the leftover either on Windows."""
    store, runner = await _store_and_runner(tmp_path, monkeypatch)
    data = (tmp_path / "data").absolute()
    dead = _abandoned(data, "mefor-backup-")
    _root_owned_by_another(data, monkeypatch)
    monkeypatch.setattr(
        shutil,
        "disk_usage",
        lambda _path: SimpleNamespace(free=1 if dead.exists() else 1 << 40),
    )
    refused = _probe_list_refused_in(data, monkeypatch)
    _volume_reads(monkeypatch, local=True)
    try:
        with pytest.raises(dr_backup.BackupError) as caught:
            await runner.run_once(now=1.0)
    finally:
        await store.close()
    assert caught.value.kind == "space"
    assert dead.exists()
    assert data in [Path(r).absolute() for r in refused if r is not None]  # the control


@pytest.mark.skipif(sys.platform != "win32", reason="the OS temp dir's owner is a probe on Windows")
def test_an_os_temp_probe_refused_for_its_list_reads_no_owner_without_a_write(
    tmp_path, monkeypatch
) -> None:
    monkeypatch.setattr(tempfile, "tempdir", str(tmp_path))
    _volume_reads(monkeypatch, local=True)
    _local_entry_owner_is(monkeypatch, "new-entry-owner")
    refused = _probe_list_refused_in((tmp_path / "unused").absolute(), monkeypatch)
    assert dr_backup._process_owner(dr_backup._ListRefusedVolumes()) is None
    assert refused == [None]  # the control: the OS temp dir's probe was the one refused


def _probes_raise(
    monkeypatch: pytest.MonkeyPatch, errors: dict[Path | None, OSError]
) -> list[Path | None]:
    """Each owner probe in a directory ``errors`` names (``None`` is the OS temp dir) raises that
    directory's error; every other probe goes on as before. Returns the probes that raised."""
    raised: list[Path | None] = []
    real_probe = dr_backup._owner_probe

    @contextlib.contextmanager
    def probe(root: Path | None) -> Iterator[tuple[int, Path]]:
        key = None if root is None else Path(root).absolute()
        if key in errors:
            raised.append(key)
            raise errors[key]
        with real_probe(root) as made:
            yield made

    monkeypatch.setattr(dr_backup, "_owner_probe", probe)
    return raised


@pytest.mark.skipif(sys.platform != "win32", reason="the OS temp dir's owner is a probe on Windows")
async def test_a_list_refusal_in_the_os_temp_dir_keeps_the_fallback_off_on_its_volume(
    tmp_path, monkeypatch
) -> None:
    """A list refusal is tracked per volume, not per probe. The OS temp dir's probe is refused for
    its access list, and the staging root's probe, on the same volume, fails for another reason. The
    local-volume fallback does not run for the staging root, the early sweep is off, and the run
    refuses with kind `space`, as on a share."""
    store, runner, dead, _refused = await _full_data_dir_another_account_owns(tmp_path, monkeypatch)
    data = (tmp_path / "data").absolute()
    refused_on = _volume_of(tmp_path / "ostemp")
    raised = _probes_raise(
        monkeypatch,
        {
            None: _list_refused("owner probe does not carry the protected access list", refused_on),
            data: OSError(errno.ENOSPC, "No space left on device"),
        },
    )
    _volume_reads(monkeypatch, local=True)
    try:
        with pytest.raises(dr_backup.BackupError) as caught:
            await runner.run_once(now=1.0)
    finally:
        await store.close()
    assert caught.value.kind == "space"
    assert dead.exists()
    # The control: both probes were made, and the two directories are on one volume.
    assert None in raised and data in raised
    assert _volume_of(data) == refused_on


@pytest.mark.skipif(sys.platform != "win32", reason="the OS temp dir's owner is a probe on Windows")
async def test_a_list_refusal_in_the_staging_root_keeps_the_os_temp_fallback_off_on_its_volume(
    tmp_path, monkeypatch
) -> None:
    """The other order: the staging root's probe is refused for its access list, and the OS temp
    dir's probe, on the same volume, fails for another reason. The OS temp dir's owner is not read
    without a write, so its sweep is off and a killed verify's leftover there stays."""
    store, runner, _dead, _refused = await _full_data_dir_another_account_owns(
        tmp_path, monkeypatch
    )
    data = (tmp_path / "data").absolute()
    temp_dead = _abandoned((tmp_path / "ostemp").absolute(), dr_backup._VERIFY_STAGING_PREFIX)
    raised = _probes_raise(
        monkeypatch,
        {
            None: OSError(errno.ENOSPC, "No space left on device"),
            data: _list_refused(
                "owner probe does not carry the protected access list", _volume_of(data)
            ),
        },
    )
    _volume_reads(monkeypatch, local=True)
    try:
        with pytest.raises(dr_backup.BackupError) as caught:
            await runner.run_once(now=1.0)
    finally:
        await store.close()
    assert caught.value.kind == "space"
    assert temp_dead.exists()
    assert None in raised and data in raised  # the control: both probes were made


def test_a_list_refusal_switches_the_fallback_off_on_its_volume_only(tmp_path) -> None:
    """The run's record of list refusals covers a directory on a refused volume, not one on
    another volume, and nothing before a refusal is recorded."""
    root = (tmp_path / "root").absolute()
    root.mkdir()
    volume = _volume_of(root)
    refusals = dr_backup._ListRefusedVolumes()
    fd = dr_backup._open_for_owner(root)
    try:
        assert refusals.covers(fd) is False  # the control: nothing refused yet
        refusals.record(volume + 1)  # another volume
        assert refusals.covers(fd) is False
        refusals.record(volume)
        assert refusals.covers(fd) is True
    finally:
        os.close(fd)


def test_a_volume_that_reads_as_zero_is_not_an_identity(tmp_path, monkeypatch) -> None:
    """Windows can report ``st_dev`` 0 for an object with no volume identity. A 0 is no volume, so
    a directory reading it is covered once any refusal is recorded, and a refusal reading it covers
    every volume."""
    root = (tmp_path / "root").absolute()
    root.mkdir()
    refusals = dr_backup._ListRefusedVolumes()
    refusals.record(_volume_of(root) + 1)
    fd = dr_backup._open_for_owner(root)
    try:
        assert refusals.covers(fd) is False  # the control
        _fd_reads_volume_zero(fd, monkeypatch)
        assert dr_backup._fd_volume(fd) is None
        assert refusals.covers(fd) is True
    finally:
        monkeypatch.undo()
        os.close(fd)


def _fd_reads_volume_zero(fd: int, monkeypatch: pytest.MonkeyPatch) -> None:
    """``os.fstat`` of ``fd`` alone reports ``st_dev`` 0; every other descriptor reads as before."""
    real_fstat = os.fstat

    def fstat(of: int) -> os.stat_result | SimpleNamespace:
        return SimpleNamespace(st_dev=0) if of == fd else real_fstat(of)

    monkeypatch.setattr(os, "fstat", fstat)


def test_a_64_bit_and_a_32_bit_read_of_one_serial_are_one_volume(tmp_path, monkeypatch) -> None:
    """Windows reports ``st_dev`` as the 64-bit volume serial when the file-id read succeeds on a
    handle and the 32-bit one when it does not. A refusal read one way covers a directory read the
    other way on the same volume, so the local fallback cannot run there."""
    root = (tmp_path / "root").absolute()
    root.mkdir()
    serial_64 = 0x1A2B3C4D_5E6F7081
    with contextlib.ExitStack() as stack:
        probe_fd = dr_backup._open_for_owner(root)
        stack.callback(os.close, probe_fd)
        dir_fd = dr_backup._open_for_owner(root)
        stack.callback(os.close, dir_fd)
        other_fd = dr_backup._open_for_owner(root)
        stack.callback(os.close, other_fd)
        stack.callback(monkeypatch.undo)
        real_fstat = os.fstat
        reads = {
            probe_fd: serial_64,
            dir_fd: serial_64 & 0xFFFFFFFF,
            other_fd: serial_64 ^ 1,  # another volume: its low half differs
        }

        def fstat(of: int) -> os.stat_result | SimpleNamespace:
            return SimpleNamespace(st_dev=reads[of]) if of in reads else real_fstat(of)

        monkeypatch.setattr(os, "fstat", fstat)
        # The control: the stub is what the descriptors read, and their raw reads differ.
        assert os.fstat(probe_fd).st_dev != os.fstat(dir_fd).st_dev
        assert dr_backup._fd_volume(probe_fd) == dr_backup._fd_volume(dir_fd)
        for refused_fd, asked_fd in ((probe_fd, dir_fd), (dir_fd, probe_fd)):
            refusals = dr_backup._ListRefusedVolumes()
            refusals.record(dr_backup._fd_volume(refused_fd))
            assert refusals.covers(asked_fd) is True
            assert refusals.covers(other_fd) is False


def test_a_list_refusal_whose_volume_cannot_be_read_covers_every_volume(tmp_path) -> None:
    root = (tmp_path / "root").absolute()
    root.mkdir()
    refusals = dr_backup._ListRefusedVolumes()
    refusals.record(None)
    fd = dr_backup._open_for_owner(root)
    try:
        assert refusals.covers(fd) is True
    finally:
        os.close(fd)


@pytest.mark.skipif(sys.platform != "win32", reason="Windows opens a link root as itself")
def test_a_junction_os_temp_dir_is_refused_with_its_cause_logged(
    tmp_path, monkeypatch, caplog
) -> None:
    from tests.test_b2420_staging_truncate import _link_dir

    target = (tmp_path / "target").absolute()
    target.mkdir()
    link = (tmp_path / "link").absolute()
    _link_dir(target, link)
    _volume_reads(monkeypatch, local=True)
    _local_entry_owner_is(monkeypatch, "new-entry-owner")
    none = dr_backup._ListRefusedVolumes()
    assert dr_backup._local_owner_without_a_write(target, none) == "new-entry-owner"  # the control
    with caplog.at_level(logging.WARNING, logger=dr_backup.__name__):
        assert dr_backup._local_owner_without_a_write(link, none) is None
    assert any(
        r.levelno == logging.WARNING
        and "link or junction" in r.getMessage()
        and str(link) in r.getMessage()
        for r in caplog.records
    )


def test_an_os_temp_dir_with_no_owner_is_not_blamed_on_the_process_owner(
    tmp_path, monkeypatch, caplog
) -> None:
    """The OS temp sweep's WARNING when no owner was learned does not say the process's owner could
    not be read: on Windows a refused probe, a junction or a volume not proven local leads there."""
    monkeypatch.setattr(tempfile, "tempdir", str(tmp_path))
    with caplog.at_level(logging.WARNING, logger=dr_backup.__name__):
        assert dr_backup._sweep_os_temp(None) == 0
    messages = [r.getMessage() for r in caplog.records if r.levelno == logging.WARNING]
    assert any("is not swept" in m for m in messages)
    assert not any("process's owner" in m for m in messages)


# --- item 10: a staging directory's owner is read under its release mutex ------------------------


def test_a_released_stagings_owner_is_not_read_from_its_closed_descriptor(
    tmp_path, monkeypatch
) -> None:
    """Once released, the lock file's descriptor is closed, and its number may name another file
    this process opened since. The owner is not read from it."""
    work = dr_backup._open_staging(tmp_path, "mefor-backup-", secure=False)
    work.release()
    reads: list[int] = []

    def fd_owner(fd: int, opened_as: Path) -> object | None:
        reads.append(fd)
        return "reused-descriptor-owner"

    monkeypatch.setattr(dr_backup, "_owner_of_fd", fd_owner)
    assert work.owner() is None
    assert reads == []


def test_a_release_waits_for_an_owner_read_in_progress(tmp_path, monkeypatch) -> None:
    """A worker's release cannot close the descriptor while the owner is being read from it."""
    import threading

    work = dr_backup._open_staging(tmp_path, "mefor-backup-", secure=False)
    real_fd_owner = dr_backup._owner_of_fd
    releasing = threading.Thread(target=work.release)
    during: list[bool] = []

    def fd_owner(fd: int, opened_as: Path) -> object | None:
        releasing.start()
        releasing.join(timeout=0.2)
        during.append(releasing.is_alive())  # still waiting on the mutex
        os.fstat(fd)  # the descriptor is still open
        return real_fd_owner(fd, opened_as)

    monkeypatch.setattr(dr_backup, "_owner_of_fd", fd_owner)
    assert work.owner() is not None
    releasing.join(timeout=30)
    assert during == [True]
    assert not releasing.is_alive() and not work.path.exists()  # the release then ran to its end
