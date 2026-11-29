# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""The uploads orphan sweep does not read a fault, or a root it has seen, as a root never made
(BACKLOG #6575, from BACKLOG #8341 item 4). Synthetic data only.

A pin that answers absence is an empty pass, returning 0 with no log, only when the root reads as
one no save has made yet. Two shapes read that way on origin/main and no longer do: an ``lstat``
that fails for a cause other than absence, as on a flapping share, which ``os.path.lexists`` read
as no name there; and a root this store has already seen as a folder, which is lost rather than
never made, as after its share dropped under a POSIX mount point or it was deleted. Each now
raises, and ``prune_expired`` logs it. A save through such a store refuses to make that root
again while the root is no longer a folder. At least a root that is itself a dropped POSIX
mount point, or one an unseen sibling or a restarted instance already made again locally, is
still written to."""

from __future__ import annotations

import errno
import logging
import os
import time
from pathlib import Path
from typing import Any

import pytest

from messagefoundry.store.crypto import generate_key, make_cipher
from messagefoundry.uploads import (
    UploadStorageUnreachableError,
    UploadStore,
    UploadUnavailableError,
)


def _store(root: Path) -> UploadStore:
    return UploadStore(root, make_cipher(generate_key(), write_v2=True), max_bytes=1_000_000)


def _absent_pin(monkeypatch: pytest.MonkeyPatch, absent: set[Path]) -> None:
    """``Path.stat`` answers absence for each path in ``absent``."""
    real = Path.stat

    def _stat(self: Path, *, follow_symlinks: bool = True) -> os.stat_result:
        if self.absolute() in absent:
            raise FileNotFoundError(errno.ENOENT, "No such file or directory")
        return real(self, follow_symlinks=follow_symlinks)

    monkeypatch.setattr(Path, "stat", _stat)


def _faulting_lstat(monkeypatch: pytest.MonkeyPatch, faulty: Path) -> None:
    """``os.lstat`` of ``faulty`` fails with EIO, a cause that is not absence."""
    real = os.lstat

    def _lstat(path: Any, *args: Any, **kwargs: Any) -> os.stat_result:
        if Path(path).absolute() == faulty.absolute():
            raise OSError(errno.EIO, "Input/output error")
        return real(path, *args, **kwargs)

    monkeypatch.setattr(os, "lstat", _lstat)


# --- an lstat fault is not a name not there ------------------------------------------------------


def test_a_root_whose_lstat_faults_is_not_a_root_never_made(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    # On origin/main os.path.lexists answered no for any lstat failure, so the pass returned 0
    # with no log. On Windows that lexists is a C fast path the os.lstat patch never reaches, so
    # there origin/main read the root as missing from the file system itself, to the same end.
    store = _store(tmp_path / "uploads")
    _absent_pin(monkeypatch, {store._root.absolute()})
    _faulting_lstat(monkeypatch, store._root)
    with (
        caplog.at_level(logging.WARNING, logger="messagefoundry.uploads"),
        pytest.raises(FileNotFoundError),
    ):
        store._sweep_orphans_sync(now=time.time())
    # The raised error is the pin's absence, so the EIO that decided it is logged on its own.
    assert [r.getMessage() for r in caplog.records] == [
        "uploaded-logs orphan sweep could not check whether uploads is there: Input/output error"
    ]


def test_an_ancestor_whose_lstat_faults_is_not_a_root_never_made(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # The ancestor's stat reads as absence and its lstat then faults, as on a flapping share.
    above = tmp_path / "share"
    store = _store(above / "uploads")
    _absent_pin(monkeypatch, {store._root.absolute(), above.absolute()})
    _faulting_lstat(monkeypatch, above)
    with pytest.raises(FileNotFoundError):
        store._sweep_orphans_sync(now=time.time())


# --- a root this store has seen is lost, not never made ------------------------------------------


@pytest.mark.parametrize("seen_by", ["sweep", "save"])
async def test_a_root_this_store_has_seen_is_not_a_root_never_made(
    tmp_path: Path, seen_by: str
) -> None:
    # On origin/main a root deleted, or dropped with its share, after the store had seen it read
    # as one no save had made, so every later pass returned 0 with no log.
    store = _store(tmp_path / "uploads")
    if seen_by == "sweep":
        store._root.mkdir()
        assert store._sweep_orphans_sync(now=time.time()) == 0
    else:
        await store.save(
            data=b"synthetic line\n", filename="a.txt", uploader="op", uploader_id="u1"
        )
    for leftover in store._root.iterdir():
        leftover.unlink()
    store._root.rmdir()
    with pytest.raises(FileNotFoundError):
        store._sweep_orphans_sync(now=time.time())


async def test_a_lost_root_this_store_has_seen_is_logged_by_the_retention_pass(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    store = _store(tmp_path / "uploads")
    store._ensure_root()
    store._root.rmdir()
    with caplog.at_level(logging.WARNING, logger="messagefoundry.uploads"):
        result = await store.prune_expired()
    assert result.orphans_removed == 0
    errors = [r.getMessage() for r in caplog.records if r.levelno == logging.ERROR]
    assert errors == ["uploaded-logs orphan sweep failed; will retry next pass"]


def test_a_seen_root_whose_pin_flaps_absent_is_not_an_empty_pass(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # The pin answers absence while the folder is still there, as a flapping mapped drive does.
    # The root.is_dir() fallback is for a save making a root never made, which a seen root is not.
    store = _store(tmp_path / "uploads")
    store._ensure_root()
    _absent_pin(monkeypatch, {store._root.absolute()})
    with pytest.raises(FileNotFoundError):
        store._sweep_orphans_sync(now=time.time())
    assert store._root.is_dir()


def test_a_seen_root_a_save_makes_again_is_swept(tmp_path: Path) -> None:
    # The control: once a save makes the root again, the pass lists it as before.
    store = _store(tmp_path / "uploads")
    store._ensure_root()
    store._root.rmdir()
    with pytest.raises(FileNotFoundError):
        store._sweep_orphans_sync(now=time.time())
    store._root.mkdir()  # an operator makes the folder again; a save through this store does not
    assert store._sweep_orphans_sync(now=time.time()) == 0


# --- a save does not re-make a root this store has seen ------------------------------------------


@pytest.mark.parametrize("lost", ["root", "root-and-parent"])
async def test_a_save_refuses_to_re_make_a_root_this_store_has_seen(
    tmp_path: Path, lost: str
) -> None:
    # Before this fix the next save's mkdir(parents=True) silently made the lost root again, as
    # on the local disk under a dropped POSIX mount point, and stored the upload there.
    share = tmp_path / "share"
    store = _store(share / "uploads")
    await store.save(data=b"synthetic line\n", filename="a.txt", uploader="op", uploader_id="u1")
    for leftover in store._root.iterdir():
        leftover.unlink()
    store._root.rmdir()
    if lost == "root-and-parent":
        share.rmdir()
    with pytest.raises(UploadStorageUnreachableError) as caught:
        await store.save(
            data=b"synthetic line\n", filename="b.txt", uploader="op", uploader_id="u1"
        )
    # An UploadUnavailableError, which the upload route answers 503: refused, never dropped.
    assert isinstance(caught.value, UploadUnavailableError)
    assert "b.txt" not in str(caught.value) and "synthetic" not in str(caught.value)
    assert not store._root.exists()
    assert share.exists() is (lost == "root")


async def test_a_store_that_never_saw_its_root_still_makes_it(tmp_path: Path) -> None:
    # The control: a fresh store's first save makes the root and its parents, as before.
    store = _store(tmp_path / "share" / "uploads")
    await store.save(data=b"synthetic line\n", filename="a.txt", uploader="op", uploader_id="u1")
    assert store._root.is_dir()
