# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""The confined open's opt-in for a handle whose Windows final path cannot be read (vault BACKLOG
#6573).

The DR backup's config walk opts in: it adds such a file from the handle it opened, with the
root held as itself. The file connector does not: a read whose final path cannot be read still
fails and leaves the file in place. A final path that is read and names another path is refused
either way."""

from __future__ import annotations

import os
import sys
from pathlib import Path

import pytest

from messagefoundry.config.models import ConnectorType, Source
from messagefoundry.transports import file as file_mod
from messagefoundry.transports.file import FileSource

_WINDOWS_ONLY = pytest.mark.skipif(
    sys.platform != "win32", reason="the final-path check is Windows-only"
)
_VOLUME_CODES = pytest.mark.parametrize("winerror", [1, 50, 87])


def _fail_final_path(monkeypatch: pytest.MonkeyPatch, target: Path, winerror: int) -> list[str]:
    """Fail the final-path query of a handle open on ``target`` with ``winerror``; leave every
    other query alone. Returns the list each failed query appends to."""
    key = os.path.normcase(os.fspath(target.resolve()))
    real = file_mod._handle_final_path
    failed: list[str] = []

    def final_path(handle: int) -> str:
        found = real(handle)
        if os.path.normcase(file_mod._plain(found)) == key:
            failed.append(found)
            raise OSError(22, "the volume does not do that", None, winerror)
        return found

    monkeypatch.setattr(file_mod, "_handle_final_path", final_path)
    return failed


def _inbox(tmp_path: Path) -> tuple[Path, Path]:
    inbox = tmp_path / "in"
    inbox.mkdir()
    drop = inbox / "drop.hl7"
    drop.write_bytes(b"MSH|^~\\&|LAB|FAC|EHR|FAC|20260930||ADT^A01|CTRL1|P|2.5\rPID|1||SYN01\r")
    return inbox, drop


def test_the_opt_in_returns_the_file_and_records_nothing_when_the_check_ran(
    tmp_path: Path,
) -> None:
    """On any platform, an opted-in open of a plain file returns it and appends nothing, since the
    final-path check ran (Windows) or there is none (POSIX)."""
    inbox, drop = _inbox(tmp_path)
    unverified: list[OSError] = []
    fd, st = file_mod._open_confined(drop, inbox, inbox.resolve(), unverified=unverified)
    try:
        assert os.read(fd, 3) == b"MSH" and st.st_size == drop.stat().st_size
    finally:
        os.close(fd)
    assert unverified == []


@_WINDOWS_ONLY
@_VOLUME_CODES
def test_the_opt_in_returns_the_open_file_when_only_its_final_path_query_fails(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, winerror: int
) -> None:
    """With the opt-in, a file opened as itself and found regular, whose final-path query alone
    fails, is returned open, and the query's error is appended for the caller."""
    inbox, drop = _inbox(tmp_path)
    failed = _fail_final_path(monkeypatch, drop, winerror)
    unverified: list[OSError] = []
    fd, _st = file_mod._open_confined(drop, inbox, inbox.resolve(), unverified=unverified)
    try:
        assert os.read(fd, 3) == b"MSH"
    finally:
        os.close(fd)
    assert len(failed) == 1, "the fault ran"
    assert [getattr(exc, "winerror", None) for exc in unverified] == [winerror]


@_WINDOWS_ONLY
@_VOLUME_CODES
async def test_the_file_connector_still_fails_a_read_whose_final_path_cannot_be_read(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, winerror: int
) -> None:
    """Without the opt-in, which the file connector never passes, a final-path query that fails
    still fails the read with that error, and a scan hands nothing on and leaves the file in
    place. The control is the same scan with the query left alone, which hands the file on."""
    inbox, drop = _inbox(tmp_path)
    failed = _fail_final_path(monkeypatch, drop, winerror)
    with pytest.raises(OSError) as raised:
        file_mod._read_confined(drop, inbox, inbox.resolve(), 4096)
    assert getattr(raised.value, "winerror", None) == winerror
    assert not isinstance(raised.value, file_mod._Unconfined)

    got: list[bytes] = []

    async def handler(raw: bytes) -> str | None:
        got.append(raw)
        return None

    src = FileSource(
        Source(type=ConnectorType.FILE, settings={"directory": str(inbox), "pattern": "*.hl7"})
    )
    src._prepare_subdirs()
    src._handler = handler
    await src._scan_once()  # the settle poll records the stat
    await src._scan_once()
    assert len(failed) >= 2, "the fault ran on the read"
    assert got == [], "a file whose final path could not be read was handed on"
    assert drop.is_file(), "the file is left in place"

    monkeypatch.undo()  # the control: a later scan, the query left alone, reads it
    for _ in range(3):
        await src._scan_once()
        if got:
            break
    assert len(got) == 1


@_WINDOWS_ONLY
@pytest.mark.parametrize("opted_in", [False, True], ids=["default", "opted-in"])
def test_a_final_path_that_names_another_path_is_refused_either_way(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, opted_in: bool
) -> None:
    """A final-path query that succeeds and names another path than the root joined with the
    listed name is refused as reached through a link, with or without the opt-in, and nothing is
    appended."""
    inbox, drop = _inbox(tmp_path)
    elsewhere = tmp_path / "elsewhere.hl7"
    elsewhere.write_bytes(b"x")
    key = os.path.normcase(os.fspath(drop.resolve()))
    real = file_mod._handle_final_path

    def final_path(handle: int) -> str:
        found = real(handle)
        if os.path.normcase(file_mod._plain(found)) == key:
            return "\\\\?\\" + os.fspath(elsewhere.resolve())
        return found

    monkeypatch.setattr(file_mod, "_handle_final_path", final_path)
    unverified: list[OSError] = []
    with pytest.raises(file_mod._Unconfined):
        file_mod._open_confined(
            drop, inbox, inbox.resolve(), unverified=unverified if opted_in else None
        )
    assert unverified == []


def _make_junction(target: Path, link: Path) -> None:
    if sys.platform != "win32":
        pytest.skip("an NTFS junction is a Windows feature")
    import _winapi

    _winapi.CreateJunction(str(target), str(link))


@_WINDOWS_ONLY
def test_the_opt_in_refuses_a_root_swapped_for_a_junction_the_final_path_would_have_caught(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """With the opt-in, the root itself is held and refused if it names another path, as each
    folder below it is, so a root swapped for a junction after it was resolved is refused even
    when the final-path query, which would have caught it, fails. The control is the same open
    before the swap, which returns the root's own file."""
    root = tmp_path / "config"
    root.mkdir()
    (root / "a.toml").write_bytes(b"own")
    root_real = root.resolve()
    host = tmp_path / "host"
    host.mkdir()
    (host / "a.toml").write_bytes(b"HOST-SECRET")

    real = file_mod._handle_final_path

    def final_path(handle: int) -> str:
        found = real(handle)
        if found.lower().endswith("a.toml"):
            raise OSError(22, "the volume does not do that", None, 50)
        return found

    monkeypatch.setattr(file_mod, "_handle_final_path", final_path)
    fd, _st = file_mod._open_confined(root / "a.toml", root, root_real, unverified=[])
    try:
        assert os.read(fd, 16) == b"own"  # the control
    finally:
        os.close(fd)

    root.rename(tmp_path / "config-aside")
    _make_junction(host, root)
    unverified: list[OSError] = []
    try:
        with pytest.raises(file_mod._Unconfined):
            fd, _st = file_mod._open_confined(
                root / "a.toml", root, root_real, unverified=unverified
            )
            os.close(fd)
    finally:
        os.rmdir(root)  # the junction, not its target
    assert unverified == []
